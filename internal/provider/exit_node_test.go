// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func testExitNodePeers(peers ...ExitNodePeerModel) types.Set {
	s, d := types.SetValueFrom(context.Background(), ExitNodePeerModel{}.TFType(), peers)
	if d.HasError() {
		panic(diagSummaries(d))
	}
	return s
}

func testExitNodePeer(id string, metric int32, enabled bool) ExitNodePeerModel {
	return ExitNodePeerModel{PeerId: types.StringValue(id), Metric: types.Int32Value(metric), Enabled: types.BoolValue(enabled)}
}

func testExitNodeModel() ExitNodeModel {
	return ExitNodeModel{
		Id: types.StringValue("e1"), Name: types.StringValue("EU"), Description: types.StringValue(""),
		Enabled: types.BoolValue(true), AutoApply: types.BoolValue(false),
		Peers: testExitNodePeers(testExitNodePeer("p1", 100, true), testExitNodePeer("p2", 200, false)),
	}
}

// testStubClient is a client of the provider's own HTTP client, which tells
// NetBird's errors from others, for a server that answers with handle.
func testStubClient(t *testing.T, handle http.HandlerFunc) *netbird.Client {
	t.Helper()
	srv := httptest.NewServer(handle)
	t.Cleanup(srv.Close)
	return netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"),
		netbird.WithHttpClient(testAPIClient(http.DefaultClient, time.Second, 0)))
}

func notFoundAnswer(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"message":"`+message+`","code":404}`)
}

// Test_exitNode_mapping: the request carries every field, also a false
// auto_apply, which NetBird would read as true when left out, and the answer
// maps back to the same model, in any order of the peers.
func Test_exitNode_mapping(t *testing.T) {
	ctx := context.Background()
	want := testExitNodeModel()
	req, d := exitNodeTerraformToAPI(ctx, &want)
	if d.HasError() {
		t.Fatal(d)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"auto_apply":false`, `"description":""`, `"enabled":true`, `"name":"EU"`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("expected %s in the request %s", field, raw)
		}
	}
	node := api.ExitNode{Id: "e1", Name: req.Name, Enabled: req.Enabled, AutoApply: *req.AutoApply,
		Peers: []api.ExitNodePeer{req.Peers[1], req.Peers[0]}}
	var got ExitNodeModel
	if d := exitNodeAPIToTerraform(ctx, &node, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Description != want.Description || got.AutoApply != want.AutoApply || got.Name != want.Name || !got.Peers.Equal(want.Peers) {
		t.Errorf("expected %+v, found %+v", want, got)
	}
}

func Test_exitNode_validators(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		peers types.Set
		want  int
	}{
		"each once":            {testExitNodePeers(testExitNodePeer("p1", 1, true), testExitNodePeer("p2", 1, true)), 0},
		"twice, other metrics": {testExitNodePeers(testExitNodePeer("p1", 1, true), testExitNodePeer("p1", 2, true)), 1},
		"not known yet": {testExitNodePeers(ExitNodePeerModel{PeerId: types.StringUnknown(), Metric: types.Int32Value(1), Enabled: types.BoolValue(true)},
			ExitNodePeerModel{PeerId: types.StringUnknown(), Metric: types.Int32Value(2), Enabled: types.BoolValue(true)}), 0},
		"a metric of 0":     {testExitNodePeers(testExitNodePeer("p1", 0, true)), 1},
		"a metric of 10000": {testExitNodePeers(testExitNodePeer("p1", 10000, true), testExitNodePeer("p2", 9999, true)), 1},
		"an empty peer ID":  {testExitNodePeers(testExitNodePeer("", 1, true)), 1},
		"unknown":           {types.SetUnknown(ExitNodePeerModel{}.TFType()), 0},
	} {
		var resp validator.SetResponse
		exitNodePeers{}.ValidateSet(ctx, validator.SetRequest{Path: path.Root("peers"), ConfigValue: tc.peers}, &resp)
		if resp.Diagnostics.ErrorsCount() != tc.want {
			t.Errorf("%s: expected %d errors, found %v", name, tc.want, resp.Diagnostics)
		}
		for _, d := range resp.Diagnostics {
			wp, _ := d.(diag.DiagnosticWithPath)
			if strings.Contains(d.Summary()+d.Detail(), "p1") || wp == nil || !wp.Path().Equal(path.Root("peers")) {
				t.Errorf("%s: the message or its path shows the peer ID, which can be sensitive: %v", name, d)
			}
		}
	}
	for v, want := range map[string]bool{"EU West": false, " EU": true, "EU\u00a0": true, " ": true} {
		var resp validator.StringResponse
		noOuterSpace{}.ValidateString(ctx, validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(v)}, &resp)
		if resp.Diagnostics.HasError() != want {
			t.Errorf("%q: expected an error %t, found %v", v, want, resp.Diagnostics)
		}
	}
}

// Test_exitNode_deleteWithPolicies: NetBird deletes the policies of an exit
// node first and answers 404 when another request took one of them in
// between, with the exit node still there. Only the list of exit nodes says
// that it is gone.
func Test_exitNode_deleteWithPolicies(t *testing.T) {
	for name, tc := range map[string]struct {
		policyGone  int // so many deletes answer 404 for a policy
		gone        bool
		lookup      int // the status of the lookup after a 404, when not 200 or 404
		list        int // the status of the list, when not 200
		wantDeletes int
		wantErr     string
	}{
		"deleted":                          {wantDeletes: 1},
		"already gone":                     {gone: true, wantDeletes: 1},
		"a policy went away in between":    {policyGone: 1, wantDeletes: 2},
		"policies kept going away":         {policyGone: 3, wantDeletes: 4},
		"a policy is never found":          {policyGone: 1000, wantDeletes: exitNodeDeleteAttempts, wantErr: "still has the exit node"},
		"the lookup after the 404 is lost": {policyGone: 1, lookup: http.StatusInternalServerError, wantDeletes: 1, wantErr: "lookup failed"},
		// NetBird answers so to every request of a revoked token (#122).
		"the list answers 404 too": {gone: true, list: http.StatusNotFound, wantDeletes: 1, wantErr: "revoked"},
		"the list cannot be read":  {gone: true, list: http.StatusInternalServerError, wantDeletes: 1, wantErr: "could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			deletes, gone := 0, tc.gone
			client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == exitNodesPath && r.Method == http.MethodGet:
					if tc.list != 0 {
						w.WriteHeader(tc.list)
						_, _ = io.WriteString(w, fmt.Sprintf(`{"message":"invalid token: pat: x not found","code":%d}`, tc.list))
						return
					}
					_, _ = io.WriteString(w, `[{"id":"other","name":"x","peers":[]}]`)
				case r.URL.Path != "/api/exit-nodes/e1":
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				case r.Method == http.MethodDelete:
					deletes++
					if gone {
						notFoundAnswer(w, "exit node e1 not found")
						return
					}
					if deletes <= tc.policyGone {
						notFoundAnswer(w, "delete policy x of exit node e1: policy: x not found")
						return
					}
					gone = true
					_, _ = io.WriteString(w, `{}`)
				case tc.lookup != 0:
					w.WriteHeader(tc.lookup)
					_, _ = io.WriteString(w, `{"message":"lookup failed","code":500}`)
				case gone:
					notFoundAnswer(w, "exit node e1 not found")
				default:
					_, _ = io.WriteString(w, `{"id":"e1","name":"EU","peers":[]}`)
				}
			})
			err := exitNodesAPI{client}.Delete(context.Background(), "e1")
			if (err != nil) != (tc.wantErr != "") || err != nil && !strings.Contains(apiErrorDetail(err), tc.wantErr) {
				t.Errorf("expected the error %q, found %v", tc.wantErr, err)
			}
			if deletes != tc.wantDeletes {
				t.Errorf("expected %d deletes, found %d", tc.wantDeletes, deletes)
			}
			if err == nil && !gone {
				t.Error("reported as deleted, but the exit node is still there")
			}
		})
	}
}

// Test_exitNode_emptyAnswer: an answer without an exit node never reaches the
// state.
func Test_exitNode_emptyAnswer(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `<html></html>`, ``} {
		client := testStubClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		if node, err := (exitNodesAPI{client}).Get(context.Background(), "e1"); err == nil || node != nil {
			t.Errorf("%q: expected an error, found %+v", body, node)
		}
	}
}

// Test_exitNode_olderServer: a server before v0.86 has no exit nodes route
// and answers with its router's 404 page, which a proxy in front of it can
// turn into NetBird's error form. Every operation names the version
// needed, a refresh and a destroy keep the resource in the state, and a
// policy that targets an exit node is not written.
func Test_exitNode_olderServer(t *testing.T) {
	t.Run("the router's page", func(t *testing.T) { testOlderServer(t, http.NotFound) })
	t.Run("NetBird's form", func(t *testing.T) {
		testOlderServer(t, func(w http.ResponseWriter, _ *http.Request) { notFoundAnswer(w, "Not Found") })
	})
}

func testOlderServer(t *testing.T, notFound http.HandlerFunc) {
	ctx := context.Background()
	writes := 0
	client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, exitNodesPath) {
			notFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			writes++
		}
		_, _ = io.WriteString(w, `{"id":"pol1","name":"p","enabled":true,"rules":[{"id":"r1","name":"r","enabled":true}]}`)
	})
	r := &ExitNode{exitNodes: exitNodesAPI{client}}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	model := testExitNodeModel()
	state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if d := state.Set(ctx, &model); d.HasError() {
		t.Fatal(d)
	}
	plan, config := tfsdk.Plan(state), tfsdk.Config(state)
	check := func(op string, d diag.Diagnostics) {
		t.Helper()
		if !d.HasError() || !strings.Contains(d.Errors()[0].Detail(), "need NetBird 0.86 or newer") {
			t.Errorf("%s: expected the error to name the version, found %v", op, d)
		}
	}
	created := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: plan, Config: config}, &created)
	check("create", created.Diagnostics)
	if !created.State.Raw.IsNull() {
		t.Error("create left a state")
	}
	read := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &read)
	check("read", read.Diagnostics)
	if !read.State.Raw.Equal(state.Raw) {
		t.Error("the refresh changed the state")
	}
	updated := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{State: state, Plan: plan, Config: config}, &updated)
	check("update", updated.Diagnostics)
	if !updated.State.Raw.Equal(state.Raw) {
		t.Error("the failed update changed the state")
	}
	deleted := resource.DeleteResponse{State: state}
	r.Delete(ctx, resource.DeleteRequest{State: state}, &deleted)
	check("delete", deleted.Diagnostics)
	if !deleted.State.Raw.Equal(state.Raw) {
		t.Error("the failed destroy changed the state")
	}

	ds := &ExitNodeDataSource{exitNodes: exitNodesAPI{client}}
	var dsch datasource.SchemaResponse
	ds.Schema(ctx, datasource.SchemaRequest{}, &dsch)
	for _, attribute := range []string{"id", "name"} {
		selector := tfsdk.State{Schema: dsch.Schema, Raw: tftypes.NewValue(dsch.Schema.Type().TerraformType(ctx), nil)}
		if d := selector.SetAttribute(ctx, path.Root(attribute), "x"); d.HasError() {
			t.Fatal(d)
		}
		resp := datasource.ReadResponse{State: selector}
		ds.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config(selector)}, &resp)
		check("data source by "+attribute, resp.Diagnostics)
	}

	rules := policyRulesWith(nil, policySelector(types.StringValue(exitNodeResourceType)))
	policy := PolicyModel{Id: types.StringValue("pol1"), Name: types.StringValue("p"), Description: types.StringValue(""), Enabled: types.BoolValue(true),
		SourcePostureChecks: types.ListNull(types.StringType), Rules: rules}
	p := &Policy{client: client}
	var psch resource.SchemaResponse
	p.Schema(ctx, resource.SchemaRequest{}, &psch)
	pstate := tfsdk.State{Schema: psch.Schema, Raw: tftypes.NewValue(psch.Schema.Type().TerraformType(ctx), nil)}
	if d := pstate.Set(ctx, &policy); d.HasError() {
		t.Fatal(d)
	}
	pcreated := resource.CreateResponse{State: pstate}
	p.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan(pstate), Config: tfsdk.Config(pstate)}, &pcreated)
	check("create of a policy", pcreated.Diagnostics)
	pupdated := resource.UpdateResponse{State: pstate}
	p.Update(ctx, resource.UpdateRequest{State: pstate, Plan: tfsdk.Plan(pstate), Config: tfsdk.Config(pstate)}, &pupdated)
	check("update of a policy", pupdated.Diagnostics)
	if writes != 0 {
		t.Errorf("expected no write to a policy, found %d", writes)
	}
}

// Test_exitNodesAPI_Get: gone is what NetBird's list says, whatever the form
// of the 404 for the exit node itself.
func Test_exitNodesAPI_Get(t *testing.T) {
	const page, form = "404 page not found\n", `{"message":"exit node e1 not found","code":404}`
	for name, tc := range map[string]struct {
		node, list string // a body, answered with 404 unless it holds an id or is a list
		listStatus int
		want       error // nil for found
		fails      string
	}{
		"found":                         {node: `{"id":"e1"}`},
		"another exit node":             {node: `{"id":"e2"}`, fails: "another exit node"},
		"not on the list":               {node: form, list: `[{"id":"e2"}]`, want: errExitNodeGone},
		"an empty list":                 {node: form, list: `[]`, want: errExitNodeGone},
		"another form, not on the list": {node: page, list: `[]`, want: errExitNodeGone},
		"on the list":                   {node: form, list: `[{"id":"e2"},{"id":"e1"}]`},
		"no list, NetBird's form":       {node: form, list: form, want: errNoExitNodes},
		"no list, the router's page":    {node: page, list: page, want: errNoExitNodes},
		"the list denied":               {node: form, list: `{"message":"permission denied","code":403}`, listStatus: 403, fails: "could not be read"},
		"the list fails":                {node: form, list: `{"message":"x","code":500}`, listStatus: 500, fails: "could not be read"},
		"a gateway's page as the list":  {node: form, list: `<html>`, listStatus: 200, fails: "could not be read"},
		"null as the list":              {node: form, list: `null`, listStatus: 200, fails: "without a list"},
		"a list of something else":      {node: form, list: `[{"name":"x"}]`, listStatus: 200, fails: "without a list"},
	} {
		t.Run(name, func(t *testing.T) {
			client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
				body, status := tc.node, 0
				if r.URL.Path == exitNodesPath {
					body, status = tc.list, tc.listStatus
				}
				if status == 0 {
					status = http.StatusNotFound
					if strings.HasPrefix(body, "[") || strings.Contains(body, `"id"`) {
						status = http.StatusOK
					}
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			})
			node, err := exitNodesAPI{client}.Get(context.Background(), "e1")
			switch {
			case tc.fails != "":
				if err == nil || errors.Is(err, errExitNodeGone) || netbird.IsNotFound(err) || !strings.Contains(apiErrorDetail(err), tc.fails) {
					t.Errorf("expected an error with %q that is no not found, found %v", tc.fails, err)
				}
			case tc.want != nil:
				if !errors.Is(err, tc.want) || node != nil || netbird.IsNotFound(err) {
					t.Errorf("expected %v, found %v and %v", tc.want, node, err)
				}
			case err != nil || node == nil || node.Id != "e1":
				t.Errorf("expected the exit node, found %v and %v", node, err)
			}
		})
	}
}

// Test_checkExitNodeDestination: only an answer that proves the exit node
// exists lets the policy be written, or NetBird's denial of the permission,
// with a warning.
func Test_checkExitNodeDestination(t *testing.T) {
	exitNode := &api.Resource{Id: "e1", Type: api.ResourceTypeExitNode}
	const gone = `{"message":"exit node e1 not found","code":404}`
	for name, tc := range map[string]struct {
		dest       *api.Resource
		status     int
		body       string
		list       string // the answer for the list, 404 unless it is one
		errors     int
		warnings   int
		wantDetail string
	}{
		"found":                 {dest: exitNode, status: 200, body: `{"id":"e1"}`},
		"gone":                  {dest: exitNode, status: 404, body: gone, list: `[]`, errors: 1, wantDetail: "has no exit node"},
		"older server":          {dest: exitNode, status: 404, body: "404 page not found\n", list: "404 page not found\n", errors: 1, wantDetail: "0.86"},
		"older, NetBird's form": {dest: exitNode, status: 404, body: gone, list: gone, errors: 1, wantDetail: "0.86"},
		"denied":                {dest: exitNode, status: 403, body: `{"message":"permission denied","code":403}`, warnings: 1, wantDetail: "may not read"},
		// NetBird answers so too when it could not read the user.
		"permission check failed": {dest: exitNode, status: 403, body: `{"message":"failed to validate user permissions: issue getting user from store","code":403}`,
			errors: 1, wantDetail: "the policy was not written"},
		"user blocked":    {dest: exitNode, status: 403, body: `{"message":"user is blocked","code":403}`, errors: 1, wantDetail: "the policy was not written"},
		"a gateway's 403": {dest: exitNode, status: 403, body: `<html>`, errors: 1, wantDetail: "failed"},
		"server error":    {dest: exitNode, status: 500, body: `{"message":"x","code":500}`, errors: 1, wantDetail: "failed"},
		"a gateway's 502": {dest: exitNode, status: 502, body: `<html>`, errors: 1, wantDetail: "failed"},
		"not an answer":   {dest: exitNode, status: 200, body: `<html>`, errors: 1, wantDetail: "failed"},
		"another type":    {dest: &api.Resource{Id: "r1", Type: api.ResourceTypeHost}},
		"no destination":  {},
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path == exitNodesPath {
					if !strings.HasPrefix(tc.list, "[") {
						w.WriteHeader(http.StatusNotFound)
					}
					_, _ = io.WriteString(w, tc.list)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			d := checkExitNodeDestination(context.Background(), client, []api.PolicyRuleUpdate{{DestinationResource: tc.dest}})
			if d.ErrorsCount() != tc.errors || d.WarningsCount() != tc.warnings || (requests > 0) != (tc.dest == exitNode) {
				t.Fatalf("expected %d errors and %d warnings, found %v after %d requests", tc.errors, tc.warnings, d, requests)
			}
			if tc.wantDetail != "" && !strings.Contains(d[0].Detail(), tc.wantDetail) {
				t.Errorf("expected %q in %v", tc.wantDetail, d)
			}
		})
	}
}

// Test_exitNode_read: a refresh drops the exit node only when NetBird's list
// does not hold it.
func Test_exitNode_read(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		listStatus int
		list       string
		wantGone   bool
	}{
		"gone":                     {http.StatusOK, `[]`, true},
		"the token is revoked":     {http.StatusNotFound, `{"message":"invalid token: pat: x not found","code":404}`, false},
		"the list cannot be read":  {http.StatusInternalServerError, `{"message":"x","code":500}`, false},
		"the exit node is on list": {http.StatusOK, `[{"id":"e1","name":"EU","peers":[]}]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != exitNodesPath {
					notFoundAnswer(w, "exit node e1 not found")
					return
				}
				w.WriteHeader(tc.listStatus)
				_, _ = io.WriteString(w, tc.list)
			})
			r := &ExitNode{exitNodes: exitNodesAPI{client}}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
			model := testExitNodeModel()
			if d := state.Set(ctx, &model); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			if resp.State.Raw.IsNull() != tc.wantGone {
				t.Errorf("expected removed from the state %t, found %v", tc.wantGone, resp.Diagnostics)
			}
			if failed := !tc.wantGone && tc.listStatus != http.StatusOK; resp.Diagnostics.HasError() != failed {
				t.Errorf("expected an error %t, found %v", failed, resp.Diagnostics)
			}
		})
	}
}
