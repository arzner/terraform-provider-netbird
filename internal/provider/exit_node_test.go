// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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
		"unknown": {types.SetUnknown(ExitNodePeerModel{}.TFType()), 0},
	} {
		var resp validator.SetResponse
		exitNodePeersOnce{}.ValidateSet(ctx, validator.SetRequest{Path: path.Root("peers"), ConfigValue: tc.peers}, &resp)
		if resp.Diagnostics.ErrorsCount() != tc.want {
			t.Errorf("%s: expected %d errors, found %v", name, tc.want, resp.Diagnostics)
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
// between, with the exit node still there. Only the exit node's own 404 says
// it is gone.
func Test_exitNode_deleteWithPolicies(t *testing.T) {
	for name, tc := range map[string]struct {
		policyGone  int // so many deletes answer 404 for a policy
		gone        bool
		lookup      int // the status of the lookup after a 404, when not 200 or 404
		wantDeletes int
		wantErr     string
	}{
		"deleted":                          {wantDeletes: 1},
		"already gone":                     {gone: true, wantDeletes: 1},
		"a policy went away in between":    {policyGone: 1, wantDeletes: 2},
		"policies kept going away":         {policyGone: 3, wantDeletes: 4},
		"a policy is never found":          {policyGone: 1000, wantDeletes: exitNodeDeleteAttempts, wantErr: "still has the exit node"},
		"the lookup after the 404 is lost": {policyGone: 1, lookup: http.StatusInternalServerError, wantDeletes: 1, wantErr: "lookup failed"},
	} {
		t.Run(name, func(t *testing.T) {
			deletes, gone := 0, tc.gone
			client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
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
// and answers with its router's 404 page. Every operation names the version
// needed, a refresh and a destroy keep the resource in the state, and a
// policy that targets an exit node is not written.
func Test_exitNode_olderServer(t *testing.T) {
	ctx := context.Background()
	writes := 0
	client := testStubClient(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, exitNodesPath) {
			writes++
		}
		http.NotFound(w, r)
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
	if read.State.Raw.IsNull() {
		t.Error("the refresh dropped the resource from the state")
	}
	updated := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{State: state, Plan: plan, Config: config}, &updated)
	check("update", updated.Diagnostics)
	deleted := resource.DeleteResponse{State: state}
	r.Delete(ctx, resource.DeleteRequest{State: state}, &deleted)
	check("delete", deleted.Diagnostics)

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
		t.Errorf("expected no request beside the exit nodes ones, found %d", writes)
	}
}

// Test_checkExitNodeDestination: only a server without exit nodes stops the
// write; an exit node that is not there is a warning, as NetBird stores the
// policy, and a lookup that fails otherwise decides nothing.
func Test_checkExitNodeDestination(t *testing.T) {
	exitNode := &api.Resource{Id: "e1", Type: api.ResourceTypeExitNode}
	for name, tc := range map[string]struct {
		dest             *api.Resource
		status           int
		body             string
		errors, warnings int
		requests         int
	}{
		"found":          {dest: exitNode, status: 200, body: `{"id":"e1"}`, requests: 1},
		"not there":      {dest: exitNode, status: 404, body: `{"message":"exit node e1 not found","code":404}`, warnings: 1, requests: 1},
		"older server":   {dest: exitNode, status: 404, body: "404 page not found\n", errors: 1, requests: 1},
		"denied":         {dest: exitNode, status: 403, body: `{"message":"permission denied","code":403}`, requests: 1},
		"server error":   {dest: exitNode, status: 500, body: `{"message":"x","code":500}`, requests: 1},
		"another type":   {dest: &api.Resource{Id: "r1", Type: api.ResourceTypeHost}},
		"no destination": {},
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			client := testStubClient(t, func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			d := checkExitNodeDestination(context.Background(), client, []api.PolicyRuleUpdate{{DestinationResource: tc.dest}})
			if d.ErrorsCount() != tc.errors || d.WarningsCount() != tc.warnings || requests != tc.requests {
				t.Errorf("expected %d errors and %d warnings after %d requests, found %v after %d", tc.errors, tc.warnings, tc.requests, d, requests)
			}
		})
	}
}

// Test_exitNodeDestinationsLeft: a policy is replaced when its exit node
// destination changes in any way, and by no other change.
func Test_exitNodeDestinationsLeft(t *testing.T) {
	selector := func(id types.String, typ string) attr.Value {
		return types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{"id": id, "type": types.StringValue(typ)})
	}
	a, b := types.StringValue("a"), types.StringValue("b")
	for name, tc := range map[string]struct {
		prior, planned attr.Value
		want           bool
	}{
		"kept":                             {selector(a, "exit_node"), selector(a, "exit_node"), false},
		"another exit node":                {selector(a, "exit_node"), selector(b, "exit_node"), true},
		"an ID known at the apply":         {selector(a, "exit_node"), selector(types.StringUnknown(), "exit_node"), true},
		"a resource known at the apply":    {selector(a, "exit_node"), types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes), true},
		"another type":                     {selector(a, "exit_node"), selector(b, "host"), true},
		"groups":                           {selector(a, "exit_node"), nil, true},
		"from another type to an exit one": {selector(a, "host"), selector(b, "exit_node"), false},
		"from groups to an exit node":      {nil, selector(b, "exit_node"), false},
		"another host":                     {selector(a, "host"), selector(b, "host"), false},
	} {
		got := exitNodeDestinationsLeft(policyRulesWith(nil, tc.prior), policyRulesWith(nil, tc.planned))
		if (len(got) == 1) != tc.want || len(got) > 1 {
			t.Errorf("%s: expected a replacement %t, found %v", name, tc.want, got)
		}
		if tc.want && len(got) == 1 && got[0].String() != "rule[0].destination_resource" {
			t.Errorf("%s: unexpected path %s", name, got[0])
		}
	}
}
