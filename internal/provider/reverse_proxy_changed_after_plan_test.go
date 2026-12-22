package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_reverseProxyService_updateGuardsChangedAfterPlan runs Update against a
// stub whose live service changed after the plan in one way or another. A
// settable value that is neither the one the plan was made from nor the
// planned one stops the update before the PUT; what NetBird resolves (the
// looked-up host of a peer target) and a change the server already made to
// the planned value do not. Targets compare in NetBird's order; a state
// without a record refuses.
func Test_reverseProxyService_updateGuardsChangedAfterPlan(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	target := func(id, host string, port int) string {
		return `{"target_id":"` + id + `","target_type":"peer","port":` + itoa(port) + `,"protocol":"http","enabled":true,` +
			`"access_action":"inherit","host":"` + host + `","path":"/` + id + `","options":{}}`
	}
	stored := []hostTarget{
		{id: "peer1", targetType: "peer", host: hostOf("100.64.0.1"), path: hostOf("/peer1")},
		{id: "peer2", targetType: "peer", host: hostOf("100.64.0.2"), path: hostOf("/peer2")},
	}
	for name, tc := range map[string]struct {
		live       string
		refused    []string // the stale paths named, nil when sent
		unrecorded bool     // the state holds no record (an older provider, -refresh=false)
	}{
		"no record": {live: serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)), unrecorded: true},
		"unchanged": {live: serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080))},
		"name already the planned one": {
			live: serviceJSON("renamed", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)),
		},
		"pass_host_header changed": {
			live:    serviceJSON("svc", "true", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)),
			refused: []string{"pass_host_header"},
		},
		"a target's port changed": {
			live:    serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 9090)),
			refused: []string{"targets[1].port"},
		},
		// Targets in their order: one NetBird lists in another order was
		// reordered after the plan.
		"targets answered in another order": {
			live:    serviceJSON("svc", "false", target("peer2", "100.64.0.2", 8080)+","+target("peer1", "100.64.0.1", 8080)),
			refused: []string{"targets[0].path", "targets[0].target_id", "targets[1].path", "targets[1].target_id"},
		},
		"a peer moved to another address": {
			live: serviceJSON("svc", "false", target("peer1", "100.64.0.9", 8080)+","+target("peer2", "100.64.0.2", 8080)),
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					puts++
					_, _ = io.WriteString(w, serviceJSON("renamed", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)))
					return
				}
				_, _ = io.WriteString(w, tc.live)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			state := p.set(p.service("http", true, stored...), "proxy_cluster", tftypes.NewValue(tftypes.String, "example"))
			// An update plans the host the configuration leaves out unknown.
			planned := []hostTarget{stored[0], stored[1]}
			for i := range planned {
				planned[i].host, planned[i].unknownHost = nil, true
			}
			plan := p.set(p.set(p.service("http", true, planned...), "proxy_cluster", tftypes.NewValue(tftypes.String, "example")),
				"name", tftypes.NewValue(tftypes.String, "renamed"))
			// The record of the refresh the plan was made from.
			private := fakePrivate{}
			if !tc.unrecorded {
				var before api.Service
				if err := json.Unmarshal([]byte(serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080))), &before); err != nil {
					t.Fatal(err)
				}
				if d := saveServiceRead(ctx, private, &before, reverseProxyServiceIDLists(&before), tfsdk.State{}); d.HasError() {
					t.Fatal(d)
				}
			}
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, private, &resp)
			if tc.unrecorded {
				if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Reverse proxy service not recorded" {
					t.Fatalf("expected the update refused for want of a record, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if tc.refused == nil {
				if puts != 1 || resp.Diagnostics.HasError() {
					t.Errorf("expected the update sent, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Reverse proxy service changed after the plan" {
				t.Fatalf("expected the update refused before the PUT, found %d PUTs and %v", puts, resp.Diagnostics)
			}
			for _, want := range tc.refused {
				if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "- "+want) {
					t.Errorf("expected %s named, found %s", want, resp.Diagnostics.Errors()[0].Detail())
				}
			}
		})
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// serviceJSON is a service with a name, pass_host_header and targets.
func serviceJSON(name, passHostHeader, targets string) string {
	return fmt.Sprintf(`{"id":"s1","name":%q,"domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
		`"pass_host_header":%s,"rewrite_redirects":false,"private":false,"port_auto_assigned":false,"proxy_cluster":"example",`+
		`"targets":[%s],"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`, name, passHostHeader, targets)
}

// refreshedServiceState is state as a refresh against r's server leaves it,
// the state a plan starts from: Update compares the live service with it
// (the changed-after-plan guard), so a fixture state the stub does not hold
// would read as changed after the plan.
func refreshedServiceState(t *testing.T, r *ReverseProxyService, sch schema.Schema, state tftypes.Value) tftypes.Value {
	t.Helper()
	resp := resource.ReadResponse{State: tfsdk.State{Schema: sch, Raw: state}}
	r.Read(context.Background(), resource.ReadRequest{State: tfsdk.State{Schema: sch, Raw: state}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("refresh: %v", resp.Diagnostics)
	}
	return resp.State.Raw
}

// liveTarget is a target of the stub's live service.
type liveTarget struct {
	id, path, action, host, timeout string
	targetType                      string // peer when empty
	direct                          bool
	port                            int
	disabled                        bool
	headers                         map[string]string
}

func liveTargetsJSON(targets ...liveTarget) string {
	var out []string
	for _, t := range targets {
		port := t.port
		if port == 0 {
			port = 8080
		}
		host := t.host
		if host == "" {
			host = "100.64.0.1"
		}
		action := t.action
		if action == "" {
			action = "inherit"
		}
		var opts []string
		if t.timeout != "" {
			opts = append(opts, `"request_timeout":"`+t.timeout+`"`)
		}
		if t.direct {
			opts = append(opts, `"direct_upstream":true`)
		}
		if t.headers != nil {
			h, _ := json.Marshal(t.headers)
			opts = append(opts, `"custom_headers":`+string(h))
		}
		// NetBird answers with options always, holding the ones set
		// (targetOptionsToAPI).
		options := `,"options":{` + strings.Join(opts, ",") + `}`
		targetType := t.targetType
		if targetType == "" {
			targetType = "peer"
		}
		out = append(out, `{"target_id":"`+t.id+`","target_type":"`+targetType+`","port":`+itoa(port)+`,"protocol":"http","enabled":`+
			strconv.FormatBool(!t.disabled)+`,"access_action":"`+action+`","host":"`+host+`","path":"`+t.path+`"`+options+`}`)
	}
	return strings.Join(out, ",")
}

// fakePrivate is a private state for the read the guard keeps.
type fakePrivate map[string][]byte

func (f fakePrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return f[key], nil
}

func (f fakePrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	if len(value) == 0 {
		delete(f, key)
		return nil
	}
	f[key] = value
	return nil
}

// recordedUpdate runs Update with the record a refresh against r's server
// leaves in the private state (serviceReadKey): the stub's service as it
// answers now, before the update.
func recordedUpdate(t *testing.T, r *ReverseProxyService, ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	t.Helper()
	private := fakePrivate{}
	var id types.String
	if d := req.Plan.GetAttribute(ctx, path.Root("id"), &id); !d.HasError() && !id.IsNull() && !id.IsUnknown() {
		if svc, err := r.client.ReverseProxyServices.Get(ctx, id.ValueString()); err == nil {
			if d := saveServiceRead(ctx, private, svc, reverseProxyServiceIDLists(svc), tfsdk.State{}); d.HasError() {
				t.Fatal(d)
			}
		}
	}
	r.update(ctx, req, private, resp)
}

// recordOf is the record a refresh against r's server leaves in the private
// state (serviceReadKey) for the service s1.
func recordOf(t *testing.T, r *ReverseProxyService, ctx context.Context) fakePrivate {
	t.Helper()
	private := fakePrivate{}
	svc, err := r.client.ReverseProxyServices.Get(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if d := saveServiceRead(ctx, private, svc, reverseProxyServiceIDLists(svc), tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	return private
}

// Test_reverseProxyService_guardCoversAdopted: enabled, pass_host_header and
// rewrite_redirects left out of the configuration are planned from the state
// (#212). One changed on the server after the plan stops the rename before
// the PUT; unchanged, the adopted values are no reason to stop.
func Test_reverseProxyService_guardCoversAdopted(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	target := `{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,` +
		`"access_action":"inherit","host":"100.64.0.1","path":"/peer1","options":{}}`
	service := func(name string, enabled, pass, rewrite bool) string {
		return fmt.Sprintf(`{"id":"s1","name":%q,"domain":"svc.example","enabled":%t,"mode":"http","terminated":false,`+
			`"pass_host_header":%t,"rewrite_redirects":%t,"private":false,"port_auto_assigned":false,"proxy_cluster":"example",`+
			`"targets":[%s],"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`, name, enabled, pass, rewrite, target)
	}
	stored := hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.1"), path: hostOf("/peer1")}
	for name, tc := range map[string]struct {
		live    string
		refused string // the stale attribute named, empty when sent
	}{
		"unchanged":                    {live: service("svc", true, false, false)},
		"disabled after the plan":      {live: service("svc", false, false, false), refused: "enabled"},
		"pass_host_header after plan":  {live: service("svc", true, true, false), refused: "pass_host_header"},
		"rewrite_redirects after plan": {live: service("svc", true, false, true), refused: "rewrite_redirects"},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					puts++
					_, _ = io.WriteString(w, service("renamed", true, false, false))
					return
				}
				_, _ = io.WriteString(w, tc.live)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			// The stored service holds enabled = true and the two false;
			// the plan adopts them unchanged and renames the service.
			state := p.service("http", true, stored)
			planned := stored
			planned.host, planned.unknownHost = nil, true
			plan := p.set(p.service("http", true, planned), "name", tftypes.NewValue(tftypes.String, "renamed"))
			// The configuration leaves the three out.
			config := plan
			for _, attr := range []string{"enabled", "pass_host_header", "rewrite_redirects"} {
				config = p.set(config, attr, tftypes.NewValue(tftypes.Bool, nil))
			}
			private := fakePrivate{}
			var before api.Service
			if err := json.Unmarshal([]byte(service("svc", true, false, false)), &before); err != nil {
				t.Fatal(err)
			}
			if d := saveServiceRead(ctx, private, &before, reverseProxyServiceIDLists(&before), tfsdk.State{}); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: config},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, private, &resp)
			if tc.refused == "" {
				if puts != 1 || resp.Diagnostics.HasError() {
					t.Errorf("expected the update sent, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Reverse proxy service changed after the plan" {
				t.Fatalf("expected the update refused before the PUT, found %d PUTs and %v", puts, resp.Diagnostics)
			}
			if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "- "+tc.refused) {
				t.Errorf("expected %s named, found %s", tc.refused, resp.Diagnostics.Errors()[0].Detail())
			}
		})
	}
}
