package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_reverseProxyService_updateGuardsChangedAfterPlan runs Update against a
// stub whose live service changed after the plan in one way or another. A
// settable value that is neither the one the plan was made from nor the
// planned one stops the update before the PUT; what NetBird resolves (the
// looked-up host of a peer target) and a change the server already made to
// the planned value do not. Targets pair by their endpoint, not by index.
func Test_reverseProxyService_updateGuardsChangedAfterPlan(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	target := func(id, host string, port int) string {
		return `{"target_id":"` + id + `","target_type":"peer","port":` + itoa(port) + `,"protocol":"http","enabled":true,` +
			`"access_action":"inherit","host":"` + host + `","path":"/` + id + `"}`
	}
	stored := []hostTarget{
		{id: "peer1", targetType: "peer", host: hostOf("100.64.0.1"), path: hostOf("/peer1")},
		{id: "peer2", targetType: "peer", host: hostOf("100.64.0.2"), path: hostOf("/peer2")},
	}
	for name, tc := range map[string]struct {
		live    string
		refused []string // the stale paths named, nil when sent
	}{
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
			refused: []string{"targets"},
		},
		"targets answered in another order": {
			live: serviceJSON("svc", "false", target("peer2", "100.64.0.2", 8080)+","+target("peer1", "100.64.0.1", 8080)),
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
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.Update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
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
