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

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_networkRouter_reorderWarning: an update that only reorders the peer
// groups is checked by reading the router back, and a warning says when
// NetBird kept its order; any other update reads nothing back.
func Test_networkRouter_reorderWarning(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		state, plan []string
		stored      []string // what a GET answers; nil fails the read
		wantRead    bool
		wantWarning bool
	}{
		"reorder not stored": {state: []string{"g1", "g2"}, plan: []string{"g2", "g1"}, stored: []string{"g1", "g2"}, wantRead: true, wantWarning: true},
		"reorder stored":     {state: []string{"g1", "g2"}, plan: []string{"g2", "g1"}, stored: []string{"g2", "g1"}, wantRead: true},
		"read fails":         {state: []string{"g1", "g2"}, plan: []string{"g2", "g1"}, wantRead: true},
		"elements changed":   {state: []string{"g1", "g2"}, plan: []string{"g3", "g1"}, stored: []string{"g1", "g2"}},
		"order unchanged":    {state: []string{"g1", "g2"}, plan: []string{"g1", "g2"}, stored: []string{"g2", "g1"}},
		// Changed meanwhile, not a reorder: no warning.
		"members changed meanwhile":   {state: []string{"g1", "g2"}, plan: []string{"g2", "g1"}, stored: []string{"g1", "g3"}, wantRead: true},
		"a duplicate added meanwhile": {state: []string{"g1", "g2"}, plan: []string{"g2", "g1"}, stored: []string{"g1", "g2", "g2"}, wantRead: true},
	} {
		t.Run(name, func(t *testing.T) {
			reads, written := 0, false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				router := map[string]any{"id": "r1", "enabled": true, "masquerade": false, "metric": 9999}
				switch r.Method {
				case http.MethodPut:
					// NetBird answers with the request when it skips the write.
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					router["peer_groups"] = body["peer_groups"]
					written = true
				case http.MethodGet:
					if !written {
						// The read before the update finds the router as
						// the plan saw it.
						router["peer_groups"] = tc.state
						break
					}
					reads++
					if tc.stored == nil {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
						return
					}
					router["peer_groups"] = tc.stored
				}
				b, _ := json.Marshal(router)
				_, _ = w.Write(b)
			}))
			defer srv.Close()
			r := &NetworkRouter{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			model := func(groups []string) tftypes.Value {
				values := map[string]tftypes.Value{}
				for n, at := range typ.AttributeTypes {
					values[n] = tftypes.NewValue(at, nil)
				}
				elems := []tftypes.Value{}
				for _, g := range groups {
					elems = append(elems, tftypes.NewValue(tftypes.String, g))
				}
				values["id"] = tftypes.NewValue(tftypes.String, "r1")
				values["network_id"] = tftypes.NewValue(tftypes.String, "n1")
				values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
				values["masquerade"] = tftypes.NewValue(tftypes.Bool, false)
				values["metric"] = tftypes.NewValue(tftypes.Number, 9999)
				values["peer_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
				return tftypes.NewValue(typ, values)
			}
			plan := tfsdk.Plan{Schema: sch.Schema, Raw: model(tc.plan)}
			state := tfsdk.State{Schema: sch.Schema, Raw: model(tc.state)}
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan.Raw}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update failed: %v", resp.Diagnostics)
			}
			if (reads > 0) != tc.wantRead {
				t.Errorf("expected a read back %v, found %d reads", tc.wantRead, reads)
			}
			warned := false
			for _, d := range resp.Diagnostics.Warnings() {
				if d.Summary() == "Order of peer_groups not stored" {
					warned = true
					if _, ok := d.(diag.DiagnosticWithPath); ok {
						t.Error("the warning is tied to peer_groups, so Terraform prints its configuration line")
					}
					if strings.Contains(d.Detail(), "g1") || strings.Contains(d.Detail(), "g2") {
						t.Errorf("the warning quotes the server: %q", d.Detail())
					}
				}
			}
			if warned != tc.wantWarning {
				t.Errorf("expected the warning %v, found %v", tc.wantWarning, warned)
			}
			var saved NetworkRouterModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &saved)...)
			var got []string
			saved.PeerGroups.ElementsAs(ctx, &got, false)
			if strings.Join(got, ",") != strings.Join(tc.plan, ",") {
				t.Errorf("expected the state to keep the planned order %v, found %v", tc.plan, got)
			}
		})
	}
}
