package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A group that lists the resource twice keeps one entry after the delete
// (#113): the delete is refused before it is sent, and so it is when the
// read fails. Otherwise it goes ahead.
func Test_networkResource_deleteRefusesDuplicateGroups(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		groups     string // or an error answer: "503", "503 gone", "pat", "gone"
		deleteGone bool   // the delete answers that the resource is gone
		wantDelete bool
		wantError  bool
	}{
		"listed twice": {`[{"id":"g1","name":"a"},{"id":"g1","name":"a"},{"id":"g2","name":"b"}]`, false, false, true},
		"listed once":  {`[{"id":"g1","name":"a"},{"id":"g2","name":"b"}]`, false, true, false},
		"read failed":  {"503", false, false, true},
		// The resource's text in another status is not NetBird's 404.
		"gateway error": {"503 gone", false, false, true},
		// A revoked token is a 404 too. Only the status is read, never the
		// message, which the API client may replace; the startup check stops
		// a revoked token before anything is deleted.
		"token not found": {"pat", false, false, false},
		"already gone":    {"gone", false, false, false},
		"gone meanwhile":  {`[{"id":"g1","name":"a"}]`, true, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			deleted := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/networks/n1/resources/r1" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
					return
				}
				gone := func() {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"failed to get network resource: network resource: r1 not found","code":404}`)
				}
				if r.Method == http.MethodDelete {
					deleted = true
					w.Header().Set("Content-Type", "application/json")
					if tc.deleteGone {
						gone()
						return
					}
					_, _ = io.WriteString(w, `{}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/api/networks/n1/resources/r1" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
					return
				}
				switch tc.groups {
				case "503":
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"message":"unavailable","code":503}`)
					return
				case "503 gone":
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"message":"network resource: r1 not found","code":503}`)
					return
				case "pat":
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"invalid token: pat: abc not found","code":404}`)
					return
				case "gone":
					gone()
					return
				}
				_, _ = io.WriteString(w, `{"id":"r1","name":"r","type":"subnet","address":"10.0.0.0/24","enabled":true,"groups":`+tc.groups+`}`)
			}))
			defer srv.Close()
			r := &NetworkResource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["id"] = tftypes.NewValue(tftypes.String, "r1")
			values["network_id"] = tftypes.NewValue(tftypes.String, "n1")
			state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
			resp := resource.DeleteResponse{State: state}
			r.Delete(ctx, resource.DeleteRequest{State: state}, &resp)
			if deleted != tc.wantDelete {
				t.Fatalf("expected delete sent %v, found %v (%v)", tc.wantDelete, deleted, resp.Diagnostics)
			}
			if resp.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
		})
	}
}

// Read drops the resource from state on a 404 and on nothing else: a
// gateway can repeat the text in another status, which keeps it. The message
// is not read, since the API client may replace it; a revoked token, a 404
// too, is stopped by the startup check before anything is read.
func Test_networkResource_readGoneByStatus(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		status   int
		code     int // the code in the answer; NetBird's form has the status
		message  string
		wantGone bool
	}{
		"resource not found":  {http.StatusNotFound, 404, "failed to get network resource: network resource: r1 not found", true},
		"token not found":     {http.StatusNotFound, 404, "invalid token: pat: abc not found", true},
		"404 in another form": {http.StatusNotFound, 0, "network resource: r1 not found", false},
		"gateway error":       {http.StatusServiceUnavailable, 503, "network resource: r1 not found", false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, fmt.Sprintf(`{"message":%q,"code":%d}`, tc.message, tc.code))
			}))
			defer srv.Close()
			// Through the provider's HTTP client, which decides what counts
			// as NetBird's answer.
			api := testAPIClient(http.DefaultClient, time.Second, 0)
			r := &NetworkResource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(api))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["id"] = tftypes.NewValue(tftypes.String, "r1")
			values["network_id"] = tftypes.NewValue(tftypes.String, "n1")
			state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			if resp.State.Raw.IsNull() != tc.wantGone || resp.Diagnostics.HasError() == tc.wantGone {
				t.Fatalf("expected gone %v, found state null %v and %v", tc.wantGone, resp.State.Raw.IsNull(), resp.Diagnostics)
			}
		})
	}
}

// An update with groups left out reads the resource first; an attribute the
// plan keeps as it was but that changed since stops it before the write, and
// one the plan changes goes through.
func Test_networkResource_updateRefusesChangedSincePlan(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		liveEnabled, planEnabled bool
		// moveGroups plans the resource into another group instead of
		// leaving groups out.
		moveGroups bool
		wantWrite  bool
	}{
		"disabled since the plan":                 {false, true, false, false},
		"disabled since a plan that moves groups": {false, true, true, false},
		"unchanged":                   {true, true, false, true},
		"disabled by the plan itself": {true, false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			wrote := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				enabled := tc.liveEnabled
				if r.Method == http.MethodPut {
					wrote = true
					var body api.NetworkResourceRequest
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("request body: %v", err)
					}
					enabled = body.Enabled // the server stores what it is sent
				}
				_, _ = fmt.Fprintf(w, `{"id":"r1","name":"new","type":"subnet","address":"10.0.0.0/24","description":"","enabled":%t,"groups":[{"id":"g1","name":"a"}]}`, enabled)
			}))
			defer srv.Close()
			r := &NetworkResource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			groups := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "g1")})
			state := map[string]tftypes.Value{
				"id": tftypes.NewValue(tftypes.String, "r1"), "network_id": tftypes.NewValue(tftypes.String, "n1"),
				"name": tftypes.NewValue(tftypes.String, "old"), "description": tftypes.NewValue(tftypes.String, ""),
				"address": tftypes.NewValue(tftypes.String, "10.0.0.0/24"), "enabled": tftypes.NewValue(tftypes.Bool, true),
				"groups": groups,
			}
			plan, config := map[string]tftypes.Value{}, map[string]tftypes.Value{}
			for n, v := range state {
				plan[n] = v
				config[n] = tftypes.NewValue(typ.AttributeTypes[n], nil)
			}
			plan["name"] = tftypes.NewValue(tftypes.String, "new")
			plan["groups"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
			if tc.moveGroups {
				plan["groups"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "g2")})
				config["groups"] = plan["groups"]
			}
			plan["enabled"] = tftypes.NewValue(tftypes.Bool, tc.planEnabled)
			config["name"] = plan["name"]
			config["address"] = plan["address"]
			config["network_id"] = plan["network_id"]
			config["enabled"] = plan["enabled"]
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)}}
			r.Update(ctx, resource.UpdateRequest{
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, plan)},
				Config: tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, config)},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)},
			}, &resp)
			if wrote != tc.wantWrite || resp.Diagnostics.HasError() == tc.wantWrite {
				t.Fatalf("expected write %v, found %v with %v", tc.wantWrite, wrote, resp.Diagnostics)
			}
		})
	}
}
