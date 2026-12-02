package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// A group that lists the resource twice keeps one entry after the delete
// (#113): the delete is refused before it is sent, and so it is when the
// read fails. Otherwise it goes ahead.
func Test_networkResource_deleteRefusesDuplicateGroups(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		groups     string // "" answers the read with 503
		wantDelete bool
		wantError  bool
	}{
		"listed twice": {`[{"id":"g1","name":"a"},{"id":"g1","name":"a"},{"id":"g2","name":"b"}]`, false, true},
		"listed once":  {`[{"id":"g1","name":"a"},{"id":"g2","name":"b"}]`, true, false},
		"read failed":  {"", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			deleted := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					deleted = true
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/api/networks/n1/resources/r1" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
					return
				}
				if tc.groups == "" {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"message":"unavailable","code":503}`)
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
