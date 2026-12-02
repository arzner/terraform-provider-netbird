// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Every resource's Delete counts an object that is already gone as deleted,
// and reports any other failure. A group that is gone answers 400 (see
// groupDeleteError), so for groups a 400 counts as gone only when the
// group's lookup answers 404.
func Test_deleteNotFound(t *testing.T) {
	ctx := context.Background()
	// The DELETE each resource sends, from the routes of the Management API.
	deletePath := map[string]string{
		"netbird_dns_record":            "/api/dns/zones/x1/records/x1",
		"netbird_dns_zone":              "/api/dns/zones/x1",
		"netbird_group":                 "/api/groups/x1",
		"netbird_identity_provider":     "/api/identity-providers/x1",
		"netbird_nameserver_group":      "/api/dns/nameservers/x1",
		"netbird_network":               "/api/networks/x1",
		"netbird_network_resource":      "/api/networks/x1/resources/x1",
		"netbird_network_router":        "/api/networks/x1/routers/x1",
		"netbird_peer":                  "/api/peers/x1",
		"netbird_policy":                "/api/policies/x1",
		"netbird_posture_check":         "/api/posture-checks/x1",
		"netbird_reverse_proxy_service": "/api/reverse-proxies/services/x1",
		"netbird_route":                 "/api/routes/x1",
		"netbird_scim":                  "/api/integrations/scim-idp/x1",
		"netbird_setup_key":             "/api/setup-keys/x1",
		"netbird_token":                 "/api/users/x1/tokens/x1",
		"netbird_user":                  "/api/users/x1",
	}
	for name, tc := range map[string]struct {
		deleteStatus int
		// groupFound is what the group lookup answers after a 400.
		groupFound bool
		wantError  bool
		// groupOnly limits the case to netbird_group.
		groupOnly bool
	}{
		"gone":                 {deleteStatus: http.StatusNotFound},
		"server error":         {deleteStatus: http.StatusInternalServerError, wantError: true},
		"refused":              {deleteStatus: http.StatusBadRequest, groupFound: true, wantError: true},
		"group gone after 400": {deleteStatus: http.StatusBadRequest, groupOnly: true},
	} {
		var requests []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests = append(requests, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodDelete {
				w.WriteHeader(tc.deleteStatus)
				_, _ = io.WriteString(w, `{"message":"delete answer","code":0}`)
				return
			}
			// Lookups: only groupDeleteError makes one.
			if tc.groupFound {
				_, _ = io.WriteString(w, `{"id":"x1"}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}))
		client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))
		for _, newResource := range (&NetBirdProvider{}).Resources(ctx) {
			r := newResource()
			var meta resource.MetadataResponse
			r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
			switch meta.TypeName {
			case "netbird_account_settings", "netbird_dns_settings":
				continue // their delete does nothing
			}
			if strings.HasPrefix(meta.TypeName, "netbird_agent_network") || meta.TypeName == "netbird_reverse_proxy_domain" {
				continue // they already counted a 404 as deleted
			}
			if tc.groupOnly && meta.TypeName != "netbird_group" {
				continue
			}
			t.Run(name+"/"+meta.TypeName, func(t *testing.T) {
				if c, ok := r.(resource.ResourceWithConfigure); ok {
					var cr resource.ConfigureResponse
					c.Configure(ctx, resource.ConfigureRequest{ProviderData: client}, &cr)
					if cr.Diagnostics.HasError() {
						t.Fatal(cr.Diagnostics)
					}
				}
				var sch resource.SchemaResponse
				r.Schema(ctx, resource.SchemaRequest{}, &sch)
				typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
				if !ok {
					t.Fatal("schema type is not an object")
				}
				values := map[string]tftypes.Value{}
				for n, at := range typ.AttributeTypes {
					values[n] = tftypes.NewValue(at, nil)
					if at.Is(tftypes.String) {
						values[n] = tftypes.NewValue(tftypes.String, "x1")
					}
				}
				state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
				resp := resource.DeleteResponse{State: state}
				requests = nil
				r.Delete(ctx, resource.DeleteRequest{State: state}, &resp)
				if resp.Diagnostics.HasError() != tc.wantError {
					t.Errorf("expected error %v, found %v", tc.wantError, resp.Diagnostics)
				}
				// One DELETE, and a lookup only where groupDeleteError makes one.
				want := 1
				if meta.TypeName == "netbird_group" && tc.deleteStatus == http.StatusBadRequest {
					want = 2
				}
				if len(requests) != want || requests[0] != "DELETE "+deletePath[meta.TypeName] ||
					(want == 2 && requests[1] != "GET /api/groups/x1") {
					t.Errorf("unexpected requests %q", requests)
				}
			})
		}
		srv.Close()
	}
}
