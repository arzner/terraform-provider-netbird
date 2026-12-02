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
				if len(requests) != want || !strings.HasPrefix(requests[0], http.MethodDelete+" ") ||
					(want == 2 && requests[1] != "GET /api/groups/x1") {
					t.Errorf("unexpected requests %q", requests)
				}
			})
		}
		srv.Close()
	}
}
