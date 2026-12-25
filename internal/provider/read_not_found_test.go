// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_readNotFound: a refresh drops an object from state on NetBird's 404
// for it, whatever its message, and on nothing else. The message never
// decides: the API client may replace it (a configured secret in it), and a
// gateway's page or another status that says "not found" keeps the object.
func Test_readNotFound(t *testing.T) {
	ctx := context.Background()
	const secret = "nbp_SECRET_CREDENTIAL_1234"
	// The resources whose Read removes the object on not found.
	// netbird_exit_node asks the list as well: see Test_exitNode_read.
	readers := map[string]bool{
		"netbird_dns_record": true, "netbird_dns_zone": true, "netbird_group": true,
		"netbird_identity_provider": true, "netbird_nameserver_group": true, "netbird_network": true,
		"netbird_network_router": true, "netbird_peer": true, "netbird_policy": true,
		"netbird_posture_check": true, "netbird_route": true, "netbird_setup_key": true, "netbird_token": true,
	}
	for name, tc := range map[string]struct {
		status   int
		body     string
		wantGone bool
	}{
		"NetBird's 404":        {http.StatusNotFound, `{"message":"group not found","code":404}`, true},
		"404 naming a secret":  {http.StatusNotFound, `{"message":"` + secret + ` not found","code":404}`, true},
		"a gateway's 404 page": {http.StatusNotFound, `<html>not found</html>`, false},
		"404 in another form":  {http.StatusNotFound, `{"message":"not found","code":0}`, false},
		"500 saying not found": {http.StatusInternalServerError, `{"message":"object not found","code":500}`, false},
		"another 404 object":   {http.StatusNotFound, `{"error":"not found"}`, false},
		"keys in other case":   {http.StatusNotFound, `{"Message":"Route unavailable","Code":404}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		api := testAPIClient(http.DefaultClient, time.Second, 0)
		api.secrets = []string{secret}
		client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT(secret), netbird.WithHttpClient(api))
		seen := map[string]bool{}
		for _, newResource := range (&NetBirdProvider{}).Resources(ctx) {
			r := newResource()
			var meta resource.MetadataResponse
			r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
			if !readers[meta.TypeName] {
				continue
			}
			seen[meta.TypeName] = true
			t.Run(name+"/"+meta.TypeName, func(t *testing.T) {
				if c, ok := r.(resource.ResourceWithConfigure); ok {
					var cr resource.ConfigureResponse
					c.Configure(ctx, resource.ConfigureRequest{ProviderData: &providerData{client: client}}, &cr)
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
						values[n] = tftypes.NewValue(tftypes.String, n)
					}
				}
				state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
				resp := resource.ReadResponse{State: state}
				r.Read(ctx, resource.ReadRequest{State: state}, &resp)
				gone := resp.State.Raw.IsNull()
				if gone != tc.wantGone {
					t.Errorf("expected removed from state %v, found %v (%v)", tc.wantGone, gone, resp.Diagnostics)
				}
				if !tc.wantGone && !resp.Diagnostics.HasError() {
					t.Error("expected an error for an answer that is not NetBird's 404")
				}
			})
		}
		if len(seen) != len(readers) {
			t.Errorf("found %d of the %d resources", len(seen), len(readers))
		}
		srv.Close()
	}
}
