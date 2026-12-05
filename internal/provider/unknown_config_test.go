// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// With a provider value that is known only at apply, neither the fallback
// endpoint nor the environment is what the configuration means, so nothing
// may carry the token anywhere during planning. The fallbacks below point at
// the test server, which sees every request the provider would send there.
func TestConfigure_unknownConfigSendsNothing(t *testing.T) {
	tests := []struct {
		name   string
		values map[string]tftypes.Value // serverURL stands for the test server
		env    map[string]string
	}{
		{
			name:   "unknown management_url with NB_MANAGEMENT_URL",
			values: map[string]tftypes.Value{"management_url": unknownString, "token": str("t")},
			env:    map[string]string{"NB_MANAGEMENT_URL": "SERVER"},
		},
		{
			name:   "unknown management_url without NB_MANAGEMENT_URL",
			values: map[string]tftypes.Value{"management_url": unknownString, "token": str("t")},
		},
		{
			name:   "unknown token with NB_PAT",
			values: map[string]tftypes.Value{"management_url": serverURL, "token": unknownString},
			env:    map[string]string{"NB_PAT": "t"},
		},
		{
			// Unknown is not missing: the token arrives at apply.
			name:   "unknown token without NB_PAT",
			values: map[string]tftypes.Value{"management_url": serverURL, "token": unknownString},
		},
		{
			name:   "unknown tenant_account",
			values: map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "tenant_account": unknownString},
			env:    map[string]string{"NB_ACCOUNT": "other"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newAccountsServer(t, 200, `[]`)
			unsetProviderEnv(t)
			for k, v := range tt.env {
				if v == "SERVER" {
					v = srv.URL
				}
				t.Setenv(k, v)
			}
			values := map[string]tftypes.Value{}
			for k, v := range tt.values {
				if v.Equal(serverURL) {
					v = str(srv.URL)
				}
				values[k] = v
			}
			resp := configureProvider(t, values)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
			}
			client, ok := resp.DataSourceData.(*netbird.Client)
			if !ok || resp.ResourceData != resp.DataSourceData {
				t.Fatalf("got provider data %T/%T, want one *netbird.Client", resp.ResourceData, resp.DataSourceData)
			}
			if _, err := client.Groups.List(context.Background()); !errors.Is(err, errProviderConfigUnknown) {
				t.Errorf("listing groups during planning: got error %v, want errProviderConfigUnknown", err)
			}
			if got := srv.seen(); len(got) != 0 {
				t.Fatalf("got requests %q during planning, want none", got)
			}
		})
	}
}

// A Terraform that supports deferred actions gets the provider deferred instead,
// and the framework then defers every read and plan without calling them.
func TestConfigure_unknownConfigDefers(t *testing.T) {
	srv := newAccountsServer(t, 200, `[]`)
	unsetProviderEnv(t)
	t.Setenv("NB_MANAGEMENT_URL", srv.URL)
	allowDeferral := func(req *provider.ConfigureRequest) { req.ClientCapabilities.DeferralAllowed = true }

	resp := configureProvider(t, map[string]tftypes.Value{"management_url": unknownString, "token": str("t")}, allowDeferral)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
	}
	if resp.Deferred == nil || resp.Deferred.Reason != provider.DeferredReasonProviderConfigUnknown {
		t.Errorf("got deferral %+v, want reason ProviderConfigUnknown", resp.Deferred)
	}
	if resp.ResourceData != nil || resp.DataSourceData != nil {
		t.Errorf("got provider data %T/%T for a deferred provider, want none", resp.ResourceData, resp.DataSourceData)
	}
	if got := srv.seen(); len(got) != 0 {
		t.Fatalf("got requests %q, want none", got)
	}

	// Known values are not deferred, also where Terraform would allow it.
	srv = newAccountsServer(t, 200, `[{"id":"acc-1"}]`)
	resp = configureProvider(t, map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")}, allowDeferral)
	if resp.Diagnostics.HasError() || resp.Deferred != nil || resp.ResourceData == nil {
		t.Fatalf("got diagnostics %q, deferral %+v and data %T, want a configured client",
			diagText(resp.Diagnostics), resp.Deferred, resp.ResourceData)
	}
}

// A data source read during planning with an unknown endpoint fails with a
// diagnostic that says why, rather than reading another server.
func TestConfigure_unknownConfigDataSourceRead(t *testing.T) {
	srv := newAccountsServer(t, 200, `[]`)
	unsetProviderEnv(t)
	t.Setenv("NB_MANAGEMENT_URL", srv.URL)
	resp := configureProvider(t, map[string]tftypes.Value{"management_url": unknownString, "token": str("t")})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
	}

	ds := &GroupsDataSource{}
	var configureResp datasource.ConfigureResponse
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: resp.DataSourceData}, &configureResp)
	if configureResp.Diagnostics.HasError() {
		t.Fatalf("configure the data source: %s", diagText(configureResp.Diagnostics))
	}
	var schemaResp datasource.SchemaResponse
	ds.Schema(context.Background(), datasource.SchemaRequest{}, &schemaResp)
	typ := schemaResp.Schema.Type().TerraformType(context.Background())
	attrs := map[string]tftypes.Value{}
	for name, attr := range schemaResp.Schema.Attributes {
		attrs[name] = tftypes.NewValue(attr.GetType().TerraformType(context.Background()), nil)
	}
	attrs["name"] = str("All")
	readResp := datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: tftypes.NewValue(typ, nil)}}
	ds.Read(context.Background(), datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: tftypes.NewValue(typ, attrs)},
	}, &readResp)

	got := diagText(readResp.Diagnostics)
	if want := "management_url, token or tenant_account is not known until apply"; !strings.Contains(got, want) {
		t.Errorf("read diagnostics %q do not contain %q", got, want)
	}
	if seen := srv.seen(); len(seen) != 0 {
		t.Fatalf("got requests %q during planning, want none", seen)
	}
}

func unsetProviderEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"NB_ACCOUNT_ID", "NB_ACCOUNT", "NB_PAT", "NB_MANAGEMENT_URL"} {
		t.Setenv(name, "") // restores the variable after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

// A refresh during such a plan keeps the object in state and reports why: an
// error some reads take for a missing object would drop it from state while
// it stays on the server.
func TestConfigure_unknownConfigResourceReadKeepsState(t *testing.T) {
	unsetProviderEnv(t)
	resp := configureProvider(t, map[string]tftypes.Value{"management_url": unknownString, "token": str("t")})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
	}

	r := &Group{}
	var configureResp resource.ConfigureResponse
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: resp.ResourceData}, &configureResp)
	if configureResp.Diagnostics.HasError() {
		t.Fatalf("configure the resource: %s", diagText(configureResp.Diagnostics))
	}
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	attrs := map[string]tftypes.Value{}
	for name, attr := range schemaResp.Schema.Attributes {
		attrs[name] = tftypes.NewValue(attr.GetType().TerraformType(context.Background()), nil)
	}
	attrs["id"] = str("group-1")
	attrs["name"] = str("group")
	prior := tftypes.NewValue(schemaResp.Schema.Type().TerraformType(context.Background()), attrs)
	readResp := resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior}}
	r.Read(context.Background(), resource.ReadRequest{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior}}, &readResp)

	if got, want := diagText(readResp.Diagnostics), errProviderConfigUnknown.Error(); !strings.Contains(got, want) {
		t.Errorf("read diagnostics %q do not contain %q", got, want)
	}
	if !readResp.State.Raw.Equal(prior) {
		t.Errorf("the read changed the state to %v, want the prior state kept", readResp.State.Raw)
	}
}
