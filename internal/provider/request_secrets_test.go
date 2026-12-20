// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// echoingServer answers every write with a NetBird-shaped 400 whose message
// quotes the request body, the way a server echoing the submitted value
// would, and returns a client that goes through the provider's API client.
func echoingServer(t *testing.T) *netbird.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "invalid request " + string(raw), "code": 400})
	}))
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	return netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))
}

// Test_requestSecretsWithheld: an error message that repeats a secret the
// request carried is replaced by the fixed text, from four characters on;
// other messages pass.
func Test_requestSecretsWithheld(t *testing.T) {
	client := echoingServer(t)
	ctx := withRequestSecrets(context.Background(), "", "4711")
	_, err := client.Groups.Create(ctx, api.GroupRequest{Name: "pin 4711"})
	if err == nil || strings.Contains(apiErrorDetail(err), "4711") || !strings.Contains(apiErrorDetail(err), "HTTP 400") {
		t.Errorf("expected the fixed text, found %v", err)
	}
	_, err = client.Groups.Create(context.Background(), api.GroupRequest{Name: "pin 4711"})
	if err == nil || !strings.Contains(apiErrorDetail(err), "4711") {
		t.Errorf("expected the message without carried secrets, found %v", err)
	}
	// A value shorter than minCarriedSecretLength does not count.
	_, err = client.Groups.Create(withRequestSecrets(context.Background(), "471"), api.GroupRequest{Name: "pin 4711"})
	if err == nil || !strings.Contains(apiErrorDetail(err), "4711") {
		t.Errorf("expected a three-character value not to withhold the message, found %v", err)
	}
	// Marks add up.
	ctx = withRequestSecrets(withRequestSecrets(context.Background(), "first-secret"), "second-secret")
	if got := requestSecrets(ctx); !reflect.DeepEqual(got, []string{"first-secret", "second-secret"}) {
		t.Errorf("unexpected carried secrets %v", got)
	}
}

// Test_resourceSecretsNotEchoed runs the create of every resource that sends
// a user-supplied secret against a server echoing the request in its error:
// no diagnostic may repeat the secret.
func Test_resourceSecretsNotEchoed(t *testing.T) {
	const secret = "s3cr3t-echoed-value"
	ctx := context.Background()
	create := func(t *testing.T, r resource.Resource, planned, configured any) string {
		t.Helper()
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		set := func(v any) tfsdk.State {
			s := tfsdk.State{Schema: sch.Schema}
			if err := diagErr(s.Set(ctx, v)); err != nil {
				t.Fatal(err)
			}
			return s
		}
		resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan(set(planned)), Config: tfsdk.Config(set(configured))}, &resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected the create to fail")
		}
		return diagText(resp.Diagnostics)
	}
	idp := func(stored, wo types.String) IdentityProviderModel {
		return IdentityProviderModel{
			Id: types.StringUnknown(), Name: types.StringValue("n"), Type: types.StringValue("oidc"),
			ClientId: types.StringValue("c"), Issuer: types.StringValue("https://issuer.example.com"),
			ClientSecret: stored, ClientSecretWo: wo, ClientSecretWoVersion: types.Int64Null(),
		}
	}
	anp := func(stored, wo types.String) agentNetworkProviderResourceModel {
		return agentNetworkProviderResourceModel{
			AgentNetworkProviderModel: AgentNetworkProviderModel{
				Id: types.StringUnknown(), ProviderId: types.StringValue("openai_api"), Name: types.StringValue("n"),
				UpstreamUrl: types.StringValue("https://api.example.com"), ApiKey: stored,
				Enabled: types.BoolValue(true), SkipTlsVerification: types.BoolValue(false),
				IdentityHeaderUserId: types.StringUnknown(), IdentityHeaderGroups: types.StringUnknown(),
				MetadataDisabled: types.BoolUnknown(), ExtraValues: types.MapUnknown(types.StringType),
				Models: types.ListUnknown(AgentNetworkProviderModelItem{}.TFType()),
			},
			ApiKeyWo: wo, ApiKeyWoVersion: types.Int64Null(),
		}
	}
	null, value := types.StringNull(), types.StringValue(secret)
	for name, run := range map[string]func(t *testing.T) string{
		"identity provider client_secret": func(t *testing.T) string {
			return create(t, &IdentityProvider{client: echoingServer(t)}, idp(value, null), idp(value, null))
		},
		"identity provider client_secret_wo": func(t *testing.T) string {
			return create(t, &IdentityProvider{client: echoingServer(t)}, idp(null, null), idp(null, value))
		},
		"agent network api_key": func(t *testing.T) string {
			return create(t, &AgentNetworkProvider{client: echoingServer(t).AgentNetwork}, anp(value, null), anp(value, null))
		},
		"agent network api_key_wo": func(t *testing.T) string {
			return create(t, &AgentNetworkProvider{client: echoingServer(t).AgentNetwork}, anp(null, null), anp(null, value))
		},
	} {
		t.Run(name, func(t *testing.T) {
			text := run(t)
			if strings.Contains(text, secret) {
				t.Errorf("a diagnostic repeats the secret: %s", text)
			}
			if !strings.Contains(text, "HTTP 400") {
				t.Errorf("expected the fixed text of the 400, found %s", text)
			}
		})
	}
}

// Test_reverseProxyRequestSecrets: every secret a reverse proxy service
// request carries is marked.
func Test_reverseProxyRequestSecrets(t *testing.T) {
	headers := map[string]string{"Authorization": "Bearer upstream-token", "X-Other": "plain"}
	req := api.ServiceRequest{
		Auth: &api.ServiceAuthConfig{
			PasswordAuth: &api.PasswordAuthConfig{Enabled: true, Password: "the-password"},
			PinAuth:      &api.PINAuthConfig{Enabled: true, Pin: "123456"},
			HeaderAuths:  &[]api.HeaderAuthConfig{{Header: "X-Key", Value: "header-value"}},
		},
		Targets: &[]api.ServiceTarget{{Options: &api.ServiceTargetOptions{CustomHeaders: &headers}}, {}},
	}
	got := reverseProxyRequestSecrets(req)
	slices.Sort(got)
	want := []string{"123456", "Bearer upstream-token", "header-value", "plain", "the-password"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected %v, found %v", want, got)
	}
	if got := reverseProxyRequestSecrets(api.ServiceRequest{}); len(got) != 0 {
		t.Errorf("expected none for a request without auth or targets, found %v", got)
	}
}
