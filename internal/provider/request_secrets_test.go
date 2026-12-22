// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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
	if got := requestSecrets(ctx); !reflect.DeepEqual(got, []carriedSecret{{value: "first-secret"}, {value: "second-secret"}}) {
		t.Errorf("unexpected carried secrets %v", got)
	}
}

// Test_requestCredentialsWithheld: an auth credential the request carried,
// such as a reverse proxy password, pin or header auth value, withholds a
// message that repeats it whatever its length; the same short value marked
// as an ordinary secret, such as a custom header, does not.
func Test_requestCredentialsWithheld(t *testing.T) {
	client := echoingServer(t)
	for _, credential := range []string{"7", "47", "471"} {
		_, err := client.Groups.Create(withRequestCredentials(context.Background(), credential), api.GroupRequest{Name: "pin " + credential})
		if err == nil || strings.Contains(apiErrorDetail(err), "pin "+credential) || !strings.Contains(apiErrorDetail(err), "HTTP 400") {
			t.Errorf("credential of %d characters: expected the fixed text with the status, found %v", len(credential), err)
		}
		_, err = client.Groups.Create(withRequestSecrets(context.Background(), credential), api.GroupRequest{Name: "pin " + credential})
		if err == nil || !strings.Contains(apiErrorDetail(err), "pin "+credential) {
			t.Errorf("ordinary value of %d characters: expected the message, found %v", len(credential), err)
		}
	}
	ctx := withRequestCredentials(withRequestSecrets(context.Background(), "value"), "pw")
	if got := requestSecrets(ctx); !reflect.DeepEqual(got, []carriedSecret{{value: "value"}, {value: "pw", credential: true}}) {
		t.Errorf("unexpected carried secrets %v", got)
	}
}

// Test_requestSecretsEncodings: a message is withheld when it repeats a
// carried secret in any form the request could carry it in: as written,
// JSON-escaped with and without HTML escaping, and query- or path-escaped.
// The status and its classification survive the withholding.
func Test_requestSecretsEncodings(t *testing.T) {
	secrets := []string{`a&b<c>d"e\f`, "pässwörd-ünïcode", "tab\there&<>", "plain-secret"}
	for _, secret := range secrets {
		for _, status := range []int{http.StatusBadRequest, http.StatusNotFound} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "bad body " + string(raw), "code": status})
			}))
			hc, err := newAPIClient(5*time.Second, 0, connection{})
			if err != nil {
				t.Fatal(err)
			}
			client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))
			_, err = client.Groups.Create(withRequestSecrets(context.Background(), secret), api.GroupRequest{Name: secret})
			srv.Close()
			detail := apiErrorDetail(err)
			for _, form := range secretForms(secret) {
				if strings.Contains(detail, form) {
					t.Errorf("%q, HTTP %d: the message repeats the secret as %q: %s", secret, status, form, detail)
				}
			}
			if status == http.StatusNotFound && !netbird.IsNotFound(err) {
				t.Errorf("%q: expected a withheld 404 to stay not found, found %v", secret, err)
			}
			if !strings.Contains(detail, fmt.Sprintf("HTTP %d", status)) {
				t.Errorf("%q: expected the fixed text with the status, found %s", secret, detail)
			}
		}
	}
}

// secretForms are the forms a test checks a message for, independently of
// the provider's own list.
func secretForms(secret string) []string {
	html, _ := json.Marshal(secret)
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(secret)
	plain := strings.TrimSuffix(b.String(), "\n")
	return []string{secret, string(html[1 : len(html)-1]), plain[1 : len(plain)-1], url.QueryEscape(secret), url.PathEscape(secret)}
}

// Test_resourceSecretsNotEchoed runs the create of every resource that sends
// a user-supplied secret against a server echoing the request in its error:
// no diagnostic may repeat the secret.
func Test_resourceSecretsNotEchoed(t *testing.T) {
	for _, secret := range []string{"s3cr3t-echoed-value", `a&b<c>d"e\f`, "pässwörd-ünïcode"} {
		t.Run(secret, func(t *testing.T) { testResourceSecretNotEchoed(t, secret) })
	}
}

func testResourceSecretNotEchoed(t *testing.T, secret string) {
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
			if slices.ContainsFunc(secretForms(secret), func(form string) bool { return strings.Contains(text, form) }) {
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
	// The auth secrets are credentials, protected at any length; custom
	// header values are ordinary secrets.
	credentials, values := reverseProxyRequestSecrets(req)
	slices.Sort(credentials)
	slices.Sort(values)
	if want := []string{"123456", "header-value", "the-password"}; !reflect.DeepEqual(credentials, want) {
		t.Errorf("credentials: expected %v, found %v", want, credentials)
	}
	if want := []string{"Bearer upstream-token", "plain"}; !reflect.DeepEqual(values, want) {
		t.Errorf("values: expected %v, found %v", want, values)
	}
	if credentials, values := reverseProxyRequestSecrets(api.ServiceRequest{}); len(credentials)+len(values) != 0 {
		t.Errorf("expected none for a request without auth or targets, found %v %v", credentials, values)
	}
}

// Test_reverseProxyService_requestCredentialsMarked: Create and Update of a
// reverse proxy service mark the request's credentials, so a server that
// echoes the request in its 400 does not put even a two-character password
// in the diagnostic; the status stays.
func Test_reverseProxyService_requestCredentialsMarked(t *testing.T) {
	const credential = "q7"
	ctx := context.Background()
	p := newHostPlanner(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http",`+
				`"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true}],`+
				`"auth":{"password_auth":{"enabled":true}},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "invalid request " + string(raw), "code": 400})
	}))
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	objType, _ := p.authType.AttributeTypes["password_auth"].(tftypes.Object)
	withPassword := func(v tftypes.Value) tftypes.Value {
		return p.withAuth(v, "password_auth", tftypes.NewValue(objType, map[string]tftypes.Value{
			"enabled":             tftypes.NewValue(tftypes.Bool, true),
			"password":            tftypes.NewValue(tftypes.String, credential),
			"password_wo":         tftypes.NewValue(tftypes.String, nil),
			"password_wo_version": tftypes.NewValue(tftypes.Number, nil),
		}))
	}
	check := func(t *testing.T, op string, diags diag.Diagnostics) {
		t.Helper()
		text := diagText(diags)
		if !diags.HasError() || !strings.Contains(text, "HTTP 400") {
			t.Errorf("%s: expected the refusal with its status, found %s", op, text)
		}
		if strings.Contains(text, "invalid request") || strings.Contains(text, credential) {
			t.Errorf("%s: the diagnostic repeats the request: %s", op, text)
		}
	}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	planned := withPassword(p.public(p.service("http", false, peer)))
	created := resource.CreateResponse{State: tfsdk.State{Schema: p.schema, Raw: tftypes.NewValue(p.typ, nil)}}
	r.Create(ctx, resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: p.schema, Raw: planned},
		Config: tfsdk.Config{Schema: p.schema, Raw: planned},
	}, &created)
	check(t, "create", created.Diagnostics)

	state := withPassword(p.public(p.service("http", true, peer)))
	plan := p.set(state, "name", tftypes.NewValue(tftypes.String, "renamed"))
	updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
	recordedUpdate(t, r, ctx, resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: p.schema, Raw: plan},
		Config: tfsdk.Config{Schema: p.schema, Raw: plan},
		State:  tfsdk.State{Schema: p.schema, Raw: state},
	}, &updated)
	check(t, "update", updated.Diagnostics)
}
