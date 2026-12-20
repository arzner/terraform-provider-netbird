// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// accountsServer is a fake Management API that answers GET /api/accounts with
// the given status and body and records every request it gets.
type accountsServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
}

func newAccountsServer(t *testing.T, status int, body string) *accountsServer {
	t.Helper()
	s := &accountsServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *accountsServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// configureProvider runs the provider's Configure with the given provider
// block values; a missing key is null. The options change the request.
func configureProvider(t *testing.T, values map[string]tftypes.Value, opts ...func(*provider.ConfigureRequest)) provider.ConfigureResponse {
	t.Helper()
	p := New("test")()
	var schemaResp provider.SchemaResponse
	p.Schema(context.Background(), provider.SchemaRequest{}, &schemaResp)
	attrs := map[string]tftypes.Value{}
	for name, attr := range schemaResp.Schema.Attributes {
		attrs[name] = tftypes.NewValue(attr.GetType().TerraformType(context.Background()), nil)
	}
	for name, v := range values {
		if _, ok := attrs[name]; !ok {
			t.Fatalf("the provider schema has no attribute %q", name)
		}
		attrs[name] = v
	}
	req := provider.ConfigureRequest{
		TerraformVersion: "1.9.0",
		Config: tfsdk.Config{
			Raw:    tftypes.NewValue(schemaResp.Schema.Type().TerraformType(context.Background()), attrs),
			Schema: schemaResp.Schema,
		},
	}
	for _, opt := range opts {
		opt(&req)
	}
	var resp provider.ConfigureResponse
	p.Configure(context.Background(), req, &resp)
	return resp
}

func str(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }

func num(v int64) tftypes.Value { return tftypes.NewValue(tftypes.Number, v) }

var (
	unknownString = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	serverURL     = str("http://test-server.invalid")
)

func diagText(diags diag.Diagnostics) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.Summary() + ": " + d.Detail() + "\n")
	}
	return b.String()
}

func TestConfigure_startupCheck(t *testing.T) {
	const account = `[{"id":"acc-1"}]`
	const otherAccount = `[{"id":"SECRET-acc-1"}]`
	const revoked = `{"message":"invalid token: pat: SECRET-HASH not found","code":404}`
	tests := []struct {
		name       string
		status     int
		body       string
		values     map[string]tftypes.Value // serverURL stands for the test server
		env        map[string]string
		wantErr    string // empty: Configure succeeds
		wantCalls  int
		wantClient bool
	}{
		{
			name: "valid token without account_id", status: 200, body: account,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "valid token with matching account_id", status: 200, body: account,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("acc-1")},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "account_id of another account", status: 200, body: account,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("SECRET-acc-2")},
			wantErr: `Wrong NetBird account: The Management API reports another account for the token than the one in account_id`, wantCalls: 1,
		},
		{
			name: "NB_ACCOUNT_ID of another account", status: 200, body: account,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			env:     map[string]string{"NB_ACCOUNT_ID": "SECRET-acc-2"},
			wantErr: "Wrong NetBird account", wantCalls: 1,
		},
		{
			name: "account_id in the block wins over NB_ACCOUNT_ID", status: 200, body: account,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("acc-1")},
			env:       map[string]string{"NB_ACCOUNT_ID": "SECRET-acc-2"},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "unknown account_id skips only the comparison", status: 200, body: account,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": unknownString},
			env:       map[string]string{"NB_ACCOUNT_ID": "SECRET-acc-2"},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "no account in the answer", status: 200, body: `[]`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "Unexpected answer from the NetBird Management API: The Management API at http://127.0.0.1", wantCalls: 1,
		},
		{
			name: "null answer", status: 200, body: `null`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "returned 0 accounts", wantCalls: 1,
		},
		{
			name: "account without an ID", status: 200, body: `[{"id":""}]`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "returned 1 accounts for the token, expected exactly one with an ID", wantCalls: 1,
		},
		{
			name: "two accounts", status: 200, body: `[{"id":"acc-1"},{"id":"acc-2"}]`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("acc-1")},
			wantErr: "returned 2 accounts", wantCalls: 1,
		},
		{
			name: "the server's account ID is not repeated", status: 200, body: otherAccount,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("acc-2")},
			wantErr: "Wrong NetBird account", wantCalls: 1,
		},
		{
			name: "revoked token", status: 404, body: revoked,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "Invalid NetBird token: The Management API at http://127.0.0.1", wantCalls: 1,
		},
		{
			name: "invalid token", status: 401, body: `{"message":"token invalid","code":401}`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "rejected the token (HTTP 401)", wantCalls: 1,
		},
		{
			name: "user is blocked", status: 403, body: `{"message":"user is blocked","code":403}`,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "403 from something in front of the server", status: 403, body: `{"error":"access denied by gateway"}`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "answered HTTP 403 Forbidden, in a form that is not NetBird's", wantCalls: 1,
		},
		{
			name: "403 with a message of its own from something in front of the server", status: 403,
			body:    `{"message":"access denied by gateway","code":403}`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "answered HTTP 403", wantCalls: 1,
		},
		{
			name: "permission validation failed", status: 403,
			body:      `{"message":"failed to validate user permissions: user is blocked","code":403}`,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "403 with an empty body", status: 403, body: `null`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "answered HTTP 403", wantCalls: 1,
		},
		{
			// The denial is told on NetBird's message as sent; a header
			// value it contains makes only the printed message a fixed text.
			name: "role may not read the account, with a header value in the message", status: 403,
			body: `{"message":"permission denied","code":403}`,
			values: map[string]tftypes.Value{
				"management_url": serverURL, "token": str("t"), "headers": headerMap(map[string]string{"X-Tag": "permission"}),
			},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "role may not read the account, with account_id and a header value in the message", status: 403,
			body: `{"message":"permission denied","code":403}`,
			values: map[string]tftypes.Value{
				"management_url": serverURL, "token": str("t"), "account_id": str("acc-1"),
				"headers": headerMap(map[string]string{"X-Tag": "permission"}),
			},
			wantErr: "accepted the token but denied reading its account", wantCalls: 1,
		},
		{
			name: "role may not read the account", status: 403, body: `{"message":"permission denied","code":403}`,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantCalls: 1, wantClient: true,
		},
		{
			name: "role may not read the account with account_id", status: 403, body: `{"message":"permission denied","code":403}`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "account_id": str("SECRET-acc-1")},
			wantErr: "Cannot check account_id: The Management API at http://127.0.0.1", wantCalls: 1,
		},
		{
			name: "server error", status: 500, body: `{"message":"echoed SECRET-TOKEN","code":500}`,
			values:  map[string]tftypes.Value{"management_url": serverURL, "token": str("t")},
			wantErr: "Cannot check the NetBird token: The Management API at http://127.0.0.1", wantCalls: 1,
		},
		{
			name: "unknown token", status: 404, body: revoked,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": unknownString},
			env:       map[string]string{"NB_PAT": "t"},
			wantCalls: 0, wantClient: true,
		},
		{
			name: "unknown management_url", status: 404, body: revoked,
			values: map[string]tftypes.Value{"management_url": unknownString, "token": str("t")},
			// The fallback endpoint is the test server, so a check would be seen.
			env:       map[string]string{"NB_MANAGEMENT_URL": "SERVER"},
			wantCalls: 0, wantClient: true,
		},
		{
			name: "unknown tenant_account", status: 404, body: revoked,
			values:    map[string]tftypes.Value{"management_url": serverURL, "token": str("t"), "tenant_account": unknownString},
			wantCalls: 0, wantClient: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newAccountsServer(t, tt.status, tt.body)
			clearConnectionEnv(t, nil)
			for k, v := range tt.env {
				if v == "SERVER" {
					v = srv.URL
				}
				t.Setenv(k, v)
			}
			values := map[string]tftypes.Value{}
			for k, v := range tt.values {
				if v.Equal(serverURL) {
					// Credentials in the URL must not reach a diagnostic.
					v = str(strings.Replace(srv.URL, "http://", "http://user:SECRET-PW@", 1))
				}
				values[k] = v
			}
			resp := configureProvider(t, values)
			got := diagText(resp.Diagnostics)
			switch {
			case tt.wantErr == "" && resp.Diagnostics.HasError():
				t.Fatalf("Configure failed: %s", got)
			case tt.wantErr != "" && !strings.Contains(got, tt.wantErr):
				t.Fatalf("Configure diagnostics %q do not contain %q", got, tt.wantErr)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("the diagnostics repeat a secret from the server's message or the URL: %s", got)
			}
			if (resp.ResourceData != nil) != tt.wantClient || (resp.DataSourceData != nil) != tt.wantClient {
				t.Errorf("client handed to resources and data sources: got %v/%v, want %v",
					resp.ResourceData != nil, resp.DataSourceData != nil, tt.wantClient)
			}
			seen := srv.seen()
			if len(seen) != tt.wantCalls {
				t.Fatalf("got requests %q, want %d", seen, tt.wantCalls)
			}
			for _, r := range seen {
				if r != "GET /api/accounts Token t" {
					t.Errorf("unexpected request %q", r)
				}
			}
		})
	}
}

// TestConfigure_startupCheckImpersonates checks that with tenant_account the
// check sends the impersonation parameter, as every other request does; the
// stub stands in for a server that honours it.
func TestConfigure_startupCheckImpersonates(t *testing.T) {
	srv := newAccountsServer(t, 200, `[{"id":"tenant-1"}]`)
	clearConnectionEnv(t, nil)
	resp := configureProvider(t, map[string]tftypes.Value{
		"management_url": str(srv.URL), "token": str("t"),
		"tenant_account": str("tenant-1"), "account_id": str("tenant-1"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
	}
	if got := srv.seen(); len(got) != 1 || got[0] != "GET /api/accounts?account=tenant-1 Token t" {
		t.Fatalf("got requests %q, want one impersonated GET /api/accounts", got)
	}
}

// TestConfigure_startupCheckUnreachable checks that a transport error names the
// endpoint without the credentials and path of the management URL.
func TestConfigure_startupCheckUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	host := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	clearConnectionEnv(t, nil)
	resp := configureProvider(t, map[string]tftypes.Value{
		"management_url": str("http://user:SECRET-PW@" + host + "/SECRET-PATH"), "token": str("t"),
		"max_retries": num(0), // a refused connection is retried, which only slows the test down
	})
	got := diagText(resp.Diagnostics)
	if !strings.Contains(got, "Cannot check the NetBird token: Asking the Management API at http://"+host+
		" for the token's account failed: the connection to the management API was refused") {
		t.Fatalf("Configure diagnostics %q do not report the unreachable endpoint", got)
	}
	if strings.Contains(got, "SECRET") {
		t.Errorf("the diagnostics repeat the URL's credentials or path: %s", got)
	}
}

// TestConfigure_startupCheckQuotesNothing checks that a redirect the client
// cannot follow and an answer it cannot decode are reported without the text
// of the error, which quotes the redirect target or the value.
func TestConfigure_startupCheckQuotesNothing(t *testing.T) {
	tests := map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"broken redirect": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "http://[SECRET-redirect")
				w.WriteHeader(http.StatusFound)
			},
			want: "redirected where it could not follow",
		},
		"undecodable answer": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"id":"a","created_at":"SECRET-value"}]`)
			},
			want: "its answer could not be read as a list of accounts",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			t.Cleanup(srv.Close)
			clearConnectionEnv(t, nil)
			resp := configureProvider(t, map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")})
			got := diagText(resp.Diagnostics)
			if !strings.Contains(got, tt.want) {
				t.Fatalf("Configure diagnostics %q do not contain %q", got, tt.want)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("the diagnostics quote the error: %s", got)
			}
		})
	}
}

// TestConfigure_startupCheckTimesOut checks that a server that accepts the
// request and never answers does not hold the plan.
func TestConfigure_startupCheckTimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	previous := startupCheckTimeout
	startupCheckTimeout = 50 * time.Millisecond
	t.Cleanup(func() { startupCheckTimeout = previous })
	clearConnectionEnv(t, nil)
	resp := configureProvider(t, map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")})
	if got := diagText(resp.Diagnostics); !strings.Contains(got, "failed: the request timed out") {
		t.Fatalf("Configure diagnostics %q do not report the timeout", got)
	}
}
