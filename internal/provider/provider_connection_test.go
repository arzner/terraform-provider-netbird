// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// connectionEnv are the environment variables the connection tests clear
// first, so that a developer's environment does not decide them.
var connectionEnv = []string{
	"NB_PAT", "NB_BEARER_TOKEN", "NB_CA_CERTIFICATE", "NB_INSECURE_SKIP_VERIFY",
	"NB_ACCOUNT_ID", "NB_ACCOUNT", "NB_MAX_RETRIES", "NB_REQUEST_TIMEOUT", "NB_MANAGEMENT_URL",
}

func clearConnectionEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, name := range connectionEnv {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
}

// accountServer answers the startup check and records what each request
// carried.
type accountServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []http.Header
}

func (s *accountServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Header.Clone())
	s.mu.Unlock()
	_, _ = w.Write([]byte(`[{"id":"acc-1"}]`))
}

func (s *accountServer) seen() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.requests...)
}

func newAccountServer(t *testing.T, tlsServer bool) *accountServer {
	t.Helper()
	s := &accountServer{}
	if tlsServer {
		s.Server = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	} else {
		s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	}
	t.Cleanup(s.Close)
	return s
}

func certificatePEM(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// selfSignedCA is the PEM of a CA no server in the test uses.
func selfSignedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "other test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func boolValue(v bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, v) }

func headerMap(m map[string]string) tftypes.Value {
	values := map[string]tftypes.Value{}
	for k, v := range m {
		values[k] = str(v)
	}
	return tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, values)
}

func hasWarning(diags diag.Diagnostics, summary string) bool {
	for _, d := range diags.Warnings() {
		if d.Summary() == summary {
			return true
		}
	}
	return false
}

// TestConfigure_tls: a server behind a CA the system does not trust is
// reached with ca_certificate (or NB_CA_CERTIFICATE) or insecure_skip_verify,
// and refused otherwise, at once and without a retry.
func TestConfigure_tls(t *testing.T) {
	srv := newAccountServer(t, true)
	ca := certificatePEM(srv.Server)
	// Every httptest TLS server has the same certificate, so another CA is
	// made here.
	other := selfSignedCA(t)
	tests := map[string]struct {
		values      map[string]tftypes.Value
		env         map[string]string
		wantErr     string // empty: Configure succeeds
		wantWarning bool
		wantCalls   int
	}{
		"unknown CA refused":   {wantErr: "certificate", wantCalls: 0},
		"another CA refused":   {values: map[string]tftypes.Value{"ca_certificate": str(other)}, wantErr: "certificate"},
		"CA in the block":      {values: map[string]tftypes.Value{"ca_certificate": str(ca)}, wantCalls: 1},
		"CA in the env":        {env: map[string]string{"NB_CA_CERTIFICATE": ca}, wantCalls: 1},
		"block wins over env":  {values: map[string]tftypes.Value{"ca_certificate": str(ca)}, env: map[string]string{"NB_CA_CERTIFICATE": other}, wantCalls: 1},
		"skip verify":          {values: map[string]tftypes.Value{"insecure_skip_verify": boolValue(true)}, wantWarning: true, wantCalls: 1},
		"skip verify from env": {env: map[string]string{"NB_INSECURE_SKIP_VERIFY": "true"}, wantWarning: true, wantCalls: 1},
		"skip verify off":      {values: map[string]tftypes.Value{"insecure_skip_verify": boolValue(false)}, env: map[string]string{"NB_INSECURE_SKIP_VERIFY": "true"}, wantErr: "certificate"},
		"not a certificate": {
			values:  map[string]tftypes.Value{"ca_certificate": str("-----BEGIN NOTHING-----\nSECRET\n-----END NOTHING-----\n")},
			wantErr: "holds no PEM certificate",
		},
		"invalid skip verify in the env": {
			env: map[string]string{"NB_INSECURE_SKIP_VERIFY": "SECRET"}, wantErr: "NB_INSECURE_SKIP_VERIFY must be true or false.",
		},
		"CA and skip verify": {
			values:  map[string]tftypes.Value{"ca_certificate": str(ca)},
			env:     map[string]string{"NB_INSECURE_SKIP_VERIFY": "true"},
			wantErr: "Conflicting TLS settings",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			clearConnectionEnv(t, tt.env)
			before := len(srv.seen())
			values := map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")}
			for k, v := range tt.values {
				values[k] = v
			}
			resp := configureProvider(t, values)
			got := diagText(resp.Diagnostics)
			if tt.wantErr == "" && resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", got)
			}
			if !strings.Contains(got, tt.wantErr) {
				t.Fatalf("diagnostics %q do not contain %q", got, tt.wantErr)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("the diagnostics quote a configured value: %s", got)
			}
			if w := hasWarning(resp.Diagnostics, "TLS certificate verification is off"); w != tt.wantWarning {
				t.Errorf("expected the skip-verify warning %v, found %v", tt.wantWarning, w)
			}
			if n := len(srv.seen()) - before; n != tt.wantCalls {
				t.Errorf("expected %d requests to reach the server, found %d", tt.wantCalls, n)
			}
		})
	}
}

// TestConfigure_tlsNotRetried: a rejected certificate fails the same way
// every time, so the check gives up after one handshake.
func TestConfigure_tlsNotRetried(t *testing.T) {
	var handshakes atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			handshakes.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	clearConnectionEnv(t, nil)
	start := time.Now()
	resp := configureProvider(t, map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected the unknown CA to be refused")
	}
	if n := handshakes.Load(); n != 1 {
		t.Errorf("expected one connection, found %d", n)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the refusal took %s, as if it were retried", d)
	}
}

// TestConfigure_headers: the configured headers reach the server with every
// request; ones the provider sets itself, and invalid ones, are refused
// before anything is sent, and no diagnostic quotes a value.
func TestConfigure_headers(t *testing.T) {
	tests := map[string]struct {
		headers map[string]string
		wantErr string
		want    map[string]string
	}{
		"sent": {
			headers: map[string]string{"X-Proxy-Auth": "SECRET-1", "cf-access-client-id": "SECRET-2"},
			want:    map[string]string{"X-Proxy-Auth": "SECRET-1", "Cf-Access-Client-Id": "SECRET-2", "Authorization": "Token t"},
		},
		"authorization refused":       {headers: map[string]string{"authorization": "Bearer SECRET"}, wantErr: "Authorization"},
		"proxy authorization refused": {headers: map[string]string{"Proxy-Authorization": "Basic SECRET"}, wantErr: "Proxy-Authorization"},
		"host refused":                {headers: map[string]string{"Host": "SECRET"}, wantErr: "Host"},
		"user agent refused":          {headers: map[string]string{"User-Agent": "SECRET"}, wantErr: "User-Agent"},
		"invalid name":                {headers: map[string]string{"X Bad": "SECRET"}, wantErr: "Invalid header name"},
		"line break in a value":       {headers: map[string]string{"X-Auth": "SECRET\r\nX-Injected: 1"}, wantErr: "Invalid header value"},
		"same name twice":             {headers: map[string]string{"X-Auth": "SECRET-1", "x-auth": "SECRET-2"}, wantErr: "Duplicate header"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			clearConnectionEnv(t, nil)
			srv := newAccountServer(t, false)
			resp := configureProvider(t, map[string]tftypes.Value{
				"management_url": str(srv.URL), "token": str("t"), "headers": headerMap(tt.headers),
			})
			got := diagText(resp.Diagnostics)
			if strings.Contains(got, "SECRET") {
				t.Errorf("the diagnostics quote a header value: %s", got)
			}
			if tt.wantErr != "" {
				if !strings.Contains(got, tt.wantErr) {
					t.Fatalf("diagnostics %q do not contain %q", got, tt.wantErr)
				}
				if n := len(srv.seen()); n != 0 {
					t.Errorf("expected nothing sent, found %d requests", n)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", got)
			}
			// The startup check and a request after it both carry them.
			client, ok := resp.ResourceData.(*netbird.Client)
			if !ok {
				t.Fatal("no client")
			}
			if _, err := client.Accounts.List(context.Background()); err != nil {
				t.Fatal(err)
			}
			seen := srv.seen()
			if len(seen) != 2 {
				t.Fatalf("expected 2 requests, found %d", len(seen))
			}
			for i, h := range seen {
				for k, v := range tt.want {
					if h.Get(k) != v {
						t.Errorf("request %d: %s is %q, expected %q", i, k, h.Get(k), v)
					}
				}
			}
		})
	}
}

// Test_apiClient_headersOnRetriesAndRedirects: the headers go with every
// attempt and along a redirect on the same host, but not to another host.
func Test_apiClient_headersOnRetriesAndRedirects(t *testing.T) {
	var other atomic.Value
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Store(r.Header.Get("X-Proxy-Auth"))
	}))
	t.Cleanup(elsewhere.Close)
	var mu sync.Mutex
	var seen []string
	srv, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		mu.Lock()
		seen = append(seen, r.URL.Path+"="+r.Header.Get("X-Proxy-Auth"))
		mu.Unlock()
		switch {
		case r.URL.Path == "/retry" && n == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/same":
			http.Redirect(w, r, "/target", http.StatusFound)
		case r.URL.Path == "/away":
			http.Redirect(w, r, elsewhere.URL+"/target", http.StatusFound)
		}
	})
	c := testAPIClient(http.DefaultClient, time.Second, 2)
	c.headers = http.Header{"X-Proxy-Auth": {"s3cret"}}
	for _, p := range []string{"/retry", "/same", "/away"} {
		resp, err := send(t, c, http.MethodGet, srv.URL+p, "")
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		_ = resp.Body.Close()
	}
	mu.Lock()
	got := strings.Join(seen, " ")
	mu.Unlock()
	if want := "/retry=s3cret /retry=s3cret /same=s3cret /target=s3cret /away=s3cret"; got != want {
		t.Errorf("expected %q, found %q", want, got)
	}
	if v, _ := other.Load().(string); v != "" {
		t.Errorf("the header reached another host: %q", v)
	}
}

// TestConfigure_credential: token or bearer_token from the provider block,
// else NB_PAT or NB_BEARER_TOKEN; never both.
func TestConfigure_credential(t *testing.T) {
	tests := map[string]struct {
		values  map[string]tftypes.Value
		env     map[string]string
		want    string // the Authorization header sent
		wantErr string
	}{
		"token":                   {values: map[string]tftypes.Value{"token": str("pat")}, want: "Token pat"},
		"bearer token":            {values: map[string]tftypes.Value{"bearer_token": str("jwt")}, want: "Bearer jwt"},
		"NB_PAT":                  {env: map[string]string{"NB_PAT": "pat"}, want: "Token pat"},
		"NB_BEARER_TOKEN":         {env: map[string]string{"NB_BEARER_TOKEN": "jwt"}, want: "Bearer jwt"},
		"empty NB_PAT is unset":   {env: map[string]string{"NB_PAT": "", "NB_BEARER_TOKEN": "jwt"}, want: "Bearer jwt"},
		"block wins over the env": {values: map[string]tftypes.Value{"bearer_token": str("jwt")}, env: map[string]string{"NB_PAT": "pat"}, want: "Bearer jwt"},
		"block token wins too":    {values: map[string]tftypes.Value{"token": str("pat")}, env: map[string]string{"NB_BEARER_TOKEN": "jwt"}, want: "Token pat"},
		"both in the env":         {env: map[string]string{"NB_PAT": "pat", "NB_BEARER_TOKEN": "jwt"}, wantErr: "Both NB_PAT and NB_BEARER_TOKEN are set"},
		"both in the block":       {values: map[string]tftypes.Value{"token": str("pat"), "bearer_token": str("jwt")}, wantErr: "Only one of token and bearer_token"},
		"none":                    {wantErr: "Missing credential"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			clearConnectionEnv(t, tt.env)
			srv := newAccountServer(t, false)
			values := map[string]tftypes.Value{"management_url": str(srv.URL)}
			for k, v := range tt.values {
				values[k] = v
			}
			resp := configureProvider(t, values)
			got := diagText(resp.Diagnostics)
			if strings.Contains(got, "pat") && !strings.Contains(got, "NB_PAT") || strings.Contains(got, "jwt") {
				t.Errorf("the diagnostics quote a credential: %s", got)
			}
			if tt.wantErr != "" {
				if !strings.Contains(got, tt.wantErr) {
					t.Fatalf("diagnostics %q do not contain %q", got, tt.wantErr)
				}
				if n := len(srv.seen()); n != 0 {
					t.Errorf("expected nothing sent, found %d requests", n)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", got)
			}
			seen := srv.seen()
			if len(seen) != 1 || seen[0].Get("Authorization") != tt.want {
				t.Fatalf("expected one request with Authorization %q, found %v", tt.want, seen)
			}
		})
	}
}

// TestConfigure_unknownConnectionSettings: while a setting that decides as
// whom, with what or trusting what the provider connects is unknown, no
// request is sent.
func TestConfigure_unknownConnectionSettings(t *testing.T) {
	unknownMap := tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, tftypes.UnknownValue)
	unknownElement := tftypes.NewValue(tftypes.Map{ElementType: tftypes.String},
		map[string]tftypes.Value{"X-Auth": unknownString})
	for name, v := range map[string]map[string]tftypes.Value{
		"bearer_token":         {"token": tftypes.NewValue(tftypes.String, nil), "bearer_token": unknownString},
		"headers":              {"headers": unknownMap},
		"a header value":       {"headers": unknownElement},
		"ca_certificate":       {"ca_certificate": unknownString},
		"insecure_skip_verify": {"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)},
	} {
		t.Run(name, func(t *testing.T) {
			clearConnectionEnv(t, nil)
			srv := newAccountServer(t, false)
			values := map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")}
			for k, val := range v {
				values[k] = val
			}
			resp := configureProvider(t, values)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
			}
			client, ok := resp.ResourceData.(*netbird.Client)
			if !ok {
				t.Fatal("no client")
			}
			if _, err := client.Accounts.List(context.Background()); err == nil || !strings.Contains(err.Error(), "not known until apply") {
				t.Fatalf("expected the request refused while planning, found %v", err)
			}
			if n := len(srv.seen()); n != 0 {
				t.Errorf("expected nothing sent, found %d requests", n)
			}
		})
	}
}
