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
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		"CA with skip verify off in the block": {
			values: map[string]tftypes.Value{"ca_certificate": str(ca), "insecure_skip_verify": boolValue(false)}, wantCalls: 1,
		},
		"CA in the env with skip verify off": {
			values: map[string]tftypes.Value{"insecure_skip_verify": boolValue(false)},
			env:    map[string]string{"NB_CA_CERTIFICATE": ca}, wantCalls: 1,
		},
		"CA and skip verify in the block": {
			values:  map[string]tftypes.Value{"ca_certificate": str(ca), "insecure_skip_verify": boolValue(true)},
			wantErr: "Conflicting TLS settings",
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
		"invalid name":                {headers: map[string]string{"X-Auth: SECRET-KEY": "v"}, wantErr: "Invalid header name"},
		"accept encoding refused":     {headers: map[string]string{"Accept-Encoding": "gzip"}, wantErr: "Accept-Encoding"},
		"proxy authenticate refused":  {headers: map[string]string{"Proxy-Authenticate": "SECRET"}, wantErr: "Proxy-Authenticate"},
		"same name twice, empty":      {headers: map[string]string{"X-Empty": "", "x-empty": ""}, wantErr: "Duplicate header"},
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

// Test_apiClient_headersOnRetriesAndRedirects: the configured headers go
// with every attempt and along a redirect on the same origin; a redirect
// that leaves the origin is refused, so neither they nor the credential
// reach the other server.
func Test_apiClient_headersOnRetriesAndRedirects(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	t.Cleanup(elsewhere.Close)
	var mu sync.Mutex
	var seen []string
	srv, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		mu.Lock()
		seen = append(seen, r.URL.Path+"="+r.Header.Get("X-Proxy-Auth")+"/"+r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case r.URL.Path == "/retry" && n == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/same":
			http.Redirect(w, r, "/target", http.StatusFound)
		case r.URL.Path == "/away":
			// The same host on another port.
			http.Redirect(w, r, elsewhere.URL+"/target?sig=SECRET", http.StatusFound)
		}
	})
	c := testAPIClient(http.DefaultClient, time.Second, 2)
	c.headers = http.Header{"X-Proxy-Auth": {"s3cret"}}
	get := func(path string) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Token nbp_credential")
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	for _, p := range []string{"/retry", "/same"} {
		if err := get(p); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	err := get("/away")
	if !errors.Is(err, errRedirectLeavesOrigin) {
		t.Fatalf("expected the redirect to another port refused, found %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("the error quotes the redirect: %v", err)
	}
	mu.Lock()
	got := strings.Join(seen, " ")
	mu.Unlock()
	want := "/retry=s3cret/Token nbp_credential /retry=s3cret/Token nbp_credential " +
		"/same=s3cret/Token nbp_credential /target=s3cret/Token nbp_credential /away=s3cret/Token nbp_credential"
	if got != want {
		t.Errorf("expected %q, found %q", want, got)
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the redirect reached the other server %d times", n)
	}
}

// Test_sameOrigin: a redirect stays on the origin only with the same scheme,
// host and effective port.
func Test_sameOrigin(t *testing.T) {
	base, _ := url.Parse("https://NetBird.Example.com/api")
	for target, want := range map[string]bool{
		"https://netbird.example.com/other":     true,
		"https://netbird.example.com:443/other": true,
		"HTTPS://NETBIRD.EXAMPLE.COM/x":         true,
		"https://netbird.example.com./x":        false, // may resolve elsewhere under a search domain
		"https://netbird.example.\u212Aom/x":    false, // a Kelvin sign is not a "k"
		"https://netbird.example.com:8443/x":    false,
		"http://netbird.example.com/x":          false,
		"https://api.netbird.example.com/x":     false,
		"https://example.com/x":                 false,
	} {
		u, _ := url.Parse(target)
		if got := sameOrigin(base, u); got != want {
			t.Errorf("%s: expected %t, found %t", target, want, got)
		}
	}
	plain, _ := url.Parse("http://10.0.0.1/api")
	explicit, _ := url.Parse("http://10.0.0.1:80/x")
	if !sameOrigin(plain, explicit) {
		t.Error("expected port 80 to match plain HTTP")
	}
}

// Test_apiClient_Do: what reaches Terraform from a failed request names the
// failure without quoting the request or a configured secret, and keeps the
// status where the client library reads NetBird's error object, so that a
// 404 still means not found.
func Test_apiClient_Do(t *testing.T) {
	const secret = "nbp_SECRET_CREDENTIAL_1234"
	tests := map[string]struct {
		status       int
		body         string
		wantMessage  string
		wantNotFound bool
		wantStatus   int // 0: not an API error
	}{
		"NetBird's message": {status: 404, body: `{"message":"group not found","code":404}`,
			wantMessage: "group not found", wantNotFound: true, wantStatus: 404},
		"echoed credential": {status: 400, body: `{"message":"bad token ` + secret + `","code":400}`,
			wantMessage: "the management API answered HTTP 400 Bad Request", wantStatus: 400},
		"rejected credential": {status: 401, body: `{"message":"token hash SECRET-HASH not found","code":401}`,
			wantMessage: "the management API answered HTTP 401 Unauthorized", wantStatus: 401},
		"overlong message": {status: 500, body: `{"message":"` + strings.Repeat("SECRET", 200) + `","code":500}`,
			wantMessage: "the management API answered HTTP 500 Internal Server Error", wantStatus: 500},
		"a gateway's page": {status: 404, body: `<html>SECRET not here</html>`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"null": {status: 404, body: `null`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"another object": {status: 404, body: `{"error":"not found"}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"zero code": {status: 404, body: `{"message":"not found","code":0}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"code of another status": {status: 404, body: `{"message":"not found","code":500}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"empty message": {status: 404, body: `{"message":"","code":404}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"code as a string": {status: 404, body: `{"message":"not found","code":"404"}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		// Redacted, the 404 still means not found.
		"keys in other letter case": {status: 404, body: `{"Message":"Route unavailable","Code":404}`,
			wantMessage: "the management API answered HTTP 404 Not Found, in a form that is not NetBird's"},
		"404 repeating a secret": {status: 404, body: `{"message":"` + secret + ` not found","code":404}`,
			wantMessage: "the management API answered HTTP 404 Not Found", wantNotFound: true, wantStatus: 404},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(srv.Close)
			c := testAPIClient(http.DefaultClient, time.Second, 0)
			c.secrets = []string{secret}
			client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT(secret), netbird.WithHttpClient(c))
			_, err := client.Groups.Get(context.Background(), "g1")
			if err == nil {
				t.Fatal("expected an error")
			}
			if err.Error() != tt.wantMessage {
				t.Errorf("expected %q, found %q", tt.wantMessage, err.Error())
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Errorf("the error quotes a secret: %q", err.Error())
			}
			if netbird.IsNotFound(err) != tt.wantNotFound {
				t.Errorf("expected IsNotFound %t", tt.wantNotFound)
			}
			var apiErr *netbird.APIError
			if got := errors.As(err, &apiErr); got != (tt.wantStatus != 0) || got && apiErr.StatusCode != tt.wantStatus {
				t.Errorf("expected API error with status %d, found %v", tt.wantStatus, err)
			}
		})
	}

	// A transport error names the failure, not the URL, which may hold a
	// password or a signed query; the cause stays reachable.
	c := testAPIClient(http.DefaultClient, time.Second, 0)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://user:SECRET@127.0.0.1:1/api?sig=SECRET", nil)
	_, err := c.Do(req)
	var urlErr *url.Error
	if err == nil || strings.Contains(err.Error(), "SECRET") || !errors.As(err, &urlErr) {
		t.Errorf("expected a transport error without the URL that unwraps to *url.Error, found %v", err)
	}
	if want := "the connection to the management API was refused"; err != nil && err.Error() != want {
		t.Errorf("expected %q, found %q", want, err.Error())
	}
}

// connectProxy is an HTTP proxy that tunnels CONNECT requests, over TLS with
// httptest's certificate when tlsServer is set.
func connectProxy(t *testing.T, tlsServer bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var tunnels atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		tunnels.Add(1)
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(upstream, buf); _ = upstream.Close() }()
		go func() { _, _ = io.Copy(conn, upstream); _ = conn.Close() }()
	})
	var srv *httptest.Server
	if tlsServer {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, &tunnels
}

// Test_connection_insecureDirect: with insecure_skip_verify the provider
// connects to the Management API directly, so no proxy, whose certificate
// would go unchecked as well, is used; without it the configured proxy is.
func Test_connection_insecureDirect(t *testing.T) {
	management := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(management.Close)
	get := func(conn connection) error {
		c, err := newAPIClient(time.Second, 0, conn)
		if err != nil {
			return err
		}
		resp, err := send(t, c, http.MethodGet, management.URL+"/api/groups", "")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	for _, httpsProxy := range []bool{false, true} {
		proxy, tunnels := connectProxy(t, httpsProxy)
		proxyURL, _ := url.Parse(proxy.URL)
		name := map[bool]string{false: "plain proxy", true: "HTTPS proxy"}[httpsProxy]
		t.Run(name+" not used with insecure_skip_verify", func(t *testing.T) {
			if err := get(connection{insecure: true, proxy: http.ProxyURL(proxyURL)}); err != nil {
				t.Fatalf("expected the management server reached directly, found %v", err)
			}
			if n := tunnels.Load(); n != 0 {
				t.Errorf("expected no tunnel through the proxy, found %d", n)
			}
		})
	}
	t.Run("proxy used without insecure_skip_verify", func(t *testing.T) {
		proxy, tunnels := connectProxy(t, false)
		proxyURL, _ := url.Parse(proxy.URL)
		// The management server's certificate is then checked, and refused.
		if err := get(connection{proxy: http.ProxyURL(proxyURL)}); !untrustedCertificate(err) {
			t.Fatalf("expected the management server's certificate refused, found %v", err)
		}
		if n := tunnels.Load(); n != 1 {
			t.Errorf("expected one tunnel through the proxy, found %d", n)
		}
	})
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
		"token":                           {values: map[string]tftypes.Value{"token": str("pat")}, want: "Token pat"},
		"bearer token":                    {values: map[string]tftypes.Value{"bearer_token": str("jwt")}, want: "Bearer jwt"},
		"NB_PAT":                          {env: map[string]string{"NB_PAT": "pat"}, want: "Token pat"},
		"NB_BEARER_TOKEN":                 {env: map[string]string{"NB_BEARER_TOKEN": "jwt"}, want: "Bearer jwt"},
		"empty NB_PAT is unset":           {env: map[string]string{"NB_PAT": "", "NB_BEARER_TOKEN": "jwt"}, want: "Bearer jwt"},
		"block wins over the env":         {values: map[string]tftypes.Value{"bearer_token": str("jwt")}, env: map[string]string{"NB_PAT": "pat"}, want: "Bearer jwt"},
		"block token wins too":            {values: map[string]tftypes.Value{"token": str("pat")}, env: map[string]string{"NB_BEARER_TOKEN": "jwt"}, want: "Token pat"},
		"both in the env":                 {env: map[string]string{"NB_PAT": "pat", "NB_BEARER_TOKEN": "jwt"}, wantErr: "Both NB_PAT and NB_BEARER_TOKEN are set"},
		"both in the block":               {values: map[string]tftypes.Value{"token": str("pat"), "bearer_token": str("jwt")}, wantErr: "Only one of token and bearer_token"},
		"none":                            {wantErr: "Missing credential"},
		"empty token in the block":        {values: map[string]tftypes.Value{"token": str("")}, env: map[string]string{"NB_PAT": "pat"}, wantErr: "token is set but empty"},
		"empty bearer_token in the block": {values: map[string]tftypes.Value{"bearer_token": str("")}, env: map[string]string{"NB_PAT": "pat"}, wantErr: "bearer_token is set but empty"},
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
