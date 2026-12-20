// Copyright (c) HashiCorp, Inc.

package provider

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// connection holds how the provider reaches the management API besides the
// credential.
type connection struct {
	// caPEM holds certificates the server's chain may end in, besides the
	// system's.
	caPEM string
	// insecure turns off the verification of the management server's
	// certificate, and connects to it directly, without a proxy.
	insecure bool
	headers  http.Header
	// secrets are the configured values an error message must not repeat:
	// the credential and the header values.
	secrets []string
	// proxy picks the proxy of a request; http.ProxyFromEnvironment unless a
	// test sets it.
	proxy func(*http.Request) (*url.URL, error)
}

func newAPIClient(timeout time.Duration, maxRetries int, conn connection) (apiClient, error) {
	client, err := conn.httpClient()
	if err != nil {
		return apiClient{}, err
	}
	return apiClient{
		client:     client,
		headers:    conn.headers,
		secrets:    conn.secrets,
		limit:      maxResponseBody,
		timeout:    timeout,
		maxRetries: maxRetries,
		waitMin:    retryWaitMin,
		waitMax:    retryWaitMax,
	}, nil
}

// errNoCACertificate reports a CA bundle without a certificate. It does not
// quote the value.
var errNoCACertificate = errors.New("ca_certificate (or NB_CA_CERTIFICATE) holds no PEM certificate")

// httpClient is http.DefaultClient unless the connection changes how
// certificates are checked or which proxy is used; then it is a copy of Go's
// default transport, with connection pooling and HTTP/2, and a TLS
// configuration of its own.
func (conn connection) httpClient() (*http.Client, error) {
	if conn.caPEM == "" && !conn.insecure && conn.proxy == nil {
		return http.DefaultClient, nil
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("http.DefaultTransport is not an *http.Transport")
	}
	t := transport.Clone()
	if conn.proxy != nil {
		t.Proxy = conn.proxy
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if conn.caPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(conn.caPEM)) {
			return nil, errNoCACertificate
		}
		cfg.RootCAs = pool
	}
	if conn.insecure {
		// Only the connection to the Management API may skip the check, so
		// it is the only one: no proxy, whose certificate would go unchecked
		// as well, is used.
		t.Proxy = nil
		cfg.InsecureSkipVerify = true //nolint:gosec // opted into with insecure_skip_verify, documented as unsafe
	}
	t.TLSClientConfig = cfg
	return &http.Client{Transport: t}, nil
}

// sameOrigin reports whether u is on the origin of base: the same scheme,
// host and port, a missing port being the scheme's default. The host is
// compared as written apart from ASCII letter case; "host" and "host." can
// resolve to different servers under a DNS search domain.
func sameOrigin(base, u *url.URL) bool {
	return strings.EqualFold(base.Scheme, u.Scheme) &&
		asciiEqualFold(base.Hostname(), u.Hostname()) &&
		effectivePort(base) == effectivePort(u)
}

// asciiEqualFold compares a and b ignoring the case of ASCII letters only;
// strings.EqualFold would also match other characters, such as the Kelvin
// sign with "k".
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// errRedirectLeavesOrigin is returned for a redirect to another scheme, host
// or port. http.Client would send the credential along to the same host on
// another port, to a subdomain, and over plain HTTP from HTTPS.
var errRedirectLeavesOrigin = safeError("the Management API redirected the request to another scheme, host or " +
	"port, which the provider does not follow, since the request carries the credential")

// safeError is an error whose message holds nothing configured or received,
// so that it may be shown as it is.
type safeError string

func (e safeError) Error() string { return string(e) }

// clientSecrets holds, per configured client, the secrets its requests carry
// (connection.secrets), so that a resource can check a text the server wrote
// into an answer, which the API client does not look at, before showing it.
var clientSecrets sync.Map // *netbird.Client -> []string

func registerSecrets(c *netbird.Client, secrets []string) {
	clientSecrets.Store(c, secrets)
}

// secretsOf returns the secrets registered for c, none for a client the
// provider did not configure (a test's).
func secretsOf(c *netbird.Client) []string {
	if v, ok := clientSecrets.Load(c); ok {
		if s, ok := v.([]string); ok {
			return s
		}
	}
	return nil
}
