// Copyright (c) HashiCorp, Inc.

package provider

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// connection holds how the provider reaches the management API besides the
// credential.
type connection struct {
	managementURL string
	// caPEM holds certificates the server's chain may end in, besides the
	// system's.
	caPEM string
	// insecure turns off the verification of the management server's
	// certificate, and of no other.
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
		verify, err := conn.skipManagementVerification(t.Proxy)
		if err != nil {
			return nil, err
		}
		// Go verifies either every certificate or none, so its check is off
		// and VerifyConnection does it for every server but the management
		// one.
		cfg.InsecureSkipVerify = true //nolint:gosec // opted into with insecure_skip_verify, documented as unsafe; see VerifyConnection
		cfg.VerifyConnection = verify
	}
	t.TLSClientConfig = cfg
	return &http.Client{Transport: t}, nil
}

// skipManagementVerification returns a VerifyConnection that accepts the
// management server's certificate unchecked and checks any other, which can
// only be an HTTPS proxy's.
//
// A connection is told apart by the server name the client sends, which is
// the host name, or nothing for an IP address. The proxy is the one Go picks
// for the management URL; Go reads the proxy environment once per process,
// so it is the one requests use. Where the two cannot be told apart, both
// IP addresses or the same host, the setting is refused.
func (conn connection) skipManagementVerification(proxy func(*http.Request) (*url.URL, error)) (func(tls.ConnectionState) error, error) {
	target, err := url.Parse(conn.managementURL)
	if err != nil || target.Host == "" {
		return nil, errors.New("insecure_skip_verify needs a management_url with a host")
	}
	managementName := sniName(target.Hostname())
	var proxyURL *url.URL
	if proxy != nil {
		proxyURL, err = proxy(&http.Request{URL: target})
		if err != nil {
			return nil, errors.New("the proxy for the management_url could not be determined")
		}
	}
	if proxyURL == nil || !strings.EqualFold(proxyURL.Scheme, "https") {
		// Every TLS connection goes to the management server.
		return func(tls.ConnectionState) error { return nil }, nil
	}
	proxyHost := proxyURL.Hostname()
	if strings.EqualFold(sniName(proxyHost), managementName) {
		return nil, errors.New("insecure_skip_verify cannot be limited to the Management API when it and the " +
			"HTTPS proxy are the same host or are both reached by IP address, and the proxy's certificate " +
			"must stay checked; reach one of them by host name, or use ca_certificate instead")
	}
	return func(cs tls.ConnectionState) error {
		if strings.EqualFold(cs.ServerName, managementName) {
			return nil
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tls: the proxy sent no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			intermediates.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       proxyHost,
			Intermediates: intermediates,
		})
		if err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
		}
		return nil
	}, nil
}

// sniName is the server name a TLS client sends for host: none for an IP
// address.
func sniName(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// sameOrigin reports whether u is on the origin of base: the same scheme,
// host (in any letter case) and port, a missing port being the scheme's
// default.
func sameOrigin(base, u *url.URL) bool {
	return strings.EqualFold(base.Scheme, u.Scheme) &&
		strings.EqualFold(strings.TrimSuffix(base.Hostname(), "."), strings.TrimSuffix(u.Hostname(), ".")) &&
		effectivePort(base) == effectivePort(u)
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
