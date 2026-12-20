// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// maxResponseBody bounds every management API response the provider reads.
	maxResponseBody = 64 << 20

	defaultRequestTimeout = 30 * time.Second
	defaultMaxRetries     = 4

	retryWaitMin = time.Second
	retryWaitMax = 15 * time.Second
	// maxRetryAfter is the longest Retry-After the client waits for; a server
	// that asks for more gets its answer passed on instead of a hung apply.
	maxRetryAfter = time.Minute
)

var errResponseTooLarge = errors.New("management API response exceeds the size limit")

// apiClient is the HTTP client handed to the NetBird client library, which
// sends one request with no timeout and reads error responses to the end with
// no size limit and without closing them. Each attempt here has its own
// timeout and reads the whole response, bounded, before the attempt ends, so
// the connection is released on every path and a stall while reading the
// body counts against the attempt. Transient failures are retried with
// backoff; see retryWait for which ones.
type apiClient struct {
	client *http.Client
	// headers are added to every request, and dropped from a redirect to
	// another host: they can carry a proxy's credentials.
	headers    http.Header
	limit      int64
	timeout    time.Duration
	maxRetries int
	waitMin    time.Duration
	waitMax    time.Duration
	onWait     func() // called when a wait before a retry starts; for tests
}

// connection holds how the provider reaches the management API besides the
// URL and the credential.
type connection struct {
	// caPEM holds certificates the server's chain may end in, besides the
	// system's.
	caPEM string
	// insecure turns off the verification of the server's certificate.
	insecure bool
	headers  http.Header
}

func newAPIClient(timeout time.Duration, maxRetries int, conn connection) (apiClient, error) {
	client, err := conn.httpClient()
	if err != nil {
		return apiClient{}, err
	}
	return apiClient{
		client:     client,
		headers:    conn.headers,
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

// httpClient is http.DefaultClient unless the connection changes how the
// server's certificate is checked; then it is a copy of Go's default
// transport, with its proxy settings, connection pooling and HTTP/2, and
// a TLS configuration of its own.
func (conn connection) httpClient() (*http.Client, error) {
	if conn.caPEM == "" && !conn.insecure {
		return http.DefaultClient, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if conn.insecure {
		cfg.InsecureSkipVerify = true //nolint:gosec // opted into with insecure_skip_verify, documented as unsafe
	}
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
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("http.DefaultTransport is not an *http.Transport")
	}
	t := transport.Clone()
	t.TLSClientConfig = cfg
	return &http.Client{Transport: t}, nil
}

type responseLimitKey struct{}

// withResponseLimit lowers the size limit for the responses of requests made
// with ctx, so that a caller with a tighter bound does not download more.
func withResponseLimit(ctx context.Context, limit int64) context.Context {
	return context.WithValue(ctx, responseLimitKey{}, limit)
}

// attempt is the outcome of one try. resp keeps the status and headers that
// arrived even when reading the body failed; body is only set when err is nil.
type attempt struct {
	resp *http.Response
	body []byte
	err  error
}

func (c apiClient) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if len(c.headers) > 0 {
		req = withHeaders(req, c.headers)
	}
	if !repeatable(req.Method) {
		req = sendOnce(req)
	}
	for n := 1; ; n++ {
		a := c.try(req, n)
		if a.err != nil && ctx.Err() != nil {
			return nil, a.err
		}
		// A redirect of a mutation comes back as the answer: Go hands back a
		// 307 or 308 of a request it cannot rewind, and CheckRedirect stops the
		// others. The error names neither URL: management_url may carry a
		// password and a Location a signed query.
		if a.err == nil && !repeatable(req.Method) && a.resp.StatusCode >= 300 && a.resp.StatusCode < 400 {
			return nil, fmt.Errorf("the management API answered %s with a redirect (HTTP %d), which the provider "+
				"does not follow for a request that creates or changes something", req.Method, a.resp.StatusCode)
		}
		wait, retry := c.retryWait(req, a, n)
		if !retry || n > c.maxRetries {
			if a.err != nil {
				if n > 1 {
					return nil, fmt.Errorf("%w (gave up after %d attempts)", a.err, n)
				}
				return nil, a.err
			}
			a.resp.Body = io.NopCloser(bytes.NewReader(a.body))
			return a.resp, nil
		}
		if c.onWait != nil {
			c.onWait()
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// try sends one attempt and reads its whole response.
func (c apiClient) try(req *http.Request, n int) attempt {
	ctx, cancel := context.WithTimeout(req.Context(), c.timeout)
	defer cancel()
	r := req.Clone(ctx)
	if n > 1 && hasBody(req) {
		body, err := req.GetBody()
		if err != nil {
			return attempt{err: err}
		}
		r.Body = body
	}
	resp, err := c.httpClient().Do(r)
	if err != nil {
		return attempt{err: c.attemptError(req.Context(), ctx, err)}
	}
	limit := c.limit
	if l, ok := req.Context().Value(responseLimitKey{}).(int64); ok && l < limit {
		limit = l
	}
	body, err := readBounded(resp.Body, limit)
	resp.Body = http.NoBody
	if err != nil {
		return attempt{resp: resp, err: c.attemptError(req.Context(), ctx, err)}
	}
	return attempt{resp: resp, body: body}
}

// sendOnce prepares a request that creates or changes something so that
// nothing below the provider sends it twice. Without GetBody, Go's transport
// cannot rewind the body to replay it: HTTP/1 replays only a replayable
// request (isReplayable), and HTTP/2 reuses a body it cannot rewind only on a
// connection that was never used (shouldRetryRequest, Go 1.26 and 1.27). A
// request without a body would be replayed by HTTP/2 after REFUSED_STREAM, a
// GOAWAY or, in Go 1.26, a PROTOCOL_ERROR from the peer, so it gets an empty
// body that cannot be rewound either.
func sendOnce(req *http.Request) *http.Request {
	r := req.Clone(req.Context())
	r.GetBody = nil
	if !hasBody(r) {
		r.Body = emptyBody{}
	}
	return r
}

// withHeaders returns req with the configured headers added. It replaces
// none the request already has: the client library sets only the ones
// reservedHeader refuses.
func withHeaders(req *http.Request, headers http.Header) *http.Request {
	r := req.Clone(req.Context())
	for name, values := range headers {
		if _, set := r.Header[name]; set {
			continue
		}
		r.Header[name] = slices.Clone(values)
	}
	return r
}

type emptyBody struct{}

func (emptyBody) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyBody) Close() error             { return nil }

// httpClient is c.client without following a redirect of a request that
// creates or changes something: the server may have acted on it already.
func (c apiClient) httpClient() *http.Client {
	cl := *c.client
	cl.Transport = noMutationLocation{inner: cl.Transport}
	inner := cl.CheckRedirect
	cl.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !repeatable(via[0].Method) {
			return http.ErrUseLastResponse
		}
		// http.Client forwards every header but its own sensitive ones to
		// any host; the configured ones go only where the provider sends
		// its requests.
		if req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
			for name := range c.headers {
				req.Header.Del(name)
			}
		}
		if inner != nil {
			return inner(req, via)
		}
		// http.Client's own policy when CheckRedirect is nil.
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cl
}

// noMutationLocation drops the Location of a redirect answering a request
// that creates or changes something, before http.Client parses it: a value
// it cannot parse would otherwise end up in the error whole, signed query
// and all. Without a Location, http.Client returns the answer as it is.
type noMutationLocation struct {
	inner http.RoundTripper
}

func (t noMutationLocation) RoundTrip(req *http.Request) (*http.Response, error) {
	inner := t.inner
	if inner == nil {
		inner = http.DefaultTransport
	}
	resp, err := inner.RoundTrip(req)
	if err == nil && !repeatable(req.Method) && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Header.Del("Location")
	}
	return resp, err
}

// attemptError names request_timeout when the attempt, not the caller, ran
// out of time, since the bare "context deadline exceeded" does not say which
// deadline.
func (c apiClient) attemptError(caller, attempt context.Context, err error) error {
	if caller.Err() == nil && errors.Is(attempt.Err(), context.DeadlineExceeded) && !errors.Is(err, errResponseTooLarge) {
		return fmt.Errorf("%w: no complete answer from the management API within request_timeout (%s)", err, c.timeout)
	}
	return err
}

// retryWait reports whether the attempt is worth repeating and how long to
// wait first. Only GET, HEAD and DELETE are repeated; a repeated DELETE that
// finds the object gone counts as done (deleteError). POST, PUT and PATCH are
// sent once (see sendOnce): on NetBird a PUT is not idempotent either, since
// a group update removes peers by first match and an account settings update
// would replay a body read before the wait.
func (c apiClient) retryWait(req *http.Request, a attempt, n int) (time.Duration, bool) {
	if !repeatable(req.Method) || hasBody(req) && req.GetBody == nil || errors.Is(a.err, errResponseTooLarge) {
		return 0, false
	}
	if a.resp == nil {
		return c.backoff(n), transient(a.err)
	}
	switch a.resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if wait, ok := retryAfter(a.resp.Header.Get("Retry-After"), time.Now()); ok {
			return wait, wait <= maxRetryAfter
		}
		return c.backoff(n), true
	}
	// A body cut off in a successful answer is a network failure; in any
	// other answer it changes nothing about the answer.
	ok := a.resp.StatusCode >= 200 && a.resp.StatusCode < 300
	return c.backoff(n), ok && a.err != nil && transient(a.err)
}

// backoff doubles the wait with every attempt up to waitMax, and picks it at
// random from its upper half so that parallel requests do not retry in step.
func (c apiClient) backoff(n int) time.Duration {
	wait := c.waitMax
	if n < 32 {
		if w := c.waitMin << (n - 1); w > 0 && w < wait {
			wait = w
		}
	}
	return wait/2 + rand.N(wait/2+1)
}

// retryAfter parses a Retry-After header, either seconds or an HTTP date.
// A number of seconds too large to parse counts as longer than the client
// waits.
func retryAfter(header string, now time.Time) (time.Duration, bool) {
	if header == "" {
		return 0, false
	}
	secs, err := strconv.ParseInt(header, 10, 64)
	if errors.Is(err, strconv.ErrRange) && header[0] != '-' {
		return maxRetryAfter + time.Second, true
	}
	if err == nil {
		if secs < 0 {
			return 0, false
		}
		// Cap before converting so that a huge value cannot overflow.
		return time.Duration(min(secs, int64(maxRetryAfter/time.Second)+1)) * time.Second, true
	}
	at, err := http.ParseTime(header)
	if err != nil {
		return 0, false
	}
	return max(at.Sub(now), 0), true
}

// transient reports whether err is a network failure that a later attempt
// may not meet, also on the way to a proxy (a *net.OpError "proxyconnect").
// A certificate the client rejects, a redirect it cannot follow or a host
// name that does not resolve fails the same way every time.
func transient(err error) bool {
	if rejectedCertificate(err) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsNotFound
	}
	var opErr *net.OpError
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) || errors.As(err, &opErr) ||
		// Go's TLS handshake timeout is a net.Error of its own.
		errors.As(err, &netErr) && netErr.Timeout() || http2Refused(err)
}

func rejectedCertificate(err error) bool {
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	return errors.As(err, &verification) || errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &record)
}

// http2Refused reports whether err is the HTTP/2 transport's report that
// the server went away (GOAWAY, sent when it restarts or sheds load) or reset
// the stream. net/http does not export these error types (http2GoAwayError
// and http2StreamError in Go 1.26, GoAwayError and StreamError in its
// internal http2 package in Go 1.27), so they are recognised by name; a
// GOAWAY that refuses the first stream of a connection is a plain error.
func http2Refused(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		t := reflect.TypeOf(e)
		switch t.Name() {
		case "GoAwayError", "http2GoAwayError", "StreamError", "http2StreamError":
			if strings.HasPrefix(t.PkgPath(), "net/http") {
				return true
			}
		}
		if strings.HasPrefix(e.Error(), "http2: Transport received GOAWAY from server") {
			return true
		}
	}
	return false
}

// repeatable reports whether a request may be sent again after it may have
// reached the server.
func repeatable(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		return true
	}
	return false
}

func hasBody(req *http.Request) bool {
	return req.Body != nil && req.Body != http.NoBody
}

// readBounded reads and closes body; past limit bytes it stops with
// errResponseTooLarge.
func readBounded(body io.ReadCloser, limit int64) ([]byte, error) {
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errResponseTooLarge
	}
	return b, nil
}

// errProviderConfigUnknown is what every request returns while a provider value
// that decides where requests go, what they carry or whom they trust is known
// only at apply.
var errProviderConfigUnknown = errors.New("management_url, token, bearer_token, tenant_account, headers, " +
	"ca_certificate or insecure_skip_verify is not known until apply, " +
	"so the provider sends no request to the NetBird Management API while planning; apply what the value " +
	"depends on first (for example with -target), or use a value that is known while planning")

// unknownConfigClient stands in for the HTTP client while the provider
// configuration is not known yet. It sends nothing: the fallback endpoint,
// token and account are not the ones the configuration will name at apply.
type unknownConfigClient struct{}

func (unknownConfigClient) Do(*http.Request) (*http.Response, error) {
	return nil, errProviderConfigUnknown
}
