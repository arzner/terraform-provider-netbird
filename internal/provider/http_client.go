// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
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
	// headers are added to every request.
	headers http.Header
	// secrets are the configured values no error message may repeat.
	secrets    []string
	limit      int64
	timeout    time.Duration
	maxRetries int
	waitMin    time.Duration
	waitMax    time.Duration
	onWait     func() // called when a wait before a retry starts; for tests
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

// Do sends the request and reads the whole answer. Its errors and the
// messages of failed answers say what went wrong without quoting what the
// request carried or the server answered (see describe and errorBody), and
// keep the error types and statuses the provider decides on.
func (c apiClient) Do(req *http.Request) (*http.Response, error) {
	if emptyPathSegment(req.URL.Path) {
		return nil, requestError{msg: errEmptyPathSegment.Error(), err: errEmptyPathSegment}
	}
	resp, err := c.do(req)
	if err == nil && resp.StatusCode > 299 {
		// do read the whole body into memory.
		body, _ := io.ReadAll(resp.Body)
		body, err = c.errorBody(resp.StatusCode, body, requestSecrets(req.Context()))
		var denial netbirdDenial
		if errors.As(err, &denial) {
			return nil, denial
		}
		if err == nil {
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
		}
	}
	if err != nil {
		return nil, requestError{msg: c.describe(err), err: err}
	}
	return resp, nil
}

func (c apiClient) do(req *http.Request) (*http.Response, error) {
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
			return nil, safeError(fmt.Sprintf("the management API answered %s with a redirect (HTTP %d), which the provider "+
				"does not follow for a request that creates or changes something", req.Method, a.resp.StatusCode))
		}
		wait, retry := c.retryWait(req, a, n)
		if !retry || n > c.maxRetries {
			if a.err != nil {
				if n > 1 {
					return nil, gaveUp{err: a.err, attempts: n}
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
		// The request carries the credential and the configured headers,
		// which http.Client would forward to the same host on another port,
		// to a subdomain, and from HTTPS to HTTP.
		if !sameOrigin(via[0].URL, req.URL) {
			return errRedirectLeavesOrigin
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
		return attemptTimedOut{err: err, timeout: c.timeout}
	}
	return err
}

// attemptTimedOut is an attempt that ran out of request_timeout.
type attemptTimedOut struct {
	err     error
	timeout time.Duration
}

func (e attemptTimedOut) Error() string {
	return fmt.Sprintf("%v: %s", e.err, e.message())
}
func (e attemptTimedOut) Unwrap() error { return e.err }
func (e attemptTimedOut) message() string {
	return fmt.Sprintf("no complete answer from the management API within request_timeout (%s)", e.timeout)
}

// gaveUp is the last error of a request tried more than once.
type gaveUp struct {
	err      error
	attempts int
}

func (g gaveUp) Error() string {
	return fmt.Sprintf("%v (gave up after %d attempts)", g.err, g.attempts)
}
func (g gaveUp) Unwrap() error { return g.err }

// requestError is an error of the API client as the provider shows it: msg
// says what failed and quotes nothing; err, for errors.Is and errors.As,
// keeps the cause, whose own message may hold a URL, the server's words or
// a configured value.
type requestError struct {
	msg string
	err error
}

func (e requestError) Error() string { return e.msg }
func (e requestError) Unwrap() error { return e.err }

// describe says what went wrong with a request, in words of the provider's
// own: Go's messages quote the URL, which can hold a password or a signed
// query, and a proxy's error may echo the request.
func (c apiClient) describe(err error) string {
	var g gaveUp
	if errors.As(err, &g) {
		return fmt.Sprintf("%s (gave up after %d attempts)", c.describe(g.err), g.attempts)
	}
	var safe safeError
	var foreign foreignAnswer
	var timedOut attemptTimedOut
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &safe):
		return safe.Error()
	case errors.As(err, &foreign):
		return foreign.Error()
	case errors.Is(err, errResponseTooLarge):
		return errResponseTooLarge.Error()
	case errors.As(err, &timedOut):
		return timedOut.message()
	case errors.Is(err, context.Canceled):
		return "the request to the management API was canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "the request to the management API ran out of time"
	case untrustedCertificate(err):
		return "the certificate of the management API, or of an HTTPS proxy on the way, is not trusted"
	case notTLS(err):
		return "the server did not answer with TLS"
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "the host name of the management API or of a proxy does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection to the management API was refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF), http2Refused(err):
		return "the connection to the management API closed before the answer was complete"
	default:
		return "the request did not reach the management API, or was redirected where it could not follow"
	}
}

// errEmptyPathSegment refuses a request whose path has an empty or blank
// segment: an ID that is not set, interpolated into the path, as in
// /api/networks//resources. NetBird's router redirects such a path to
// another endpoint, an account-wide list say, so it is never sent.
var errEmptyPathSegment = safeError("the request's path has an empty or blank segment, an ID that is not set, " +
	"so the provider did not send it")

// emptyPathSegment reports an empty or blank segment in the API path, the
// part from "/api/" on; what comes before is management_url's own path.
func emptyPathSegment(p string) bool {
	i := strings.Index(p, "/api/")
	if i < 0 {
		return false
	}
	for _, segment := range strings.Split(p[i+len("/api/"):], "/") {
		if strings.TrimSpace(segment) == "" {
			return true
		}
	}
	return false
}

// maxErrorMessage bounds the length of a server's message passed on.
const maxErrorMessage = 1000

// errorBody is the answer to a failed request as the provider passes it on.
// Only NetBird's own error form, a JSON object with the keys "message" (a
// non-empty string) and "code" (the status, as a number) written exactly so,
// stays an answer the client library makes an *APIError of, keeping its
// status (a 404 means not found). Anything else (null, another object, keys
// in other letter case, a gateway's page, text) becomes an error without a
// status, so it is never taken for not found, naming the status in a fixed
// text. Decisions on the message are made here, on the message as NetBird
// sent it, and carried in the error's type: a 403 NetBird denies the request
// with becomes a netbirdDenial. Only then is the message made printable
// (printableMessage).
func (c apiClient) errorBody(status int, body []byte, carried []carriedSecret) ([]byte, error) {
	fixed := answeredStatus(status)
	original, ok := netbirdErrorMessage(status, body)
	if !ok {
		return nil, foreignAnswer{status: status}
	}
	msg := c.printableMessage(status, original, fixed, carried)
	if status == http.StatusForbidden && isNetBirdDenial(original) {
		return nil, netbirdDenial{msg: msg, permission: original == netbirdPermissionDenied}
	}
	return json.Marshal(map[string]any{"message": msg, "code": status})
}

// answeredStatus names the status of a failed answer in a fixed text.
func answeredStatus(status int) string {
	return fmt.Sprintf("the management API answered HTTP %d %s", status, http.StatusText(status))
}

// foreignAnswer is a failed answer in a form that is not NetBird's: a
// gateway's page, or the router's for an endpoint the server does not have.
// It names the status only.
type foreignAnswer struct {
	status int
}

func (e foreignAnswer) Error() string {
	return answeredStatus(e.status) + ", in a form that is not NetBird's"
}

// netbirdErrorMessage is the message of an answer in NetBird's error form.
// The keys are looked up as written: Go's decoder matches struct fields in
// any letter case, so {"Message":...,"Code":404} from a gateway would pass.
func netbirdErrorMessage(status int, body []byte) (string, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		return "", false
	}
	var msg string
	raw, ok := fields["message"]
	if !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &msg) != nil || msg == "" {
		return "", false
	}
	// The code is compared as written, so that "404" in quotes or 404.0 is
	// not NetBird's.
	if string(fields["code"]) != strconv.Itoa(status) {
		return "", false
	}
	return msg, true
}

// printableMessage is NetBird's message as serverText makes it printable,
// or fixed when it answers a rejected credential, serverText withholds it, or
// it repeats a secret the request carried (carried, see withRequestSecrets).
func (c apiClient) printableMessage(status int, msg, fixed string, carried []carriedSecret) string {
	if status == http.StatusUnauthorized || status == http.StatusProxyAuthRequired {
		return fixed
	}
	if repeatsCarried(carried, msg) {
		return fixed
	}
	if text, ok := serverText(c.secrets, msg); ok && !repeatsCarried(carried, text) {
		return text
	}
	return fixed
}

// serverText makes a text the server wrote printable: control characters,
// line breaks included, become spaces, and it is withheld (ok false) when it,
// as written or as rendered, repeats a configured secret, or is longer than
// maxErrorMessage.
func serverText(secrets []string, s string) (string, bool) {
	rendered := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	// Both: the replacement can turn a text into a secret, a tab where a
	// header value has a space.
	if len(s) > maxErrorMessage || repeatsSecret(secrets, s) || repeatsSecret(secrets, rendered) {
		return "", false
	}
	return rendered, true
}

// netbirdDenial is NetBird's refusal of a request the credential is valid
// for: its role may not do it, or its user is blocked or pending approval
// (isNetBirdDenial, decided on NetBird's message before it is made
// printable). msg is the printable message. permission is set when NetBird
// checked the role and it lacks the permission; the other messages include a
// check that failed itself, such as on a database error.
type netbirdDenial struct {
	msg        string
	permission bool
}

func (e netbirdDenial) Error() string { return e.msg }

// netbirdPermissionDenied is the message of status.NewPermissionDeniedError.
const netbirdPermissionDenied = "permission denied"

// lacksPermission reports that NetBird checked the permission for the request
// and denied it, so the same request will not succeed later. A write that goes
// on without a lookup needs this, not just any netbirdDenial.
func lacksPermission(err error) bool {
	var denial netbirdDenial
	return isOutermost(err, &denial) && denial.permission
}

// minSecretLength is the length from which a configured value counts as a
// secret a message must not repeat. A shorter one, such as a header "1",
// would turn most of NetBird's messages into the fixed text, including the
// denials the startup check tells apart; a personal access token or a JWT is
// far longer. A shorter header value a server echoes is passed on: an
// accepted residual risk. The message never decides a refresh or a destroy,
// which go by the status alone.
const minSecretLength = 8

// repeatsSecret reports whether s holds one of the configured secrets.
func repeatsSecret(secrets []string, s string) bool {
	for _, secret := range secrets {
		if len(secret) >= minSecretLength && strings.Contains(s, secret) {
			return true
		}
	}
	return false
}

type requestSecretsKey struct{}

// carriedSecret is a secret a request carries: an auth credential (a
// password, pin or header auth value), which counts at any length, or an
// ordinary secret value, such as a custom header, which counts from
// minCarriedSecretLength on.
type carriedSecret struct {
	value      string
	credential bool
}

// withRequestSecrets marks the secrets a request made with ctx carries in its
// body, such as a password or an API key from the configuration, so that an
// error message repeating one of them is withheld like one repeating the
// provider's credential. A server that echoes the submitted value back in a
// 400 would otherwise put it in a diagnostic. Empty values are skipped.
func withRequestSecrets(ctx context.Context, secrets ...string) context.Context {
	return withCarried(ctx, false, secrets)
}

// withRequestCredentials is withRequestSecrets for auth credentials, which
// withhold a message that repeats them whatever their length: a short
// password or pin is still the credential.
func withRequestCredentials(ctx context.Context, credentials ...string) context.Context {
	return withCarried(ctx, true, credentials)
}

func withCarried(ctx context.Context, credential bool, secrets []string) context.Context {
	carried := slices.Clone(requestSecrets(ctx))
	for _, s := range secrets {
		if s != "" {
			carried = append(carried, carriedSecret{value: s, credential: credential})
		}
	}
	return context.WithValue(ctx, requestSecretsKey{}, carried)
}

// requestSecrets are the secrets withRequestSecrets and
// withRequestCredentials marked on ctx.
func requestSecrets(ctx context.Context) []carriedSecret {
	s, _ := ctx.Value(requestSecretsKey{}).([]carriedSecret)
	return s
}

// minCarriedSecretLength is the length from which an ordinary secret value a
// request carried counts for repeatsCarried. It is lower than
// minSecretLength, since withholding costs only the text of the one error of
// the request that sent it. A shorter value, such as a custom header "/" or
// "on", would withhold nearly every message of the request. Credentials
// count at any length.
const minCarriedSecretLength = 4

// repeatsCarried reports whether s holds a secret the request carried, in
// any form the request can carry it in (carriedForms).
func repeatsCarried(carried []carriedSecret, s string) bool {
	for _, secret := range carried {
		if !secret.credential && len(secret.value) < minCarriedSecretLength {
			continue
		}
		for _, form := range carriedForms(secret.value) {
			if strings.Contains(s, form) {
				return true
			}
		}
	}
	return false
}

// carriedForms are the forms a request can carry a secret in, which a server
// echoing the request may repeat: as written, inside a JSON string with and
// without HTML escaping (& < > as \u0026 \u003c \u003e, as Go's encoder
// writes the request body), and escaped for a query or a path.
func carriedForms(secret string) []string {
	forms := []string{secret, url.QueryEscape(secret), url.PathEscape(secret)}
	if html, err := json.Marshal(secret); err == nil {
		forms = append(forms, string(html[1:len(html)-1]))
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(secret) == nil {
		plain := strings.TrimSuffix(b.String(), "\n")
		forms = append(forms, plain[1:len(plain)-1])
	}
	return forms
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

// rejectedCertificate reports a TLS failure that repeats on every attempt:
// a certificate the client does not trust, or a server that does not speak
// TLS.
func rejectedCertificate(err error) bool {
	return untrustedCertificate(err) || notTLS(err)
}

// untrustedCertificate reports a certificate the client does not trust.
func untrustedCertificate(err error) bool {
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verification) || errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostname) || errors.As(err, &invalid)
}

// notTLS reports an answer to the TLS handshake that is not TLS, as from a
// plain HTTP server.
func notTLS(err error) bool {
	var record tls.RecordHeaderError
	return errors.As(err, &record)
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
