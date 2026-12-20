// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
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
	client     *http.Client
	limit      int64
	timeout    time.Duration
	maxRetries int
	waitMin    time.Duration
	waitMax    time.Duration
}

func newAPIClient(timeout time.Duration, maxRetries int) apiClient {
	return apiClient{
		client:     http.DefaultClient,
		limit:      maxResponseBody,
		timeout:    timeout,
		maxRetries: maxRetries,
		waitMin:    retryWaitMin,
		waitMax:    retryWaitMax,
	}
}

func (c apiClient) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	for attempt := 1; ; attempt++ {
		resp, sent, err := c.try(req, attempt)
		if err != nil && ctx.Err() != nil {
			return nil, err
		}
		wait, retry := c.retryWait(req, resp, sent, err, attempt)
		if !retry || attempt > c.maxRetries {
			if err != nil && attempt > 1 {
				err = fmt.Errorf("%w (gave up after %d attempts)", err, attempt)
			}
			return resp, err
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

// try sends one attempt and returns the response with its body read into
// memory. sent reports whether any of the request may have reached the
// server: it stays false only when the request headers were never written.
func (c apiClient) try(req *http.Request, attempt int) (resp *http.Response, sent bool, err error) {
	ctx, cancel := context.WithTimeout(req.Context(), c.timeout)
	defer cancel()
	var wrote atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { wrote.Store(true) }})
	r := req.Clone(ctx)
	if attempt > 1 && hasBody(req) {
		if r.Body, err = req.GetBody(); err != nil {
			return nil, false, err
		}
	}
	resp, err = c.client.Do(r)
	if err != nil {
		return nil, wrote.Load(), c.attemptError(req.Context(), ctx, err)
	}
	body, err := readBounded(resp.Body, c.limit)
	if err != nil {
		return nil, true, c.attemptError(req.Context(), ctx, err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, true, nil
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
// wait first. A request that may have changed something on the server is
// repeated only when repeating it is harmless (the method is idempotent) or
// the server provably did not act on it: the headers were never sent, or the
// answer is 429, which NetBird's rate limiter gives before any handler runs
// (checkPATFromRequest in management/server/http/middleware, v0.85.0). A 502,
// 503 or 504 comes from a proxy in front of NetBird that may have passed the
// request on, so a POST that got one is not repeated.
func (c apiClient) retryWait(req *http.Request, resp *http.Response, sent bool, err error, attempt int) (time.Duration, bool) {
	if hasBody(req) && req.GetBody == nil {
		return 0, false
	}
	safe := idempotent(req.Method)
	if err != nil {
		if errors.Is(err, errResponseTooLarge) {
			return 0, false
		}
		return c.backoff(attempt), transient(err) && (safe || !sent)
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if !safe {
			return 0, false
		}
	default:
		return 0, false
	}
	if wait, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
		return wait, wait <= maxRetryAfter
	}
	return c.backoff(attempt), true
}

// backoff doubles the wait with every attempt up to waitMax, and picks it at
// random from its upper half so that parallel requests do not retry in step.
func (c apiClient) backoff(attempt int) time.Duration {
	wait := c.waitMax
	if attempt < 32 {
		if w := c.waitMin << (attempt - 1); w > 0 && w < wait {
			wait = w
		}
	}
	return wait/2 + rand.N(wait/2+1)
}

// retryAfter parses a Retry-After header, either seconds or an HTTP date.
func retryAfter(header string, now time.Time) (time.Duration, bool) {
	if header == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(header, 10, 64); err == nil {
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
// may not meet. A certificate the client rejects, a redirect it cannot follow
// or a host name that does not resolve fails the same way every time.
func transient(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsNotFound
	}
	var opErr *net.OpError
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) || errors.As(err, &opErr)
}

func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPut, http.MethodDelete:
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
// that decides where requests go or what they carry is known only at apply.
var errProviderConfigUnknown = errors.New("management_url, token or tenant_account is not known until apply, " +
	"so the provider sends no request to the NetBird Management API while planning; apply what the value " +
	"depends on first (for example with -target), or use a value that is known while planning")

// unknownConfigClient stands in for the HTTP client while the provider
// configuration is not known yet. It sends nothing: the fallback endpoint,
// token and account are not the ones the configuration will name at apply.
type unknownConfigClient struct{}

func (unknownConfigClient) Do(*http.Request) (*http.Response, error) {
	return nil, errProviderConfigUnknown
}
