// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// testAPIClient is apiClient with waits short enough for unit tests.
func testAPIClient(client *http.Client, timeout time.Duration, maxRetries int) apiClient {
	return apiClient{
		client:     client,
		limit:      maxResponseBody,
		timeout:    timeout,
		maxRetries: maxRetries,
		waitMin:    time.Millisecond,
		waitMax:    4 * time.Millisecond,
	}
}

// countingServer answers every request with handle and counts the requests
// whose handler started.
func countingServer(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, n int32)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	released := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(w, r.WithContext(context.WithValue(r.Context(), releasedKey{}, released)), n.Add(1))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(released) }) // runs before Close
	return srv, &n
}

// send makes a request the way the NetBird client library does: a
// bytes.Reader body, so the request carries GetBody.
func send(t *testing.T, c apiClient, method, url, body string) (*http.Response, error) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	return c.Do(req)
}

type releasedKey struct{}

// stall blocks the handler until the client gives up on the request or the
// test ends.
func stall(r *http.Request) {
	released, _ := r.Context().Value(releasedKey{}).(chan struct{})
	select {
	case <-r.Context().Done():
	case <-released:
	}
}

// reset drops the connection with a TCP RST after the request was read.
func reset(t *testing.T, w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

// stallTimeout is request_timeout in the cases that let an attempt run out of
// time; every other case gets healthyTimeout, far above what a slow CI runner
// needs for a local answer.
const (
	stallTimeout   = 100 * time.Millisecond
	healthyTimeout = 10 * time.Second
)

// truncated announces a body longer than it sends, so that reading it fails.
func truncated(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "1000")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"message":`)
}

func Test_apiClient_retries(t *testing.T) {
	type tcase struct {
		method       string
		maxRetries   int
		timeout      time.Duration
		handle       func(t *testing.T, w http.ResponseWriter, r *http.Request, n int32)
		wantRequests int32
		wantStatus   int    // 0: an error
		wantErr      string // part of the error
	}
	stallOnce := func(_ *testing.T, w http.ResponseWriter, r *http.Request, n int32) {
		if n == 1 {
			stall(r)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}
	resetOnce := func(t *testing.T, w http.ResponseWriter, _ *http.Request, n int32) {
		if n == 1 {
			reset(t, w)
		}
	}
	answerOnce := func(status int) func(*testing.T, http.ResponseWriter, *http.Request, int32) {
		return func(_ *testing.T, w http.ResponseWriter, _ *http.Request, n int32) {
			if n == 1 {
				w.WriteHeader(status)
			}
		}
	}
	cases := map[string]tcase{
		"GET that stalls before the answer is retried": {
			method: http.MethodGet, maxRetries: 3, timeout: stallTimeout, wantRequests: 2, wantStatus: http.StatusOK,
			handle: stallOnce,
		},
		"GET that always stalls gives up naming request_timeout": {
			method: http.MethodGet, maxRetries: 2, timeout: stallTimeout, wantRequests: 3,
			wantErr: "within request_timeout (100ms) (gave up after 3 attempts)",
			handle: func(_ *testing.T, _ http.ResponseWriter, r *http.Request, _ int32) {
				stall(r)
			},
		},
		"GET that stalls in the middle of the body is retried": {
			method: http.MethodGet, maxRetries: 3, timeout: stallTimeout, wantRequests: 2, wantStatus: http.StatusOK,
			handle: func(_ *testing.T, w http.ResponseWriter, r *http.Request, n int32) {
				_, _ = io.WriteString(w, `{"partial":`)
				_ = http.NewResponseController(w).Flush()
				if n == 1 {
					stall(r)
					return
				}
				_, _ = io.WriteString(w, `1}`)
			},
		},
		"GET whose connection is reset is retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 2, wantStatus: http.StatusOK, handle: resetOnce,
		},
		"DELETE whose connection is reset is retried": {
			method: http.MethodDelete, maxRetries: 3, wantRequests: 2, wantStatus: http.StatusOK, handle: resetOnce,
		},
		"GET answered 502, 503 or 504 is retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 4, wantStatus: http.StatusOK,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, n int32) {
				codes := []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusOK}
				w.WriteHeader(codes[n-1])
			},
		},
		"GET answered 429 is retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 2, wantStatus: http.StatusOK,
			handle: answerOnce(http.StatusTooManyRequests),
		},
		"DELETE answered 503 is retried": {
			method: http.MethodDelete, maxRetries: 3, wantRequests: 2, wantStatus: http.StatusOK,
			handle: answerOnce(http.StatusServiceUnavailable),
		},
		"GET whose successful answer is cut off is retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 2, wantStatus: http.StatusOK,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, n int32) {
				if n == 1 {
					truncated(w, http.StatusOK)
				}
			},
		},
		"GET whose 500 is cut off is not retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 1, wantErr: "unexpected EOF",
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				truncated(w, http.StatusInternalServerError)
			},
		},
		"throttling that lasts returns the last 429": {
			method: http.MethodGet, maxRetries: 2, wantRequests: 3, wantStatus: http.StatusTooManyRequests,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
		},
		"Retry-After longer than a minute is not waited for": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 1, wantStatus: http.StatusTooManyRequests,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(http.StatusTooManyRequests)
			},
		},
		"GET answered 500 is not retried": {
			method: http.MethodGet, maxRetries: 3, wantRequests: 1, wantStatus: http.StatusInternalServerError,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		"max_retries 0 sends one attempt": {
			method: http.MethodGet, maxRetries: 0, wantRequests: 1, wantStatus: http.StatusServiceUnavailable,
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
	}
	// A request that creates or changes something reaches the server once,
	// whatever happens after the connection is open.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		cases[method+" that stalls after connecting is sent once"] = tcase{
			method: method, maxRetries: 3, timeout: stallTimeout, wantRequests: 1, wantErr: "request_timeout", handle: stallOnce,
		}
		cases[method+" whose connection is reset after the request arrived is sent once"] = tcase{
			method: method, maxRetries: 3, wantRequests: 1, wantErr: method[:1] + strings.ToLower(method[1:]) + " ", handle: resetOnce,
		}
		for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
			cases[fmt.Sprintf("%s answered %d is sent once", method, status)] = tcase{
				method: method, maxRetries: 3, wantRequests: 1, wantStatus: status, handle: answerOnce(status),
			}
		}
		cases[method+" whose successful answer is cut off is sent once"] = tcase{
			method: method, maxRetries: 3, wantRequests: 1, wantErr: "unexpected EOF",
			handle: func(_ *testing.T, w http.ResponseWriter, _ *http.Request, _ int32) {
				truncated(w, http.StatusOK)
			},
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, n := countingServer(t, func(w http.ResponseWriter, r *http.Request, n int32) { tc.handle(t, w, r, n) })
			var body string
			if tc.method != http.MethodGet && tc.method != http.MethodDelete {
				body = `{"name":"x"}`
			}
			timeout := tc.timeout
			if timeout == 0 {
				timeout = healthyTimeout
			}
			resp, err := send(t, testAPIClient(srv.Client(), timeout, tc.maxRetries), tc.method, srv.URL, body)
			if tc.wantStatus == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected an error containing %q, found %v", tc.wantErr, err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if resp.StatusCode != tc.wantStatus {
					t.Errorf("expected status %d, found %d", tc.wantStatus, resp.StatusCode)
				}
			}
			if got := n.Load(); got != tc.wantRequests {
				t.Errorf("expected %d requests to reach the server, found %d", tc.wantRequests, got)
			}
		})
	}
}

// dialCounting is a transport whose dials are counted and whose first
// failDials dials fail as a refused connection would.
func dialCounting(t *testing.T, failDials int32) (*http.Client, *atomic.Int32) {
	t.Helper()
	var dials atomic.Int32
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", http.DefaultTransport)
	}
	transport = transport.Clone()
	var d net.Dialer
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) <= failDials {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: transport}, &dials
}

// A POST whose connection could not be opened never reached the server; it
// is retried with the same body.
func Test_apiClient_retriesPOSTNotConnected(t *testing.T) {
	const body = `{"name":"group"}`
	var got []string
	srv, n := countingServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		w.WriteHeader(http.StatusCreated)
	})
	client, dials := dialCounting(t, 2)
	resp, err := send(t, testAPIClient(client, healthyTimeout, 3), http.MethodPost, srv.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated || n.Load() != 1 || dials.Load() != 3 {
		t.Errorf("expected one request after three dials, found status %d, %d requests, %d dials",
			resp.StatusCode, n.Load(), dials.Load())
	}
	if len(got) != 1 || got[0] != body {
		t.Errorf("expected the body once, found %q", got)
	}
}

// A real refused connection: nothing listens on the port.
func Test_apiClient_retriesPOSTRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	client, dials := dialCounting(t, 0)
	_, err = send(t, testAPIClient(client, healthyTimeout, 2), http.MethodPost, "http://"+addr, `{}`)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected a refused connection, found %v", err)
	}
	if dials.Load() != 3 {
		t.Errorf("expected 3 dials, found %d", dials.Load())
	}
}

// A TLS handshake that times out happens before any of the request is
// written, so even a POST is retried.
func Test_apiClient_retriesPOSTHandshakeTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			// Never answer the handshake; the client closes the connection.
			go func() { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }()
		}
	}()
	transport := &http.Transport{TLSHandshakeTimeout: 50 * time.Millisecond}
	_, err = send(t, testAPIClient(&http.Client{Transport: transport}, healthyTimeout, 2), http.MethodPost, "https://"+l.Addr().String(), `{}`)
	if err == nil || !strings.Contains(err.Error(), "TLS handshake timeout") {
		t.Fatalf("expected the handshake timeout, found %v", err)
	}
	if accepted.Load() != 3 {
		t.Errorf("expected 3 connections, found %d", accepted.Load())
	}
}

func Test_apiClient_honoursRetryAfter(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"complete answer": func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		},
		// The status and header arrived; the body did not.
		"cut-off answer": func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "1")
			truncated(w, http.StatusServiceUnavailable)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var first time.Time
			var gap time.Duration
			srv, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request, n int32) {
				if n == 1 {
					first = time.Now()
					answer(w)
					return
				}
				gap = time.Since(first)
			})
			if _, err := send(t, testAPIClient(srv.Client(), healthyTimeout, 3), http.MethodGet, srv.URL, ""); err != nil {
				t.Fatal(err)
			}
			if gap < time.Second {
				t.Errorf("expected the retry after at least 1s, found %s", gap)
			}
		})
	}
}

// Cancelling the request (Ctrl-C in Terraform) during the wait stops it at
// once.
func Test_apiClient_cancelDuringBackoff(t *testing.T) {
	answered := make(chan struct{})
	srv, n := countingServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		close(answered)
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-answered
		cancel()
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = testAPIClient(srv.Client(), healthyTimeout, 3).Do(req)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected the cancellation, found %v", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("expected the client to stop when the request is cancelled, it took %s", took)
	}
	if n.Load() != 1 {
		t.Errorf("expected one request, found %d", n.Load())
	}
}

type trackingBody struct {
	io.Reader
	closed bool
}

func (t *trackingBody) Close() error { t.closed = true; return nil }

// roundTripFunc answers requests without a network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Every response body, of a retried attempt, an error or an oversized
// answer, is closed before Do returns, which releases its connection.
func Test_apiClient_releasesEveryBody(t *testing.T) {
	for name, tc := range map[string]struct {
		statuses []int
		body     string
		limit    int64
		wantErr  error
	}{
		"success":                {statuses: []int{200}, body: `{}`, limit: 16},
		"error answer":           {statuses: []int{404}, body: `{"message":"x"}`, limit: 16},
		"retried then success":   {statuses: []int{503, 429, 200}, body: `{}`, limit: 16},
		"exactly the limit":      {statuses: []int{200}, body: "abcd", limit: 4},
		"over the limit":         {statuses: []int{200}, body: "abcde", limit: 4, wantErr: errResponseTooLarge},
		"far over the limit":     {statuses: []int{500}, body: strings.Repeat("x", 1<<20), limit: 16, wantErr: errResponseTooLarge},
		"oversized not retried":  {statuses: []int{503, 200}, body: "abcde", limit: 4, wantErr: errResponseTooLarge},
		"retries exhausted, 503": {statuses: []int{503, 503, 503, 503}, body: `{}`, limit: 16},
	} {
		t.Run(name, func(t *testing.T) {
			var bodies []*trackingBody
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				b := &trackingBody{Reader: strings.NewReader(tc.body)}
				bodies = append(bodies, b)
				return &http.Response{StatusCode: tc.statuses[len(bodies)-1], Body: b, Header: http.Header{}, Request: r}, nil
			})
			c := testAPIClient(&http.Client{Transport: rt}, healthyTimeout, 3)
			c.limit = tc.limit
			resp, err := send(t, c, http.MethodGet, "http://management.invalid/api/groups", "")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, found %v", tc.wantErr, err)
			}
			if err == nil {
				got, _ := io.ReadAll(resp.Body)
				if string(got) != tc.body {
					t.Errorf("expected body %q, found %q", tc.body, got)
				}
			}
			for i, b := range bodies {
				if !b.closed {
					t.Errorf("the body of attempt %d is still open", i+1)
				}
			}
		})
	}
}

// The client library reads an error response with io.ReadAll and no limit;
// through apiClient an oversized error body fails instead.
func Test_apiClient_errorResponseTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"`+strings.Repeat("x", 4096)+`"}`)
	}))
	defer srv.Close()
	c := testAPIClient(srv.Client(), healthyTimeout, 3)
	c.limit = 1024
	nb := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(c))
	_, err := nb.Accounts.List(t.Context())
	if !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("expected the size limit error, found %v", err)
	}
}

func Test_retryAfter(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for header, want := range map[string]struct {
		wait time.Duration
		ok   bool
	}{
		"":                              {0, false},
		"0":                             {0, true},
		"7":                             {7 * time.Second, true},
		"-1":                            {0, false},
		"soon":                          {0, false},
		"99999999999999999":             {maxRetryAfter + time.Second, true},
		"99999999999999999999":          {maxRetryAfter + time.Second, true},
		"-99999999999999999999":         {0, false},
		"Sun, 20 Dec 2026 12:00:30 GMT": {30 * time.Second, true},
		"Sun, 20 Dec 2026 11:00:00 GMT": {0, true},
	} {
		wait, ok := retryAfter(header, now)
		if wait != want.wait || ok != want.ok {
			t.Errorf("retryAfter(%q) = %s, %t; expected %s, %t", header, wait, ok, want.wait, want.ok)
		}
	}
}

func Test_apiClient_backoff(t *testing.T) {
	c := newAPIClient(time.Second, 4)
	for attempt, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 4: 8 * time.Second, 5: 15 * time.Second, 64: 15 * time.Second} {
		for range 20 {
			if got := c.backoff(attempt); got < want/2 || got > want {
				t.Fatalf("backoff(%d) = %s, expected %s to %s", attempt, got, want/2, want)
			}
		}
	}
}

// When the caller's own deadline ends the request, the error does not blame
// request_timeout.
func Test_apiClient_callerDeadline(t *testing.T) {
	srv, _ := countingServer(t, func(_ http.ResponseWriter, r *http.Request, _ int32) { stall(r) })
	ctx, cancel := context.WithTimeout(t.Context(), stallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = testAPIClient(srv.Client(), time.Minute, 3).Do(req)
	if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "request_timeout") {
		t.Errorf("expected the caller's deadline without request_timeout, found %v", err)
	}
}

// A caller's tighter limit applies inside the attempt, so that no more than
// it is downloaded.
func Test_apiClient_callerResponseLimit(t *testing.T) {
	var read atomic.Int64
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := &countingReader{Reader: strings.NewReader(strings.Repeat("x", 1<<20)), n: &read}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: http.Header{}, Request: r}, nil
	})
	c := testAPIClient(&http.Client{Transport: rt}, healthyTimeout, 3)
	req, err := http.NewRequestWithContext(withResponseLimit(t.Context(), 1024), http.MethodGet, "http://management.invalid/api/accounts", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(req); !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("expected the size limit error, found %v", err)
	}
	if got := read.Load(); got > 64<<10 {
		t.Errorf("read %d bytes for a limit of 1024", got)
	}
}

type countingReader struct {
	io.Reader
	n *atomic.Int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n.Add(int64(n))
	return n, err
}
