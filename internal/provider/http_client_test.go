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
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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
// bytes.Reader body, so the request carries GetBody. It goes through do, the
// transport below Do's rewriting of errors and failed answers, which
// Test_apiClient_Do covers.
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
	return c.do(req)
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

// Even a POST whose connection could not be opened is not sent again: a
// failed dial does not prove that a pooled connection did not carry it.
func Test_apiClient_POSTNotRetriedAfterRefusedDial(t *testing.T) {
	srv, n := countingServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		w.WriteHeader(http.StatusCreated)
	})
	client, dials := dialCounting(t, 1)
	_, err := send(t, testAPIClient(client, healthyTimeout, 3), http.MethodPost, srv.URL, `{}`)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected the refused connection, found %v", err)
	}
	if n.Load() != 0 || dials.Load() != 1 {
		t.Errorf("expected one dial and no request, found %d dials and %d requests", dials.Load(), n.Load())
	}
}

// A GET is retried after a refused connection, also when the proxy refuses
// it (a *net.OpError "proxyconnect").
func Test_apiClient_GETRetriedAfterRefusedProxy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &url.URL{Scheme: "http", Host: l.Addr().String()}
	_ = l.Close()
	client, dials := dialCounting(t, 0)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", client.Transport)
	}
	transport.Proxy = http.ProxyURL(proxy)
	_, err = send(t, testAPIClient(client, healthyTimeout, 2), http.MethodGet, "http://management.invalid/api/groups", "")
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "proxyconnect" {
		t.Fatalf("expected a refused proxy connection, found %v", err)
	}
	if dials.Load() != 3 {
		t.Errorf("expected 3 dials, found %d", dials.Load())
	}
}

// A GET is retried when its TLS handshake times out, Go's own timeout error.
func Test_apiClient_GETRetriedAfterHandshakeTimeout(t *testing.T) {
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
	_, err = send(t, testAPIClient(&http.Client{Transport: transport}, healthyTimeout, 2), http.MethodGet, "https://"+l.Addr().String(), "")
	if err == nil || !strings.Contains(err.Error(), "TLS handshake timeout") {
		t.Fatalf("expected the handshake timeout, found %v", err)
	}
	if accepted.Load() != 3 {
		t.Errorf("expected 3 connections, found %d", accepted.Load())
	}
}

// A request that creates or changes something is not sent again after a
// redirect: neither a 303 (which Go would follow with a GET) nor a 307 or 308
// (which Go would follow with the same body).
func Test_apiClient_mutationRedirectNotFollowed(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + l.Addr().String() + "/elsewhere?sig=SECRET-sig"
	_ = l.Close()
	locations := map[string]string{
		"to a refused address": refused,
		"to the same server":   "/again?sig=SECRET-sig", // which would count a second request
		// Go reports a Location it cannot parse with the whole value.
		"to a malformed location": "/%zz?sig=SECRET-sig",
	}
	statuses := []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect}
	for _, status := range statuses {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
			for where, location := range locations {
				t.Run(fmt.Sprintf("%s %d %s", method, status, where), func(t *testing.T) {
					srv, n := countingServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
						w.Header().Set("Location", location)
						w.WriteHeader(status)
					})
					// management_url may carry credentials; neither it nor the
					// Location may reach the error.
					withPassword := strings.Replace(srv.URL, "http://", "http://user:SECRET-pw@", 1)
					_, err := send(t, testAPIClient(srv.Client(), healthyTimeout, 3), method, withPassword, `{}`)
					if err == nil || !strings.Contains(err.Error(), "does not follow") {
						t.Fatalf("expected the redirect to be refused, found %v", err)
					}
					if strings.Contains(err.Error(), "SECRET") {
						t.Errorf("the error quotes a URL: %v", err)
					}
					if n.Load() != 1 {
						t.Errorf("expected one request, found %d", n.Load())
					}
				})
			}
		}
	}
	// A GET still follows a redirect.
	srv, n := countingServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if n == 1 {
			http.Redirect(w, r, "/again", http.StatusTemporaryRedirect)
		}
	})
	if resp, err := send(t, testAPIClient(srv.Client(), healthyTimeout, 3), http.MethodGet, srv.URL, ""); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected the GET to follow the redirect, found %v", err)
	}
	if n.Load() != 2 {
		t.Errorf("expected two requests, found %d", n.Load())
	}
}

// What reaches the transport for a request that creates or changes
// something cannot be rewound, so the transport cannot replay it; a request
// without a body gets an empty one, which HTTP/2 does not replay either.
func Test_apiClient_mutationsCannotBeReplayed(t *testing.T) {
	for _, tc := range []struct {
		method, body string
		replayable   bool
	}{
		{http.MethodPost, `{"name":"x"}`, false},
		{http.MethodPost, "", false},
		{http.MethodPut, `{"name":"x"}`, false},
		{http.MethodPatch, `{"name":"x"}`, false},
		{http.MethodGet, "", true},
		{http.MethodDelete, "", true},
	} {
		t.Run(tc.method+" "+tc.body, func(t *testing.T) {
			var seen *http.Request
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seen = r
				return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
			})
			c := testAPIClient(&http.Client{Transport: rt}, healthyTimeout, 3)
			// Configured headers clone the request first; that must not give
			// a mutation back a way to be replayed.
			c.headers = http.Header{"X-Proxy-Auth": {"s3cret"}}
			if _, err := send(t, c, tc.method, "http://management.invalid/api/groups", tc.body); err != nil {
				t.Fatal(err)
			}
			if seen.Header.Get("X-Proxy-Auth") != "s3cret" {
				t.Errorf("the configured header was not sent")
			}
			bodyless := seen.Body == nil || seen.Body == http.NoBody
			if replayable := seen.GetBody != nil || bodyless; replayable != tc.replayable {
				t.Errorf("expected replayable %t, found GetBody %t and no body %t", tc.replayable, seen.GetBody != nil, bodyless)
			}
		})
	}
	// The empty body reaches the server as an empty body.
	srv, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		if b, _ := io.ReadAll(r.Body); len(b) != 0 {
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if resp, err := send(t, testAPIClient(srv.Client(), healthyTimeout, 3), http.MethodPost, srv.URL, ""); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected the bodyless POST to arrive empty, found %v", err)
	}
}

// h2cServer is an HTTP/2 server without TLS, written frame by frame. It
// hands the first request to misbehave, which may answer with frames of its
// own and reports whether to close the connection, and answers every other
// request with 200. It counts the requests (HEADERS
// frames) it receives on all connections.
func h2cServer(t *testing.T, misbehave func(fr *http2.Framer, streamID uint32) (closeConn bool)) (string, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var requests atomic.Int32
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveH2C(conn, misbehave, &requests)
		}
	}()
	return "http://" + l.Addr().String(), &requests
}

func serveH2C(conn net.Conn, misbehave func(*http2.Framer, uint32) bool, requests *atomic.Int32) {
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(conn, conn)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if requests.Add(1) == 1 {
				if misbehave(fr, f.StreamID) {
					return
				}
				continue
			}
			var block bytes.Buffer
			_ = hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID: f.StreamID, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true,
			})
		}
	}
}

func h2cClient(c *testing.T, maxRetries int) apiClient {
	c.Helper()
	transport := &http.Transport{Protocols: new(http.Protocols)}
	transport.Protocols.SetUnencryptedHTTP2(true)
	c.Cleanup(transport.CloseIdleConnections)
	return testAPIClient(&http.Client{Transport: transport}, healthyTimeout, maxRetries)
}

// The ways an HTTP/2 server says it is going away or did not take a stream.
var h2Refusals = map[string]func(fr *http2.Framer, streamID uint32) bool{
	// A restarting server: GOAWAY that covers the request, then close.
	"graceful GOAWAY covering the stream": func(fr *http2.Framer, streamID uint32) bool {
		_ = fr.WriteGoAway(streamID, http2.ErrCodeNo, nil)
		return true
	},
	// A server refusing the connection's first stream with an error.
	"GOAWAY(0, INTERNAL_ERROR) on the first stream": func(fr *http2.Framer, _ uint32) bool {
		_ = fr.WriteGoAway(0, http2.ErrCodeInternal, nil)
		return true
	},
	// GOAWAY that excludes the stream: the server says it did not process it.
	"GOAWAY(0, NO_ERROR)": func(fr *http2.Framer, _ uint32) bool {
		_ = fr.WriteGoAway(0, http2.ErrCodeNo, nil)
		return true
	},
	"RST_STREAM(REFUSED_STREAM)": func(fr *http2.Framer, streamID uint32) bool {
		_ = fr.WriteRSTStream(streamID, http2.ErrCodeRefusedStream)
		return false
	},
	// Go 1.26 replays a rewindable request after this one.
	"RST_STREAM(PROTOCOL_ERROR)": func(fr *http2.Framer, streamID uint32) bool {
		_ = fr.WriteRSTStream(streamID, http2.ErrCodeProtocol)
		return false
	},
}

// A GET survives every refusal, whether Go's transport replays it or the
// provider retries it.
func Test_apiClient_GETSurvivesHTTP2Refusals(t *testing.T) {
	for name, misbehave := range h2Refusals {
		t.Run(name, func(t *testing.T) {
			addr, requests := h2cServer(t, misbehave)
			resp, err := send(t, h2cClient(t, 4), http.MethodGet, addr, "")
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || requests.Load() != 2 {
				t.Errorf("expected 200 on the second request, found %d after %d requests", resp.StatusCode, requests.Load())
			}
		})
	}
}

// The wire-level guarantee: whatever the server answers on the first
// connection, POST, PUT and PATCH, with and without a body, reach it once.
func Test_apiClient_mutationsReachHTTP2ServerOnce(t *testing.T) {
	for name, misbehave := range h2Refusals {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
			for _, body := range []string{"", `{"name":"x"}`} {
				t.Run(fmt.Sprintf("%s %s body %q", name, method, body), func(t *testing.T) {
					addr, requests := h2cServer(t, misbehave)
					if _, err := send(t, h2cClient(t, 4), method, addr, body); err == nil {
						t.Error("expected the refusal to be reported")
					}
					if got := requests.Load(); got != 1 {
						t.Errorf("expected the request on the wire once, found %d times", got)
					}
				})
			}
		}
	}
}

func Test_transient_goAway(t *testing.T) {
	for _, name := range []string{"graceful GOAWAY covering the stream", "GOAWAY(0, INTERNAL_ERROR) on the first stream"} {
		addr, _ := h2cServer(t, h2Refusals[name])
		_, err := send(t, h2cClient(t, 0), http.MethodGet, addr, "")
		if err == nil || !http2Refused(err) || !transient(err) {
			t.Errorf("%s: expected a transient GOAWAY error, found %v", name, err)
		}
	}
	if http2Refused(errors.New("server said GOAWAY")) {
		t.Error("an error that only mentions GOAWAY is not the transport's")
	}
}

// An HTTPS proxy whose certificate the client rejects fails at once, though
// the error is a *net.OpError "proxyconnect" like a refused proxy.
func Test_apiClient_untrustedProxyNotRetried(t *testing.T) {
	var conns atomic.Int32
	proxy := httptest.NewUnstartedServer(http.NotFoundHandler())
	proxy.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	_, err = send(t, testAPIClient(&http.Client{Transport: transport}, healthyTimeout, 3), http.MethodGet, "http://management.invalid/api/groups", "")
	if !rejectedCertificate(err) {
		t.Fatalf("expected the proxy's certificate to be rejected, found %v", err)
	}
	if conns.Load() != 1 {
		t.Errorf("expected one connection to the proxy, found %d", conns.Load())
	}
}

// A GET that is redirected in a loop stops after Go's usual ten redirects.
func Test_apiClient_redirectLoopStops(t *testing.T) {
	srv, n := countingServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	_, err := send(t, testAPIClient(srv.Client(), healthyTimeout, 3), http.MethodGet, srv.URL, "")
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Fatalf("expected the redirect limit, found %v", err)
	}
	if n.Load() != 10 {
		t.Errorf("expected 10 requests, found %d", n.Load())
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

// Cancelling the request (Ctrl-C in Terraform) during the wait before a
// retry stops it at once.
func Test_apiClient_cancelDuringBackoff(t *testing.T) {
	srv, n := countingServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiting := false
	c := testAPIClient(srv.Client(), healthyTimeout, 3)
	c.onWait = func() {
		waiting = true
		cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Do(req)
	if !waiting {
		t.Fatal("the client never started to wait")
	}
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
	c, err := newAPIClient(time.Second, 4, connection{})
	if err != nil {
		t.Fatal(err)
	}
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
