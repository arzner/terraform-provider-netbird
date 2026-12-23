//go:build e2e

package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// Test_IDListOrder_ReorderBeforeReadback: an update stores [B,A] with
// another change, and another client restores [A,B] right after, before the
// provider reads the object back to verify the order (during) or after the
// apply (not during). The readback of [A,B], the previous order, looks like
// a reorder NetBird did not store; either way the state's [B,A] is not
// trusted, so the next refresh reads NetBird's [A,B] and an ignore_changes
// index keeps A (#254).
func Test_IDListOrder_ReorderBeforeReadback(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	for name, kind := range map[string]func(*testing.T) keptOrderKind{
		"network router": keptOrderRouter, "policy": keptOrderPolicy, "group": keptOrderGroup,
	} {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/during=%t", name, during), func(t *testing.T) {
				k := kind(t)
				s := k.spec
				ab, ba, ac, bc := k.ids[:2], descending(k.ids[:2]), []string{k.ids[0], k.ids[2]}, k.ids[1:]
				c := luNewCLI(t, env, bin)
				c.write("main.tf", luPreamble+s.config(hclList(ab), false))
				c.run(0, "apply", "-auto-approve")
				var id string
				downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
				t.Cleanup(func() {
					if s.release != "" {
						c.write("main.tf", luPreamble+s.release)
						c.run(0, "apply", "-auto-approve")
					}
					c.run(0, "destroy", "-auto-approve")
				})
				other := func() error {
					if got, err := s.get(id); err != nil || !slices.Equal(got, ba) {
						return fmt.Errorf("expected NetBird to hold [B,A] after the write, found %v", err)
					}
					if err := s.set(id, ab); err != nil {
						return err
					}
					if got, err := s.get(id); err != nil || !slices.Equal(got, ab) {
						return fmt.Errorf("expected NetBird to hold [A,B] after the other client, found %v", err)
					}
					return nil
				}
				target, err := url.Parse(c.endpoint)
				if err != nil {
					t.Fatal(err)
				}
				proxy := httputil.NewSingleHostReverseProxy(target)
				done := make(chan error, 1)
				var once atomic.Bool
				proxy.ModifyResponse = func(resp *http.Response) error {
					if during && resp.Request.Method == http.MethodPut && strings.HasSuffix(resp.Request.URL.Path, "/"+id) &&
						resp.StatusCode/100 == 2 && once.CompareAndSwap(false, true) {
						done <- other()
					}
					return nil
				}
				server := httptest.NewServer(proxy)
				t.Cleanup(server.Close)
				direct := c.endpoint
				c.endpoint = server.URL
				c.write("main.tf", luPreamble+k.olderConfig(ba))
				c.run(0, "apply", "-auto-approve")
				c.endpoint = direct
				if during {
					select {
					case err = <-done:
					default:
						err = fmt.Errorf("the write was not seen")
					}
				} else {
					err = other()
				}
				if err != nil {
					t.Fatal(err)
				}
				c.write("main.tf", luPreamble+k.final(bc))
				c.run(2, "plan", "-out=p", "-detailed-exitcode")
				c.run(0, "apply", "p")
				if got, err := s.get(id); err != nil || !slices.Equal(got, ac) {
					t.Fatalf("expected the ignored index to keep A ([A,C]), found [B,C] %v, %v", slices.Equal(got, bc), err)
				}
				c.run(0, "plan", "-detailed-exitcode")
			})
		}
	}
}
