//go:build e2e

package provider

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const servicesPath = "/api/reverse-proxies/services"

// writtenConfig is a service with one peer target, the auth block and more
// configuration given.
func writtenConfig(provider, domain, peer, name, auth, extra string) string {
	return provider + fmt.Sprintf(`resource "netbird_reverse_proxy_service" "test" {
  name   = %q
  domain = %q
  mode   = "http"
  auth   = %s
  targets = [{
    target_id     = %q
    target_type   = "peer"
    protocol      = "http"
    access_action = "inherit"
    port          = 8080
  }]
  %s
}`, name, domain, auth, peer, extra)
}

// writeRelay forwards to NetBird and lets a test act on what passes: before
// it forwards a GET of a service, and after NetBird answered a write.
type writeRelay struct {
	*httptest.Server
	mu         sync.Mutex
	sent       []byte // the body of the last write
	answer     []byte // NetBird's answer to it
	beforeRead func(r *http.Request)
	afterWrite func(method string)
	puts       atomic.Int32 // the PUTs of a service that reached the relay
}

func newWriteRelay(t *testing.T) *writeRelay {
	t.Helper()
	base, err := url.Parse(testE2E(t).ManagementURL)
	if err != nil {
		t.Fatal(err)
	}
	relay := &writeRelay{}
	proxy := httputil.NewSingleHostReverseProxy(base)
	proxy.ModifyResponse = func(r *http.Response) error {
		if (r.Request.Method == http.MethodPost || r.Request.Method == http.MethodPut) &&
			strings.HasPrefix(r.Request.URL.Path, servicesPath) && r.StatusCode < 300 {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			relay.mu.Lock()
			relay.answer = body
			relay.mu.Unlock()
			if relay.afterWrite != nil {
				relay.afterWrite(r.Request.Method)
			}
		}
		return nil
	}
	relay.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, servicesPath) {
			relay.puts.Add(1)
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodPut) && strings.HasPrefix(r.URL.Path, servicesPath) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			relay.mu.Lock()
			relay.sent = body
			relay.mu.Unlock()
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, servicesPath+"/") && relay.beforeRead != nil {
			relay.beforeRead(r)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(relay.Close)
	return relay
}

func (r *writeRelay) provider() string {
	return fmt.Sprintf("provider \"netbird\" {\n  management_url = %q\n}\n\n", r.URL)
}

// writtenAsRead checks that the last write, as answeredAs puts it with
// NetBird's answer to it, is the service a GET answers with now.
func (r *writeRelay) writtenAsRead(id *string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		r.mu.Lock()
		sent, answer := r.sent, r.answer
		r.mu.Unlock()
		if sent == nil || answer == nil {
			return fmt.Errorf("no write passed the relay")
		}
		live, err := testClient().ReverseProxyServices.Get(context.Background(), *id)
		if err != nil {
			return err
		}
		now, err := comparedService(live)
		if err != nil {
			return err
		}
		want, kept := decodedMap(sent), decodedMap(answer)
		if want == nil || kept == nil {
			return fmt.Errorf("cannot decode the write %s or its answer %s", sent, answer)
		}
		answeredAs(want, kept, true)
		var changed []string
		readChanges("", want, now, &changed)
		if len(changed) > 0 {
			return fmt.Errorf("the request as answeredAs puts it differs from the service read back at %v:\nsent %s\nread %v", changed, sent, now)
		}
		return nil
	}
}

func decodedMap(raw []byte) map[string]any {
	out, err := comparedService(jsonRaw(raw))
	if err != nil {
		return nil
	}
	return out
}

// jsonRaw marshals as the bytes it holds.
type jsonRaw []byte

func (j jsonRaw) MarshalJSON() ([]byte, error) { return j, nil }

// Test_ReverseProxyService_WrittenAsRead is the guard against gaps in
// answeredAs: for each configuration the provider creates and then renames
// the service, and the request it wrote, as answeredAs puts it, must be the
// service NetBird answers a GET with afterwards (NetBird v0.85.2). Each
// optional block and list is left out, empty and set, with defaults and
// durations in other spellings.
func Test_ReverseProxyService_WrittenAsRead(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	group := e2eGroupAllID()
	crowdsec := "off"
	if cluster.SupportsCrowdsec != nil && *cluster.SupportsCrowdsec {
		crowdsec = "observe"
	}
	const addr = "netbird_reverse_proxy_service.test"
	options := func(o string) string {
		return `targets = [{
    target_id   = "` + peer + `"
    target_type = "peer"
    protocol    = "http"
    port        = 8080
    options     = ` + o + `
  }]`
	}
	type matrixCase struct {
		name, auth, extra string
		// nonEmpty: the refreshed plan after a write is not empty, a
		// mismatch of state and refresh this guard does not cover.
		nonEmpty bool
		// full replaces the whole configuration (a service name %[1]s and
		// domain %[2]s), for the targets and modes the template does not have.
		full string
	}
	cases := []matrixCase{
		{name: "auth empty", auth: "{}"},
		{name: "auth link", auth: `{ link_auth = { enabled = true } }`},
		{name: "auth link disabled", auth: `{ link_auth = { enabled = false } }`},
		{name: "auth bearer groups left out", auth: `{ bearer_auth = { enabled = true } }`},
		// NetBird reads [] back as null, which the refreshed plan shows.
		{name: "auth bearer groups empty", auth: `{ bearer_auth = { enabled = true, distribution_groups = [] } }`, nonEmpty: true},
		{name: "auth bearer groups", auth: fmt.Sprintf(`{ bearer_auth = { enabled = true, distribution_groups = [%q] } }`, group)},
		{name: "auth bearer disabled", auth: `{ bearer_auth = { enabled = false } }`},
		{name: "auth header", auth: `{ header_auths = [{ enabled = true, header = "X-Api-Key", value = "s3cret" }] }`},
		{name: "auth password", auth: `{ password_auth = { enabled = true, password = "s3cret-password" } }`},
		{name: "auth pin", auth: `{ pin_auth = { enabled = true, pin = "123456" } }`},
		{name: "auth mixed", auth: fmt.Sprintf(`{ link_auth = { enabled = true }, bearer_auth = { enabled = true, distribution_groups = [%q] }, header_auths = [{ enabled = true, header = "X-B", value = "v" }] }`, group)},
		{name: "access groups left out", auth: "{}", extra: `private = false`},
		{name: "access groups empty", auth: "{}", extra: `access_groups = []`},
		{name: "private", auth: "{}", extra: fmt.Sprintf(`private = true
  access_groups = [%q]`, group)},
		{name: "restrictions empty", auth: "{}", extra: `access_restrictions = {}`},
		{name: "restrictions empty lists", auth: "{}", extra: `access_restrictions = { allowed_cidrs = [], blocked_cidrs = [], allowed_countries = [], blocked_countries = [] }`},
		{name: "restrictions mixed", auth: "{}", extra: `access_restrictions = { allowed_countries = ["DE", "FR"], blocked_countries = [], blocked_cidrs = ["10.0.0.0/8", "192.168.0.0/16"], allowed_cidrs = [] }`},
		{name: "restrictions crowdsec", auth: "{}", extra: fmt.Sprintf(`access_restrictions = { crowdsec_mode = %q }`, crowdsec)},
		{name: "flags set", auth: "{}", extra: `pass_host_header = true
  rewrite_redirects = true`},
		{name: "flags false", auth: "{}", extra: `pass_host_header = false
  rewrite_redirects = false`},
		{name: "disabled", auth: "{}", extra: `enabled = false`},
		{name: "options empty", full: options("{}")},
		{name: "options defaults", full: options(`{ skip_tls_verify = false, custom_headers = {} }`)},
		{name: "options set", full: options(`{ skip_tls_verify = true, path_rewrite = "preserve", custom_headers = { "X-B" = "2", "X-A" = "1" } }`)},
		{name: "options durations", full: options(`{ request_timeout = "2m", session_idle_timeout = "90s" }`)},
		{name: "options durations canonical", full: options(`{ request_timeout = "1h30m0s", session_idle_timeout = "45s" }`)},
		{name: "targets paths and actions", full: `targets = [{
    target_id   = "` + peer + `"
    target_type = "peer"
    protocol    = "http"
    port        = 8080
    path        = "/"
  }, {
    target_id     = "` + peer + `"
    target_type   = "peer"
    protocol      = "http"
    port          = 8081
    path          = "/admin"
    access_action = "block"
  }, {
    target_id     = "` + peer + `"
    target_type   = "peer"
    protocol      = "https"
    port          = 8443
    path          = "/public"
    access_action = "bypass"
    enabled       = false
  }]`},
		{name: "target subnet", full: `targets = [{
    target_id   = "` + e2eResourceSubnetID() + `"
    target_type = "subnet"
    host        = "192.168.10.5"
    protocol    = "http"
    port        = 8080
  }]`},
	}
	l4 := func(mode, port, protocol, opts string) string {
		return fmt.Sprintf(`mode = %q
  %s
  targets = [{
    target_id   = %q
    target_type = "peer"
    protocol    = %q
    port        = 5432
    %s
  }]`, mode, port, peer, protocol, opts)
	}
	cases = append(cases,
		matrixCase{name: "tcp port assigned", full: l4("tcp", "", "tcp", "")},
		matrixCase{name: "tcp port 0", full: l4("tcp", "listen_port = 0", "tcp", "")},
		matrixCase{name: "tcp port fixed", full: l4("tcp", "listen_port = 15451", "tcp", `options = { proxy_protocol = true, request_timeout = "30s" }`)},
		matrixCase{name: "udp port assigned", full: l4("udp", "", "udp", `options = { session_idle_timeout = "2m" }`)},
		matrixCase{name: "tls port", full: l4("tls", "listen_port = 15452", "tcp", "")},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relay := newWriteRelay(t)
			domain := "wr" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + cluster.Address
			var id string
			config := func(name string) string {
				if tc.full != "" {
					cfg := relay.provider() + fmt.Sprintf("resource \"netbird_reverse_proxy_service\" \"test\" {\n  name   = %q\n  domain = %q\n  ", name, domain) + tc.full + "\n}"
					if !strings.Contains(tc.full, "mode =") {
						cfg = strings.Replace(cfg, "  targets", "  mode   = \"http\"\n  targets", 1)
					}
					cfg = strings.Replace(cfg, "  targets", "  auth   = {}\n  targets", 1)
					return cfg
				}
				return writtenConfig(relay.provider(), domain, peer, name, tc.auth, tc.extra)
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{Config: config("v0"), ExpectNonEmptyPlan: tc.nonEmpty, Check: resource.ComposeTestCheckFunc(testRecordID(addr, &id), relay.writtenAsRead(&id))},
					{Config: config("v1"), ExpectNonEmptyPlan: tc.nonEmpty, Check: relay.writtenAsRead(&id)},
				},
			})
		})
	}
}

// Test_ReverseProxyService_ChangedWhileWritten: another client makes the
// service private between the provider's write (a create, or an update) and
// its read back. The provider must not record that service as its own: the
// next update without a refresh refuses, and the change stays.
func Test_ReverseProxyService_ChangedWhileWritten(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	group := e2eGroupAllID()
	const addr = "netbird_reverse_proxy_service.test"
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			relay := newWriteRelay(t)
			// Armed by the plan of the step that writes, the change is made
			// before the first GET after NetBird answered that write.
			var writing, armed atomic.Bool
			var id string
			relay.afterWrite = func(m string) {
				if m == method && writing.Swap(false) {
					armed.Store(true)
				}
			}
			relay.beforeRead = func(r *http.Request) {
				if !armed.Swap(false) {
					return
				}
				err := changeServiceOutside(r.Context(), strings.TrimPrefix(r.URL.Path, servicesPath+"/"), func(req *api.ServiceRequest) {
					req.Private = valPtr(true)
					req.AccessGroups = &[]string{group}
				})
				if err != nil {
					t.Errorf("change the service outside: %v", err)
				}
			}
			domain := "cw" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + cluster.Address
			config := func(name string) string { return writtenConfig(relay.provider(), domain, peer, name, "{}", "") }
			arm := afterPlan(func() error { writing.Store(true); return nil })
			private := func(*terraform.State) error {
				live, err := testClient().ReverseProxyServices.Get(context.Background(), id)
				if err != nil {
					return err
				}
				if !valOr(live.Private, false) || !slices.Equal(valOr(live.AccessGroups, nil), []string{group}) || live.Name != "v1" {
					return fmt.Errorf("expected v1 to stay private with its group, found name %q, private %t, %d groups",
						live.Name, valOr(live.Private, false), len(valOr(live.AccessGroups, nil)))
				}
				return nil
			}
			var steps []resource.TestStep
			if method == http.MethodPut {
				steps = append(steps, resource.TestStep{Config: config("v0"), Check: testRecordID(addr, &id)})
			}
			steps = append(steps,
				resource.TestStep{
					Config:           config("v1"),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{arm}},
					Check:            resource.ComposeTestCheckFunc(testRecordID(addr, &id), resource.TestCheckResourceAttr(addr, "private", "false"), private),
				},
				resource.TestStep{
					Config:           config("v2"),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}},
					ExpectError:      regexp.MustCompile("Reverse proxy service not recorded"),
				},
				// The change stays, and a refresh reads it: the plan shows it.
				resource.TestStep{RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeTestCheckFunc(private, resource.TestCheckResourceAttr(addr, "private", "true"))},
			)
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps:                    steps,
			})
		})
	}
}

// Test_ReverseProxyService_AlreadyAppliedShapes: the whole plan, a rename,
// is made outside Terraform between plan and apply, for configurations
// NetBird answers in another shape than they are sent (empty lists, link
// auth, a bearer without groups). The update counts as already applied.
func Test_ReverseProxyService_AlreadyAppliedShapes(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	const addr = "netbird_reverse_proxy_service.test"
	for _, tc := range []struct{ name, auth, extra string }{
		{"control", "{}", `access_restrictions = { allowed_countries = ["DE"] }`},
		{"empty restrictions", "{}", `access_restrictions = { allowed_cidrs = [] }`},
		{"mixed restrictions", "{}", `access_restrictions = { allowed_countries = ["DE"], blocked_countries = [] }`},
		{"link auth", `{ link_auth = { enabled = true } }`, ""},
		{"empty bearer groups", `{ bearer_auth = { enabled = true, distribution_groups = [] } }`, ""},
		{"empty access groups", "{}", `access_groups = []`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domain := "aa" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + cluster.Address
			var id string
			config := func(name string) string { return writtenConfig("", domain, peer, name, tc.auth, tc.extra) }
			named := func() error {
				s, err := testClient().ReverseProxyServices.Get(context.Background(), id)
				if err != nil {
					return err
				}
				if s.Name != "v1" {
					return fmt.Errorf("expected v1, found %q", s.Name)
				}
				return nil
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps: []resource.TestStep{
					{Config: config("v0"), Check: testRecordID(addr, &id)},
					{
						Config: config("v1"),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							testExpectUpdateInPlace(addr),
							serviceChangedOutside{id: &id, change: func(r *api.ServiceRequest) { r.Name = "v1" }},
							afterPlan(named),
						}},
						Check: resource.ComposeTestCheckFunc(resource.TestCheckResourceAttr(addr, "name", "v1"), func(*terraform.State) error { return named() }),
					},
				},
			})
		})
	}
}
