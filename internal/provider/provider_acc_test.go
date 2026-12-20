//go:build e2e

package provider

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A revoked token must stop the provider before anything runs.
//
// The server answers every request of a deleted PAT with 404. Without the
// startup check a refresh read every object as deleted outside Terraform and
// dropped it from state, and a destroy counted every 404 as done, while the
// objects stayed on the server. The steps apply with a valid token, then plan
// with the revoked one, and then check that state and server still hold the
// group.
func Test_Provider_RevokedToken(t *testing.T) {
	rName := "tf_" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	group := fmt.Sprintf(`
resource "netbird_group" %[1]q {
  name = %[1]q
}
`, rName)
	env := testE2E(t)
	revoked := testRevokedToken(t)
	var groupID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &groupID),
		Steps: []resource.TestStep{
			{
				// A token the server cannot parse is refused with 401.
				Config:      `provider "netbird" { token = "nbp_not_a_token" }` + group,
				ExpectError: regexp.MustCompile(`(?s)Invalid NetBird token.*rejected the token \(HTTP 401\)`),
			},
			{
				Config: group,
				Check:  testRecordID(address, &groupID),
			},
			{
				PreConfig: func() {
					t.Setenv("NB_PAT", revoked)
					// The premise: a revoked PAT reads an existing object as missing.
					_, err := netbird.New(env.ManagementURL, revoked).Groups.Get(context.Background(), groupID)
					if !netbird.IsNotFound(err) {
						// The error's message may carry the token's hash.
						var apiErr *netbird.APIError
						if errors.As(err, &apiErr) {
							t.Fatalf("reading the group with a revoked token: got HTTP %d, want 404", apiErr.StatusCode)
						}
						t.Fatalf("reading the group with a revoked token: got %T (nil: %t), want HTTP 404", err, err == nil)
					}
				},
				// The plan stops, so nothing reaches a refresh or an apply. The
				// token comes from NB_PAT; in the configuration the CLI would
				// print it with the diagnostic.
				Config:      group,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Invalid NetBird token.*rejected the token \(HTTP 404\)`),
			},
			{
				// An empty plan with the valid token: the refresh finds the group
				// in state and on the server, unchanged.
				PreConfig: func() { t.Setenv("NB_PAT", env.Token) },
				Config:    group,
				PlanOnly:  true,
			},
		},
	})
}

// A management_url known only at apply, as when the configuration creates
// the server, must not send the token anywhere during planning.
//
// The provider used to plan against NB_MANAGEMENT_URL (or api.netbird.io)
// instead: a data source read there with the token and took whatever that
// server answered. NB_MANAGEMENT_URL here is a stub that records every request
// it gets; the configured URL is the deployment's, passed through
// terraform_data so that it is unknown until terraform_data is created.
func Test_Provider_UnknownManagementURL(t *testing.T) {
	env := testE2E(t)
	fallback := newAccountsServer(t, 200, `[]`)
	rName := "tf_" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	providerBlock := fmt.Sprintf(`
resource "terraform_data" "url" {
  input = %q
}

provider "netbird" {
  management_url = terraform_data.url.output
}
`, env.ManagementURL)
	group := fmt.Sprintf(`
resource "netbird_group" %[1]q {
  name = %[1]q
}
`, rName)
	fallbackUnused := func(*terraform.State) error {
		if seen := fallback.seen(); len(seen) != 0 {
			return fmt.Errorf("the fallback endpoint got %d requests, want none", len(seen))
		}
		return nil
	}
	var groupID string
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			// After the harness, which points NB_MANAGEMENT_URL at the deployment.
			t.Setenv("NB_MANAGEMENT_URL", fallback.URL)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: resource.ComposeTestCheckFunc(
			testCheckGone(testClient().Groups.Get, &groupID), fallbackUnused),
		Steps: []resource.TestStep{
			{
				// A data source is read while planning, before the URL is known.
				Config: providerBlock + `
data "netbird_groups" "all" {
  name = "All"
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`management_url,\s+token,\s+bearer_token,\s+tenant_account,\s+headers,\s+ca_certificate\s+or\s+insecure_skip_verify\s+is\s+not\s+known\s+until\s+apply`),
			},
			{
				// A resource needs no request while planning; the apply, with the
				// URL known, creates the group on the deployment.
				PreConfig: func() {
					if seen := fallback.seen(); len(seen) != 0 {
						t.Fatalf("the fallback endpoint got %d requests while planning, want none", len(seen))
					}
				},
				Config: providerBlock + group,
				Check: resource.ComposeTestCheckFunc(
					testRecordID(address, &groupID),
					resource.TestCheckResourceAttr(address, "name", rName),
					func(*terraform.State) error {
						got, err := testClient().Groups.Get(context.Background(), groupID)
						if err != nil {
							return fmt.Errorf("get the group from the deployment: %w", err)
						}
						if got.Name != rName {
							return fmt.Errorf("the deployment holds the group as %q, want %q", got.Name, rName)
						}
						return nil
					},
					fallbackUnused,
				),
			},
		},
	})
}

// testRevokedToken creates a PAT for the deployment's owner and deletes it.
func testRevokedToken(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	userID := mustE2E().UserID
	created, err := testClient().Tokens.Create(ctx, userID,
		api.PersonalAccessTokenRequest{Name: "tf_revoked_" + acctest.RandString(8), ExpiresIn: 1})
	if err != nil {
		t.Fatalf("create the token to revoke: %v", err)
	}
	if err := testClient().Tokens.Delete(ctx, userID, created.PersonalAccessToken.Id); err != nil {
		t.Fatalf("revoke the token: %v", err)
	}
	return created.PlainToken
}

// account_id, in the provider block or NB_ACCOUNT_ID, must name the account
// the server reports for the token.
func Test_Provider_AccountID(t *testing.T) {
	accountID := testE2E(t).AccountID
	dataSource := `
data "netbird_groups" "all" {
  name = "All"
}
`
	withAccount := func(id string) string {
		return fmt.Sprintf(`provider "netbird" { account_id = %q }`, id) + dataSource
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      withAccount("not-" + accountID),
				ExpectError: regexp.MustCompile(`Wrong NetBird account`),
			},
			{
				PreConfig:   func() { t.Setenv("NB_ACCOUNT_ID", "not-"+accountID) },
				Config:      dataSource,
				ExpectError: regexp.MustCompile(`Wrong NetBird account`),
			},
			{
				// The block wins over the variable the previous step left set.
				Config: withAccount(accountID),
				Check:  resource.TestCheckResourceAttr("data.netbird_groups.all", "ids.0", e2eGroupAllID()),
			},
		},
	})
}

// faultProxy forwards to the deployment and spoils the next group read the
// test asks for: it answers 503 or holds the request until the client gives
// up. Group creation and everything else pass unchanged.
type faultProxy struct {
	*httptest.Server
	mu    sync.Mutex
	fault string // "", "503" or "stall"
	hits  int    // group reads that met a fault
}

func newFaultProxy(t *testing.T, target string) *faultProxy {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	p := &faultProxy{}
	forward := httputil.NewSingleHostReverseProxy(u)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/groups/") {
			p.mu.Lock()
			fault := p.fault
			p.fault = ""
			if fault != "" {
				p.hits++
			}
			p.mu.Unlock()
			switch fault {
			case "503":
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"message":"injected-503","code":503}`)
				return
			case "stall":
				select {
				case <-r.Context().Done():
				case <-time.After(time.Minute):
				}
				return
			}
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *faultProxy) inject(fault string) func() {
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.fault = fault
	}
}

func (p *faultProxy) wantHits(n int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.hits != n {
			return fmt.Errorf("%d group reads met a fault, want %d", p.hits, n)
		}
		return nil
	}
}

// request_timeout and max_retries are refused out of range at plan, and the
// values in the provider block are the ones the requests follow: a read that
// gets one 503 fails with max_retries = 0 and passes with 1, and a read that
// stalls is given up after request_timeout, which the error names.
func Test_Provider_RequestSettings(t *testing.T) {
	env := testE2E(t)
	rName := "tf_" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	var proxy *faultProxy
	config := func(settings string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %[1]q
  %[2]s
}

resource "netbird_group" %[3]q {
  name = %[3]q
}
`, proxy.URL, settings, rName)
	}
	proxy = newFaultProxy(t, env.ManagementURL)
	var groupID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &groupID),
		Steps: []resource.TestStep{
			{
				Config:      config("request_timeout = 0"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)request_timeout.*value must be between 1 and 86400`),
			},
			{
				Config:      config("max_retries = -1"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)max_retries.*value must be between 0 and 100`),
			},
			{
				Config: config("max_retries = 0"),
				Check: resource.ComposeTestCheckFunc(
					testRecordID(address, &groupID),
					func(*terraform.State) error {
						g, err := testClient().Groups.Get(context.Background(), groupID)
						if err != nil {
							return err
						}
						if g.Name != rName {
							return fmt.Errorf("the server holds the group as %q, want %q", g.Name, rName)
						}
						return nil
					},
				),
			},
			{
				// Without retries the refresh meets the 503.
				PreConfig:   proxy.inject("503"),
				Config:      config("max_retries = 0"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`injected-503`),
			},
			{
				// With one retry it reads the group on the second attempt.
				PreConfig: proxy.inject("503"),
				Config:    config("max_retries = 1"),
				PlanOnly:  true,
			},
			{
				PreConfig:   proxy.inject("stall"),
				Config:      config("request_timeout = 2\n  max_retries = 0"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`request_timeout\s+\(2s\)`),
			},
			{
				// A stalled attempt is retried like a connection error.
				PreConfig: proxy.inject("stall"),
				Config:    config("request_timeout = 2\n  max_retries = 1"),
				PlanOnly:  true,
			},
			{
				// Every injected fault met a read: the steps above saw them.
				Config: config(""),
				Check:  proxy.wantHits(4),
			},
		},
	})
}

// A Management API behind an authenticating reverse proxy with a private CA:
// the provider refuses the proxy's certificate until ca_certificate names its
// CA, is turned away by the proxy until headers carries the proxy's
// credential, and then manages objects through it. The proxy here serves
// HTTPS with httptest's own CA and answers 401 to a request without its
// header, as an access gateway does.
func Test_Provider_PrivateCAAndHeaders(t *testing.T) {
	env := testE2E(t)
	rName := "tf_" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	// Valid only for this stub proxy, so it may stand in the configuration.
	credential := acctest.RandString(24)
	u, err := url.Parse(env.ManagementURL)
	if err != nil {
		t.Fatal(err)
	}
	forward := httputil.NewSingleHostReverseProxy(u)
	var mu sync.Mutex
	passed, refused := 0, 0
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ok := r.Header.Get("X-Proxy-Auth") == credential
		if ok {
			passed++
		} else {
			refused++
		}
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"message":"proxy authentication required","code":401}`)
			return
		}
		r.Header.Del("X-Proxy-Auth")
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	config := func(settings string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
%s
}

resource "netbird_group" %q {
  name = %q
}
`, proxy.URL, settings, rName, rName)
	}
	withHeaders := fmt.Sprintf("  headers = { \"X-Proxy-Auth\" = %q }\n", credential)
	withCA := fmt.Sprintf("  ca_certificate = %q\n", ca)
	throughProxy := func(*terraform.State) error {
		mu.Lock()
		defer mu.Unlock()
		if passed == 0 {
			return fmt.Errorf("no request passed the proxy")
		}
		return nil
	}
	var groupID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &groupID),
		Steps: []resource.TestStep{
			{
				Config:      config(withHeaders),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)certificate is not trusted.*ca_certificate`),
			},
			{
				Config:      config(withCA),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)rejected the token \(HTTP 401\)`),
			},
			{
				Config: config(withCA + withHeaders),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &groupID),
					throughProxy,
					func(*terraform.State) error {
						group, err := testClient().Groups.Get(context.Background(), groupID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{"name": {rName, group.Name}})
					},
				),
			},
			{
				// An explicit false beside a CA is no conflict; the rule is
				// applied to the values in effect, from any source.
				Config:   config(withCA + withHeaders + "  insecure_skip_verify = false\n"),
				PlanOnly: true,
			},
			{
				Config:      config(withCA + withHeaders + "  insecure_skip_verify = true\n"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Conflicting TLS settings`),
			},
			{
				// insecure_skip_verify reaches the same server without the CA,
				// and the plan is empty.
				Config:   config("  insecure_skip_verify = true\n" + withHeaders),
				PlanOnly: true,
			},
		},
	})
	mu.Lock()
	defer mu.Unlock()
	if refused == 0 {
		t.Error("the proxy refused no request; the step without headers tested nothing")
	}
}
