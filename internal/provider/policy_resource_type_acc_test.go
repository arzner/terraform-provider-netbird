//go:build e2e

// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// policyWrites counts the policy writes NetBird gets through a proxy in
// front of it.
type policyWrites struct {
	*httptest.Server
	mu     sync.Mutex
	writes int
}

func newPolicyWrites(t *testing.T, target string) *policyWrites {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	p := &policyWrites{}
	forward := httputil.NewSingleHostReverseProxy(u)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/policies") {
			p.mu.Lock()
			p.writes++
			p.mu.Unlock()
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// count is the number of writes so far, which reset sets back to zero.
func (p *policyWrites) count(reset bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.writes
	if reset {
		p.writes = 0
	}
	return n
}

// Test_Policy_ResourceType (#238, #246): NetBird stores a resource
// selector of any type, and uses a destination by its resource ID, so every
// type creates, updates and imports (the plan only warns about a type
// NetBird does not use). A type left null would be sent as "": it warns at
// plan, and the apply stops before writing, also when it turns null only at
// apply; under ignore_changes an existing policy keeps working.
func Test_Policy_ResourceType(t *testing.T) {
	env := testE2E(t)
	proxy := newPolicyWrites(t, env.ManagementURL)
	required := regexp.MustCompile(`Resource type required`)
	const address = "netbird_policy.test"
	// config is a policy whose rule has a source subnet resource of type
	// src and the destination resource dst of type dstType, both HCL
	// expressions; ignore keeps the destination resource out of the request.
	config := func(name, src, dst, dstType string, ignore bool) string {
		life := ""
		if ignore {
			life = "\n  lifecycle {\n    ignore_changes = [rule[0].destination_resource]\n  }"
		}
		return fmt.Sprintf(`provider "netbird" {
  management_url = %q
}

resource "terraform_data" "late" {
  input = null
}

resource "netbird_policy" "test" {
  name    = %q
  enabled = true
  rule {
    name                 = "r"
    action               = "accept"
    bidirectional        = true
    enabled              = true
    protocol             = "all"
    source_resource      = { id = %q, type = %s }
    destination_resource = { id = %q, type = %s }
  }%s
}`, proxy.URL, name, e2eResourceSubnetID(), src, dst, dstType, life)
	}
	q := func(v string) string { return fmt.Sprintf("%q", v) }
	// onServer checks the selectors NetBird holds.
	onServer := func(id *string, srcType, dst, dstType string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			p, err := testClient().Policies.Get(context.Background(), *id)
			if err != nil {
				return err
			}
			r := p.Rules
			if len(r) != 1 || r[0].SourceResource == nil || string(r[0].SourceResource.Type) != srcType ||
				r[0].DestinationResource == nil || r[0].DestinationResource.Id != dst || string(r[0].DestinationResource.Type) != dstType {
				return fmt.Errorf("expected a source of type %s and the destination %s of type %s on the server, found %+v", srcType, dst, dstType, r)
			}
			return nil
		}
	}
	noPolicy := func(name string) {
		policies, err := testClient().Policies.List(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range policies {
			if p.Name == name {
				t.Fatalf("the refused create wrote policy %v", p.Id)
			}
		}
	}
	noWrites := func() {
		if n := proxy.count(false); n != 0 {
			t.Fatalf("the refused apply sent %d write(s) to NetBird", n)
		}
	}
	reset := func() { proxy.count(true) }
	oneWrite := func(*terraform.State) error {
		if n := proxy.count(false); n != 1 {
			return fmt.Errorf("expected 1 write through the proxy, counted %d", n)
		}
		return nil
	}

	t.Run("every type", func(t *testing.T) {
		name := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().Policies.Get, &id),
			Steps: []resource.TestStep{
				{Config: config(name, q("peer"), e2eResourceHostID(), q("host"), false), Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id), func(s *terraform.State) error { return onServer(&id, "peer", e2eResourceHostID(), "host")(s) })},
				{Config: config(name, q("peer"), e2eResourceHostID(), q("host"), false), PlanOnly: true},
				{Config: config(name, q("subnet"), e2eResourceSubnetID(), q("subnet"), false), Check: func(s *terraform.State) error { return onServer(&id, "subnet", e2eResourceSubnetID(), "subnet")(s) }},
				{Config: config(name, q("host"), e2eResourceDomainID(), q("domain"), false), Check: func(s *terraform.State) error { return onServer(&id, "host", e2eResourceDomainID(), "domain")(s) }},
				// Types NetBird does not know: stored and read back as given.
				{Config: config(name, q("review-src"), e2eResourceHostID(), q("review-dst"), false), Check: func(s *terraform.State) error {
					return onServer(&id, "review-src", e2eResourceHostID(), "review-dst")(s)
				}},
				{Config: config(name, q("review-src"), e2eResourceHostID(), q("review-dst"), false), PlanOnly: true},
				{Config: config(name, q("review-src"), e2eResourceHostID(), q("Host"), false), Check: func(s *terraform.State) error { return onServer(&id, "review-src", e2eResourceHostID(), "Host")(s) }},
				{Config: config(name, q("review-src"), e2eResourceHostID(), q("Host"), false), ResourceName: address, ImportState: true, ImportStateVerify: true},
				{Config: config(name, q("review-src"), e2eResourceHostID(), q("Host"), false), PlanOnly: true},
			},
		})
	})

	t.Run("type left null", func(t *testing.T) {
		name := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().Policies.Get, &id),
			Steps: []resource.TestStep{
				// The plan only warns, and the create writes nothing; also
				// for a type that turns null only at apply.
				{Config: config(name, q("peer"), e2eResourceHostID(), "null", false), PlanOnly: true, ExpectNonEmptyPlan: true},
				// terraform_data.late is new, so its id, and the type, are known
				// only at apply, where the type turns null.
				{PreConfig: reset, Config: config(name, q("peer"), e2eResourceHostID(), `terraform_data.late.id == "impossible" ? "host" : null`, false), ExpectError: required,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(address, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("destination_resource").AtMapKey("type")),
					}}},
				{PreConfig: func() { noWrites(); noPolicy(name) }, Config: config(name, "null", e2eResourceHostID(), q("host"), false), ExpectError: required},
				{PreConfig: func() { noWrites(); noPolicy(name); reset() }, Config: config(name, q("peer"), e2eResourceHostID(), q("host"), false),
					Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), oneWrite)},
				// An update to a null type writes nothing either.
				{PreConfig: reset, Config: config(name, q("peer"), e2eResourceHostID(), "null", false), ExpectError: required},
				{PreConfig: noWrites, Config: config(name, q("peer"), e2eResourceHostID(), q("host"), false),
					Check: func(s *terraform.State) error { return onServer(&id, "peer", e2eResourceHostID(), "host")(s) }},
			},
		})
	})

	t.Run("ignored", func(t *testing.T) {
		name := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().Policies.Get, &id),
			Steps: []resource.TestStep{
				{Config: config(name, q("peer"), e2eResourceHostID(), q("host"), false), Check: testRecordID(address, &id)},
				// The type left to the state: nothing to change, and an
				// update of another attribute sends the stored type.
				{Config: config(name, q("peer"), e2eResourceHostID(), "null", true), PlanOnly: true},
				{Config: config(name, q("peer"), e2eResourceHostID(), q("review-dst"), true), PlanOnly: true},
				{Config: config(name, q("subnet"), e2eResourceHostID(), "null", true), ConfigPlanChecks: updatesInPlace(address),
					Check: func(s *terraform.State) error { return onServer(&id, "subnet", e2eResourceHostID(), "host")(s) }},
				{Config: config(name, q("subnet"), e2eResourceHostID(), "null", true), PlanOnly: true},
			},
		})
	})
}
