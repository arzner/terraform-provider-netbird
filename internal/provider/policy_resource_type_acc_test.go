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
	"github.com/hashicorp/terraform-plugin-testing/terraform"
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

// Test_Policy_ResourceType (#238): a resource selector of a type NetBird
// knows (domain, host, peer, subnet) creates, updates and imports as
// before. Another type, which NetBird stores without routing it, warns at
// plan, and the apply stops before writing; a type ignore_changes keeps out
// of the request leaves an existing policy working.
func Test_Policy_ResourceType(t *testing.T) {
	env := testE2E(t)
	proxy := newPolicyWrites(t, env.ManagementURL)
	unsupported := regexp.MustCompile(`Unsupported resource type`)
	const address = "netbird_policy.test"
	// config is a policy whose rule has a source subnet resource and the
	// destination resource dst of type dstType; ignore keeps the
	// destination resource out of the request.
	config := func(name, srcType, dst, dstType string, ignore bool) string {
		life := ""
		if ignore {
			life = "\n  lifecycle {\n    ignore_changes = [rule[0].destination_resource]\n  }"
		}
		return fmt.Sprintf(`provider "netbird" {
  management_url = %q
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
    source_resource      = { id = %q, type = %q }
    destination_resource = { id = %q, type = %q }
  }%s
}`, proxy.URL, name, e2eResourceSubnetID(), srcType, dst, dstType, life)
	}
	// onServer checks the destination resource NetBird holds.
	onServer := func(id *string, dst, dstType string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			p, err := testClient().Policies.Get(context.Background(), *id)
			if err != nil {
				return err
			}
			if len(p.Rules) != 1 || p.Rules[0].DestinationResource == nil || p.Rules[0].DestinationResource.Id != dst || string(p.Rules[0].DestinationResource.Type) != dstType {
				return fmt.Errorf("expected the destination resource %s of type %s on the server, found %+v", dst, dstType, p.Rules)
			}
			return nil
		}
	}
	noPolicy := func(name string) func() {
		return func() {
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
	}
	noWrites := func() {
		if n := proxy.count(false); n != 0 {
			t.Fatalf("the refused apply sent %d write(s) to NetBird", n)
		}
	}
	reset := func() { proxy.count(true) }

	t.Run("known types", func(t *testing.T) {
		name := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().Policies.Get, &id),
			Steps: []resource.TestStep{
				{Config: config(name, "subnet", e2eResourceHostID(), "host", false), Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id), func(s *terraform.State) error { return onServer(&id, e2eResourceHostID(), "host")(s) })},
				{Config: config(name, "subnet", e2eResourceHostID(), "host", false), PlanOnly: true},
				{Config: config(name, "domain", e2eResourceSubnetID(), "subnet", false), Check: func(s *terraform.State) error { return onServer(&id, e2eResourceSubnetID(), "subnet")(s) }},
				{Config: config(name, "host", e2eResourceDomainID(), "domain", false), Check: func(s *terraform.State) error { return onServer(&id, e2eResourceDomainID(), "domain")(s) }},
				{Config: config(name, "host", e2eResourceDomainID(), "domain", false), ResourceName: address, ImportState: true, ImportStateVerify: true},
				{Config: config(name, "host", e2eResourceDomainID(), "domain", false), PlanOnly: true},
			},
		})
	})

	t.Run("another type", func(t *testing.T) {
		name := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().Policies.Get, &id),
			Steps: []resource.TestStep{
				// The plan only warns, and the create writes nothing.
				{Config: config(name, "subnet", e2eResourceHostID(), "review-dst", false), PlanOnly: true, ExpectNonEmptyPlan: true},
				{PreConfig: reset, Config: config(name, "review-src", e2eResourceHostID(), "host", false), ExpectError: unsupported},
				{PreConfig: func() { noWrites(); noPolicy(name)() }, Config: config(name, "subnet", e2eResourceHostID(), "host", false), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id),
					// The proxy sees the writes: the create is one.
					func(*terraform.State) error {
						if n := proxy.count(false); n != 1 {
							return fmt.Errorf("expected the create to send 1 write through the proxy, counted %d", n)
						}
						return nil
					})},
				// An update to another type writes nothing either.
				{PreConfig: reset, Config: config(name, "subnet", e2eResourceHostID(), "Host", false), ExpectError: unsupported},
				{PreConfig: noWrites, Config: config(name, "subnet", e2eResourceHostID(), "host", false),
					Check: func(s *terraform.State) error { return onServer(&id, e2eResourceHostID(), "host")(s) }},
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
				{Config: config(name, "subnet", e2eResourceHostID(), "host", false), Check: testRecordID(address, &id)},
				// The type left to the state: nothing to change, and an
				// update of another attribute sends the stored type.
				{Config: config(name, "subnet", e2eResourceHostID(), "review-dst", true), PlanOnly: true},
				{Config: config(name, "domain", e2eResourceHostID(), "review-dst", true), ConfigPlanChecks: updatesInPlace(address),
					Check: func(s *terraform.State) error { return onServer(&id, e2eResourceHostID(), "host")(s) }},
				{Config: config(name, "domain", e2eResourceHostID(), "review-dst", true), PlanOnly: true},
			},
		})
	})
}
