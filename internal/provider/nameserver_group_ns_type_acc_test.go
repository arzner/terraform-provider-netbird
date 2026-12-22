//go:build e2e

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

// nsTypeConfig is a nameserver group with one nameserver of the given type
// ("" leaves it out) and address, optionally ignoring changes to its type.
func nsTypeConfig(name, nsType, ip string, ignore bool) string {
	attr, life := "", ""
	if nsType != "" {
		attr = fmt.Sprintf(", ns_type = %q", nsType)
	}
	if ignore {
		life = "lifecycle { ignore_changes = [nameservers[0].ns_type] }"
	}
	return fmt.Sprintf(`resource "netbird_nameserver_group" "test" {
 name = %q
 groups = [%q]
 nameservers = [{ip = %q, port = 53%s}]
 %s
}`, name, e2eGroupAllID(), ip, attr, life)
}

// nsTypeOnServer checks that NetBird holds the nameserver as udp at ip.
func nsTypeOnServer(id *string, ip string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		g, err := testClient().DNS.GetNameserverGroup(context.Background(), *id)
		if err != nil {
			return err
		}
		if len(g.Nameservers) != 1 || g.Nameservers[0].NsType != "udp" || g.Nameservers[0].Ip != ip {
			return fmt.Errorf("expected udp at %s on the server, found %+v", ip, g.Nameservers)
		}
		return nil
	}
}

// nsTypeNoGroup checks that NetBird holds no nameserver group of that name.
func nsTypeNoGroup(name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		groups, err := testClient().DNS.ListNameserverGroups(context.Background())
		if err != nil {
			return err
		}
		for _, g := range groups {
			if g.Name == name {
				return fmt.Errorf("expected no nameserver group %s, found %s", name, g.Id)
			}
		}
		return nil
	}
}

// Test_NameserverGroup_NsTypeCase (#236 review): NetBird supports only udp
// and reads the type regardless of case. UDP and Udp create, update and
// import a group that NetBird holds as udp, and the next plan is empty.
// Another type is checked at the final plan: it warns, and the apply stops
// before writing; under ignore_changes an existing group keeps working.
func Test_NameserverGroup_NsTypeCase(t *testing.T) {
	testE2E(t)
	const addr = "netbird_nameserver_group.test"
	unsupported := regexp.MustCompile(`Unsupported nameserver type`)
	t.Run("tcp", func(t *testing.T) {
		name := "n" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().DNS.GetNameserverGroup, &id),
			Steps: []resource.TestStep{
				// The plan only warns, and the create writes nothing.
				{Config: nsTypeConfig(name, "tcp", "1.1.1.1", false), PlanOnly: true, ExpectNonEmptyPlan: true},
				{Config: nsTypeConfig(name, "tcp", "1.1.1.1", false), ExpectError: unsupported},
				{Config: nsTypeConfig(name, "udp", "1.1.1.1", false), PreConfig: func() {
					if err := nsTypeNoGroup(name)(nil); err != nil {
						t.Fatal(err)
					}
				}, Check: testRecordID(addr, &id)},
				// An update to tcp stops before writing.
				{Config: nsTypeConfig(name, "tcp", "8.8.8.8", false), ExpectError: unsupported},
				{Config: nsTypeConfig(name, "udp", "1.1.1.1", false), PlanOnly: true, PreConfig: func() {
					if err := nsTypeOnServer(&id, "1.1.1.1")(nil); err != nil {
						t.Fatal(err)
					}
				}},
			},
		})
	})
	for _, spelling := range []string{"UDP", "Udp"} {
		t.Run(spelling, func(t *testing.T) {
			name := "n" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			var id string
			resource.Test(t, resource.TestCase{
				PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: testCheckGone(testClient().DNS.GetNameserverGroup, &id),
				Steps: []resource.TestStep{
					{Config: nsTypeConfig(name, spelling, "1.1.1.1", false), Check: resource.ComposeAggregateTestCheckFunc(
						testRecordID(addr, &id), nsTypeOnServer(&id, "1.1.1.1"),
						resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", spelling))},
					{Config: nsTypeConfig(name, spelling, "1.1.1.1", false), PlanOnly: true},
					{Config: nsTypeConfig(name, spelling, "8.8.8.8", false), ConfigPlanChecks: updatesInPlace(addr), Check: resource.ComposeAggregateTestCheckFunc(
						nsTypeOnServer(&id, "8.8.8.8"), resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", spelling))},
					{Config: nsTypeConfig(name, spelling, "8.8.8.8", false), PlanOnly: true},
					// An import reads NetBird's udp.
					{ResourceName: addr, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"nameservers.0.ns_type"},
						ImportStateCheck: func(states []*terraform.InstanceState) error {
							if len(states) != 1 || states[0].Attributes["nameservers.0.ns_type"] != "udp" {
								return fmt.Errorf("expected the import to read udp, found %v", states)
							}
							return nil
						}},
					// Only the case changes: an update NetBird stores as before.
					{Config: nsTypeConfig(name, "udp", "8.8.8.8", false), ConfigPlanChecks: updatesInPlace(addr), Check: resource.ComposeAggregateTestCheckFunc(
						nsTypeOnServer(&id, "8.8.8.8"), resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", "udp"))},
					{Config: nsTypeConfig(name, "udp", "8.8.8.8", false), PlanOnly: true},
				},
			})
		})
	}
	// A type the final plan does not take from the configuration is not
	// checked there: an existing group keeps working.
	for _, ignored := range []string{"UDP", "tcp", "tls"} {
		t.Run("ignored "+ignored, func(t *testing.T) {
			name := "n" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			var id string
			resource.Test(t, resource.TestCase{
				PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: testCheckGone(testClient().DNS.GetNameserverGroup, &id),
				Steps: []resource.TestStep{
					{Config: nsTypeConfig(name, "udp", "1.1.1.1", false), Check: testRecordID(addr, &id)},
					{Config: nsTypeConfig(name, ignored, "1.1.1.1", true), PlanOnly: true},
					{Config: nsTypeConfig(name, ignored, "8.8.8.8", true), ConfigPlanChecks: updatesInPlace(addr), Check: resource.ComposeAggregateTestCheckFunc(
						nsTypeOnServer(&id, "8.8.8.8"), resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", "udp"))},
					{Config: nsTypeConfig(name, ignored, "8.8.8.8", true), PlanOnly: true},
				},
			})
		})
	}
}

// Test_NameserverGroup_NsTypeInvalidReplacement (#236 review, round 3): a
// replacement whose new nameserver group has another type (kept out of the
// update by ignore_changes, but sent by the create) is refused by Create
// without a POST. Terraform destroys the current group first, as it did
// before with NetBird refusing the create; with create_before_destroy the
// current group stays as it was (and a replacement needs a new name, as
// NetBird refuses a second nameserver group with the same one).
func Test_NameserverGroup_NsTypeInvalidReplacement(t *testing.T) {
	env := testE2E(t)
	target, err := url.Parse(env.ManagementURL)
	if err != nil {
		t.Fatal(err)
	}
	// The creates NetBird got, through a proxy in front of it.
	var mu sync.Mutex
	posts := 0
	forward := httputil.NewSingleHostReverseProxy(target)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/dns/nameservers" {
			mu.Lock()
			posts++
			mu.Unlock()
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	countPosts := func(reset bool) int {
		mu.Lock()
		defer mu.Unlock()
		n := posts
		if reset {
			posts = 0
		}
		return n
	}
	for _, tc := range []struct {
		name                string
		taint, beforeDelete bool
	}{
		{"replace_triggered_by", false, false},
		{"taint", true, false},
		{"replace_triggered_by with create_before_destroy", false, true},
		{"taint with create_before_destroy", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "n" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			const address = "netbird_nameserver_group.test"
			config := func(trigger, name, nsType string) string {
				return fmt.Sprintf(`provider "netbird" {
  management_url = %q
}

resource "terraform_data" "trigger" {
  input = %q
}

resource "netbird_nameserver_group" "test" {
  name        = %q
  groups      = [%q]
  nameservers = [{ip = "1.1.1.1", port = 53, ns_type = %q}]
  lifecycle {
    create_before_destroy = %t
    ignore_changes        = [nameservers[0].ns_type]
    replace_triggered_by  = [terraform_data.trigger]
  }
}`, proxy.URL, trigger, name, e2eGroupAllID(), nsType, tc.beforeDelete)
			}
			var id, firstID string
			// The groups named name, or name and a suffix, on the server.
			named := func() ([]string, error) {
				groups, err := testClient().DNS.ListNameserverGroups(context.Background())
				var out []string
				for _, g := range groups {
					if strings.HasPrefix(g.Name, name) {
						out = append(out, g.Id)
					}
				}
				return out, err
			}
			afterRefusal := func() {
				if n := countPosts(false); n != 0 {
					t.Fatalf("the refused create sent %d POST(s) to NetBird", n)
				}
				ids, err := named()
				if err != nil {
					t.Fatal(err)
				}
				if !tc.beforeDelete {
					// The current group was destroyed, and nothing created.
					if len(ids) != 0 {
						t.Fatalf("expected no nameserver group %s after the refused create, found %v", name, ids)
					}
					return
				}
				// The current group stays as it was.
				if len(ids) != 1 || ids[0] != firstID {
					t.Fatalf("expected only the current nameserver group %s, found %v", firstID, ids)
				}
				if err := nsTypeOnServer(&firstID, "1.1.1.1")(nil); err != nil {
					t.Fatal(err)
				}
			}
			refused := resource.TestStep{
				PreConfig: func() { countPosts(true) },
				Config:    config("2", name, "tcp"), ExpectError: regexp.MustCompile(`Unsupported nameserver type`),
			}
			if tc.taint {
				refused.Config, refused.Taint = config("1", name, "tcp"), []string{address}
			}
			trigger := "1"
			if !tc.taint {
				trigger = "2"
			}
			// NetBird refuses a second nameserver group with the same name,
			// so with create_before_destroy a replacement needs a new name.
			last := name
			if tc.beforeDelete {
				last = name + "b"
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: func(*terraform.State) error {
					if ids, err := named(); err != nil || len(ids) != 0 {
						return fmt.Errorf("expected no nameserver group %s, found %v (%v)", name, ids, err)
					}
					return nil
				},
				Steps: []resource.TestStep{
					{PreConfig: func() { countPosts(true) }, Config: config("1", name, "udp"), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), testRecordID(address, &firstID),
						// The proxy sees the creates: the refused one is counted too.
						func(*terraform.State) error {
							if n := countPosts(false); n != 1 {
								return fmt.Errorf("expected the create to send 1 POST through the proxy, counted %d", n)
							}
							return nil
						})},
					// The type left to the state: nothing to change.
					{Config: config("1", name, "tcp"), PlanOnly: true},
					refused,
					// A type NetBird supports creates the group again, or,
					// with create_before_destroy, replaces the current one.
					{PreConfig: afterRefusal, Config: config(trigger, last, "udp"), Check: resource.ComposeAggregateTestCheckFunc(
						testRecordID(address, &id), func(*terraform.State) error { return nsTypeOnServer(&id, "1.1.1.1")(nil) })},
				},
			})
		})
	}
}
