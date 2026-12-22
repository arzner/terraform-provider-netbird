//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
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
