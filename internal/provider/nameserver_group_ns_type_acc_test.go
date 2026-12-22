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

// Test_NameserverGroup_NsTypeCase (#236 review): NetBird supports only udp
// and reads the type regardless of case. Another type is refused at plan;
// UDP and Udp create and update a group that NetBird holds as udp, and the
// next plan is empty; a group created with udp keeps working with UDP under
// ignore_changes.
func Test_NameserverGroup_NsTypeCase(t *testing.T) {
	testE2E(t)
	const addr = "netbird_nameserver_group.test"
	t.Run("tcp", func(t *testing.T) {
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Steps: []resource.TestStep{{Config: nsTypeConfig("tcp", "tcp", "1.1.1.1", false), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`)}},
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
					// Only the case changes: an update NetBird stores as before.
					{Config: nsTypeConfig(name, "udp", "8.8.8.8", false), ConfigPlanChecks: updatesInPlace(addr), Check: resource.ComposeAggregateTestCheckFunc(
						nsTypeOnServer(&id, "8.8.8.8"), resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", "udp"))},
					{Config: nsTypeConfig(name, "udp", "8.8.8.8", false), PlanOnly: true},
				},
			})
		})
	}
	t.Run("ignored", func(t *testing.T) {
		name := "n" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
		var id string
		resource.Test(t, resource.TestCase{
			PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: testCheckGone(testClient().DNS.GetNameserverGroup, &id),
			Steps: []resource.TestStep{
				{Config: nsTypeConfig(name, "udp", "1.1.1.1", false), Check: testRecordID(addr, &id)},
				{Config: nsTypeConfig(name, "UDP", "1.1.1.1", true), PlanOnly: true},
				{Config: nsTypeConfig(name, "UDP", "8.8.8.8", true), ConfigPlanChecks: updatesInPlace(addr), Check: resource.ComposeAggregateTestCheckFunc(
					nsTypeOnServer(&id, "8.8.8.8"), resource.TestCheckResourceAttr(addr, "nameservers.0.ns_type", "udp"))},
				{Config: nsTypeConfig(name, "UDP", "8.8.8.8", true), PlanOnly: true},
			},
		})
	})
}
