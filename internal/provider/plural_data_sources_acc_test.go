//go:build e2e

package provider

import (
	"fmt"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// The plural data sources list the objects matching their filters, sorted by
// ID, each with the attributes of the singular data source; matching nothing
// is not an error. Each test creates several objects under a fresh name and
// reads them back through the filters.

// checkPluralIDs checks that ds lists exactly the IDs of the given resources,
// sorted.
func checkPluralIDs(ds string, resources ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		var want []string
		for _, r := range resources {
			rs, ok := s.RootModule().Resources[r]
			if !ok {
				return fmt.Errorf("%s not in state", r)
			}
			want = append(want, rs.Primary.ID)
		}
		slices.SortFunc(want, compareIDs)
		attrs := s.RootModule().Resources[ds].Primary.Attributes
		if attrs["ids.#"] != fmt.Sprint(len(want)) {
			return fmt.Errorf("%s lists %s IDs, want %d (%v)", ds, attrs["ids.#"], len(want), want)
		}
		for i, id := range want {
			if got := attrs[fmt.Sprintf("ids.%d", i)]; got != id {
				return fmt.Errorf("%s ids.%d is %s, want %s (sorted %v)", ds, i, got, id, want)
			}
		}
		return nil
	}
}

func Test_Policies_DataSource(t *testing.T) {
	testE2E(t)
	rName := "pls" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	policy := func(name, rName string, enabled bool) string {
		return fmt.Sprintf(`
resource "netbird_policy" %[1]q {
  name    = %[2]q
  enabled = %[3]t
  rule {
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "tcp"
    name          = %[2]q
    sources       = [%[4]q]
    destinations  = [%[5]q]
    ports         = ["443"]
  }
}
`, rName, name, enabled, e2eGroupAllID(), e2eGroupNotAllID())
	}
	config := policy(rName, "a", true) + policy(rName, "b", true) + policy(rName+"-off", "c", false) + fmt.Sprintf(`
data "netbird_policies" "by_name" {
  name       = %[1]q
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}

data "netbird_policies" "disabled" {
  name       = "%[1]s-off"
  enabled    = false
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}

data "netbird_policies" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_policies.by_name", "netbird_policy.a", "netbird_policy.b"),
		checkPluralIDs("data.netbird_policies.disabled", "netbird_policy.c"),
		resource.TestCheckResourceAttr("data.netbird_policies.none", "ids.#", "0"),
		resource.TestCheckResourceAttr("data.netbird_policies.none", "policies.#", "0"),
		// An item is the policy as netbird_policy reads it.
		resource.TestCheckResourceAttr("data.netbird_policies.disabled", "policies.0.enabled", "false"),
		resource.TestCheckResourceAttr("data.netbird_policies.disabled", "policies.0.rule.0.ports.0", "443"),
		resource.TestCheckResourceAttrPair("data.netbird_policies.disabled", "policies.0.id", "netbird_policy.c", "id"),
	))
}

func Test_Networks_DataSource(t *testing.T) {
	testE2E(t)
	rName := "nws" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	config := fmt.Sprintf(`
resource "netbird_network" "a" {
  name        = %[1]q
  description = "first"
}

resource "netbird_network" "b" {
  name        = %[1]q
  description = "second"
}

data "netbird_networks" "by_name" {
  name       = %[1]q
  depends_on = [netbird_network.a, netbird_network.b]
}

data "netbird_networks" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_network.a, netbird_network.b]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_networks.by_name", "netbird_network.a", "netbird_network.b"),
		resource.TestCheckResourceAttr("data.netbird_networks.by_name", "networks.#", "2"),
		resource.TestCheckResourceAttr("data.netbird_networks.none", "ids.#", "0"),
	))
}

func Test_NetworkResources_DataSource(t *testing.T) {
	testE2E(t)
	rName := "nrs" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	config := fmt.Sprintf(`
resource "netbird_network" "n" {
  name = %[1]q
}

resource "netbird_network_resource" "host" {
  network_id = netbird_network.n.id
  name       = "%[1]s-host"
  address    = "10.69.0.1/32"
  groups     = [%[2]q]
}

resource "netbird_network_resource" "domain" {
  network_id = netbird_network.n.id
  name       = "%[1]s-domain"
  address    = "nrs.example.com"
  groups     = [%[2]q]
}

data "netbird_network_resources" "all" {
  network_id = netbird_network.n.id
  depends_on = [netbird_network_resource.host, netbird_network_resource.domain]
}

data "netbird_network_resources" "hosts" {
  network_id = netbird_network.n.id
  type       = "host"
  depends_on = [netbird_network_resource.host, netbird_network_resource.domain]
}

data "netbird_network_resources" "none" {
  network_id = netbird_network.n.id
  name       = "%[1]s-none"
  depends_on = [netbird_network_resource.host, netbird_network_resource.domain]
}
`, rName, e2eGroupNotAllID())
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_network_resources.all", "netbird_network_resource.host", "netbird_network_resource.domain"),
		checkPluralIDs("data.netbird_network_resources.hosts", "netbird_network_resource.host"),
		resource.TestCheckResourceAttrPair("data.netbird_network_resources.hosts", "resources.0.network_id", "netbird_network.n", "id"),
		resource.TestCheckResourceAttr("data.netbird_network_resources.hosts", "resources.0.address", "10.69.0.1/32"),
		resource.TestCheckResourceAttr("data.netbird_network_resources.none", "ids.#", "0"),
	))
}

func Test_Routes_DataSource(t *testing.T) {
	testE2E(t)
	rName := "rts" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	groups := []string{e2eGroupAllID(), e2eGroupNotAllID()}
	slices.Sort(groups)
	// An HA route needs another peer group per route for one prefix.
	route := func(name, network string, enabled bool, peerGroup string) string {
		// Groups in an order that does not sort: the data source sorts them.
		return fmt.Sprintf(`
resource "netbird_route" %[1]q {
  network_id  = %[2]q
  network     = %[3]q
  enabled     = %[4]t
  groups      = [%[5]q, %[6]q]
  peer_groups = [%[7]q]
}
`, name, rName, network, enabled, groups[1], groups[0], peerGroup)
	}
	// Two routes with one network identifier: a high-availability route.
	config := route("a", "10.70.0.0/24", true, groups[0]) + route("b", "10.70.0.0/24", false, groups[1]) + fmt.Sprintf(`
data "netbird_routes" "by_network_id" {
  network_id = %[1]q
  depends_on = [netbird_route.a, netbird_route.b]
}

data "netbird_routes" "enabled" {
  network_id = %[1]q
  enabled    = true
  depends_on = [netbird_route.a, netbird_route.b]
}

data "netbird_routes" "none" {
  network_id = "%[1]s-none"
  depends_on = [netbird_route.a, netbird_route.b]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_routes.by_network_id", "netbird_route.a", "netbird_route.b"),
		checkPluralIDs("data.netbird_routes.enabled", "netbird_route.a"),
		resource.TestCheckResourceAttr("data.netbird_routes.enabled", "routes.0.groups.0", groups[0]),
		resource.TestCheckResourceAttr("data.netbird_routes.enabled", "routes.0.groups.1", groups[1]),
		resource.TestCheckResourceAttr("data.netbird_routes.none", "ids.#", "0"),
	))
}
