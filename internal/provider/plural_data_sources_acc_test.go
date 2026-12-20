//go:build e2e

package provider

import (
	"fmt"
	"regexp"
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
// sorted, in ids and in the items under itemsAttr, item by item.
func checkPluralIDs(ds, itemsAttr string, resources ...string) resource.TestCheckFunc {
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
		if attrs["ids.#"] != fmt.Sprint(len(want)) || attrs[itemsAttr+".#"] != fmt.Sprint(len(want)) {
			return fmt.Errorf("%s lists %s IDs and %s items, want %d (%v)", ds, attrs["ids.#"], attrs[itemsAttr+".#"], len(want), want)
		}
		for i, id := range want {
			if got := attrs[fmt.Sprintf("ids.%d", i)]; got != id {
				return fmt.Errorf("%s ids.%d is %s, want %s (sorted %v)", ds, i, got, id, want)
			}
			if got := attrs[fmt.Sprintf("%s.%d.id", itemsAttr, i)]; got != id {
				return fmt.Errorf("%s %s.%d.id is %s, want %s, as ids.%d", ds, itemsAttr, i, got, id, i)
			}
		}
		return nil
	}
}

// checkPluralSelects checks a filter that can also match objects other tests
// or fixtures left in the account: ds lists as many items as IDs, the IDs
// sorted and distinct, item i has ids[i] and every item attribute values that
// match the patterns in fields (the filtered ones), and of the given resources it lists include
// and not exclude.
func checkPluralSelects(ds, itemsAttr string, fields map[string]*regexp.Regexp, include, exclude []string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		attrs := s.RootModule().Resources[ds].Primary.Attributes
		if attrs["ids.#"] != attrs[itemsAttr+".#"] {
			return fmt.Errorf("%s lists %s IDs and %s items", ds, attrs["ids.#"], attrs[itemsAttr+".#"])
		}
		var ids []string
		for i := 0; ; i++ {
			id, ok := attrs[fmt.Sprintf("ids.%d", i)]
			if !ok {
				break
			}
			if got := attrs[fmt.Sprintf("%s.%d.id", itemsAttr, i)]; got != id {
				return fmt.Errorf("%s %s.%d.id is %s, want %s, as ids.%d", ds, itemsAttr, i, got, id, i)
			}
			for k, v := range fields {
				if got := attrs[fmt.Sprintf("%s.%d.%s", itemsAttr, i, k)]; !v.MatchString(got) {
					return fmt.Errorf("%s %s.%d.%s is %q, want %s, as the filter selects", ds, itemsAttr, i, k, got, v)
				}
			}
			ids = append(ids, id)
		}
		if attrs["ids.#"] != fmt.Sprint(len(ids)) {
			return fmt.Errorf("%s lists %s IDs, found %d", ds, attrs["ids.#"], len(ids))
		}
		if !slices.IsSortedFunc(ids, compareIDs) {
			return fmt.Errorf("%s ids are not sorted: %v", ds, ids)
		}
		if len(slices.Compact(slices.Clone(ids))) != len(ids) {
			return fmt.Errorf("%s lists an ID twice: %v", ds, ids)
		}
		for _, r := range include {
			if id := s.RootModule().Resources[r].Primary.ID; !slices.Contains(ids, id) {
				return fmt.Errorf("%s does not list %s (%s): %v", ds, r, id, ids)
			}
		}
		for _, r := range exclude {
			if id := s.RootModule().Resources[r].Primary.ID; slices.Contains(ids, id) {
				return fmt.Errorf("%s lists %s (%s), which the filter excludes", ds, r, id)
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
	// One name for an enabled and a disabled policy, so that enabled has to
	// tell them apart.
	config := policy(rName, "a", true) + policy(rName, "b", true) + policy(rName, "c", false) + fmt.Sprintf(`
data "netbird_policies" "by_name" {
  name       = %[1]q
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}

data "netbird_policies" "disabled" {
  name       = %[1]q
  enabled    = false
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}

data "netbird_policies" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_policy.a, netbird_policy.b, netbird_policy.c]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_policies.by_name", "policies", "netbird_policy.a", "netbird_policy.b", "netbird_policy.c"),
		checkPluralIDs("data.netbird_policies.disabled", "policies", "netbird_policy.c"),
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
		checkPluralIDs("data.netbird_networks.by_name", "networks", "netbird_network.a", "netbird_network.b"),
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
		checkPluralIDs("data.netbird_network_resources.all", "resources", "netbird_network_resource.host", "netbird_network_resource.domain"),
		checkPluralIDs("data.netbird_network_resources.hosts", "resources", "netbird_network_resource.host"),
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
		checkPluralIDs("data.netbird_routes.by_network_id", "routes", "netbird_route.a", "netbird_route.b"),
		checkPluralIDs("data.netbird_routes.enabled", "routes", "netbird_route.a"),
		resource.TestCheckResourceAttr("data.netbird_routes.enabled", "routes.0.groups.0", groups[0]),
		resource.TestCheckResourceAttr("data.netbird_routes.enabled", "routes.0.groups.1", groups[1]),
		resource.TestCheckResourceAttr("data.netbird_routes.none", "ids.#", "0"),
	))
}

// A blank network_id is refused while planning: interpolated into
// /api/networks//resources, it would reach the account-wide list.
func Test_NetworkResources_DataSourceBlankNetworkID(t *testing.T) {
	testE2E(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      `data "netbird_network_resources" "blank" { network_id = " " }`,
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`must not be blank`),
		}},
	})
}

func Test_SetupKeys_DataSource(t *testing.T) {
	testE2E(t)
	rName := "sks" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	key := func(label, keyType string, revoked bool) string {
		return fmt.Sprintf(`
resource "netbird_setup_key" %[1]q {
  name           = %[2]q
  type           = %[3]q
  expiry_seconds = 86400
  revoked        = %[4]t
  auto_groups    = []
}
`, label, rName, keyType, revoked)
	}
	// One name for every key: type and revoked have to tell them apart. A
	// key is revoked by an update, after it is created.
	keys := func(cRevoked bool) string {
		return key("a", "reusable", false) + key("b", "one-off", false) + key("c", "reusable", cRevoked)
	}
	dataSources := fmt.Sprintf(`
data "netbird_setup_keys" "by_name" {
  name       = %[1]q
  depends_on = [netbird_setup_key.a, netbird_setup_key.b, netbird_setup_key.c]
}

data "netbird_setup_keys" "reusable" {
  name       = %[1]q
  type       = "reusable"
  depends_on = [netbird_setup_key.a, netbird_setup_key.b, netbird_setup_key.c]
}

data "netbird_setup_keys" "revoked" {
  name       = %[1]q
  revoked    = true
  depends_on = [netbird_setup_key.a, netbird_setup_key.b, netbird_setup_key.c]
}

data "netbird_setup_keys" "not_revoked" {
  name       = %[1]q
  revoked    = false
  depends_on = [netbird_setup_key.a, netbird_setup_key.b, netbird_setup_key.c]
}

data "netbird_setup_keys" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_setup_key.a, netbird_setup_key.b, netbird_setup_key.c]
}
`, rName)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: keys(false)},
			{
				Config: keys(true) + dataSources,
				Check: resource.ComposeAggregateTestCheckFunc(
					checkPluralIDs("data.netbird_setup_keys.by_name", "setup_keys", "netbird_setup_key.a", "netbird_setup_key.b", "netbird_setup_key.c"),
					checkPluralIDs("data.netbird_setup_keys.reusable", "setup_keys", "netbird_setup_key.a", "netbird_setup_key.c"),
					checkPluralIDs("data.netbird_setup_keys.revoked", "setup_keys", "netbird_setup_key.c"),
					checkPluralIDs("data.netbird_setup_keys.not_revoked", "setup_keys", "netbird_setup_key.a", "netbird_setup_key.b"),
					resource.TestCheckResourceAttr("data.netbird_setup_keys.revoked", "setup_keys.0.revoked", "true"),
					// The key value is not exposed.
					resource.TestCheckNoResourceAttr("data.netbird_setup_keys.by_name", "setup_keys.0.key"),
					resource.TestCheckResourceAttr("data.netbird_setup_keys.none", "ids.#", "0"),
				),
			},
		},
	})
}

func Test_PostureChecks_DataSource(t *testing.T) {
	testE2E(t)
	rName := "pcs" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	// NetBird refuses a new posture check with a name in use, but lets an
	// update rename one to it: the second step renames the location check to
	// the name of the version check, so name matches both and check has to
	// tell them apart.
	config := func(geoName string) string {
		return fmt.Sprintf(`
resource "netbird_posture_check" "version" {
  name = "%[1]s-version"
  netbird_version_check {
    min_version = "0.40.0"
  }
}

resource "netbird_posture_check" "geo" {
  name = "%[1]s-%[2]s"
  geo_location_check {
    action = "allow"
    locations = [{
      country_code = "DE"
    }]
  }
}

data "netbird_posture_checks" "by_name" {
  name       = "%[1]s-version"
  depends_on = [netbird_posture_check.version, netbird_posture_check.geo]
}

data "netbird_posture_checks" "geo_by_name" {
  name       = "%[1]s-version"
  check      = "geo_location_check"
  depends_on = [netbird_posture_check.version, netbird_posture_check.geo]
}

data "netbird_posture_checks" "geo" {
  check      = "geo_location_check"
  depends_on = [netbird_posture_check.version, netbird_posture_check.geo]
}

data "netbird_posture_checks" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_posture_check.version, netbird_posture_check.geo]
}
`, rName, geoName)
	}
	geoSelects := checkPluralSelects("data.netbird_posture_checks.geo", "posture_checks",
		map[string]*regexp.Regexp{"geo_location_check.action": regexp.MustCompile(`^(allow|deny)$`)},
		[]string{"netbird_posture_check.geo"}, []string{"netbird_posture_check.version"})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config("geo"),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkPluralIDs("data.netbird_posture_checks.by_name", "posture_checks", "netbird_posture_check.version"),
					resource.TestCheckResourceAttr("data.netbird_posture_checks.by_name", "posture_checks.0.netbird_version_check.min_version", "0.40.0"),
					resource.TestCheckResourceAttr("data.netbird_posture_checks.geo_by_name", "ids.#", "0"),
					geoSelects,
					resource.TestCheckResourceAttr("data.netbird_posture_checks.none", "ids.#", "0"),
				),
			},
			{
				Config: config("version"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_posture_check.geo", "name", rName+"-version"),
					checkPluralIDs("data.netbird_posture_checks.by_name", "posture_checks", "netbird_posture_check.version", "netbird_posture_check.geo"),
					checkPluralIDs("data.netbird_posture_checks.geo_by_name", "posture_checks", "netbird_posture_check.geo"),
					geoSelects,
					resource.TestCheckResourceAttr("data.netbird_posture_checks.none", "ids.#", "0"),
				),
			},
		},
	})
}

func Test_NameserverGroups_DataSource(t *testing.T) {
	testE2E(t)
	rName := "nsg" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	group := func(label string, enabled bool) string {
		return fmt.Sprintf(`
resource "netbird_nameserver_group" %[1]q {
  name    = "%[2]s-%[1]s"
  enabled = %[3]t
  groups  = [%[4]q]
  primary = true
  nameservers = [{
    ip      = "1.1.1.1"
    ns_type = "udp"
    port    = 53
  }]
}
`, label, rName, enabled, e2eGroupAllID())
	}
	// NetBird refuses two nameserver groups with one name, so name selects
	// one; enabled has to tell the enabled group from the disabled one.
	config := group("on", true) + group("off", false) + fmt.Sprintf(`
data "netbird_nameserver_groups" "by_name" {
  name       = "%[1]s-off"
  depends_on = [netbird_nameserver_group.on, netbird_nameserver_group.off]
}

data "netbird_nameserver_groups" "disabled" {
  enabled    = false
  depends_on = [netbird_nameserver_group.on, netbird_nameserver_group.off]
}

data "netbird_nameserver_groups" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_nameserver_group.on, netbird_nameserver_group.off]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_nameserver_groups.by_name", "nameserver_groups", "netbird_nameserver_group.off"),
		resource.TestCheckResourceAttr("data.netbird_nameserver_groups.by_name", "nameserver_groups.0.nameservers.0.ip", "1.1.1.1"),
		checkPluralSelects("data.netbird_nameserver_groups.disabled", "nameserver_groups", map[string]*regexp.Regexp{"enabled": regexp.MustCompile(`^false$`)},
			[]string{"netbird_nameserver_group.off"}, []string{"netbird_nameserver_group.on"}),
		resource.TestCheckResourceAttr("data.netbird_nameserver_groups.none", "ids.#", "0"),
	))
}

func Test_DNSZones_DataSource(t *testing.T) {
	testE2E(t)
	rName := "dzs" + acctest.RandStringFromCharSet(8, "abcdefghijklmnopqrstuvwxyz")
	zone := func(label string) string {
		return fmt.Sprintf(`
resource "netbird_dns_zone" %[1]q {
  name                = %[2]q
  domain              = "%[1]s.%[2]s.test"
  distribution_groups = [%[3]q]
}
`, label, rName, e2eGroupAllID())
	}
	// One name for two zones: domain has to tell them apart.
	config := zone("a") + zone("b") + fmt.Sprintf(`
data "netbird_dns_zones" "by_name" {
  name       = %[1]q
  depends_on = [netbird_dns_zone.a, netbird_dns_zone.b]
}

data "netbird_dns_zones" "by_domain" {
  name       = %[1]q
  domain     = "b.%[1]s.test"
  depends_on = [netbird_dns_zone.a, netbird_dns_zone.b]
}

data "netbird_dns_zones" "none" {
  name       = "%[1]s-none"
  depends_on = [netbird_dns_zone.a, netbird_dns_zone.b]
}
`, rName)
	dsCase(t, config, resource.ComposeAggregateTestCheckFunc(
		checkPluralIDs("data.netbird_dns_zones.by_name", "zones", "netbird_dns_zone.a", "netbird_dns_zone.b"),
		checkPluralIDs("data.netbird_dns_zones.by_domain", "zones", "netbird_dns_zone.b"),
		resource.TestCheckResourceAttr("data.netbird_dns_zones.by_domain", "zones.0.domain", "b."+rName+".test"),
		resource.TestCheckResourceAttr("data.netbird_dns_zones.none", "ids.#", "0"),
	))
}
