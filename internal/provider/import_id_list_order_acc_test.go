//go:build e2e

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The other ID lists NetBird stores in the order it was given (#76), as in
// import_list_order_acc_test.go: each test writes its lists in an order that
// does not sort, imports the object over its state, plans the import block
// with the same configuration, and reads it through its data source, which
// sorts.

// importThenPlanIgnoring is importThenPlan for an object with attributes an
// import cannot read back.
func importThenPlanIgnoring(config, address string, importID resource.ImportStateIdFunc, ignore ...string) []resource.TestStep {
	steps := importThenPlan(config, address, importID)
	steps[0].ImportStateVerifyIgnore = ignore
	return steps
}

// checkDescending checks that the list at attr holds two IDs that do not
// sort, for IDs known only once created; reverse(sort(...)) in the
// configuration puts them so.
func checkDescending(address, attr string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not in state", address)
		}
		a := rs.Primary.Attributes
		if a[attr+".#"] != "2" || a[attr+".0"] <= a[attr+".1"] {
			return fmt.Errorf("%s.%s: expected two IDs in descending order, found %q, %q (%s)", address, attr, a[attr+".0"], a[attr+".1"], a[attr+".#"])
		}
		return nil
	}
}

// checkAscending is checkDescending for a data source, whose lists sort.
func checkAscending(address, attr string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not in state", address)
		}
		a := rs.Primary.Attributes
		if a[attr+".#"] != "2" || a[attr+".0"] >= a[attr+".1"] {
			return fmt.Errorf("%s.%s: expected two IDs in ascending order, found %q, %q (%s)", address, attr, a[attr+".0"], a[attr+".1"], a[attr+".#"])
		}
		return nil
	}
}

func Test_SetupKey_ImportKeepsAutoGroupOrder(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// A setup key cannot carry the All group.
	asc := testGroupPair(t, rName)
	first, second := asc[1], asc[0]
	pair := hclList([]string{first, second})
	address := "netbird_setup_key." + rName
	config := fmt.Sprintf(`resource "netbird_setup_key" %[1]q {
  name        = %[1]q
  type        = "reusable"
  auto_groups = %[2]s
}
`, rName, pair)
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), checkOrder(address, "auto_groups", first, second)),
		}}, importThenPlanIgnoring(config, address, nil, "key", "expiry_seconds")...),
			dataSourceSorted(config, fmt.Sprintf(`
data "netbird_setup_key" "read" {
  id = netbird_setup_key.%s.id
}
`, rName), "data.netbird_setup_key.read", []string{"auto_groups"}, first, second)),
	})
}

func Test_User_ImportKeepsAutoGroupOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_user." + rName
	config := testUserResource(rName, pair, "false", "user") + "\n"
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), checkOrder(address, "auto_groups", first, second)),
		}}, importThenPlan(config, address, nil)...),
			dataSourceSorted(config, fmt.Sprintf(`
data "netbird_user" "read" {
  id = netbird_user.%s.id
}
`, rName), "data.netbird_user.read", []string{"auto_groups"}, first, second)),
	})
}

func Test_NameserverGroup_ImportKeepsListOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "ns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_nameserver_group." + rName
	domains := []string{"b-" + rName + ".example.com", "a-" + rName + ".example.com"}
	config := fmt.Sprintf(`resource "netbird_nameserver_group" %[1]q {
  name    = %[1]q
  primary = false
  domains = [%[2]q, %[3]q]
  groups  = %[4]s
  nameservers = [
    {
      ip      = "8.8.8.8"
      ns_type = "udp"
      port    = 53
    }
  ]
}
`, rName, domains[0], domains[1], pair)
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				testRecordID(address, &createdID),
				checkOrder(address, "groups", first, second),
				checkOrder(address, "domains", domains[0], domains[1]),
			),
		}}, importThenPlan(config, address, nil)...),
			resource.TestStep{
				Config: config + fmt.Sprintf(`
data "netbird_nameserver_group" "read" {
  id = netbird_nameserver_group.%s.id
}
`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkOrder("data.netbird_nameserver_group.read", "groups", second, first),
					checkOrder("data.netbird_nameserver_group.read", "domains", domains[1], domains[0]),
				),
			}),
	})
}

// Test_DNSSettings_KeepsDisabledGroupOrder: the DNS settings cannot be
// imported, but they read the order NetBird holds as the others do; the data
// source sorts.
func Test_DNSSettings_KeepsDisabledGroupOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	address := "netbird_dns_settings." + rName
	config := testDNSSettingsResource(rName, pair) + "\n"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					checkOrder(address, "disabled_management_groups", first, second),
					func(*terraform.State) error {
						settings, err := testClient().DNS.GetSettings(context.Background())
						if err != nil {
							return err
						}
						if !slices.Equal(settings.DisabledManagementGroups, []string{first, second}) {
							return fmt.Errorf("NetBird holds %v, want [%s %s]", settings.DisabledManagementGroups, first, second)
						}
						return nil
					},
				),
			},
			dataSourceSorted(config, `
data "netbird_dns_settings" "read" {}
`, "data.netbird_dns_settings.read", []string{"disabled_management_groups"}, first, second),
			{Config: testDNSSettingsResource(rName, "[]")},
		},
	})
}

// testPolicyIDListsConfig is a policy with two posture checks, and rule
// groups as given.
func testPolicyIDListsConfig(rName, groups string) string {
	return fmt.Sprintf(`resource "netbird_posture_check" "%[1]s_a" {
  name = "%[1]s-a"
  netbird_version_check {
    min_version = "0.40.0"
  }
}

resource "netbird_posture_check" "%[1]s_b" {
  name = "%[1]s-b"
  netbird_version_check {
    min_version = "0.41.0"
  }
}

resource "netbird_policy" %[1]q {
  name                  = %[1]q
  enabled               = true
  source_posture_checks = reverse(sort([netbird_posture_check.%[1]s_a.id, netbird_posture_check.%[1]s_b.id]))

  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "tcp"
    sources       = %[2]s
    destinations  = %[2]s
  }
}
`, rName, groups)
}

func Test_Policy_ImportKeepsIDOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	config := testPolicyIDListsConfig(rName, pair)
	var createdID string
	dsAddress := "data.netbird_policy.read"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				testRecordID(address, &createdID),
				checkDescending(address, "source_posture_checks"),
				checkOrder(address, "rule.0.sources", first, second),
				checkOrder(address, "rule.0.destinations", first, second),
			),
		}}, importThenPlan(config, address, nil)...),
			resource.TestStep{
				Config: config + fmt.Sprintf(`
data "netbird_policy" "read" {
  id = netbird_policy.%s.id
}
`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkAscending(dsAddress, "source_posture_checks"),
					checkOrder(dsAddress, "rule.0.sources", second, first),
					checkOrder(dsAddress, "rule.0.destinations", second, first),
				),
			}),
	})
}

// Test_Policy_ReorderOnlyNotStored: NetBird compares a policy's ID lists
// ignoring their order and skips a write that changes only the order
// (Policy.Equal, SavePolicy; v0.85.2 and v0.84.1), and answers with the
// request. The apply warns and the state holds the new order until the next
// refresh, which reads NetBird's old order, as an import does; the plan then
// shows the reorder again. The test notices when NetBird starts storing the
// new order.
func Test_Policy_ReorderOnlyNotStored(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	reordered := fmt.Sprintf("[%q, %q]", second, first)
	rName := "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	var createdID string
	serverOrder := func(want ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			policy, err := testClient().Policies.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			var got []string
			if policy.Rules[0].Sources != nil {
				for _, g := range *policy.Rules[0].Sources {
					got = append(got, g.Id)
				}
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("NetBird holds sources %v, want %v", got, want)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testPolicyIDListsConfig(rName, pair),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), serverOrder(first, second)),
			},
			{
				// The update plans and applies; NetBird keeps the old order.
				// The refresh after it reads NetBird's order, so the plan
				// shows the reorder again (#254).
				Config: testPolicyIDListsConfig(rName, reordered),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkOrder(address, "rule.0.sources", second, first),
					serverOrder(first, second),
				),
				ExpectNonEmptyPlan: true,
			},
			{Config: testPolicyIDListsConfig(rName, reordered), PlanOnly: true, ExpectNonEmptyPlan: true},
			// Configured in NetBird's order, the difference clears: the
			// refreshed plan is empty.
			{
				Config:           testPolicyIDListsConfig(rName, pair),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				ResourceName: address,
				ImportState:  true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected one imported policy, found %d", len(states))
					}
					got := []string{states[0].Attributes["rule.0.sources.0"], states[0].Attributes["rule.0.sources.1"]}
					if !slices.Equal(got, []string{first, second}) {
						return fmt.Errorf("the import read sources %v, want NetBird's order [%s %s]", got, first, second)
					}
					return nil
				},
			},
			{
				// The advice of the warning: changed with another attribute,
				// the new order is stored.
				Config: strings.Replace(testPolicyIDListsConfig(rName, reordered), "  enabled               = true\n",
					"  enabled               = true\n  description           = \"reordered\"\n", 1),
				Check: serverOrder(second, first),
			},
		},
	})
}

// Test_Group_ImportKeepsResourceOrder covers a group's resources, which
// NetBird keeps in the order given. Its peers stay sorted: NetBird returns
// them in an order of its own.
func Test_Group_ImportKeepsResourceOrder(t *testing.T) {
	testE2E(t)
	rName := "grp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	resources := fmt.Sprintf(`resource "netbird_network_resource" "%[1]s_a" {
  network_id = %[2]q
  address    = "10.76.1.1/32"
  name       = "%[1]s-a"
}

resource "netbird_network_resource" "%[1]s_b" {
  network_id = %[2]q
  address    = "10.76.1.2/32"
  name       = "%[1]s-b"
}
`, rName, e2eNetworkID())
	group := func(list string) string {
		return resources + fmt.Sprintf(`
resource "netbird_group" %[1]q {
  name      = %[1]q
  resources = %[2]s
}
`, rName, list)
	}
	config := group(fmt.Sprintf("reverse(sort([netbird_network_resource.%[1]s_a.id, netbird_network_resource.%[1]s_b.id]))", rName))
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), checkDescending(address, "resources")),
		}}, importThenPlan(config, address, nil)...),
			resource.TestStep{
				Config: config + fmt.Sprintf(`
data "netbird_group" "read" {
  id = netbird_group.%s.id
}
`, rName),
				Check: checkAscending("data.netbird_group.read", "resources"),
			},
			// The advice of the warning: changed with the name, the new
			// order is stored.
			resource.TestStep{
				Config: strings.Replace(group(fmt.Sprintf("sort([netbird_network_resource.%[1]s_a.id, netbird_network_resource.%[1]s_b.id])", rName)),
					fmt.Sprintf("name      = %q", rName), fmt.Sprintf("name      = %q", rName+"-renamed"), 1),
				Check: func(*terraform.State) error {
					stored, err := testClient().Groups.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					var got []string
					for _, res := range stored.Resources {
						got = append(got, res.Id)
					}
					if !slices.IsSorted(got) || len(got) != 2 {
						return fmt.Errorf("NetBird holds the resources in another order than the configured ascending one")
					}
					return nil
				},
			},
			// NetBird refuses to delete a group that holds resources.
			resource.TestStep{Config: group("[]")}),
	})
}

func Test_AgentNetworkPolicy_ImportKeepsListOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_policy." + rName
	config := fmt.Sprintf(`resource "netbird_agent_network_provider" "%[1]s_a" {
  provider_id  = "openai_api"
  name         = "%[1]s-a"
  upstream_url = %[2]q
  api_key      = "sk-acc-test"
}

resource "netbird_agent_network_provider" "%[1]s_b" {
  provider_id  = "openai_api"
  name         = "%[1]s-b"
  upstream_url = %[2]q
  api_key      = "sk-acc-test"
}

resource "netbird_agent_network_guardrail" "%[1]s_a" {
  name = "%[1]s-a"
  model_allowlist = {
    enabled = true
    models  = ["gpt-4.1"]
  }
  prompt_capture = {
    enabled = false
  }
}

resource "netbird_agent_network_guardrail" "%[1]s_b" {
  name = "%[1]s-b"
  model_allowlist = {
    enabled = true
    models  = ["gpt-4.1"]
  }
  prompt_capture = {
    enabled = false
  }
}

resource "netbird_agent_network_policy" %[1]q {
  name                     = %[1]q
  source_groups            = %[3]s
  destination_provider_ids = reverse(sort([netbird_agent_network_provider.%[1]s_a.id, netbird_agent_network_provider.%[1]s_b.id]))
  guardrail_ids            = reverse(sort([netbird_agent_network_guardrail.%[1]s_a.id, netbird_agent_network_guardrail.%[1]s_b.id]))

  token_limit = {
    enabled        = true
    group_cap      = 1000000
    window_seconds = 86400
  }
}
`, rName, e2eUpstreamURL(), pair)
	var createdID string
	dsAddress := "data.netbird_agent_network_policy.read"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetPolicy, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				testRecordID(address, &createdID),
				checkOrder(address, "source_groups", first, second),
				checkDescending(address, "destination_provider_ids"),
				checkDescending(address, "guardrail_ids"),
			),
		}}, importThenPlan(config, address, nil)...),
			resource.TestStep{
				Config: config + fmt.Sprintf(`
data "netbird_agent_network_policy" "read" {
  id = netbird_agent_network_policy.%s.id
}
`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkOrder(dsAddress, "source_groups", second, first),
					checkAscending(dsAddress, "destination_provider_ids"),
					checkAscending(dsAddress, "guardrail_ids"),
				),
			}),
	})
}

func Test_ReverseProxyService_ImportKeepsDistributionGroupOrder(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	pair, first, second := unsortedPair()
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	config := fmt.Sprintf(`resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[2]q

  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    bearer_auth = {
      enabled             = true
      distribution_groups = %[4]s
    }
  }
}
`, rName, rName+"."+cluster.Address, testPeerID(t, "peer1"), pair)
	var createdID string
	attr := "auth.bearer_auth.distribution_groups"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				testRecordID(address, &createdID),
				checkOrder(address, attr, first, second),
				func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if svc.Auth.BearerAuth == nil || svc.Auth.BearerAuth.DistributionGroups == nil ||
						!slices.Equal(*svc.Auth.BearerAuth.DistributionGroups, []string{first, second}) {
						return fmt.Errorf("NetBird holds bearer auth %+v, want groups [%s %s]", svc.Auth.BearerAuth, first, second)
					}
					return nil
				},
			),
		}}, importThenPlan(config, address, nil)...),
			dataSourceSorted(config, fmt.Sprintf(`
data "netbird_reverse_proxy_service" "read" {
  id = netbird_reverse_proxy_service.%s.id
}
`, rName), "data.netbird_reverse_proxy_service.read", []string{attr}, first, second)),
	})
}
