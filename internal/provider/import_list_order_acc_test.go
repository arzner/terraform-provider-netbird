//go:build e2e

package provider

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Lists of group IDs (and a route's domains) that the server stores in the
// order it was given read back in that order after an import, so a
// configuration that lists them unsorted plans nothing (#76). Each test
// writes its lists in an order that does not sort, imports the object over
// its state and plans again.

// unsortedPair is two group IDs in an order that does not sort, as HCL.
func unsortedPair() (hcl string, first, second string) {
	ids := []string{e2eGroupAllID(), e2eGroupNotAllID()}
	slices.Sort(ids)
	return fmt.Sprintf("[%q, %q]", ids[1], ids[0]), ids[1], ids[0]
}

// importThenPlan are the steps after the one that creates the object: an
// import checked against the state, and an import block planned with the
// same configuration, which must import and change nothing.
func importThenPlan(config, address string, importID resource.ImportStateIdFunc) []resource.TestStep {
	return []resource.TestStep{
		{ResourceName: address, ImportState: true, ImportStateVerify: true, ImportStateIdFunc: importID},
		{
			Config: config, ResourceName: address, ImportState: true, ImportStateIdFunc: importID,
			ImportStateKind: resource.ImportBlockWithID,
		},
	}
}

// dataSourceSorted is a step that reads the object through its data source,
// whose lists stay sorted: it has no prior order, and an index into a list
// keeps its meaning across versions.
func dataSourceSorted(config, dataSource, address string, attrs []string, first, second string) resource.TestStep {
	checks := []resource.TestCheckFunc{}
	for _, attr := range attrs {
		// first sorts after second.
		checks = append(checks, checkOrder(address, attr, second, first))
	}
	return resource.TestStep{Config: config + dataSource, Check: resource.ComposeAggregateTestCheckFunc(checks...)}
}

// checkOrder checks that the list at attr holds first, then second, in the
// state.
func checkOrder(address, attr, first, second string) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(address, attr+".#", "2"),
		resource.TestCheckResourceAttr(address, attr+".0", first),
		resource.TestCheckResourceAttr(address, attr+".1", second),
	)
}

func Test_Route_ImportKeepsListOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	for _, tc := range []struct {
		name, network, domains string
		attrs                  []string
	}{
		{name: "network", network: `"10.76.0.0/24"`, domains: `null`, attrs: []string{"groups", "peer_groups", "access_control_groups"}},
		{name: "domains", network: `null`, domains: `["b76.example.com", "a76.example.com"]`, attrs: []string{"groups", "peer_groups"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_route." + rName
			aclGroups := `null`
			if slices.Contains(tc.attrs, "access_control_groups") {
				aclGroups = pair
			}
			config := fmt.Sprintf(`resource "netbird_route" %[1]q {
  network_id            = %[1]q
  groups                = %[2]s
  peer_groups           = %[2]s
  access_control_groups = %[3]s
  network               = %[4]s
  domains               = %[5]s
}
`, rName, pair, aclGroups, tc.network, tc.domains)
			checks := []resource.TestCheckFunc{}
			for _, attr := range tc.attrs {
				checks = append(checks, checkOrder(address, attr, first, second))
			}
			if tc.domains != `null` {
				checks = append(checks, checkOrder(address, "domains", "b76.example.com", "a76.example.com"))
			}
			var createdID string
			checks = append(checks, testRecordID(address, &createdID), func(*terraform.State) error {
				route, err := testClient().Routes.Get(context.Background(), createdID)
				if err != nil {
					return err
				}
				// The premise: the server keeps the order it was given.
				if !slices.Equal(route.Groups, []string{first, second}) || route.PeerGroups == nil ||
					!slices.Equal(*route.PeerGroups, []string{first, second}) {
					return fmt.Errorf("the server holds groups %v and peer groups %v, want [%s %s]", route.Groups, route.PeerGroups, first, second)
				}
				return nil
			})
			read := dataSourceSorted(config, fmt.Sprintf(`
data "netbird_route" "read" {
  id = netbird_route.%s.id
}
`, rName), "data.netbird_route.read", tc.attrs, first, second)
			if tc.domains != `null` {
				// Configured b76, a76; the data source sorts them.
				read.Check = resource.ComposeAggregateTestCheckFunc(read.Check,
					checkOrder("data.netbird_route.read", "domains", "a76.example.com", "b76.example.com"))
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Routes.Get, &createdID),
				Steps: append(append([]resource.TestStep{{
					Config: config,
					Check:  resource.ComposeAggregateTestCheckFunc(checks...),
				}}, importThenPlan(config, address, nil)...),
					read),
			})
		})
	}
}

func Test_NetworkRouter_ImportKeepsPeerGroupOrder(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	rName := "nro" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_network_router." + rName
	config := testNetworkRouterResource(rName, e2eNetworkID(), pair)
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(func(ctx context.Context, id string) (*api.NetworkRouter, error) {
			return testClient().Networks.Routers(e2eNetworkID()).Get(ctx, id)
		}, &createdID),
		Steps: append([]resource.TestStep{{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				testRecordID(address, &createdID),
				checkOrder(address, "peer_groups", first, second),
			),
		}}, append(importThenPlan(config, address, func(*terraform.State) (string, error) {
			return e2eNetworkID() + "/" + createdID, nil
		}), dataSourceSorted(config, fmt.Sprintf(`
data "netbird_network_router" "read" {
  network_id = %q
  id         = netbird_network_router.%s.id
}
`, e2eNetworkID(), rName), "data.netbird_network_router.read", []string{"peer_groups"}, first, second))...),
	})
}

// Test_NetworkRouter_ReorderOnlyNotStored: NetBird compares a router's peer
// groups ignoring their order and skips a write that changes only the order
// (NetworkRouter.Equal, UpdateNetworkRouter; v0.85.2 and v0.84.1), and
// answers with the request. The state then holds the new order while the
// server keeps the old one, which an import reads. The provider documents
// this; the test notices when NetBird starts storing the new order.
func Test_NetworkRouter_ReorderOnlyNotStored(t *testing.T) {
	testE2E(t)
	pair, first, second := unsortedPair()
	reordered := fmt.Sprintf("[%q, %q]", second, first)
	rName := "nro" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_network_router." + rName
	var createdID string
	serverOrder := func(want ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			router, err := testClient().Networks.Routers(e2eNetworkID()).Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if router.PeerGroups == nil || !slices.Equal(*router.PeerGroups, want) {
				return fmt.Errorf("the server holds peer groups %v, want %v", router.PeerGroups, want)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(func(ctx context.Context, id string) (*api.NetworkRouter, error) {
			return testClient().Networks.Routers(e2eNetworkID()).Get(ctx, id)
		}, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testNetworkRouterResource(rName, e2eNetworkID(), pair),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), serverOrder(first, second)),
			},
			{
				// The update plans and applies; NetBird keeps the old order.
				Config: testNetworkRouterResource(rName, e2eNetworkID(), reordered),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkOrder(address, "peer_groups", second, first),
					serverOrder(first, second),
				),
				// The refresh after the apply reads NetBird's order (#254).
				ExpectNonEmptyPlan: true,
			},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return e2eNetworkID() + "/" + createdID, nil },
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected one imported router, found %d", len(states))
					}
					got := []string{states[0].Attributes["peer_groups.0"], states[0].Attributes["peer_groups.1"]}
					if !slices.Equal(got, []string{first, second}) {
						return fmt.Errorf("the import read peer groups %v, want the server's order [%s %s]", got, first, second)
					}
					return nil
				},
			},
		},
	})
}

func Test_Account_ImportKeepsGroupOrder(t *testing.T) {
	env := testE2E(t)
	pair, first, second := unsortedPair()
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	address := "netbird_account_settings." + rName
	keys := []string{"jwt_allow_groups", "network_range_v6", "ipv6_enabled_groups", "peer_expose_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	config := fmt.Sprintf(`resource "netbird_account_settings" %q {
  jwt_allow_groups            = %[2]s
  network_range_v6            = "fd00:7676::/64"
  ipv6_enabled_groups         = %[2]s
  peer_expose_groups          = %[2]s
}
`, rName, pair)
	// Not network_traffic_logs_groups: a self-hosted server does not store it
	// (Settings.Extra.FlowGroups is gorm:"-"), so it stays sorted.
	attrs := []string{"jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups"}
	checks := []resource.TestCheckFunc{}
	for _, attr := range attrs {
		checks = append(checks, checkOrder(address, attr, first, second))
	}
	checks = append(checks, func(*terraform.State) error {
		settings, err := testAccountSettings(env.AccountID)
		if err != nil {
			return err
		}
		want := []string{first, second}
		if !slices.Equal(valOr(settings.JwtAllowGroups, nil), want) || !slices.Equal(valOr(settings.Ipv6EnabledGroups, nil), want) ||
			!slices.Equal(settings.PeerExposeGroups, want) {
			return fmt.Errorf("the server holds jwt %v, ipv6 %v, expose %v, want %v",
				settings.JwtAllowGroups, settings.Ipv6EnabledGroups, settings.PeerExposeGroups, want)
		}
		return nil
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: append(append([]resource.TestStep{{
			Config: config,
			Check:  resource.ComposeAggregateTestCheckFunc(checks...),
		}}, importThenPlan(config, address, func(*terraform.State) (string, error) { return env.AccountID, nil })...),
			dataSourceSorted(config, fmt.Sprintf(`
data "netbird_account_settings" "read" {
  depends_on = [netbird_account_settings.%s]
}
`, rName), "data.netbird_account_settings.read", attrs, first, second)),
	})
}
