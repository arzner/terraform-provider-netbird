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
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Routes.Get, &createdID),
				Steps: append([]resource.TestStep{{
					Config: config,
					Check:  resource.ComposeAggregateTestCheckFunc(checks...),
				}}, importThenPlan(config, address, nil)...),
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
		}}, importThenPlan(config, address, func(*terraform.State) (string, error) {
			return e2eNetworkID() + "/" + createdID, nil
		})...),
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
		Steps: append([]resource.TestStep{{
			Config: config,
			Check:  resource.ComposeAggregateTestCheckFunc(checks...),
		}}, importThenPlan(config, address, func(*terraform.State) (string, error) { return env.AccountID, nil })...),
	})
}
