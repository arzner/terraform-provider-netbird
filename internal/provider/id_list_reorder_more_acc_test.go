//go:build e2e

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The lists of routes, network routers, budget rules, account settings and
// reverse proxy services that NetBird keeps in the order given follow the
// rule of the other ID lists (#242, #253): the update compares NetBird's
// order with the record of the refresh by position, and a refresh takes
// NetBird's order when the record does not back the state's, so a reorder by
// another client neither slips past a saved plan nor puts a foreign ID at an
// index ignore_changes keeps (#254). Each test runs reorderCase.

// ignoreIndex0 is the lifecycle block that keeps index 0 of attr, empty
// without ignore.
func ignoreIndex0(attr string, ignore bool) string {
	if !ignore {
		return ""
	}
	return fmt.Sprintf("lifecycle { ignore_changes = [%s[0]] }", attr)
}

// routeListSpec is the reorderSpec of one of a route's lists: group IDs,
// or domains for domains.
func routeListSpec(rName, attr string) reorderSpec {
	update := func(id string, change func(*api.RouteRequest)) error {
		r, err := testClient().Routes.Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.RouteRequest{
			NetworkId: r.NetworkId, Description: r.Description, Enabled: r.Enabled, Groups: r.Groups,
			Masquerade: r.Masquerade, Metric: r.Metric, Domains: r.Domains, PeerGroups: r.PeerGroups,
			KeepRoute: r.KeepRoute, AccessControlGroups: r.AccessControlGroups, SkipAutoApply: r.SkipAutoApply,
		}
		if r.Domains == nil || len(*r.Domains) == 0 {
			req.Network = r.Network
		}
		change(&req)
		_, err = testClient().Routes.Update(context.Background(), id, req)
		return err
	}
	return reorderSpec{
		address: "netbird_route." + rName, attr: attr,
		config: func(list string, ignore bool) string {
			lists := map[string]string{
				"groups": fmt.Sprintf("[%q]", e2eGroupAllID()), "peer_groups": fmt.Sprintf("[%q]", e2eGroupAllID()),
				"access_control_groups": "null", "domains": "null",
			}
			lists[attr] = list
			// A network unique per test: NetBird refuses a second route to
			// one network for the same peer group.
			network := fmt.Sprintf(`"10.%d.%d.0/24"`, 200+len(attr), int(rName[1])%250)
			if attr == "domains" {
				network = "null"
			}
			return fmt.Sprintf(`resource "netbird_route" %[1]q {
  network_id            = %[1]q
  network               = %[2]s
  domains               = %[3]s
  groups                = %[4]s
  peer_groups           = %[5]s
  access_control_groups = %[6]s
  %[7]s
}
`, rName, network, lists["domains"], lists["groups"], lists["peer_groups"], lists["access_control_groups"], ignoreIndex0(attr, ignore))
		},
		get: func(id string) ([]string, error) {
			r, err := testClient().Routes.Get(context.Background(), id)
			if err != nil {
				return nil, err
			}
			switch attr {
			case "groups":
				return r.Groups, nil
			case "peer_groups":
				return idsOf(r.PeerGroups), nil
			case "domains":
				return idsOf(r.Domains), nil
			}
			return idsOf(r.AccessControlGroups), nil
		},
		set: func(id string, v []string) error {
			return update(id, func(req *api.RouteRequest) {
				switch attr {
				case "groups":
					req.Groups = v
				case "peer_groups":
					req.PeerGroups = &v
				case "domains":
					req.Domains = &v
				default:
					req.AccessControlGroups = &v
				}
			})
		},
		destroy: func(id *string) resource.TestCheckFunc { return testCheckGone(testClient().Routes.Get, id) },
	}
}

func Test_IDListOrder_RouteReorderAfterPlan(t *testing.T) {
	testE2E(t)
	for _, attr := range []string{"groups", "peer_groups", "access_control_groups", "domains"} {
		t.Run(attr, func(t *testing.T) {
			rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			ids := testGroupTriple(t, rName)
			if attr == "domains" {
				low := strings.ToLower(rName)
				ids = []string{"a." + low + ".example.com", "b." + low + ".example.com", "c." + low + ".example.com"}
			}
			reorderCase(t, ids, routeListSpec(rName, attr))
		})
	}
}

// networkRouterListSpec is the reorderSpec of a router's peer groups.
// NetBird does not store a reorder alone (NetworkRouter.Equal), so the other
// client also flips masquerade, and the configuration with ignore sets it
// to what the other client writes first, so the shared check lets it
// through as the planned value.
func networkRouterListSpec(rName string) reorderSpec {
	netID := e2eNetworkID()
	routers := func() *netbird.NetworkRoutersAPI { return testClient().Networks.Routers(netID) }
	return reorderSpec{
		address: "netbird_network_router." + rName, attr: "peer_groups",
		config: func(list string, ignore bool) string {
			return fmt.Sprintf(`resource "netbird_network_router" %[1]q {
  network_id  = %[2]q
  masquerade  = %[3]t
  peer_groups = %[4]s
  %[5]s
}
`, rName, netID, ignore, list, ignoreIndex0("peer_groups", ignore))
		},
		get: func(id string) ([]string, error) {
			r, err := routers().Get(context.Background(), id)
			if err != nil {
				return nil, err
			}
			return idsOf(r.PeerGroups), nil
		},
		set: func(id string, v []string) error {
			r, err := routers().Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = routers().Update(context.Background(), id, api.NetworkRouterRequest{
				Enabled: r.Enabled, Masquerade: !r.Masquerade, Metric: r.Metric, Peer: r.Peer, PeerGroups: &v})
			return err
		},
		destroy: func(id *string) resource.TestCheckFunc {
			return testCheckGone(func(ctx context.Context, id string) (*api.NetworkRouter, error) { return routers().Get(ctx, id) }, id)
		},
	}
}

func Test_IDListOrder_NetworkRouterReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "nro" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	reorderCase(t, testGroupTriple(t, rName), networkRouterListSpec(rName))
}

// budgetRuleListSpec is the reorderSpec of a budget rule's target_groups or
// target_users.
func budgetRuleListSpec(rName, attr string) reorderSpec {
	return reorderSpec{
		address: "netbird_agent_network_budget_rule." + rName, attr: attr,
		config: func(list string, ignore bool) string {
			return fmt.Sprintf(`resource "netbird_agent_network_budget_rule" %[1]q {
  name = %[1]q
  %[2]s = %[3]s
  token_limit = {
    enabled        = true
    user_cap       = 1000000
    window_seconds = 86400
  }
  %[4]s
}
`, rName, attr, list, ignoreIndex0(attr, ignore))
		},
		get: func(id string) ([]string, error) {
			r, err := testAgentNetworkClient().GetBudgetRule(context.Background(), id)
			if err != nil {
				return nil, err
			}
			if attr == "target_users" {
				return r.TargetUsers, nil
			}
			return r.TargetGroups, nil
		},
		set: func(id string, v []string) error {
			r, err := testAgentNetworkClient().GetBudgetRule(context.Background(), id)
			if err != nil {
				return err
			}
			req := api.AgentNetworkBudgetRuleRequest{Name: r.Name, Enabled: &r.Enabled, TargetGroups: &r.TargetGroups, TargetUsers: &r.TargetUsers, Limits: r.Limits}
			if attr == "target_users" {
				req.TargetUsers = &v
			} else {
				req.TargetGroups = &v
			}
			_, err = testAgentNetworkClient().UpdateBudgetRule(context.Background(), id, req)
			return err
		},
		destroy: func(id *string) resource.TestCheckFunc {
			return testCheckGone(testAgentNetworkClient().GetBudgetRule, id)
		},
	}
}

func Test_IDListOrder_BudgetRuleReorderAfterPlan(t *testing.T) {
	testE2E(t)
	for _, attr := range []string{"target_groups", "target_users"} {
		t.Run(attr, func(t *testing.T) {
			rName := "anbud" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			ids := testGroupTriple(t, rName)
			if attr == "target_users" {
				ids = []string{testServiceUser(t, rName+"a", "user"), testServiceUser(t, rName+"b", "user"), testServiceUser(t, rName+"c", "user")}
				slices.Sort(ids)
			}
			reorderCase(t, ids, budgetRuleListSpec(rName, attr))
		})
	}
}

// reverseProxyListSpec is the reorderSpec of a service's access_groups or
// its bearer auth's distribution_groups.
func reverseProxyListSpec(rName, domain, peerID, attr string) reorderSpec {
	return reorderSpec{
		address: "netbird_reverse_proxy_service." + rName, attr: attr,
		config: func(list string, ignore bool) string {
			access, auth := "", "auth = {}"
			if attr == "access_groups" {
				access = "private       = true\n  access_groups = " + list
			} else {
				auth = fmt.Sprintf("auth = {\n    bearer_auth = {\n      enabled             = true\n      distribution_groups = %s\n    }\n  }", list)
			}
			return fmt.Sprintf(`resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[2]q
  mode   = "http"
  %[3]s
  targets = [{
    target_id   = %[4]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]
  %[5]s
  %[6]s
}
`, rName, domain, access, peerID, auth, ignoreIndex0(attr, ignore))
		},
		get: func(id string) ([]string, error) {
			s, err := testClient().ReverseProxyServices.Get(context.Background(), id)
			if err != nil {
				return nil, err
			}
			if attr == "access_groups" {
				return idsOf(s.AccessGroups), nil
			}
			if s.Auth.BearerAuth == nil {
				return nil, nil
			}
			return idsOf(s.Auth.BearerAuth.DistributionGroups), nil
		},
		set: func(id string, v []string) error {
			return changeServiceOutside(context.Background(), id, func(r *api.ServiceRequest) {
				if attr == "access_groups" {
					r.AccessGroups = &v
				} else {
					r.Auth.BearerAuth.DistributionGroups = &v
				}
			})
		},
		destroy: func(id *string) resource.TestCheckFunc {
			return testCheckGone(testClient().ReverseProxyServices.Get, id)
		},
	}
}

func Test_IDListOrder_ReverseProxyServiceReorderAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for _, attr := range []string{"access_groups", "auth.bearer_auth.distribution_groups"} {
		t.Run(attr, func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			reorderCase(t, testGroupTriple(t, rName), reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, attr))
		})
	}
}

// accountSettingsListSpec is the reorderSpec of one of the account's group
// lists.
func accountSettingsListSpec(accountID, attr string) reorderSpec {
	return reorderSpec{
		address: "netbird_account_settings.test", attr: attr, noID: true,
		config: func(list string, ignore bool) string {
			extra := ""
			if attr == "ipv6_enabled_groups" {
				extra = `network_range_v6 = "fd00:7654::/64"`
			}
			return fmt.Sprintf("resource \"netbird_account_settings\" \"test\" {\n  %s = %s\n  %s\n  %s\n}\n", attr, list, extra, ignoreIndex0(attr, ignore))
		},
		get: func(string) ([]string, error) {
			s, err := testAccountSettings(accountID)
			if err != nil {
				return nil, err
			}
			switch attr {
			case "jwt_allow_groups":
				return idsOf(s.JwtAllowGroups), nil
			case "ipv6_enabled_groups":
				return idsOf(s.Ipv6EnabledGroups), nil
			}
			return s.PeerExposeGroups, nil
		},
		set: func(_ string, v []string) error {
			s, err := testAccountSettings(accountID)
			if err != nil {
				return err
			}
			switch attr {
			case "jwt_allow_groups":
				s.JwtAllowGroups = &v
			case "ipv6_enabled_groups":
				s.Ipv6EnabledGroups = &v
			default:
				s.PeerExposeGroups = v
			}
			_, err = testClient().Accounts.Update(context.Background(), accountID, api.AccountRequest{Settings: s})
			return err
		},
	}
}

func Test_AccountSettings_IDListOrderReorderAfterPlan(t *testing.T) {
	env := testE2E(t)
	keys := []string{"jwt_allow_groups", "network_range_v6", "ipv6_enabled_groups", "peer_expose_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	for _, attr := range []string{"jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups"} {
		t.Run(attr, func(t *testing.T) {
			ids := testGroupTriple(t, "acc"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha))
			// Before the groups are deleted (cleanups run last first).
			t.Cleanup(func() {
				if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
					t.Errorf("could not restore the account settings: %v", err)
				}
			})
			reorderCase(t, ids, accountSettingsListSpec(env.AccountID, attr))
		})
	}
}

// Test_IDListOrder_OldStateReorderedOutside: a state written by v0.2.0
// (sorted lists, no record) where another client then reorders a list. The
// first refresh with this version has no record, so it reads NetBird's
// order: with ignore_changes on index 0 the plan keeps the ID NetBird holds
// there instead of writing the state's and dropping it (#254).
func Test_IDListOrder_OldStateReorderedOutside(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	env := testE2E(t)
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	keys := []string{"jwt_allow_groups", "network_range_v6", "ipv6_enabled_groups", "peer_expose_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	type tc struct {
		name string
		spec func(rName string, ids []string) reorderSpec
	}
	cases := []tc{
		{"network router", func(rName string, _ []string) reorderSpec { return networkRouterListSpec(rName) }},
		{"reverse proxy access_groups", func(rName string, _ []string) reorderSpec {
			return reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, "access_groups")
		}},
		{"reverse proxy distribution_groups", func(rName string, _ []string) reorderSpec {
			return reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, "auth.bearer_auth.distribution_groups")
		}},
	}
	for _, attr := range []string{"groups", "peer_groups", "access_control_groups", "domains"} {
		cases = append(cases, tc{"route " + attr, func(rName string, _ []string) reorderSpec { return routeListSpec(rName, attr) }})
	}
	for _, attr := range []string{"jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups"} {
		cases = append(cases, tc{"account settings " + attr, func(string, []string) reorderSpec { return accountSettingsListSpec(env.AccountID, attr) }})
	}
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: "registry.terraform.io/arzner/netbird", VersionConstraint: "0.2.0"}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rName := "o" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			ids := testGroupTriple(t, rName)
			if strings.HasSuffix(c.name, "domains") {
				low := strings.ToLower(rName)
				ids = []string{"a." + low + ".example.com", "b." + low + ".example.com", "c." + low + ".example.com"}
			}
			if strings.HasPrefix(c.name, "account settings") {
				t.Cleanup(func() { _ = restoreAccountSettingsRaw(env.AccountID, snapshot, keys) })
			}
			spec := c.spec(rName, ids)
			a, b, cc := ids[0], ids[1], ids[2]
			var id string
			record := testRecordID(spec.address, &id)
			if spec.noID {
				record = func(*terraform.State) error { return nil }
			}
			test := resource.TestCase{
				PreCheck: func() { testEnsureManagementRunning(t) },
				Steps: []resource.TestStep{
					{
						ExternalProviders: legacy,
						Config:            "terraform {\n  required_providers {\n    netbird = { source = \"arzner/netbird\" }\n  }\n}\n" + spec.config(hclList([]string{a, b}), false),
						Check:             record,
					},
					{
						ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
						PreConfig: func() {
							if err := spec.set(id, []string{b, a}); err != nil {
								t.Error(err)
							}
						},
						Config: spec.config(hclList([]string{a, cc}), true),
						Check: resource.ComposeAggregateTestCheckFunc(
							func(*terraform.State) error {
								got, err := spec.get(id)
								if err != nil {
									return err
								}
								if !slices.Equal(got, []string{b, cc}) {
									return fmt.Errorf("NetBird holds %s in another order or with other IDs than expected", spec.attr)
								}
								return nil
							},
							resource.TestCheckResourceAttr(spec.address, spec.attr+".0", b),
						),
					},
				},
			}
			if spec.destroy != nil {
				test.CheckDestroy = spec.destroy(&id)
			}
			resource.Test(t, test)
		})
	}
}

// Test_NetworkRouter_UpdateAfterOrderNotStored: NetBird skips a write that
// changes only the order of a router's peer groups (NetworkRouter.Equal) and
// answers with the request. After such a write the state holds the planned
// [B, A] and NetBird [A, B]; the record of the write is never trusted, so
// every refresh reads NetBird's order and the plan shows the reorder again
// (#254). A saved plan that also sets masquerade, applied after another
// client set the same value, is such a write too. Configured in NetBird's
// order, the difference clears; an ignore_changes index keeps NetBird's
// element, not the one of the unstored order.
func Test_NetworkRouter_UpdateAfterOrderNotStored(t *testing.T) {
	testE2E(t)
	rName := "nro" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupPair(t, rName)
	slices.Sort(ids)
	a, b := ids[0], ids[1]
	c := testGroupPair(t, rName+"c")[0]
	netID := e2eNetworkID()
	routers := testClient().Networks.Routers(netID)
	config := func(masquerade bool, list ...string) string {
		return fmt.Sprintf(`resource "netbird_network_router" %[1]q {
  network_id  = %[2]q
  masquerade  = %[3]t
  peer_groups = %[4]s
}
`, rName, netID, masquerade, hclList(list))
	}
	ignoringFirst := func(list ...string) string {
		return fmt.Sprintf(`resource "netbird_network_router" %[1]q {
  network_id  = %[2]q
  masquerade  = true
  peer_groups = %[3]s
  lifecycle {
    ignore_changes = [peer_groups[0]]
  }
}
`, rName, netID, hclList(list))
	}
	var id string
	onServer := func(masquerade bool, want ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			r, err := routers.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if r.Masquerade != masquerade || !slices.Equal(idsOf(r.PeerGroups), want) {
				return fmt.Errorf("NetBird holds masquerade %t and the peer groups in another order or with other IDs than expected", r.Masquerade)
			}
			return nil
		}
	}
	address := "netbird_network_router." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(func(ctx context.Context, id string) (*api.NetworkRouter, error) { return routers.Get(ctx, id) }, &id),
		Steps: []resource.TestStep{
			{Config: config(false, a, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), onServer(false, a, b))},
			// NetBird keeps [A, B]; the refresh after the apply reads it.
			{Config: config(false, b, a), Check: onServer(false, a, b), ExpectNonEmptyPlan: true},
			{Config: config(false, b, a), PlanOnly: true, ExpectNonEmptyPlan: true},
			// Configured in NetBird's order, the difference clears: the
			// refreshed plan is empty.
			{
				Config:           config(false, a, b),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config: config(true, b, a),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						r, err := routers.Get(context.Background(), id)
						if err != nil {
							return err
						}
						_, err = routers.Update(context.Background(), id, api.NetworkRouterRequest{
							Enabled: r.Enabled, Masquerade: true, Metric: r.Metric, Peer: r.Peer, PeerGroups: r.PeerGroups})
						return err
					}),
				}},
				Check:              resource.ComposeAggregateTestCheckFunc(checkOrder(address, "peer_groups", b, a), onServer(true, a, b)),
				ExpectNonEmptyPlan: true,
			},
			// The state still holds the unstored [B, A]; the plan reads
			// NetBird's [A, B] and keeps its first element.
			{
				Config: ignoringFirst(b, c),
				Check:  resource.ComposeAggregateTestCheckFunc(checkOrder(address, "peer_groups", a, c), onServer(true, a, c)),
			},
			{Config: ignoringFirst(b, c), PlanOnly: true},
		},
	})
}
