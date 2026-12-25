//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/e2e/harness"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Left out of the configuration, an attribute keeps what NetBird holds on an
// update (#212): each case leaves the attributes out, changes them through
// the API, applies an unrelated change (a new name), and checks that NetBird
// still holds them and the next plan is empty.

type adoptedSpec struct {
	address string
	// config is the configuration with the given name and the attributes
	// under test left out.
	config func(name string) string
	a, b   string
	// change sets the attributes through the API; kept checks that the
	// server still holds what change set.
	change func(id string) error
	kept   func(id string) error
}

func adoptedCase(t *testing.T, spec adoptedSpec) {
	t.Helper()
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: spec.config(spec.a), Check: testRecordID(spec.address, &id)},
			{
				PreConfig: func() {
					if err := spec.change(id); err != nil {
						t.Fatal(err)
					}
				},
				Config: spec.config(spec.b),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(spec.address),
				}},
				Check: func(*terraform.State) error { return spec.kept(id) },
			},
			{Config: spec.config(spec.b), PlanOnly: true},
		},
	})
}

func Test_Adopted_Network(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	adoptedCase(t, adoptedSpec{
		address: "netbird_network." + rName,
		config: func(name string) string {
			return fmt.Sprintf("resource \"netbird_network\" %q {\n  name = %q\n}", rName, name)
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			n, err := testClient().Networks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = testClient().Networks.Update(context.Background(), id, api.NetworkRequest{Name: n.Name, Description: ptr("set elsewhere")})
			return err
		},
		kept: func(id string) error {
			n, err := testClient().Networks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if n.Description == nil || *n.Description != "set elsewhere" {
				return fmt.Errorf("description reset to %v", n.Description)
			}
			return nil
		},
	})
}

func Test_Adopted_NetworkResource(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	resources := testClient().Networks.Resources(e2eNetworkID())
	adoptedCase(t, adoptedSpec{
		address: "netbird_network_resource." + rName,
		config: func(name string) string {
			return testNetworkResourceResource(rName, e2eNetworkID(), "adopted.example.com", fmt.Sprintf("[%q]", e2eGroupNotAllID()), name)
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			r, err := resources.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = resources.Update(context.Background(), id, api.NetworkResourceRequest{
				Name: r.Name, Description: ptr("set elsewhere"), Address: r.Address, Enabled: false, Groups: resourceGroupIDs(r.Groups),
			})
			return err
		},
		kept: func(id string) error {
			r, err := resources.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if r.Enabled || r.Description == nil || *r.Description != "set elsewhere" {
				return fmt.Errorf("reset: enabled %v, description %v", r.Enabled, r.Description)
			}
			return nil
		},
	})
}

func Test_Adopted_NetworkRouter(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	netID := e2eNetworkID()
	routers := testClient().Networks.Routers(netID)
	// The router has no name: the unrelated change is its peer groups.
	adoptedCase(t, adoptedSpec{
		address: "netbird_network_router." + rName,
		config: func(group string) string {
			return fmt.Sprintf("resource \"netbird_network_router\" %q {\n  network_id  = %q\n  peer_groups = [%q]\n}", rName, netID, group)
		},
		a: e2eGroupNotAllID(), b: e2eGroupAllID(),
		change: func(id string) error {
			r, err := routers.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = routers.Update(context.Background(), id, api.NetworkRouterRequest{
				Enabled: false, Masquerade: false, Metric: 100, Peer: r.Peer, PeerGroups: r.PeerGroups,
			})
			return err
		},
		kept: func(id string) error {
			r, err := routers.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if r.Enabled || r.Masquerade || r.Metric != 100 {
				return fmt.Errorf("reset: enabled %v, masquerade %v, metric %d", r.Enabled, r.Masquerade, r.Metric)
			}
			return nil
		},
	})
}

func Test_Adopted_Route(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	adoptedCase(t, adoptedSpec{
		address: "netbird_route." + rName,
		config: func(netID string) string {
			return fmt.Sprintf(`resource "netbird_route" %q {
  network_id  = %q
  groups      = [%q]
  domains     = %s
  peer_groups = [%q]
}`, rName, netID, e2eGroupAllID(), testRouteDomains(rName), e2eGroupNotAllID())
		},
		a: rName, b: rName + "b",
		change: func(id string) error {
			r, err := testClient().Routes.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = testClient().Routes.Update(context.Background(), id, api.RouteRequest{
				NetworkId: r.NetworkId, Description: "set elsewhere", Enabled: false, Groups: r.Groups,
				Masquerade: false, Metric: 100, Domains: r.Domains, PeerGroups: r.PeerGroups,
				KeepRoute: false, AccessControlGroups: &[]string{e2eGroupNotAllID()}, SkipAutoApply: ptr(true),
			})
			return err
		},
		kept: func(id string) error {
			r, err := testClient().Routes.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if r.Description != "set elsewhere" || r.Enabled || r.Masquerade || r.Metric != 100 || r.KeepRoute ||
				r.AccessControlGroups == nil || len(*r.AccessControlGroups) != 1 || r.SkipAutoApply == nil || !*r.SkipAutoApply {
				return fmt.Errorf("reset: %+v", r)
			}
			return nil
		},
	})
}

func Test_Adopted_ExitNode(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 1)
	adoptedCase(t, adoptedSpec{
		address: "netbird_exit_node." + rName,
		config:  func(name string) string { return testExitNodeConfig(rName, name, "", peers...) },
		a:       rName, b: rName + "-b",
		change: func(id string) error {
			_, err := testExitNodesAPI().Update(context.Background(), id, api.ExitNodeRequest{Name: rName, Description: ptr("set elsewhere"),
				Enabled: false, AutoApply: ptr(false), Peers: []api.ExitNodePeer{{PeerId: peers[0], Metric: 100, Enabled: true}}})
			return err
		},
		kept: func(id string) error {
			n, err := testExitNodesAPI().Get(context.Background(), id)
			if err != nil {
				return err
			}
			if n.Enabled || n.AutoApply || valOr(n.Description, "") != "set elsewhere" {
				return fmt.Errorf("reset: %+v", n)
			}
			return nil
		},
	})
}

func Test_Adopted_NameserverGroup(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	adoptedCase(t, adoptedSpec{
		address: "netbird_nameserver_group." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_nameserver_group" %q {
  name        = %q
  primary     = true
  nameservers = [{ ip = "1.1.1.1" }]
  groups      = [%q]
}`, rName, name, e2eGroupAllID())
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = testClient().DNS.UpdateNameserverGroup(context.Background(), id, api.NameserverGroupRequest{
				Name: ns.Name, Description: "set elsewhere", Enabled: false, Groups: ns.Groups,
				Nameservers: ns.Nameservers, Primary: ns.Primary, Domains: ns.Domains, SearchDomainsEnabled: ns.SearchDomainsEnabled,
			})
			return err
		},
		kept: func(id string) error {
			ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
			if err != nil {
				return err
			}
			if ns.Description != "set elsewhere" || ns.Enabled {
				return fmt.Errorf("reset: description %q, enabled %v", ns.Description, ns.Enabled)
			}
			return nil
		},
	})
}

func Test_Adopted_DNSZoneAndRecord(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	var zoneID string
	adoptedCase(t, adoptedSpec{
		address: "netbird_dns_record." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_dns_zone" %[1]q {
  name                = %[2]q
  domain              = "%[1]s.local"
  distribution_groups = [%[3]q]
}

resource "netbird_dns_record" %[1]q {
  zone_id = netbird_dns_zone.%[1]s.id
  name    = "www.%[1]s.local"
  type    = "A"
  content = %[4]q
}`, rName, name, e2eGroupNotAllID(), map[bool]string{true: "10.0.0.1", false: "10.0.0.2"}[name == rName])
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			if err := testFindZoneInto(rName+".local", &zoneID); err != nil {
				return err
			}
			z, err := testClient().DNSZones.GetZone(context.Background(), zoneID)
			if err != nil {
				return err
			}
			if _, err := testClient().DNSZones.UpdateZone(context.Background(), zoneID, api.ZoneRequest{Name: z.Name, Domain: z.Domain,
				Enabled: ptr(false), DistributionGroups: z.DistributionGroups, EnableSearchDomain: true}); err != nil {
				return err
			}
			r, err := testClient().DNSZones.GetRecord(context.Background(), zoneID, id)
			if err != nil {
				return err
			}
			_, err = testClient().DNSZones.UpdateRecord(context.Background(), zoneID, id,
				api.DNSRecordRequest{Name: r.Name, Type: r.Type, Content: r.Content, Ttl: 600})
			return err
		},
		kept: func(id string) error {
			z, err := testClient().DNSZones.GetZone(context.Background(), zoneID)
			if err != nil {
				return err
			}
			r, err := testClient().DNSZones.GetRecord(context.Background(), zoneID, id)
			if err != nil {
				return err
			}
			if z.Enabled || !z.EnableSearchDomain || r.Ttl != 600 {
				return fmt.Errorf("reset: zone enabled %v, search domain %v, ttl %d", z.Enabled, z.EnableSearchDomain, r.Ttl)
			}
			return nil
		},
	})
}

func Test_Adopted_Policy(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// The posture check attached through the API outlives the policy.
	var checkID string
	t.Cleanup(func() {
		if checkID != "" {
			_ = testClient().PostureChecks.Delete(context.Background(), checkID)
		}
	})
	adoptedCase(t, adoptedSpec{
		address: "netbird_policy." + rName,
		config: func(desc string) string {
			// The shared configuration sets enabled; this one leaves it out.
			return strings.Replace(testPolicyResourceGroups(rName, rName, desc, "accept", "tcp", e2eGroupAllID(), e2eGroupNotAllID(), "443"),
				"\tenabled = true\n", "", 1)
		},
		a: "first", b: "second",
		change: func(id string) error {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil {
				return err
			}
			rules := make([]api.PolicyRuleUpdate, 0, len(p.Rules))
			for _, r := range p.Rules {
				rules = append(rules, api.PolicyRuleUpdate{
					Id: r.Id, Name: r.Name, Description: r.Description, Enabled: r.Enabled,
					Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
					Protocol: api.PolicyRuleUpdateProtocol(r.Protocol),
					Ports:    r.Ports, Sources: groupIDs(r.Sources), Destinations: groupIDs(r.Destinations),
				})
			}
			check, err := testClient().PostureChecks.Create(context.Background(), api.PostureCheckUpdate{
				Name: rName, Checks: &api.Checks{NbVersionCheck: &api.MinVersionCheck{MinVersion: "0.40.0"}},
			})
			if err != nil {
				return err
			}
			checkID = check.Id
			_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
				Name: p.Name, Description: p.Description, Enabled: false, Rules: rules,
				SourcePostureChecks: &[]string{checkID}})
			return err
		},
		kept: func(id string) error {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if p.Enabled || len(p.SourcePostureChecks) != 1 {
				return fmt.Errorf("reset: enabled %v, posture checks %v", p.Enabled, p.SourcePostureChecks)
			}
			return nil
		},
	})
}

func Test_Adopted_PostureCheckDescription(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	adoptedCase(t, adoptedSpec{
		address: "netbird_posture_check." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_posture_check" %q {
  name = %q

  netbird_version_check {
    min_version = "0.40.0"
  }
}`, rName, name)
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			check, err := testClient().PostureChecks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = testClient().PostureChecks.Update(context.Background(), id, api.PostureCheckUpdate{
				Name: check.Name, Description: "set elsewhere", Checks: &check.Checks,
			})
			return err
		},
		kept: func(id string) error {
			check, err := testClient().PostureChecks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if check.Description == nil || *check.Description != "set elsewhere" {
				return fmt.Errorf("description reset to %v", check.Description)
			}
			return nil
		},
	})
}

func Test_Adopted_AgentNetwork(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	c := testAgentNetworkClient()
	var ruleID, policyID string
	adoptedCase(t, adoptedSpec{
		address: "netbird_agent_network_provider." + rName,
		config: func(name string) string {
			return testAgentNetworkProviderResource(rName, name, `{ "x-portkey-config" = "pc-acc" }`, "false") + fmt.Sprintf(`

resource "netbird_agent_network_budget_rule" %[1]q {
  name          = %[2]q
  target_groups = [%[3]q]
}

resource "netbird_agent_network_policy" %[1]q {
  name                     = %[2]q
  source_groups            = [%[3]q]
  destination_provider_ids = [netbird_agent_network_provider.%[1]s.id]
}`, rName, name, e2eGroupNotAllID())
		},
		a: rName, b: rName + "-b",
		change: func(id string) error {
			p, err := c.GetProvider(context.Background(), id)
			if err != nil {
				return err
			}
			if _, err := c.UpdateProvider(context.Background(), id, api.AgentNetworkProviderRequest{
				ProviderId: p.ProviderId, Name: p.Name, UpstreamUrl: p.UpstreamUrl, Enabled: ptr(false),
				ExtraValues: p.ExtraValues, IdentityHeaderGroups: &p.IdentityHeaderGroups,
				IdentityHeaderUserId: &p.IdentityHeaderUserId, MetadataDisabled: &p.MetadataDisabled,
				Models: &p.Models, SkipTlsVerification: ptr(true),
			}); err != nil {
				return err
			}
			rules, err := c.ListBudgetRules(context.Background())
			if err != nil {
				return err
			}
			for _, r := range rules {
				if r.Name == rName {
					ruleID = r.Id
					limits := r.Limits
					limits.TokenLimit.UserCap = 500
					if _, err := c.UpdateBudgetRule(context.Background(), r.Id, api.AgentNetworkBudgetRuleRequest{Name: r.Name,
						Enabled: ptr(false), TargetGroups: &r.TargetGroups, TargetUsers: &[]string{"user-elsewhere"}, Limits: limits}); err != nil {
						return err
					}
				}
			}
			policies, err := c.ListPolicies(context.Background())
			if err != nil {
				return err
			}
			for _, pol := range policies {
				if pol.Name == rName {
					policyID = pol.Id
					if _, err := c.UpdatePolicy(context.Background(), pol.Id, api.AgentNetworkPolicyRequest{Name: pol.Name,
						Description: &pol.Description, Enabled: ptr(false), SourceGroups: pol.SourceGroups,
						DestinationProviderIds: pol.DestinationProviderIds, GuardrailIds: &pol.GuardrailIds, Limits: &pol.Limits}); err != nil {
						return err
					}
				}
			}
			if ruleID == "" || policyID == "" {
				return fmt.Errorf("budget rule or policy %s not found", rName)
			}
			return nil
		},
		kept: func(id string) error {
			p, err := c.GetProvider(context.Background(), id)
			if err != nil {
				return err
			}
			r, err := c.GetBudgetRule(context.Background(), ruleID)
			if err != nil {
				return err
			}
			pol, err := c.GetPolicy(context.Background(), policyID)
			if err != nil {
				return err
			}
			if p.Enabled || !p.SkipTlsVerification || r.Enabled || len(r.TargetUsers) != 1 || r.Limits.TokenLimit.UserCap != 500 || pol.Enabled {
				return fmt.Errorf("reset: provider enabled %v skip_tls %v, rule enabled %v users %v user_cap %d, policy enabled %v",
					p.Enabled, p.SkipTlsVerification, r.Enabled, r.TargetUsers, r.Limits.TokenLimit.UserCap, pol.Enabled)
			}
			return nil
		},
	})
}

// A reusable key whose configuration leaves type out is no longer planned
// for replacement (type cannot change in place).
func Test_Adopted_SetupKeyType(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(typ string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  %s\n}", rName, rName, typ)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(`type = "reusable"`)},
			{Config: config(""), PlanOnly: true},
			{
				Config: config(""),
				Check:  resource.TestCheckResourceAttr("netbird_setup_key."+rName, "type", "reusable"),
			},
		},
	})
}

// A key whose configuration leaves expiry_seconds out keeps the expiry it was
// created with instead of being replaced by one with 0 (#212).
func Test_Adopted_SetupKeyExpiry(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	config := func(extra string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  type = \"reusable\"\n  %s\n}", rName, rName, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("expiry_seconds = 1800")},
			// revoked updates in place (ephemeral would replace the key).
			{
				Config: config("revoked = true"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.TestCheckResourceAttr(address, "expiry_seconds", "1800"),
			},
		},
	})
}

// Cross-field checks see adopted values: a reusable key with a usage limit
// whose configuration drops type is neither refused at plan time nor at
// destroy, as if it were one-off.
func Test_Adopted_SetupKeyTypeWithUsageLimit(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(typ string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name        = %q\n  usage_limit = 5\n  %s\n}", rName, rName, typ)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(`type = "reusable"`)},
			{Config: config(""), PlanOnly: true},
			// The destroy at the end of the test runs under this configuration.
			{Config: config(""), Check: resource.TestCheckResourceAttr("netbird_setup_key."+rName, "type", "reusable")},
		},
	})
}

// A key imported without expiry_seconds keeps it unknown to the state (the API
// reports no lifetime), so a later expiry_seconds does not replace it.
func Test_Adopted_SetupKeyExpiryImport(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	key, err := testClient().SetupKeys.Create(context.Background(), api.CreateSetupKeyRequest{
		Name: rName, Type: "reusable", ExpiresIn: 1800, AutoGroups: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := func(extra string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  type = \"reusable\"\n  %s\n}", rName, rName, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(""), ResourceName: address, ImportState: true, ImportStateId: key.Id, ImportStatePersist: true},
			{
				Config: config(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(address, "expiry_seconds"),
					resource.TestCheckResourceAttr(address, "id", key.Id),
				),
			},
			{
				Config: config("expiry_seconds = 1800"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "expiry_seconds", "1800"),
					resource.TestCheckResourceAttr(address, "id", key.Id),
				),
			},
			{Config: config("expiry_seconds = 1800"), PlanOnly: true},
		},
	})
}

// An enabled limit whose configuration drops a cap keeps the cap NetBird has,
// rather than being refused as if the cap were 0.
func Test_Adopted_LimitCaps(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(tokenCap, budgetCap string) string {
		return testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "false") + fmt.Sprintf(`

resource "netbird_agent_network_policy" %[1]q {
  name                     = %[1]q
  source_groups            = [%[2]q]
  destination_provider_ids = [netbird_agent_network_provider.%[1]s.id]
  token_limit = {
    enabled        = true
    window_seconds = 86400
    %[3]s
  }
  budget_limit = {
    enabled        = true
    window_seconds = 86400
    %[4]s
  }
}`, rName, e2eGroupNotAllID(), tokenCap, budgetCap)
	}
	address := "netbird_agent_network_policy." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("user_cap = 100", "user_cap_usd = 25.5")},
			{Config: config("", ""), PlanOnly: true},
			{
				Config: config("", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "token_limit.user_cap", "100"),
					resource.TestCheckResourceAttr(address, "budget_limit.user_cap_usd", "25.5"),
				),
			},
		},
	})
}

// An imported key has no expiry_seconds. A configured value the key's
// timestamps contradict replaces the key, since an update cannot send it: a
// lifetime for a key without an expiry, and one shorter than the key's expiry
// date minus its updated_at (it existed by then). So does a value known only
// at apply, which cannot be checked at plan time.
func Test_Adopted_SetupKeyExpiryImportContradicted(t *testing.T) {
	testE2E(t)
	for name, tc := range map[string]struct {
		createdWith, configured int
		wait                    time.Duration
		unknown                 bool
	}{
		"no expiry":                {createdWith: 0, configured: 1800},
		"longer lifetime":          {createdWith: 7200, configured: 1800},
		"shorter than its history": {createdWith: 75, configured: 5, wait: 13 * time.Second},
		"known only at apply":      {createdWith: 1800, configured: 1800, unknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_setup_key." + rName
			key, err := testClient().SetupKeys.Create(context.Background(), api.CreateSetupKeyRequest{
				Name: rName, Type: "reusable", ExpiresIn: tc.createdWith, AutoGroups: []string{},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = testClient().SetupKeys.Delete(context.Background(), key.Id) })
			config := func(withExpiry bool) string {
				expiry, extra := "", ""
				if withExpiry {
					expiry = fmt.Sprintf("expiry_seconds = %d", tc.configured)
					if tc.unknown {
						expiry = "expiry_seconds = terraform_data.v.output"
						extra = fmt.Sprintf("resource \"terraform_data\" \"v\" {\n  input = %d\n}\n", tc.configured)
					}
				}
				return extra + fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  type = \"reusable\"\n  %s\n}", rName, rName, expiry)
			}
			var applied time.Time
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{Config: config(false), ResourceName: address, ImportState: true, ImportStateId: key.Id, ImportStatePersist: true},
					{
						PreConfig: func() {
							time.Sleep(tc.wait)
							applied = time.Now()
						},
						Config: config(true),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(address, plancheck.ResourceActionDestroyBeforeCreate),
						}},
						Check: func(s *terraform.State) error {
							got := s.RootModule().Resources[address].Primary.ID
							if got == key.Id {
								return fmt.Errorf("key %s was not replaced", got)
							}
							k, err := testClient().SetupKeys.Get(context.Background(), got)
							if err != nil {
								return err
							}
							// The new key has the configured lifetime, from
							// the apply on.
							lifetime := time.Duration(tc.configured) * time.Second
							if k.Expires.Before(applied.Add(lifetime-5*time.Second)) || k.Expires.After(time.Now().Add(lifetime+5*time.Second)) {
								return fmt.Errorf("new key expires at %v, expected %v after %v", k.Expires, lifetime, applied)
							}
							return nil
						},
					},
				},
			})
		})
	}
}

// A negative lifetime is refused at plan time, before a replacement could
// delete the key NetBird would then refuse to create again.
func Test_SetupKey_NegativeExpiryRefused(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	key, err := testClient().SetupKeys.Create(context.Background(), api.CreateSetupKeyRequest{
		Name: rName, Type: "reusable", AutoGroups: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().SetupKeys.Delete(context.Background(), key.Id) })
	config := func(expiry string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  type = \"reusable\"\n  %s\n}", rName, rName, expiry)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(""), ResourceName: address, ImportState: true, ImportStateId: key.Id, ImportStatePersist: true},
			{Config: config("expiry_seconds = -1"), ExpectError: regexp.MustCompile(`(?s)expiry_seconds.*at least 0`)},
			{
				Config: config(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "id", key.Id),
					func(*terraform.State) error {
						_, err := testClient().SetupKeys.Get(context.Background(), key.Id)
						return err
					},
				),
			},
		},
	})
}

// A configuration that contradicts itself is refused at plan time, but its
// destroy is not refused by the provider's configuration validation. A plain
// `terraform destroy` first runs a normal plan to refresh the state, which
// refuses the configuration as any plan does; with -refresh=false it goes
// through, which a ValidateConfig check would refuse too.
func Test_SetupKey_ContradictoryConfigDestroys(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(typ string) string {
		return fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name        = %q\n  type        = %q\n  usage_limit = 5\n}", rName, rName, typ)
	}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &id),
		AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
		Steps: []resource.TestStep{
			{Config: config("reusable"), Check: testRecordID("netbird_setup_key."+rName, &id)},
			{Config: config("one-off"), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid Attribute Combination`)},
			{Config: config("one-off"), Destroy: true},
		},
	})
}

// The same for an enabled limit whose caps are both explicitly 0.
func Test_AgentNetworkPolicy_ContradictoryLimitDestroys(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(userCap int) string {
		return testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "false") + fmt.Sprintf(`

resource "netbird_agent_network_policy" %[1]q {
  name                     = %[1]q
  source_groups            = [%[2]q]
  destination_provider_ids = [netbird_agent_network_provider.%[1]s.id]
  token_limit = {
    enabled   = true
    group_cap = 0
    user_cap  = %[3]d
  }
}`, rName, e2eGroupNotAllID(), userCap)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
		Steps: []resource.TestStep{
			{Config: config(100)},
			{Config: config(0), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid token_limit`)},
			{Config: config(0), Destroy: true},
		},
	})
}

// A key also existed when a peer last used it, which can be before its
// updated_at: a peer joins with the key, then an update of its groups moves
// updated_at. A configured lifetime shorter than expires - last_used
// replaces the key, although it fits expires - updated_at.
func Test_Adopted_SetupKeyExpiryImportUsedBeforeUpdate(t *testing.T) {
	env := testE2E(t)
	ctx := context.Background()
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	// The device registers with no auto group and joins All only; the key
	// then gets a group of the test's own (testDeviceGroup).
	group := testDeviceGroup(t, rName)
	key, err := testClient().SetupKeys.Create(ctx, api.CreateSetupKeyRequest{
		Name: rName, Type: "reusable", ExpiresIn: 1800, AutoGroups: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().SetupKeys.Delete(ctx, key.Id) })
	c, err := harness.StartClient(ctx, env.srv, key.Key, harness.WithClientName(rName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Terminate(ctx)
		peers, err := testClient().Peers.List(ctx)
		if err == nil {
			for _, p := range peers {
				if p.Hostname == rName {
					_ = testClient().Peers.Delete(ctx, p.Id)
				}
			}
		}
	})
	var used *api.SetupKey
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		if used, err = testClient().SetupKeys.Get(ctx, key.Id); err != nil {
			t.Fatal(err)
		}
		if !used.LastUsed.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the peer did not use the key")
		}
	}
	time.Sleep(10 * time.Second)
	updated, err := testClient().SetupKeys.Update(ctx, key.Id, api.SetupKeyRequest{AutoGroups: []string{group}, Revoked: false})
	if err != nil {
		t.Fatal(err)
	}
	// Shorter than the key has provably existed, but within its updated_at.
	lifetime := int(updated.Expires.Sub(used.LastUsed).Seconds()) - 3
	if time.Duration(lifetime)*time.Second < updated.Expires.Sub(updated.UpdatedAt) {
		t.Fatalf("updated_at %v did not move past last_used %v", updated.UpdatedAt, used.LastUsed)
	}
	config := fmt.Sprintf("resource \"netbird_setup_key\" %q {\n  name = %q\n  type = \"reusable\"\n  auto_groups = [%q]\n  %%s\n}", rName, rName, group)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: fmt.Sprintf(config, ""), ResourceName: address, ImportState: true, ImportStateId: key.Id, ImportStatePersist: true},
			{
				Config: fmt.Sprintf(config, fmt.Sprintf("expiry_seconds = %d", lifetime)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionDestroyBeforeCreate),
				}},
			},
		},
	})
}
