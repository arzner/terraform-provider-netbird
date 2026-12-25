//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Changed after the plan: an update reads the object before it writes and
// stops when an attribute the plan keeps changed on the server since the plan
// (changedAfterPlan). Each case changes one attribute through the
// configuration (p) and, between the plan and the apply, another one through
// the API: the apply fails and writes nothing. The same holds when the server
// changes the planned attribute itself to a third value: writing the plan's
// would discard it. Only a server that already holds the planned value is no
// reason to stop.

// staleSpec describes one resource for staleCase.
type staleSpec struct {
	address string
	// config is the configuration with the changed attribute set to p.
	config func(p string) string
	// a, b and third are values of that attribute: the configuration goes
	// from a to b, and third, which differs from both, is set through the
	// API meanwhile; without one (a boolean) that step is left out.
	a, b, third string
	// get reads the attribute on the server, set writes it there and
	// keeps everything else as the server has it.
	get func(id string) (string, error)
	set func(id, value string) error
	// outside changes another attribute through the API, which the plan
	// keeps.
	outside func(id string) error
}

// afterPlan is a plan check that changes the object through the API after the
// plan was made and before it is applied.
type afterPlan func() error

func (f afterPlan) CheckPlan(_ context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = f()
}

func staleCase(t *testing.T, spec staleSpec) {
	t.Helper()
	var id string
	onServer := func(want string) func() error {
		return func() error {
			got, err := spec.get(id)
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("on the server: expected %q, found %q", want, got)
			}
			return nil
		}
	}
	steps := []resource.TestStep{
		{Config: spec.config(spec.a), Check: testRecordID(spec.address, &id)},
		// Another attribute changed after the plan: nothing is written.
		{
			Config: spec.config(spec.b),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				testExpectUpdateInPlace(spec.address),
				afterPlan(func() error { return spec.outside(id) }),
			}},
			ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
		},
	}
	unwritten := spec.a
	if spec.third != "" {
		// The attribute the plan changes, changed to a third value after
		// the plan: nothing is written either.
		steps = append(steps, resource.TestStep{
			PreConfig: func() {
				if err := onServer(spec.a)(); err != nil {
					t.Fatalf("the stopped update wrote: %v", err)
				}
			},
			Config: spec.config(spec.b),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				testExpectUpdateInPlace(spec.address),
				afterPlan(func() error { return spec.set(id, spec.third) }),
			}},
			ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
		})
		unwritten = spec.third
	}
	// The server already holds the planned value: the update applies.
	steps = append(steps, resource.TestStep{
		PreConfig: func() {
			if err := onServer(unwritten)(); err != nil {
				t.Fatalf("the stopped update wrote: %v", err)
			}
		},
		Config: spec.config(spec.b),
		ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
			testExpectUpdateInPlace(spec.address),
			afterPlan(func() error { return spec.set(id, spec.b) }),
		}},
		Check: func(*terraform.State) error { return onServer(spec.b)() },
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

func Test_ChangedAfterPlan_Group(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.GroupRequest)) error {
		g, err := testClient().Groups.Get(context.Background(), id)
		if err != nil {
			return err
		}
		peers := make([]string, 0, len(g.Peers))
		for _, p := range g.Peers {
			peers = append(peers, p.Id)
		}
		req := api.GroupRequest{Name: g.Name, Peers: &peers}
		change(&req)
		_, err = testClient().Groups.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_group." + rName,
		config: func(name string) string {
			return fmt.Sprintf("resource \"netbird_group\" %q {\n  name  = %q\n  peers = []\n}", rName, name)
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			g, err := testClient().Groups.Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return g.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.GroupRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.GroupRequest) { r.Peers = &[]string{testPeerID(t, "peer1")} })
		},
	})
}

// Test_ChangedAfterPlan_GroupAdoptedPeers: a group's peers left out of the
// configuration are adopted from the server (#43): the plan keeps the state's
// peers, quietly. A peer added on the server between the plan and the apply
// stops the apply before it writes, instead of ending in an inconsistent
// result after the write; the next plan adopts the new peer and applies.
func Test_ChangedAfterPlan_GroupAdoptedPeers(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	var id string
	config := func(name string) string {
		return fmt.Sprintf("resource \"netbird_group\" %q {\n  name = %q\n}", rName, name)
	}
	onServer := func(name string, peers int) func() error {
		return func() error {
			g, err := testClient().Groups.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if g.Name != name || len(g.Peers) != peers {
				return fmt.Errorf("on the server: expected %s with %d peers, found %s with %d", name, peers, g.Name, len(g.Peers))
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &id),
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(address, &id)},
			{
				Config: config(rName + "-b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						peer := testPeerID(t, "peer1")
						_, err := testClient().Groups.Update(context.Background(), id, api.GroupRequest{Name: rName, Peers: &[]string{peer}})
						return err
					}),
				}},
				ExpectError: regexp.MustCompile(`(?s)Group\s+changed\s+after\s+the\s+plan.*peers`),
			},
			{
				// Nothing was written: the name is the old one, and the peer
				// added outside is there. Left out, peers keep it.
				PreConfig: func() {
					if err := onServer(rName, 1)(); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName + "-b"),
				Check: resource.ComposeAggregateTestCheckFunc(
					func(*terraform.State) error { return onServer(rName+"-b", 1)() },
					resource.TestCheckResourceAttr(address, "peers.#", "1"),
				),
			},
		},
	})
}

func Test_ChangedAfterPlan_Network(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.NetworkRequest)) error {
		n, err := testClient().Networks.Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.NetworkRequest{Name: n.Name, Description: n.Description}
		change(&req)
		_, err = testClient().Networks.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_network." + rName,
		config: func(name string) string {
			return fmt.Sprintf("resource \"netbird_network\" %q {\n  name        = %q\n  description = \"as configured\"\n}", rName, name)
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			n, err := testClient().Networks.Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return n.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.NetworkRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.NetworkRequest) { r.Description = ptr("changed elsewhere") })
		},
	})
}

func Test_ChangedAfterPlan_Route(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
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
		change(&req)
		_, err = testClient().Routes.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_route." + rName,
		config: func(desc string) string {
			return fmt.Sprintf(`resource "netbird_route" %q {
  network_id  = %q
  groups      = [%q]
  description = %q
  domains     = %s
  peer_groups = [%q]
  enabled     = true
}`, rName, rName, e2eGroupAllID(), desc, testRouteDomains(rName), e2eGroupNotAllID())
		},
		a: "first", b: "second", third: "third",
		get: func(id string) (string, error) {
			r, err := testClient().Routes.Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return r.Description, nil
		},
		set:     func(id, v string) error { return update(id, func(r *api.RouteRequest) { r.Description = v }) },
		outside: func(id string) error { return update(id, func(r *api.RouteRequest) { r.Enabled = false }) },
	})
}

func Test_ChangedAfterPlan_DNSZone(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.ZoneRequest)) error {
		z, err := testClient().DNSZones.GetZone(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.ZoneRequest{Name: z.Name, Domain: z.Domain, Enabled: &z.Enabled,
			DistributionGroups: z.DistributionGroups, EnableSearchDomain: z.EnableSearchDomain}
		change(&req)
		_, err = testClient().DNSZones.UpdateZone(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_dns_zone." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_dns_zone" %q {
  name                = %q
  domain              = "%s.local"
  enabled             = true
  distribution_groups = [%q]
}`, rName, name, rName, e2eGroupNotAllID())
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			z, err := testClient().DNSZones.GetZone(context.Background(), id)
			if err != nil {
				return "", err
			}
			return z.Name, nil
		},
		set:     func(id, v string) error { return update(id, func(r *api.ZoneRequest) { r.Name = v }) },
		outside: func(id string) error { return update(id, func(r *api.ZoneRequest) { r.Enabled = ptr(false) }) },
	})
}

func Test_ChangedAfterPlan_ExitNode(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 1)
	update := func(id string, change func(*api.ExitNodeRequest)) error {
		n, err := testExitNodesAPI().Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.ExitNodeRequest{Name: n.Name, Description: n.Description, Enabled: n.Enabled, AutoApply: &n.AutoApply, Peers: n.Peers}
		change(&req)
		_, err = testExitNodesAPI().Update(context.Background(), id, req)
		return err
	}
	for name, outside := range map[string]func(*api.ExitNodeRequest){
		// Left out of the configuration, and configured.
		"auto_apply": func(r *api.ExitNodeRequest) { r.AutoApply = ptr(!*r.AutoApply) },
		"peers":      func(r *api.ExitNodeRequest) { r.Peers[0].Metric++ },
	} {
		t.Run(name, func(t *testing.T) {
			staleCase(t, staleSpec{
				address: "netbird_exit_node." + rName,
				config:  func(name string) string { return testExitNodeConfig(rName, name, "", peers...) },
				a:       rName, b: rName + "-b", third: rName + "-c",
				get: func(id string) (string, error) {
					n, err := testExitNodesAPI().Get(context.Background(), id)
					if err != nil {
						return "", err
					}
					return n.Name, nil
				},
				set:     func(id, v string) error { return update(id, func(r *api.ExitNodeRequest) { r.Name = v }) },
				outside: func(id string) error { return update(id, outside) },
			})
		})
	}
}

func Test_ChangedAfterPlan_DNSRecord(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_dns_record." + rName
	var zoneID string
	update := func(id string, change func(*api.DNSRecordRequest)) error {
		r, err := testClient().DNSZones.GetRecord(context.Background(), zoneID, id)
		if err != nil {
			return err
		}
		req := api.DNSRecordRequest{Name: r.Name, Type: r.Type, Content: r.Content, Ttl: r.Ttl}
		change(&req)
		_, err = testClient().DNSZones.UpdateRecord(context.Background(), zoneID, id, req)
		return err
	}
	config := func(content string) string {
		return fmt.Sprintf(`resource "netbird_dns_zone" %[1]q {
  name                = %[1]q
  domain              = "%[1]s.local"
  distribution_groups = [%[2]q]
}

resource "netbird_dns_record" %[1]q {
  zone_id = netbird_dns_zone.%[1]s.id
  name    = "www.%[1]s.local"
  type    = "A"
  content = %[3]q
  ttl     = 300
}`, rName, e2eGroupNotAllID(), content)
	}
	staleCase(t, staleSpec{
		address: address,
		config:  config,
		a:       "10.0.0.1", b: "10.0.0.2", third: "10.0.0.3",
		get: func(id string) (string, error) {
			if err := testFindZoneInto(rName+".local", &zoneID); err != nil {
				return "", err
			}
			r, err := testClient().DNSZones.GetRecord(context.Background(), zoneID, id)
			if err != nil {
				return "", err
			}
			return r.Content, nil
		},
		set: func(id, v string) error {
			if err := testFindZoneInto(rName+".local", &zoneID); err != nil {
				return err
			}
			return update(id, func(r *api.DNSRecordRequest) { r.Content = v })
		},
		outside: func(id string) error {
			if err := testFindZoneInto(rName+".local", &zoneID); err != nil {
				return err
			}
			return update(id, func(r *api.DNSRecordRequest) { r.Ttl = 600 })
		},
	})
}

// testFindZone returns the ID of the zone with the domain.
func testFindZone(domain string) (string, error) {
	zones, err := testClient().DNSZones.ListZones(context.Background())
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if z.Domain == domain {
			return z.Id, nil
		}
	}
	return "", fmt.Errorf("no zone %s", domain)
}

// testFindZoneInto looks the zone up once and keeps its ID in id.
func testFindZoneInto(domain string, id *string) error {
	if *id != "" {
		return nil
	}
	z, err := testFindZone(domain)
	*id = z
	return err
}

func Test_ChangedAfterPlan_NameserverGroup(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.NameserverGroupRequest)) error {
		ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.NameserverGroupRequest{
			Name: ns.Name, Description: ns.Description, Enabled: ns.Enabled, Groups: ns.Groups,
			Nameservers: ns.Nameservers, Primary: ns.Primary, Domains: ns.Domains,
			SearchDomainsEnabled: ns.SearchDomainsEnabled,
		}
		change(&req)
		_, err = testClient().DNS.UpdateNameserverGroup(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_nameserver_group." + rName,
		config: func(desc string) string {
			return fmt.Sprintf(`resource "netbird_nameserver_group" %q {
  name        = %q
  description = %q
  enabled     = true
  primary     = true
  nameservers = [{ ip = "1.1.1.1", ns_type = "udp", port = 53 }]
  groups      = [%q]
}`, rName, rName, desc, e2eGroupAllID())
		},
		a: "first", b: "second", third: "third",
		get: func(id string) (string, error) {
			ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
			if err != nil {
				return "", err
			}
			return ns.Description, nil
		},
		set:     func(id, v string) error { return update(id, func(r *api.NameserverGroupRequest) { r.Description = v }) },
		outside: func(id string) error { return update(id, func(r *api.NameserverGroupRequest) { r.Enabled = false }) },
	})
}

func Test_ChangedAfterPlan_SetupKey(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.SetupKeyRequest)) error {
		k, err := testClient().SetupKeys.Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.SetupKeyRequest{AutoGroups: k.AutoGroups, Revoked: k.Revoked}
		change(&req)
		_, err = testClient().SetupKeys.Update(context.Background(), id, req)
		return err
	}
	// Revoking cannot be undone, so the configuration revokes the key and
	// the groups change after the plan.
	staleCase(t, staleSpec{
		address: "netbird_setup_key." + rName,
		config: func(revoked string) string {
			return fmt.Sprintf(`resource "netbird_setup_key" %q {
  name           = %q
  expiry_seconds = 1800
  type           = "reusable"
  revoked        = %s
  auto_groups    = [%q]
}`, rName, rName, revoked, e2eGroupNotAllID())
		},
		a: "false", b: "true",
		get: func(id string) (string, error) {
			k, err := testClient().SetupKeys.Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return strconv.FormatBool(k.Revoked), nil
		},
		set:     func(id, v string) error { return update(id, func(r *api.SetupKeyRequest) { r.Revoked = v == "true" }) },
		outside: func(id string) error { return update(id, func(r *api.SetupKeyRequest) { r.AutoGroups = []string{} }) },
	})
}

func Test_ChangedAfterPlan_PostureCheck(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.PostureCheckUpdate)) error {
		c, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			return err
		}
		desc := ""
		if c.Description != nil {
			desc = *c.Description
		}
		req := api.PostureCheckUpdate{Name: c.Name, Description: desc, Checks: &c.Checks}
		change(&req)
		_, err = testClient().PostureChecks.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_posture_check." + rName,
		config: func(desc string) string {
			return fmt.Sprintf(`resource "netbird_posture_check" %q {
  name        = %q
  description = %q

  netbird_version_check {
    min_version = "0.40.0"
  }
}`, rName, rName, desc)
		},
		a: "first", b: "second", third: "third",
		get: func(id string) (string, error) {
			c, err := testClient().PostureChecks.Get(context.Background(), id)
			if err != nil || c.Description == nil {
				return "", err
			}
			return *c.Description, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.PostureCheckUpdate) { r.Description = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.PostureCheckUpdate) { r.Name = rName + "-elsewhere" })
		},
	})
}

func Test_ChangedAfterPlan_IdentityProvider(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.IdentityProviderRequest)) error {
		idp, err := testClient().IdentityProviders.Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.IdentityProviderRequest{Name: idp.Name, Type: idp.Type, ClientId: idp.ClientId,
			ClientSecret: "client-secret", Issuer: idp.Issuer}
		change(&req)
		_, err = testClient().IdentityProviders.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_identity_provider." + rName,
		config: func(name string) string {
			return testIdentityProviderResource(rName, name, "oidc", "client-id", "client-secret", "https://oauth.id.jumpcloud.com/")
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			idp, err := testClient().IdentityProviders.Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return idp.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.IdentityProviderRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.IdentityProviderRequest) { r.ClientId = "client-elsewhere" })
		},
	})
}

func Test_ChangedAfterPlan_NetworkRouter(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	netID := e2eNetworkID()
	update := func(id string, change func(*api.NetworkRouterRequest)) error {
		r, err := testClient().Networks.Routers(netID).Get(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.NetworkRouterRequest{Enabled: r.Enabled, Masquerade: r.Masquerade, Metric: r.Metric,
			Peer: r.Peer, PeerGroups: r.PeerGroups}
		change(&req)
		_, err = testClient().Networks.Routers(netID).Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_network_router." + rName,
		config: func(metric string) string {
			return fmt.Sprintf(`resource "netbird_network_router" %q {
  network_id  = %q
  peer_groups = [%q]
  masquerade  = true
  metric      = %s
}`, rName, netID, e2eGroupNotAllID(), metric)
		},
		a: "9999", b: "9000", third: "8000",
		get: func(id string) (string, error) {
			r, err := testClient().Networks.Routers(netID).Get(context.Background(), id)
			if err != nil {
				return "", err
			}
			return strconv.Itoa(r.Metric), nil
		},
		set: func(id, v string) error {
			m, _ := strconv.Atoi(v)
			return update(id, func(r *api.NetworkRouterRequest) { r.Metric = m })
		},
		outside: func(id string) error { return update(id, func(r *api.NetworkRouterRequest) { r.Masquerade = false }) },
	})
}

func Test_ChangedAfterPlan_Policy(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.PolicyCreate)) error {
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
		req := api.PolicyCreate{Name: p.Name, Description: p.Description, Enabled: p.Enabled, Rules: rules}
		change(&req)
		_, err = testClient().Policies.Update(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_policy." + rName,
		config: func(desc string) string {
			return testPolicyResourceGroups(rName, rName, desc, "accept", "tcp", e2eGroupAllID(), e2eGroupNotAllID(), "443")
		},
		a: "first", b: "second", third: "third",
		get: func(id string) (string, error) {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil || p.Description == nil {
				return "", err
			}
			return *p.Description, nil
		},
		set:     func(id, v string) error { return update(id, func(r *api.PolicyCreate) { r.Description = &v }) },
		outside: func(id string) error { return update(id, func(r *api.PolicyCreate) { r.Enabled = false }) },
	})
}

func Test_ChangedAfterPlan_AgentNetworkProvider(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.AgentNetworkProviderRequest)) error {
		p, err := testAgentNetworkClient().GetProvider(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.AgentNetworkProviderRequest{
			ProviderId: p.ProviderId, Name: p.Name, UpstreamUrl: p.UpstreamUrl, Enabled: &p.Enabled,
			ExtraValues: p.ExtraValues, IdentityHeaderGroups: &p.IdentityHeaderGroups,
			IdentityHeaderUserId: &p.IdentityHeaderUserId, MetadataDisabled: &p.MetadataDisabled,
			Models: &p.Models, SkipTlsVerification: &p.SkipTlsVerification,
		}
		change(&req)
		_, err = testAgentNetworkClient().UpdateProvider(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_agent_network_provider." + rName,
		config: func(name string) string {
			return testAgentNetworkProviderResource(rName, name, `{ "x-portkey-config" = "pc-stale" }`, "false")
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			p, err := testAgentNetworkClient().GetProvider(context.Background(), id)
			if err != nil {
				return "", err
			}
			return p.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.AgentNetworkProviderRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.AgentNetworkProviderRequest) { r.MetadataDisabled = ptr(true) })
		},
	})
}

func Test_ChangedAfterPlan_AgentNetworkGuardrail(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.AgentNetworkGuardrailRequest)) error {
		g, err := testAgentNetworkClient().GetGuardrail(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.AgentNetworkGuardrailRequest{Name: g.Name, Description: &g.Description, Checks: g.Checks}
		change(&req)
		_, err = testAgentNetworkClient().UpdateGuardrail(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_agent_network_guardrail." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_agent_network_guardrail" %q {
  name        = %q
  description = "acceptance test"
  model_allowlist = {
    enabled = true
    models  = ["gpt-4.1"]
  }
  prompt_capture = {
    enabled    = true
    redact_pii = true
  }
}`, rName, name)
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			g, err := testAgentNetworkClient().GetGuardrail(context.Background(), id)
			if err != nil {
				return "", err
			}
			return g.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.AgentNetworkGuardrailRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.AgentNetworkGuardrailRequest) { r.Description = ptr("changed elsewhere") })
		},
	})
}

func Test_ChangedAfterPlan_AgentNetworkBudgetRule(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.AgentNetworkBudgetRuleRequest)) error {
		r, err := testAgentNetworkClient().GetBudgetRule(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.AgentNetworkBudgetRuleRequest{Name: r.Name, Enabled: &r.Enabled,
			TargetGroups: &r.TargetGroups, TargetUsers: &r.TargetUsers, Limits: r.Limits}
		change(&req)
		_, err = testAgentNetworkClient().UpdateBudgetRule(context.Background(), id, req)
		return err
	}
	staleCase(t, staleSpec{
		address: "netbird_agent_network_budget_rule." + rName,
		config: func(name string) string {
			return fmt.Sprintf(`resource "netbird_agent_network_budget_rule" %q {
  name          = %q
  enabled       = true
  target_groups = [%q]

  token_limit = {
    enabled        = true
    user_cap       = 1000000
    window_seconds = 86400
  }
}`, rName, name, e2eGroupNotAllID())
		},
		a: rName, b: rName + "-b", third: rName + "-c",
		get: func(id string) (string, error) {
			r, err := testAgentNetworkClient().GetBudgetRule(context.Background(), id)
			if err != nil {
				return "", err
			}
			return r.Name, nil
		},
		set: func(id, v string) error { return update(id, func(r *api.AgentNetworkBudgetRuleRequest) { r.Name = v }) },
		outside: func(id string) error {
			return update(id, func(r *api.AgentNetworkBudgetRuleRequest) { r.Enabled = ptr(false) })
		},
	})
}

func Test_ChangedAfterPlan_AgentNetworkPolicy(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	update := func(id string, change func(*api.AgentNetworkPolicyRequest)) error {
		p, err := testAgentNetworkClient().GetPolicy(context.Background(), id)
		if err != nil {
			return err
		}
		req := api.AgentNetworkPolicyRequest{Name: p.Name, Description: &p.Description, Enabled: &p.Enabled,
			SourceGroups: p.SourceGroups, DestinationProviderIds: p.DestinationProviderIds,
			GuardrailIds: &p.GuardrailIds, Limits: &p.Limits}
		change(&req)
		_, err = testAgentNetworkClient().UpdatePolicy(context.Background(), id, req)
		return err
	}
	base := testAgentNetworkPolicyResource(rName)
	staleCase(t, staleSpec{
		address: "netbird_agent_network_policy." + rName,
		config: func(desc string) string {
			return regexp.MustCompile(`(resource "netbird_agent_network_policy"[^{]*\{[^}]*?description\s*=\s*)"acceptance test"`).
				ReplaceAllString(base, `${1}"`+desc+`"`)
		},
		a: "first", b: "second", third: "third",
		get: func(id string) (string, error) {
			p, err := testAgentNetworkClient().GetPolicy(context.Background(), id)
			if err != nil {
				return "", err
			}
			return p.Description, nil
		},
		set: func(id, v string) error {
			return update(id, func(r *api.AgentNetworkPolicyRequest) { r.Description = &v })
		},
		outside: func(id string) error {
			return update(id, func(r *api.AgentNetworkPolicyRequest) { r.Enabled = ptr(false) })
		},
	})
}

// Test_ChangedAfterPlan_NameserverPort compares leaves, not the whole
// nameserver: the plan changes the IP, and the port changing on the server
// after the plan stops the apply instead of being written back. With the port
// in ignore_changes and unchanged since the plan, the planned IP is written.
func Test_ChangedAfterPlan_NameserverPort(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_nameserver_group." + rName
	var id string
	config := func(ip, port, lifecycle string) string {
		return fmt.Sprintf(`resource "netbird_nameserver_group" %q {
  name        = %q
  enabled     = true
  primary     = true
  nameservers = [{ ip = %q, ns_type = "udp", port = %s }]
  groups      = [%q]
%s}`, rName, rName, ip, port, e2eGroupAllID(), lifecycle)
	}
	onServer := func(ip string, port int) error {
		ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
		if err != nil {
			return err
		}
		if len(ns.Nameservers) != 1 || ns.Nameservers[0].Ip != ip || ns.Nameservers[0].Port != port {
			return fmt.Errorf("on the server: expected %s:%d, found %+v", ip, port, ns.Nameservers)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("1.1.1.1", "53", ""), Check: testRecordID(address, &id)},
			{
				Config: config("1.0.0.1", "53", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
						if err != nil {
							return err
						}
						ns.Nameservers[0].Port = 5353
						_, err = testClient().DNS.UpdateNameserverGroup(context.Background(), id, api.NameserverGroupRequest{
							Name: ns.Name, Description: ns.Description, Enabled: ns.Enabled, Groups: ns.Groups,
							Nameservers: ns.Nameservers, Primary: ns.Primary, Domains: ns.Domains,
							SearchDomainsEnabled: ns.SearchDomainsEnabled,
						})
						return err
					}),
				}},
				ExpectError: regexp.MustCompile(`nameservers\[0\]\.port`),
			},
			{
				PreConfig: func() {
					if err := onServer("1.1.1.1", 5353); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config:           config("1.0.0.1", "54", "  lifecycle {\n    ignore_changes = [nameservers[0].port]\n  }\n"),
				ConfigPlanChecks: updatesInPlace(address),
				Check:            func(*terraform.State) error { return onServer("1.0.0.1", 5353) },
			},
		},
	})
}

// Test_ChangedAfterPlan_PolicyRule: rules are compared like any value. The
// plan changes the policy's description, the rule is disabled on the server
// after the plan: the apply stops, and the rule stays disabled.
func Test_ChangedAfterPlan_PolicyRule(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	var id string
	config := func(desc string) string {
		return testPolicyResourceGroups(rName, rName, desc, "accept", "tcp", e2eGroupAllID(), e2eGroupNotAllID(), "443")
	}
	ruleEnabled := func() (bool, error) {
		p, err := testClient().Policies.Get(context.Background(), id)
		if err != nil {
			return false, err
		}
		return p.Rules[0].Enabled, nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("first"), Check: testRecordID(address, &id)},
			{
				Config: config("second"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						p, err := testClient().Policies.Get(context.Background(), id)
						if err != nil {
							return err
						}
						rules := make([]api.PolicyRuleUpdate, 0, len(p.Rules))
						for _, r := range p.Rules {
							rules = append(rules, api.PolicyRuleUpdate{
								Id: r.Id, Name: r.Name, Description: r.Description, Enabled: false,
								Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
								Protocol: api.PolicyRuleUpdateProtocol(r.Protocol),
								Ports:    r.Ports, Sources: groupIDs(r.Sources), Destinations: groupIDs(r.Destinations),
							})
						}
						_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
							Name: p.Name, Description: p.Description, Enabled: p.Enabled, Rules: rules,
						})
						return err
					}),
				}},
				ExpectError: regexp.MustCompile(`rule\[0\]\.enabled`),
			},
			{
				PreConfig: func() {
					if on, err := ruleEnabled(); err != nil || on {
						t.Fatalf("the rule was enabled again (%v)", err)
					}
				},
				// The next plan shows the rule enabled again, as configured.
				Config:           config("second"),
				ConfigPlanChecks: updatesInPlace(address),
				Check: func(*terraform.State) error {
					if on, err := ruleEnabled(); err != nil || !on {
						return fmt.Errorf("expected the rule enabled as configured (%v)", err)
					}
					return nil
				},
			},
		},
	})
}

// Test_ChangedAfterPlan_ObjectAppears: dashboard_features is left out and
// null on the server; after the plan it becomes {} there, an object whose
// only member is null. Its presence is compared before its members, so the
// apply stops before it writes instead of ending in an inconsistent result
// (#208).
func Test_ChangedAfterPlan_ObjectAppears(t *testing.T) {
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_account_settings." + rName
	keys := []string{"dashboard_features", "peer_login_expiration"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	if err := restoreAccountSettingsRaw(env.AccountID, map[string]json.RawMessage{}, []string{"dashboard_features"}); err != nil {
		t.Fatalf("could not clear the dashboard features: %v", err)
	}
	config := func(expiration int) string {
		return fmt.Sprintf("resource \"netbird_account_settings\" %q {\n  peer_login_expiration = %d\n}", rName, expiration)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(86400), Check: resource.TestCheckNoResourceAttr(address, "dashboard_features.%")},
			{
				Config: config(90000),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						return restoreAccountSettingsRaw(env.AccountID, map[string]json.RawMessage{"dashboard_features": json.RawMessage(`{}`)}, []string{"dashboard_features"})
					}),
				}},
				ExpectError: regexp.MustCompile(`(?s)changed\s+after\s+the\s+plan.*dashboard_features`),
			},
			{
				// Nothing was written.
				PreConfig: func() {
					settings, err := snapshotAccountSettingsRaw(env.AccountID)
					if err != nil {
						t.Fatal(err)
					}
					if got := string(settings["peer_login_expiration"]); got != "86400" {
						t.Fatalf("the stopped update wrote: peer_login_expiration is %s on the server", got)
					}
				},
				Config: config(90000),
				Check:  resource.TestCheckResourceAttr(address, "peer_login_expiration", "90000"),
			},
		},
	})
}

// Test_ChangedAfterPlan_NullBaseline: an account setting the server reports as
// null is a baseline like any value. peer_expose_groups is left out and has
// no value; an expose group is added on the server after the plan, and the
// apply stops instead of ending in an inconsistent result after the write.
func Test_ChangedAfterPlan_NullBaseline(t *testing.T) {
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_account_settings." + rName
	keys := []string{"peer_expose_groups", "peer_login_expiration"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	if err := restoreAccountSettingsRaw(env.AccountID, map[string]json.RawMessage{}, []string{"peer_expose_groups"}); err != nil {
		t.Fatalf("could not clear the expose groups: %v", err)
	}
	config := func(expiration int) string {
		return fmt.Sprintf("resource \"netbird_account_settings\" %q {\n  peer_login_expiration = %d\n}", rName, expiration)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(86400)},
			{
				Config: config(90000),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						groups, _ := json.Marshal([]string{e2eGroupNotAllID()})
						return restoreAccountSettingsRaw(env.AccountID, map[string]json.RawMessage{"peer_expose_groups": groups}, []string{"peer_expose_groups"})
					}),
				}},
				ExpectError: regexp.MustCompile(`peer_expose_groups`),
			},
			{
				// Nothing was written: the configured expiration is still the
				// old one. The next plan adopts the expose group and applies.
				PreConfig: func() {
					settings, err := snapshotAccountSettingsRaw(env.AccountID)
					if err != nil {
						t.Fatal(err)
					}
					if got := string(settings["peer_login_expiration"]); got != "86400" {
						t.Fatalf("the stopped update wrote: peer_login_expiration is %s on the server", got)
					}
				},
				Config: config(90000),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "peer_login_expiration", "90000"),
					resource.TestCheckResourceAttr(address, "peer_expose_groups.#", "1"),
				),
			},
		},
	})
}

// Test_ChangedAfterPlan_NormalizedDescription: a value in another Unicode
// normalization form is the same value, and no reason to stop. The
// decomposed form is stored through the API before the plan, so the state,
// the plan and the server hold the description in different forms. Only the
// description, free text: a model ID in another form is refused (#117, see
// Test_ChangedAfterPlan_DecomposedModelID).
func Test_ChangedAfterPlan_NormalizedDescription(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_guardrail." + rName
	var id string
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_guardrail" %q {
  name        = %q
  description = "caf\u00e9"
  model_allowlist = {
    enabled = true
    models  = ["caf\u00e9"]
  }
  prompt_capture = {
    enabled    = true
    redact_pii = true
  }
}`, rName, name)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(address, &id)},
			{
				PreConfig: func() {
					g, err := testAgentNetworkClient().GetGuardrail(context.Background(), id)
					if err != nil {
						t.Fatal(err)
					}
					desc := "cafe\u0301"
					if _, err := testAgentNetworkClient().UpdateGuardrail(context.Background(), id, api.AgentNetworkGuardrailRequest{
						Name: g.Name, Description: &desc, Checks: g.Checks,
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-b"),
			},
		},
	})
}

// Test_ChangedAfterPlan_PolicyRuleThirdValue: the plan changes a rule's port,
// and the server changes it to a third port after the plan. Writing the
// planned port would discard that change, so the apply stops and the server
// keeps the third port.
func Test_ChangedAfterPlan_PolicyRuleThirdValue(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	var id string
	config := func(port string) string {
		return testPolicyResourceGroups(rName, rName, "desc", "accept", "tcp", e2eGroupAllID(), e2eGroupNotAllID(), port)
	}
	ports := func() ([]string, error) {
		p, err := testClient().Policies.Get(context.Background(), id)
		if err != nil || p.Rules[0].Ports == nil {
			return nil, err
		}
		return *p.Rules[0].Ports, nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("443"), Check: testRecordID(address, &id)},
			{
				Config: config("8443"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(func() error {
						p, err := testClient().Policies.Get(context.Background(), id)
						if err != nil {
							return err
						}
						r := p.Rules[0]
						_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
							Name: p.Name, Description: p.Description, Enabled: p.Enabled,
							Rules: []api.PolicyRuleUpdate{{
								Id: r.Id, Name: r.Name, Description: r.Description, Enabled: r.Enabled,
								Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
								Protocol: api.PolicyRuleUpdateProtocol(r.Protocol), Ports: &[]string{"9443"},
								Sources: groupIDs(r.Sources), Destinations: groupIDs(r.Destinations),
							}},
						})
						return err
					}),
				}},
				ExpectError: regexp.MustCompile(`rule\[0\]\.ports`),
			},
			{
				PreConfig: func() {
					if got, err := ports(); err != nil || len(got) != 1 || got[0] != "9443" {
						t.Fatalf("expected the server to keep port 9443, found %v (%v)", got, err)
					}
				},
				Config:           config("8443"),
				ConfigPlanChecks: updatesInPlace(address),
			},
		},
	})
}
