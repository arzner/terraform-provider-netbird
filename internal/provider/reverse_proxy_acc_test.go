//go:build e2e

package provider

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	_ "github.com/mattn/go-sqlite3"
	"github.com/netbirdio/netbird/shared/hash/argon2id"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_ReverseProxyClusters_DataSource(t *testing.T) {
	// A cluster only appears once a proxy has connected and is heartbeating, so
	// take one before asserting on the listing: without it the count is zero and
	// the assertion holds without proving anything.
	cluster := testRequireProxyCluster(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			// testRequireProxyCluster has already listed clusters and found an
			// online one, so the endpoint is known to work by the time this runs;
			// an error here is a real failure rather than an absent feature.
			if _, err := testClient().ReverseProxyClusters.List(context.Background()); err != nil {
				t.Fatalf("listing reverse proxy clusters: %v", err)
			}
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `data "netbird_reverse_proxy_clusters" "all" {}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("data.netbird_reverse_proxy_clusters.all", "clusters.#"),
					resource.TestCheckTypeSetElemNestedAttrs("data.netbird_reverse_proxy_clusters.all", "clusters.*", map[string]string{
						"address":           cluster.Address,
						"connected_proxies": "1",
					}),
				),
			},
		},
	})
}

func Test_ReverseProxyDomain_DataSource(t *testing.T) {
	// Free domains are not stored records: management derives one from every
	// online proxy cluster. So there is a free domain to look up only once a
	// proxy is connected, and its name is that cluster's address.
	cluster := testRequireProxyCluster(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `data "netbird_reverse_proxy_domain" "free" {
  type = "free"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_domain.free", "type", "free"),
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_domain.free", "validated", "true"),
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_domain.free", "domain", cluster.Address),
					// A free domain is the only kind NetBird reports
					// require_subdomain for.
					testReverseProxyDomainCapabilities("data.netbird_reverse_proxy_domain.free", cluster, "false"),
				),
			},
		},
	})
}

func Test_ReverseProxyDomain_CRUD(t *testing.T) {
	testE2E(t)
	cluster := testRequireProxyCluster(t)
	rName := "d" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domainName := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_domain." + rName

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			domains, err := testClient().ReverseProxyDomains.List(context.Background())
			if err != nil {
				return err
			}
			for _, d := range domains {
				if d.Domain == domainName {
					return fmt.Errorf("domain %s still exists after destroy", domainName)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyDomainResource(rName, domainName, cluster.Address),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "domain", domainName),
					resource.TestCheckResourceAttr(rNameFull, "target_cluster", cluster.Address),
					resource.TestCheckResourceAttr(rNameFull, "type", "custom"),
					// Read right after the create, whose answer leaves the
					// capabilities out.
					testReverseProxyDomainCapabilities(rNameFull, cluster, ""),
					func(s *terraform.State) error {
						domains, err := testClient().ReverseProxyDomains.List(context.Background())
						if err != nil {
							return err
						}
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						for _, d := range domains {
							if d.Id == id {
								if d.Domain != domainName {
									return fmt.Errorf("domain mismatch: expected %s, got %s", domainName, d.Domain)
								}
								return nil
							}
						}
						return fmt.Errorf("domain %s not found in API", id)
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: testReverseProxyDomainImportID(rNameFull),
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
		},
	})
}

func Test_ReverseProxyService_DataSource(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	dsNameFull := "data.netbird_reverse_proxy_service.lookup"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Create a service, then look it up by name via the data source
				Config: testReverseProxyServiceWithDataSource(rName, domain, testPeerID(t, "peer1")),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(dsNameFull, "name", rName),
					resource.TestCheckResourceAttr(dsNameFull, "domain", domain),
					resource.TestCheckResourceAttr(dsNameFull, "enabled", "true"),
					resource.TestCheckResourceAttr(dsNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(dsNameFull, "targets.0.port", "8080"),
					resource.TestCheckResourceAttr(dsNameFull, "targets.0.protocol", "http"),
					resource.TestCheckResourceAttrSet(dsNameFull, "id"),
					resource.TestCheckResourceAttrSet(dsNameFull, "auth.%"),
				),
			},
		},
	})
}

func Test_ReverseProxyService_PasswordAuth(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	env := testE2E(t)
	var createdID, passwordHash string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			services, err := testClient().ReverseProxyServices.List(context.Background())
			if err != nil {
				return err
			}
			for _, svc := range services {
				if svc.Name == rName {
					return fmt.Errorf("service %s still exists", rName)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServicePasswordAuth(rName, domain, peerID, "secret123"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_id", peerID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_type", "peer"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.port", "8080"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.protocol", "http"),
					resource.TestCheckResourceAttr(rNameFull, "auth.password_auth.enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auth.password_auth.password", "secret123"),
					resource.TestCheckResourceAttrSet(rNameFull, "proxy_cluster"),
					testStoredSecretIs(t, env, &createdID, "password_auth", "secret123", &passwordHash),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Name != rName {
							return fmt.Errorf("name mismatch: expected %s, got %s", rName, svc.Name)
						}
						if !svc.Enabled {
							return fmt.Errorf("expected service to be enabled")
						}
						if len(svc.Targets) != 1 {
							return fmt.Errorf("expected 1 target, got %d", len(svc.Targets))
						}
						if svc.Targets[0].TargetId != peerID {
							return fmt.Errorf("target_id mismatch")
						}
						if svc.Auth.PasswordAuth == nil || !svc.Auth.PasswordAuth.Enabled {
							return fmt.Errorf("expected password auth to be enabled")
						}
						return nil
					},
				),
			},
			{
				Config: testReverseProxyServicePasswordAuthUpdated(rName, domain, peerID, "newsecret456"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "enabled", "false"),
					resource.TestCheckResourceAttr(rNameFull, "auth.password_auth.password", "newsecret456"),
					// The API never returns the password; its hash is in the store.
					testStoredSecretIs(t, env, &createdID, "password_auth", "newsecret456", &passwordHash),
					resource.TestCheckResourceAttr(rNameFull, "pass_host_header", "true"),
					resource.TestCheckResourceAttr(rNameFull, "rewrite_redirects", "true"),
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth.password_auth.password"},
			},
			{
				// The password left out of the configuration: the server keeps
				// it (an enabled block with a blank password keeps the stored
				// one). The resource and the data source read no password.
				Config: testReverseProxyServicePasswordAuthNoPassword(rName, domain, peerID) + fmt.Sprintf(`
data "netbird_reverse_proxy_service" "lookup" {
  id = netbird_reverse_proxy_service.%s.id
}`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(rNameFull, "auth.password_auth.password"),
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_service.lookup", "auth.password_auth.enabled", "true"),
					resource.TestCheckNoResourceAttr("data.netbird_reverse_proxy_service.lookup", "auth.password_auth.password"),
					// The server kept the password: the stored hash is unchanged.
					testStoredSecretKept(t, env, &createdID, "password_auth", &passwordHash),
				),
			},
			{
				// An import with the password left out plans no change.
				Config:          testReverseProxyServicePasswordAuthNoPassword(rName, domain, peerID),
				ResourceName:    rNameFull,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop),
				}},
			},
			// With no password in the state, the import matches it in full.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

func Test_ReverseProxyService_PinAuth(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, pinHash string
	peerID := testPeerID(t, "peer1")
	env := testE2E(t)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServicePinAuth(rName, domain, peerID, "9876"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "auth.pin_auth.enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auth.pin_auth.pin", "9876"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Auth.PinAuth == nil || !svc.Auth.PinAuth.Enabled {
							return fmt.Errorf("expected pin auth to be enabled")
						}
						return nil
					},
					// The API never returns the pin; its hash is in the store.
					testStoredSecretIs(t, env, &createdID, "pin_auth", "9876", &pinHash),
				),
			},
			{
				// The pin left out of the configuration: the server keeps it
				// (an enabled block with a blank pin keeps the stored one). The
				// data source reports pin auth enabled and no pin.
				Config: testReverseProxyServicePinAuthNoPin(rName, domain, peerID) + fmt.Sprintf(`
data "netbird_reverse_proxy_service" "lookup" {
  id = netbird_reverse_proxy_service.%s.id
}`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(rNameFull, "auth.pin_auth.pin"),
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_service.lookup", "auth.pin_auth.enabled", "true"),
					resource.TestCheckNoResourceAttr("data.netbird_reverse_proxy_service.lookup", "auth.pin_auth.pin"),
					// The server kept the pin: the stored hash is unchanged.
					testStoredSecretKept(t, env, &createdID, "pin_auth", &pinHash),
				),
			},
			{
				// The API never returns the pin: an import with the pin left
				// out plans no change.
				Config:          testReverseProxyServicePinAuthNoPin(rName, domain, peerID),
				ResourceName:    rNameFull,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop),
				}},
			},
			// With no pin in the state, the import matches it in full.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

func Test_ReverseProxyService_BearerAuth(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceBearerAuth(rName, domain, peerID, groupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "auth.bearer_auth.enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auth.bearer_auth.distribution_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "auth.bearer_auth.distribution_groups.0", groupID),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Auth.BearerAuth == nil || !svc.Auth.BearerAuth.Enabled {
							return fmt.Errorf("expected bearer auth to be enabled")
						}
						if svc.Auth.BearerAuth.DistributionGroups == nil || len(*svc.Auth.BearerAuth.DistributionGroups) != 1 {
							return fmt.Errorf("expected 1 distribution group")
						}
						return nil
					},
				),
			},
		},
	})
}

func Test_ReverseProxyService_MultipleTargets(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	peerID1 := testPeerID(t, "peer1")
	peerID2 := testPeerID(t, "peer2")
	var stored map[string]map[string]string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceMultiTarget(rName, domain, peerID1, peerID2),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "2"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if len(svc.Targets) != 2 {
							return fmt.Errorf("expected 2 targets, got %d", len(svc.Targets))
						}
						return nil
					},
				),
			},
			// The server loads targets without an order; each refresh keeps
			// the configured one, so the plan stays empty.
			{Config: testReverseProxyServiceMultiTarget(rName, domain, peerID1, peerID2), PlanOnly: true},
			{Config: testReverseProxyServiceMultiTarget(rName, domain, peerID1, peerID2), PlanOnly: true},
			{
				// The configured order swapped: the update takes the new
				// order, and the targets keep their ports.
				Config: testReverseProxyServiceTargetsInOrder(rName, domain, peerID2, 9090, peerID1, 8080),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_id", peerID2),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.port", "9090"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.target_id", peerID1),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.port", "8080"),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						ports := map[string]int{}
						for _, tg := range svc.Targets {
							ports[tg.TargetId] = tg.Port
						}
						if ports[peerID1] != 8080 || ports[peerID2] != 9090 || len(ports) != 2 {
							return fmt.Errorf("targets on the server: expected %s:8080 and %s:9090, found %v", peerID1, peerID2, ports)
						}
						return nil
					},
				),
			},
			{
				Config: testReverseProxyServiceTargetsInOrder(rName, domain, peerID2, 9090, peerID1, 8080), PlanOnly: true,
			},
			{
				// Outside Terraform the first target is disabled and the
				// targets are sent in the reverse order, which the server
				// stores. Each endpoint pairs in one way only, so the refresh
				// keeps the stored order with the change, and the plan shows
				// the change, not a reordering.
				PreConfig: func() {
					err := changeServiceOutside(context.Background(), createdID, func(req *api.ServiceRequest) {
						// The order the server returned is not guaranteed, so
						// the request names it: peerID1 first, opposite to state.
						byID := map[string]api.ServiceTarget{}
						for _, tg := range *req.Targets {
							byID[tg.TargetId] = tg
						}
						first, second := byID[peerID1], byID[peerID2]
						if first.TargetId == "" || second.TargetId == "" || len(byID) != 2 {
							t.Fatalf("expected the targets %s and %s on the server, found %d", peerID1, peerID2, len(*req.Targets))
						}
						second.Enabled = false
						*req.Targets = []api.ServiceTarget{first, second}
					})
					if err != nil {
						t.Fatalf("change the service outside Terraform: %v", err)
					}
				},
				RefreshState:       true,
				ExpectNonEmptyPlan: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_id", peerID2),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.port", "9090"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.enabled", "false"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.target_id", peerID1),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.port", "8080"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.enabled", "true"),
				),
			},
			{
				// The update only enables the first target again.
				Config: testReverseProxyServiceTargetsInOrder(rName, domain, peerID2, 9090, peerID1, 8080),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("targets").AtSliceIndex(0).AtMapKey("enabled"),
						knownvalue.Bool(true)),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.0.enabled", "true"),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						for _, tg := range svc.Targets {
							if !tg.Enabled {
								return fmt.Errorf("target %s:%d is still disabled on the server", tg.TargetId, tg.Port)
							}
						}
						return nil
					},
				),
			},
			{
				Config: testReverseProxyServiceTargetsInOrder(rName, domain, peerID2, 9090, peerID1, 8080),
				Check:  testStoreTargets(rNameFull, &stored),
			},
			{
				// An import has no order to keep: the targets are those in state.
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"targets", "auth.password_auth.password"},
				ImportStateCheck:        testImportedTargets(&stored),
			},
		},
	})
}

func Test_AccountSettings_PeerExpose(t *testing.T) {
	testE2E(t)
	groupID := e2eGroupAllID()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccountSettingsPeerExpose(true, groupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_account_settings.test", "peer_expose_enabled", "true"),
					resource.TestCheckResourceAttr("netbird_account_settings.test", "peer_expose_groups.#", "1"),
					resource.TestCheckResourceAttr("netbird_account_settings.test", "peer_expose_groups.0", groupID),
				),
			},
			{
				Config: testAccountSettingsPeerExpose(false, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_account_settings.test", "peer_expose_enabled", "false"),
					resource.TestCheckResourceAttr("netbird_account_settings.test", "peer_expose_groups.#", "0"),
				),
			},
		},
	})
}

// --- Config helpers ---

func testReverseProxyDomainResource(rName, domain, cluster string) string {
	return fmt.Sprintf(`resource "netbird_reverse_proxy_domain" "%s" {
  domain         = %q
  target_cluster = %q
}`, rName, domain, cluster)
}

// testReverseProxyDomainCapabilities checks the capabilities a domain on the
// harness proxy's cluster reports: the proxy runs with custom ports (its
// default) and as a private proxy, and CrowdSec is whatever the cluster says.
// An empty requireSubdomain expects it null, as for a custom domain. The
// values are also compared with the server's listing of the domain.
func testReverseProxyDomainCapabilities(name string, cluster api.ProxyCluster, requireSubdomain string) resource.TestCheckFunc {
	boolCheck := func(attr, want string) resource.TestCheckFunc {
		if want == "" {
			return resource.TestCheckNoResourceAttr(name, attr)
		}
		return resource.TestCheckResourceAttr(name, attr, want)
	}
	crowdsec := ""
	if cluster.SupportsCrowdsec != nil {
		crowdsec = fmt.Sprint(*cluster.SupportsCrowdsec)
	}
	return resource.ComposeAggregateTestCheckFunc(
		boolCheck("require_subdomain", requireSubdomain),
		boolCheck("supports_crowdsec", crowdsec),
		boolCheck("supports_custom_ports", "true"),
		boolCheck("supports_private", "true"),
		func(s *terraform.State) error {
			rs, ok := s.RootModule().Resources[name]
			if !ok {
				return fmt.Errorf("%s not in state", name)
			}
			domains, err := testClient().ReverseProxyDomains.List(context.Background())
			if err != nil {
				return err
			}
			for _, d := range domains {
				if d.Id != rs.Primary.Attributes["id"] {
					continue
				}
				for attr, want := range map[string]*bool{
					"require_subdomain":     d.RequireSubdomain,
					"supports_crowdsec":     d.SupportsCrowdsec,
					"supports_custom_ports": d.SupportsCustomPorts,
					"supports_private":      d.SupportsPrivate,
				} {
					got, set := rs.Primary.Attributes[attr]
					switch {
					case want == nil && set:
						return fmt.Errorf("%s: %s is %s, the server reports none", name, attr, got)
					case want != nil && got != fmt.Sprint(*want):
						return fmt.Errorf("%s: %s is %q, the server reports %v", name, attr, got, *want)
					}
				}
				return nil
			}
			return fmt.Errorf("domain %s not listed", rs.Primary.Attributes["id"])
		},
	)
}

func testReverseProxyDomainImportID(rNameFull string) func(*terraform.State) (string, error) {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[rNameFull]
		if !ok {
			return "", fmt.Errorf("resource not found: %s", rNameFull)
		}
		return rs.Primary.Attributes["id"], nil
	}
}

func testReverseProxyServicePasswordAuth(rName, domain, peerID, password string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name    = %q
  domain  = %q
  enabled = true

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    password_auth = {
      enabled  = true
      password = %q
    }
  }
}`, rName, rName, domain, peerID, password)
}

func testReverseProxyServicePasswordAuthUpdated(rName, domain, peerID, password string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name              = %q
  domain            = %q
  enabled           = false
  pass_host_header  = true
  rewrite_redirects = true

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    password_auth = {
      enabled  = true
      password = %q
    }
  }
}`, rName, rName, domain, peerID, password)
}

func testReverseProxyServicePinAuth(rName, domain, peerID, pin string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 80
    protocol    = "http"
  }]

  auth = {
    pin_auth = {
      enabled = true
      pin     = %q
    }
  }
}`, rName, rName, domain, peerID, pin)
}

func testReverseProxyServiceBearerAuth(rName, domain, peerID, groupID string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    bearer_auth = {
      enabled             = true
      distribution_groups = [%q]
    }
  }
}`, rName, rName, domain, peerID, groupID)
}

func testReverseProxyServiceMultiTarget(rName, domain, peerID1, peerID2 string) string {
	return testReverseProxyServiceTargetsInOrder(rName, domain, peerID1, 8080, peerID2, 9090)
}

// testReverseProxyServiceTargetsInOrder is the two-target service with the
// targets in the given order. Each target has a path of its own: on one path
// the later enabled target serves it, so the order would be routing.
func testReverseProxyServiceTargetsInOrder(rName, domain, firstID string, firstPort int, secondID string, secondPort int) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%[1]s" {
  name   = %[1]q
  domain = %[2]q

  targets = [
    {
      target_id   = %[3]q
      target_type = "peer"
      port        = %[4]d
      protocol    = "http"
      path        = "/p%[4]d"
    },
    {
      target_id   = %[5]q
      target_type = "peer"
      port        = %[6]d
      protocol    = "http"
      path        = "/p%[6]d"
    },
  ]

  auth = {
    password_auth = {
      enabled  = true
      password = "multitest"
    }
  }
}`, rName, domain, firstID, firstPort, secondID, secondPort)
}

func testReverseProxyServiceWithDataSource(rName, domain, peerID string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "test" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    link_auth = {
      enabled = true
    }
  }
}

data "netbird_reverse_proxy_service" "lookup" {
  name = netbird_reverse_proxy_service.test.name
}`, rName, domain, peerID)
}

func Test_ReverseProxyService_TargetOptions(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceTargetOptions(rName, domain, peerID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.protocol", "https"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.skip_tls_verify", "true"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.request_timeout", "30s"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.path_rewrite", "preserve"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.custom_headers.X-Custom", "test-value"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if len(svc.Targets) != 1 {
							return fmt.Errorf("expected 1 target, got %d", len(svc.Targets))
						}
						opts := svc.Targets[0].Options
						if opts == nil {
							return fmt.Errorf("expected target options to be set")
						}
						if opts.SkipTlsVerify == nil || !*opts.SkipTlsVerify {
							return fmt.Errorf("expected skip_tls_verify to be true")
						}
						if opts.RequestTimeout == nil || *opts.RequestTimeout != "30s" {
							return fmt.Errorf("expected request_timeout to be 30s")
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth.password_auth.password"},
			},
		},
	})
}

func testReverseProxyServiceTargetOptions(rName, domain, peerID string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8443
    protocol    = "https"

    options = {
      skip_tls_verify = true
      request_timeout = "30s"
      path_rewrite    = "preserve"
      custom_headers = {
        "X-Custom" = "test-value"
      }
    }
  }]

  auth = {
    password_auth = {
      enabled  = true
      password = "options-test"
    }
  }
}`, rName, rName, domain, peerID)
}

func Test_ReverseProxyService_TCPMode(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")

	// The update step's configuration leaves mode out.
	withMode := testReverseProxyServiceL4(rName, domain, peerID, "tcp", 15432, `
    options = {
      proxy_protocol  = true
      request_timeout = "2m0s"
    }`)
	withoutMode := strings.Replace(withMode, "  mode        = \"tcp\"\n", "", 1)
	if withoutMode == withMode || regexp.MustCompile(`(?m)^\s*mode\s*=`).MatchString(withoutMode) {
		t.Fatal("the configuration without mode still sets it")
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				// Durations use the canonical Go form ("1m0s", not "60s") so the
				// server's round-trip matches the config and import verification.
				Config: testReverseProxyServiceL4(rName, domain, peerID, "tcp", 15432, `
    options = {
      proxy_protocol  = true
      request_timeout = "1m0s"
    }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "mode", "tcp"),
					resource.TestCheckResourceAttr(rNameFull, "listen_port", "15432"),
					resource.TestCheckResourceAttr(rNameFull, "port_auto_assigned", "false"),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.protocol", "tcp"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.proxy_protocol", "true"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.request_timeout", "1m0s"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Mode == nil || *svc.Mode != "tcp" {
							return fmt.Errorf("expected mode tcp, got %v", svc.Mode)
						}
						if svc.ListenPort == nil || *svc.ListenPort != 15432 {
							return fmt.Errorf("expected listen_port 15432, got %v", svc.ListenPort)
						}
						if len(svc.Targets) != 1 {
							return fmt.Errorf("expected 1 target, got %d", len(svc.Targets))
						}
						opts := svc.Targets[0].Options
						if opts == nil || opts.ProxyProtocol == nil || !*opts.ProxyProtocol {
							return fmt.Errorf("expected proxy_protocol to be true")
						}
						return nil
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
			{
				// The server does not change a service's mode: the plan
				// passes with a warning (a replacement would be fine), and the
				// update stops before writing.
				Config: testReverseProxyServiceL4(rName, domain, peerID, "udp", 15432, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
				}},
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*Mode cannot be changed`),
			},
			{
				// With mode left out, an update keeps (and sends) the TCP
				// mode; a request without one would be refused as a change
				// to HTTP.
				Config: withoutMode,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("mode"), knownvalue.StringExact("tcp")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "mode", "tcp"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.request_timeout", "2m0s"),
					func(s *terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "tcp" {
							return fmt.Errorf("expected mode tcp on the server, found %v", svc.Mode)
						}
						if len(svc.Targets) != 1 || svc.Targets[0].Options == nil || svc.Targets[0].Options.RequestTimeout == nil ||
							*svc.Targets[0].Options.RequestTimeout != "2m0s" {
							return fmt.Errorf("expected request_timeout 2m0s on the server, found %+v", svc.Targets)
						}
						return nil
					},
				),
			},
		},
	})
}

func Test_ReverseProxyService_UDPMode(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	var createdID string
	options := `
    options = {
      session_idle_timeout = "2m0s"
    }`
	// The rename step's configuration leaves mode out.
	withMode := testReverseProxyServiceL4(rName, domain, peerID, "udp", 19053, options)
	renamed := strings.Replace(strings.Replace(withMode, "  mode        = \"udp\"\n", "", 1),
		fmt.Sprintf("name        = %q", rName), fmt.Sprintf("name        = %q", rName+"-renamed"), 1)
	if regexp.MustCompile(`(?m)^\s*mode\s*=`).MatchString(renamed) || !strings.Contains(renamed, rName+"-renamed") {
		t.Fatal("the rename configuration still sets mode or keeps the old name")
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceL4(rName, domain, peerID, "udp", 19053, `
    options = {
      session_idle_timeout = "2m0s"
    }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "udp"),
					resource.TestCheckResourceAttr(rNameFull, "listen_port", "19053"),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.protocol", "udp"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.session_idle_timeout", "2m0s"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Mode == nil || *svc.Mode != "udp" {
							return fmt.Errorf("expected mode udp, got %v", svc.Mode)
						}
						if len(svc.Targets) != 1 {
							return fmt.Errorf("expected 1 target, got %d", len(svc.Targets))
						}
						opts := svc.Targets[0].Options
						if opts == nil || opts.SessionIdleTimeout == nil || *opts.SessionIdleTimeout != "2m0s" {
							return fmt.Errorf("expected session_idle_timeout 2m0s, got %v", opts)
						}
						return nil
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// A rename with mode left out keeps the stored udp and sends
				// it, on the same service.
				Config:           renamed,
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
					if err != nil {
						return fmt.Errorf("get service: %w", err)
					}
					if svc.Name != rName+"-renamed" || svc.Mode == nil || *svc.Mode != "udp" {
						return fmt.Errorf("expected the service renamed with mode udp, got %q and %v", svc.Name, svc.Mode)
					}
					return nil
				},
			},
		},
	})
}

func testReverseProxyServiceDestroyed(name string) func(*terraform.State) error {
	return func(s *terraform.State) error {
		services, err := testClient().ReverseProxyServices.List(context.Background())
		if err != nil {
			return err
		}
		for _, svc := range services {
			if svc.Name == name {
				return fmt.Errorf("service %s still exists", name)
			}
		}
		return nil
	}
}

func testReverseProxyServiceL4(rName, domain, peerID, mode string, listenPort int, options string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name        = %q
  domain      = %q
  mode        = %q
  listen_port = %d

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 5001
    protocol    = %q
%s
  }]

  auth = {}
}`, rName, rName, domain, mode, listenPort, peerID, mode, options)
}

func Test_ReverseProxyService_HeaderAuth(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceHeaderAuth(rName, domain, peerID, "X-API-Key", "my-secret-key"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "auth.header_auths.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "auth.header_auths.0.enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auth.header_auths.0.header", "X-API-Key"),
					resource.TestCheckResourceAttr(rNameFull, "auth.header_auths.0.value", "my-secret-key"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.Auth.HeaderAuths == nil || len(*svc.Auth.HeaderAuths) != 1 {
							return fmt.Errorf("expected 1 header auth")
						}
						h := (*svc.Auth.HeaderAuths)[0]
						if !h.Enabled || h.Header != "X-API-Key" {
							return fmt.Errorf("header auth mismatch")
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth.header_auths.0.value"},
			},
		},
	})
}

func Test_ReverseProxyService_AccessRestrictions(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyServiceAccessRestrictions(rName, domain, peerID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.allowed_countries.#", "2"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.allowed_countries.0", "DE"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.allowed_countries.1", "US"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.blocked_cidrs.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.blocked_cidrs.0", "192.168.0.0/16"),
					func(s *terraform.State) error {
						id := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return fmt.Errorf("get service: %w", err)
						}
						if svc.AccessRestrictions == nil {
							return fmt.Errorf("expected access restrictions")
						}
						if svc.AccessRestrictions.AllowedCountries == nil || len(*svc.AccessRestrictions.AllowedCountries) != 2 {
							return fmt.Errorf("expected 2 allowed countries")
						}
						if svc.AccessRestrictions.BlockedCidrs == nil || len(*svc.AccessRestrictions.BlockedCidrs) != 1 {
							return fmt.Errorf("expected 1 blocked CIDR")
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth.password_auth.password"},
			},
		},
	})
}

func testReverseProxyServiceHeaderAuth(rName, domain, peerID, header, value string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    header_auths = [{
      enabled = true
      header  = %q
      value   = %q
    }]
  }
}`, rName, rName, domain, peerID, header, value)
}

func testReverseProxyServiceAccessRestrictions(rName, domain, peerID string) string {
	return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    password_auth = {
      enabled  = true
      password = "test123"
    }
  }

  access_restrictions = {
    allowed_countries = ["DE", "US"]
    blocked_cidrs     = ["192.168.0.0/16"]
  }
}`, rName, rName, domain, peerID)
}

func testAccountSettingsPeerExpose(enabled bool, groupID string) string {
	groups := "[]"
	if groupID != "" {
		groups = fmt.Sprintf("[%q]", groupID)
	}
	return fmt.Sprintf(`resource "netbird_account_settings" "test" {
  peer_expose_enabled = %t
  peer_expose_groups  = %s
}`, enabled, groups)
}

// Test_ReverseProxyService_Private creates a NetBird-only service for a group,
// checks the server and the data source, imports it, expects the plan-time
// errors of the private-service contract, stops an update whose access
// settings changed on the server after the plan, and makes the service public
// again.
func Test_ReverseProxyService_Private(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	dsName := "data.netbird_reverse_proxy_service.test"
	var createdID string
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	type svc struct {
		private string // HCL value; empty leaves the attribute out
		groups  string // HCL value; empty leaves the attribute out
		bearer  bool
		port    int
		extra   string
	}
	config := func(c svc) string {
		if c.port == 0 {
			c.port = 8080
		}
		lines := ""
		if c.private != "" {
			lines += "\n  private       = " + c.private
		}
		if c.groups != "" {
			lines += "\n  access_groups = " + c.groups
		}
		auth := `
  auth = {}`
		if c.bearer {
			auth = fmt.Sprintf(`
  auth = {
    bearer_auth = {
      enabled             = true
      distribution_groups = [%q]
    }
  }`, groupID)
		}
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name          = %q
  domain        = %q
  mode          = "http"%s

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = %d
    protocol    = "http"
  }]%s
}

data "netbird_reverse_proxy_service" "test" {
  id = netbird_reverse_proxy_service.%s.id
}
%s`, rName, rName, domain, lines, peerID, c.port, auth, rName, c.extra)
	}
	group := fmt.Sprintf("[%q]", groupID)
	otherGroupID := e2eGroupNotAllID()
	twoGroups := fmt.Sprintf("[%q, %q]", groupID, otherGroupID)
	onServer := func(private bool, groups []string, port int) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
			if err != nil {
				return fmt.Errorf("get service: %w", err)
			}
			if got := svc.Private != nil && *svc.Private; got != private {
				return fmt.Errorf("private on the server: expected %t, found %t", private, got)
			}
			var got []string
			if svc.AccessGroups != nil {
				got = *svc.AccessGroups
			}
			if !sameStrings(got, groups) {
				return fmt.Errorf("access groups on the server: expected %v, found %v", groups, got)
			}
			if len(svc.Targets) != 1 || svc.Targets[0].Port != port {
				return fmt.Errorf("target port on the server: expected %d, found %v", port, svc.Targets)
			}
			return nil
		}
	}
	outside := func(change func(*api.ServiceRequest)) resource.ConfigPlanChecks {
		return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
			testExpectUpdateInPlace(rNameFull), serviceChangedOutside{id: &createdID, change: change}}}
	}
	// onServerBefore checks, before a step, that a stopped apply wrote nothing.
	onServerBefore := func(private bool, groups []string, port int) func() {
		return func() {
			check := onServer(private, groups, port)
			if err := check(&terraform.State{Modules: []*terraform.ModuleState{{Path: []string{"root"}, Resources: map[string]*terraform.ResourceState{
				rNameFull: {Primary: &terraform.InstanceState{Attributes: map[string]string{"id": createdID}}},
			}}}}); err != nil {
				t.Error(err)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(svc{private: "true", groups: group}),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "private", "true"),
					resource.TestCheckResourceAttr(rNameFull, "access_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "access_groups.0", groupID),
					resource.TestCheckResourceAttr(dsName, "private", "true"),
					resource.TestCheckResourceAttr(dsName, "access_groups.#", "1"),
					resource.TestCheckResourceAttr(dsName, "access_groups.0", groupID),
					onServer(true, []string{groupID}, 8080),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{Config: config(svc{private: "true", groups: group, bearer: true}), ExpectError: regexp.MustCompile(`Bearer auth not allowed`)},
			{
				// The service stays private from its state; bearer auth is still refused.
				Config:      config(svc{groups: group, bearer: true}),
				ExpectError: regexp.MustCompile(`Bearer auth not allowed`),
			},
			{Config: config(svc{private: "true", groups: "[null]"}), ExpectError: regexp.MustCompile(`(?s)access_groups.*null`)},
			{Config: config(svc{private: "true", groups: `[""]`}), ExpectError: regexp.MustCompile(`(?s)access_groups.*must not be blank`)},
			{Config: config(svc{private: "true", groups: `[" "]`}), ExpectError: regexp.MustCompile(`(?s)access_groups.*must not be blank`)},
			{
				// A new private service has no groups to keep.
				Config: config(svc{private: "true", groups: group, extra: fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "other" {
  name    = "%s-other"
  domain  = "%s-other.%s"
  mode    = "http"
  private = true
  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]
  auth = {}
}`, rName, rName, cluster.Address, peerID)}),
				ExpectError: regexp.MustCompile(`Access groups required`),
			},
			{
				// The plan changes the port only; the service is made public
				// on the server before the apply, so the apply stops.
				Config:           config(svc{private: "true", groups: group, port: 8081}),
				ConfigPlanChecks: outside(func(r *api.ServiceRequest) { off := false; r.Private = &off }),
				ExpectError:      regexp.MustCompile(`(?s)changed after the plan.*- private\n`),
			},
			{
				// The outside change was kept; a new plan restores the configuration.
				PreConfig: onServerBefore(false, []string{groupID}, 8080),
				Config:    config(svc{private: "true", groups: twoGroups}),
				Check:     onServer(true, []string{groupID, otherGroupID}, 8080),
			},
			{
				// Only a group is revoked on the server after a port-only plan.
				Config: config(svc{private: "true", groups: twoGroups, port: 8081}),
				ConfigPlanChecks: outside(func(r *api.ServiceRequest) {
					r.AccessGroups = &[]string{groupID}
				}),
				ExpectError: regexp.MustCompile(`(?s)changed after the plan.*- access_groups\n`),
			},
			{
				PreConfig: onServerBefore(true, []string{groupID}, 8080),
				Config:    config(svc{private: "true", groups: group}),
				Check:     onServer(true, []string{groupID}, 8080),
			},
			{
				Config:           config(svc{private: "false", groups: group}),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "private", "false"),
					onServer(false, []string{groupID}, 8080),
				),
			},
			{
				// A public service with no access groups: the empty list stays empty.
				Config: config(svc{private: "false", groups: "[]"}),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "access_groups.#", "0"),
					resource.TestCheckResourceAttr(dsName, "private", "false"),
					resource.TestCheckResourceAttr(dsName, "access_groups.#", "0"),
					onServer(false, nil, 8080),
				),
			},
			{
				// Imported, the cleared list reads as the applied one.
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
			},
			{
				// Made private with the groups left out: the empty list from
				// state is refused at plan time.
				Config:      config(svc{private: "true"}),
				ExpectError: regexp.MustCompile(`Access groups required`),
			},
			{
				// Both access settings left out: the service is made private
				// on the server after the plan, so the apply stops rather
				// than reopening it.
				Config: config(svc{port: 8081}),
				ConfigPlanChecks: outside(func(r *api.ServiceRequest) {
					on := true
					r.Private, r.AccessGroups = &on, &[]string{groupID}
				}),
				ExpectError: regexp.MustCompile(`(?s)changed after the plan.*- private\n`),
			},
			{
				// A new plan adopts the live settings.
				PreConfig: onServerBefore(true, []string{groupID}, 8080),
				Config:    config(svc{port: 8081}),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "private", "true"),
					onServer(true, []string{groupID}, 8081),
				),
			},
			{
				// A group created in the same apply: its ID is unknown at
				// plan time and reaches state and the server once known.
				Config: config(svc{private: "true", groups: "[netbird_group.allowed.id]", port: 8081, extra: fmt.Sprintf(`
resource "netbird_group" "allowed" {
  name = "%s-allowed"
}`, rName)}),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPair(rNameFull, "access_groups.0", "netbird_group.allowed", "id"),
					resource.TestCheckResourceAttr(rNameFull, "access_groups.#", "1"),
					func(s *terraform.State) error {
						return onServer(true, []string{s.RootModule().Resources["netbird_group.allowed"].Primary.ID}, 8081)(s)
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_AccessActionCrowdsecDirectUpstream covers the
// per-target access action, the CrowdSec mode and direct upstream targets.
func Test_ReverseProxyService_AccessActionCrowdsecDirectUpstream(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	var stored map[string]map[string]string
	peerID1 := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	// The server stores every CrowdSec mode whatever the cluster supports,
	// but only a capable cluster gets an active one: enforce without a
	// checker denies every request from outside the tunnel.
	crowdsec, crowdsecNext := "off", "off"
	if cluster.SupportsCrowdsec != nil && *cluster.SupportsCrowdsec {
		crowdsec, crowdsecNext = "observe", "enforce"
	}
	// Both targets are one backend (the shared read-only peer1) on two paths,
	// which is how access actions are meant to be used.
	type svc struct {
		adminAction string // the /admin target's access_action line, "" leaves it out
		adminPort   int    // 0 leaves the /admin target out
		firstAction string // the first target's access_action line
		direct      bool   // direct_upstream on the first target of a private service
		crowdsec    string // "" leaves access_restrictions out, "null" sets crowdsec_mode = null
		emptyCidrs  bool   // allowed_cidrs = [] beside the mode
		adminNoPath bool   // the /admin target leaves path out (kept from state)
		nameFrom    string // name from terraform_data.name with this input, not known until it is applied
		extra       string // more configuration
	}
	config := func(c svc) string {
		options, private := "", "false"
		if c.direct {
			options = `
    options     = { direct_upstream = true }`
			private = "true"
		}
		restrictions := ""
		if c.crowdsec != "" {
			mode := fmt.Sprintf("%q", c.crowdsec)
			if c.crowdsec == "null" {
				mode = "null"
			}
			cidrs := ""
			if c.emptyCidrs {
				cidrs = `
    allowed_cidrs = []`
			}
			restrictions = fmt.Sprintf(`
  access_restrictions = {
    crowdsec_mode = %s%s
  }
`, mode, cidrs)
		}
		admin := ""
		if c.adminPort != 0 {
			adminPath := `
    path        = "/admin"`
			if c.adminNoPath {
				adminPath = ""
			}
			admin = fmt.Sprintf(`, {
    target_id   = %q
    target_type = "peer"
    port        = %d
    protocol    = "http"%s
    %s
  }`, peerID1, c.adminPort, adminPath, c.adminAction)
		}
		name := fmt.Sprintf("%q", rName)
		if c.nameFrom != "" {
			name = "terraform_data.name.output"
			c.extra += fmt.Sprintf(`
resource "terraform_data" "name" {
  input = %q
}`, c.nameFrom)
		}
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name          = %s
  domain        = %q
  mode          = "http"
  private       = %s
  access_groups = [%q]
  auth          = {}
%s
  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
    %s%s
  }%s]
}`, rName, name, domain, private, groupID, restrictions, peerID1, c.firstAction, options, admin) + c.extra
	}
	// onServer checks the service as the server has it: action is the /admin
	// target's ("" for no /admin target), crowdsec the stored mode ("" none).
	onServer := func(action string, direct bool, crowdsec string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
			if err != nil {
				return fmt.Errorf("get service: %w", err)
			}
			seen := map[string]int{}
			for _, target := range svc.Targets {
				seen[normalizedPath(target.Path)]++
			}
			wantAdmin := 0
			if action != "" {
				wantAdmin = 1
			}
			if len(svc.Targets) != 1+wantAdmin || seen["/"] != 1 || seen["/admin"] != wantAdmin {
				return fmt.Errorf("expected one target at / and %d at /admin, found %v", wantAdmin, seen)
			}
			for _, target := range svc.Targets {
				switch normalizedPath(target.Path) {
				case "/":
					if target.AccessAction == nil || *target.AccessAction != api.ServiceTargetAccessActionInherit {
						return fmt.Errorf("first target: expected inherit, found %v", target.AccessAction)
					}
					if got := target.Options != nil && target.Options.DirectUpstream != nil && *target.Options.DirectUpstream; got != direct {
						return fmt.Errorf("first target: expected direct_upstream %t, found %t", direct, got)
					}
				case "/admin":
					if target.AccessAction == nil || string(*target.AccessAction) != action {
						return fmt.Errorf("admin target: expected %s, found %v", action, target.AccessAction)
					}
				}
			}
			got := ""
			if svc.AccessRestrictions != nil && svc.AccessRestrictions.CrowdsecMode != nil {
				got = string(*svc.AccessRestrictions.CrowdsecMode)
			}
			if got != crowdsec {
				return fmt.Errorf("crowdsec_mode on the server: expected %q, found %q", crowdsec, got)
			}
			return nil
		}
	}
	l4 := fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "l4" {
  name    = "%s-l4"
  domain  = "%s-l4.%s"
  mode    = "tcp"
  auth    = {}
  targets = [{
    target_id     = %q
    target_type   = "peer"
    port          = 8080
    protocol      = "tcp"
    access_action = "block"
  }]
}`, rName, rName, cluster.Address, peerID1)
	private := svc{adminAction: `access_action = "block"`, adminPort: 8082, direct: true, crowdsec: crowdsec}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: crowdsec}),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.access_action", "inherit"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.access_action", "block"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.crowdsec_mode", crowdsec),
					onServer("block", false, crowdsec),
					testStoreTargets(rNameFull, &stored),
				),
			},
			// An import has no order to keep, so targets compare by ID and path.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"targets"}, ImportStateCheck: testImportedTargets(&stored)},
			{
				// Values outside the enums are refused at plan time.
				Config:      config(svc{adminAction: `access_action = "deny"`, adminPort: 8081, crowdsec: crowdsec}),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Match.*targets\[1\]\.access_action`),
			},
			{
				Config:      config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: "strict"}),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Match.*access_restrictions\.crowdsec_mode`),
			},
			{
				// A path left out is kept from state when nothing changes, so it
				// is not a second target at "/".
				Config:   config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: crowdsec, adminNoPath: true}),
				PlanOnly: true,
			},
			{
				// A name not known until apply makes the first plan an update
				// that may not happen. It resolves to the current name: nothing
				// is written and /admin stays.
				Config: config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: crowdsec, adminNoPath: true, nameFrom: rName}),
				Check:  onServer("block", false, crowdsec),
			},
			{
				// It resolves to another name: the final plan sends no path for
				// /admin, which would join "/", and refuses before writing.
				Config:      config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: crowdsec, adminNoPath: true, nameFrom: rName + "x"}),
				ExpectError: regexp.MustCompile(`Duplicate target path`),
			},
			{
				// The service is unchanged: with its own name and /admin it
				// plans nothing (terraform_data keeps the input it was given).
				Config: config(svc{adminAction: `access_action = "block"`, adminPort: 8081, crowdsec: crowdsec}) + fmt.Sprintf(`
resource "terraform_data" "name" {
  input = %q
}`, rName+"x"),
				PlanOnly: true,
			},
			{
				// On an update it is not sent and the server would move the
				// target to "/", next to the first one: the plan says so.
				Config:      config(svc{adminAction: `access_action = "block"`, adminPort: 8082, crowdsec: crowdsec, adminNoPath: true}),
				ExpectError: regexp.MustCompile(`Duplicate target path`),
			},
			{
				// The action and, on a capable cluster, the CrowdSec mode change
				// in place; an empty list beside the mode stays empty.
				Config:           config(svc{adminAction: `access_action = "bypass"`, adminPort: 8081, crowdsec: crowdsecNext, emptyCidrs: true}),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.1.access_action", "bypass"),
					resource.TestCheckResourceAttr(rNameFull, "access_restrictions.crowdsec_mode", crowdsecNext),
					onServer("bypass", false, crowdsecNext),
				),
			},
			{
				// Left out, the action stays as it is: no change planned.
				Config:   config(svc{adminPort: 8081, crowdsec: crowdsecNext, emptyCidrs: true}),
				PlanOnly: true,
			},
			{
				// Left out while the target changes: the update does not send
				// it, and the server keeps the action of the target at /admin.
				// crowdsec_mode = null clears the mode; the server then reports
				// no restrictions, and the object that sets nothing stays.
				Config:           config(svc{adminPort: 8082, crowdsec: "null"}),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.1.access_action", "bypass"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.port", "8082"),
					resource.TestCheckNoResourceAttr(rNameFull, "access_restrictions.crowdsec_mode"),
					onServer("bypass", false, ""),
				),
			},
			{
				Config:   config(svc{adminPort: 8082, crowdsec: "null"}),
				PlanOnly: true,
			},
			{
				// Turning the service private while /admin keeps bypass from
				// the server is refused at plan time, left out or configured.
				Config:      config(svc{adminPort: 8082, direct: true, crowdsec: crowdsec}),
				ExpectError: regexp.MustCompile(`(?s)Bypass not allowed on a private service.*current target at this path`),
			},
			{
				Config:      config(svc{adminAction: `access_action = "bypass"`, adminPort: 8082, direct: true, crowdsec: crowdsec}),
				ExpectError: regexp.MustCompile(`Bypass not allowed on a private service`),
			},
			{
				// A private service refuses bypass; block with a direct upstream
				// target is fine on the harness cluster (private mode).
				Config: config(svc{adminAction: private.adminAction, adminPort: 8082, direct: true, crowdsec: crowdsec,
					extra: fmt.Sprintf(`
data "netbird_reverse_proxy_service" "test" {
  id = netbird_reverse_proxy_service.%s.id
}`, rName)}),
				Check: resource.ComposeAggregateTestCheckFunc(
					// The data source keeps the server's order, which is not fixed.
					resource.TestCheckTypeSetElemNestedAttrs("data.netbird_reverse_proxy_service.test", "targets.*", map[string]string{"port": "8080", "options.direct_upstream": "true"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.netbird_reverse_proxy_service.test", "targets.*", map[string]string{"path": "/admin", "access_action": "block"}),
					resource.TestCheckResourceAttr("data.netbird_reverse_proxy_service.test", "access_restrictions.crowdsec_mode", crowdsec),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.direct_upstream", "true"),
					resource.TestCheckResourceAttr(rNameFull, "targets.1.access_action", "block"),
					onServer("block", true, crowdsec),
					testStoreTargets(rNameFull, &stored),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"targets"}, ImportStateCheck: testImportedTargets(&stored)},
			{
				// direct_upstream cleared outside Terraform: the refresh shows
				// it, and the apply sets it again.
				PreConfig: func() {
					change := serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						for i := range *req.Targets {
							if t := &(*req.Targets)[i]; normalizedPath(t.Path) == "/" && t.Options != nil {
								off := false
								t.Options.DirectUpstream = &off
							}
						}
					}}
					var resp plancheck.CheckPlanResponse
					change.CheckPlan(context.Background(), plancheck.CheckPlanRequest{}, &resp)
					if resp.Error != nil {
						t.Fatalf("clear direct_upstream: %v", resp.Error)
					}
				},
				Config:           config(private),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.direct_upstream", "true"),
					onServer("block", true, crowdsec),
				),
			},
			{
				// Outside HTTP mode only inherit is accepted.
				Config:      config(private) + l4,
				ExpectError: regexp.MustCompile(`Access action needs HTTP`),
			},
			{
				// Dropping /admin (block) with no action set anywhere is refused
				// by the server, so the plan refuses it.
				Config:      config(svc{direct: true, crowdsec: crowdsec}),
				ExpectError: regexp.MustCompile(`(?s)Access action needed when a controlled path goes.*Current target \d+ `),
			},
			{
				// Also drops access_restrictions: the server then has none.
				Config:           config(svc{firstAction: `access_action = "inherit"`, direct: true}),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckNoResourceAttr(rNameFull, "access_restrictions.crowdsec_mode"),
					onServer("", true, ""),
				),
			},
		},
	})
}

// normalizedPath is the server's reading of a target path: left out is "/".
func normalizedPath(p *string) string {
	if p == nil || *p == "" {
		return "/"
	}
	return *p
}

// serviceChangedOutside is a plan check that changes the service on the
// server between plan and apply, as an operator would.
type serviceChangedOutside struct {
	id     *string
	change func(*api.ServiceRequest)
}

func (c serviceChangedOutside) CheckPlan(ctx context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = changeServiceOutside(ctx, *c.id, c.change)
}

// changeServiceOutside sends the service back to the server with change
// applied, as an operator would outside Terraform.
func changeServiceOutside(ctx context.Context, id string, change func(*api.ServiceRequest)) error {
	svc, err := testClient().ReverseProxyServices.Get(ctx, id)
	if err != nil {
		return err
	}
	auth := svc.Auth
	targets := svc.Targets
	req := api.ServiceRequest{
		Name: svc.Name, Domain: svc.Domain, Enabled: svc.Enabled, ListenPort: svc.ListenPort,
		PassHostHeader: svc.PassHostHeader, RewriteRedirects: svc.RewriteRedirects,
		Private: svc.Private, AccessGroups: svc.AccessGroups,
		AccessRestrictions: svc.AccessRestrictions, Auth: &auth, Targets: &targets,
	}
	if svc.Mode != nil {
		mode := api.ServiceRequestMode(*svc.Mode)
		req.Mode = &mode
	}
	change(&req)
	_, err = testClient().ReverseProxyServices.Update(ctx, id, req)
	return err
}

// Test_ReverseProxyService_SubnetHost covers the host of a subnet target,
// which the server keeps as configured: a missing one is refused at plan
// time, and a change made on the server shows in the next plan.
func Test_ReverseProxyService_SubnetHost(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	// extra holds more target lines (path, port, access_action); the port
	// defaults to 8080.
	config := func(host string, extra ...string) string {
		hostLine := ""
		if host != "" {
			hostLine = fmt.Sprintf("\n    host        = %q", host)
		}
		port := "8080"
		for _, line := range extra {
			if strings.HasPrefix(line, "port") {
				port = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "port")), "="))
				continue
			}
			hostLine += "\n    " + line
		}
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name   = %q
  domain = "%s.%s"
  mode   = "http"
  auth   = {}

  targets = [{
    target_id   = %q
    target_type = "subnet"%s
    port        = %s
    protocol    = "http"
    options     = { request_timeout = "5s", direct_upstream = false }
  }]
}`, rName, rName, rName, cluster.Address, e2eResourceSubnetID(), hostLine, port)
	}
	hostOnServer := func(want string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), s.RootModule().Resources[rNameFull].Primary.ID)
			if err != nil {
				return fmt.Errorf("get service: %w", err)
			}
			if len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != want {
				return fmt.Errorf("expected one target with host %q, found %+v", want, svc.Targets)
			}
			return nil
		}
	}
	// pathOnServer checks the target's path as the server has it ("" none).
	pathOnServer := func(want string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), s.RootModule().Resources[rNameFull].Primary.ID)
			if err != nil {
				return fmt.Errorf("get service: %w", err)
			}
			got := ""
			if len(svc.Targets) == 1 && svc.Targets[0].Path != nil {
				got = *svc.Targets[0].Path
			}
			if len(svc.Targets) != 1 || got != want {
				return fmt.Errorf("expected one target with path %q, found %+v", want, svc.Targets)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config:      config(""),
				ExpectError: regexp.MustCompile(`(?s)Host not usable.*a subnet target needs a host`),
			},
			{
				Config: config("192.168.10.5"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.host", "192.168.10.5"),
					hostOnServer("192.168.10.5"),
				),
			},
			{
				// Changed on the server: the refresh shows it and the apply
				// sets the configured host again.
				PreConfig: func() {
					change := serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						other := "192.168.10.6"
						(*req.Targets)[0].Host = &other
					}}
					var resp plancheck.CheckPlanResponse
					change.CheckPlan(context.Background(), plancheck.CheckPlanRequest{}, &resp)
					if resp.Error != nil {
						t.Fatalf("change the host: %v", resp.Error)
					}
				},
				Config:           config("192.168.10.5"),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            hostOnServer("192.168.10.5"),
			},
			{
				Config: config("192.168.10.5", `path = "/admin"`),
				Check:  pathOnServer("/admin"),
			},
			{
				// Left out, the path is not sent: the plan shows null, the
				// server keeps none and the next plan is empty.
				Config: config("192.168.10.5", "port = 8081", `access_action = "inherit"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("targets").AtSliceIndex(0).AtMapKey("path"), knownvalue.Null()),
				}},
				Check: pathOnServer(""),
			},
			{
				// The server keeps a subnet host as written, so an import
				// recovers it without prior state; direct_upstream = false,
				// which the server does not report, reads as false.
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// testStoredServiceSecret reads the hash of a reverse proxy service's pin or
// password (block pin_auth or password_auth) from a copy of the management
// store; the API does not return it.
func testStoredServiceSecret(t *testing.T, env *e2eStack, id, block string) (string, error) {
	path, err := env.srv.SnapshotStoreDB(t.TempDir())
	if err != nil {
		return "", err
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()
	var raw string
	if err := db.QueryRowContext(context.Background(), `SELECT auth FROM services WHERE id = ?`, id).Scan(&raw); err != nil {
		return "", fmt.Errorf("read the stored auth of %s: %w", id, err)
	}
	// Decode only the requested method: header_auths is stored as an array.
	var auth map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &auth); err != nil {
		return "", fmt.Errorf("decode the stored auth of %s: %w", id, err)
	}
	var method map[string]any
	if len(auth[block]) > 0 {
		if err := json.Unmarshal(auth[block], &method); err != nil {
			return "", fmt.Errorf("decode the stored %s of %s: %w", block, id, err)
		}
	}
	field := map[string]string{"pin_auth": "pin", "password_auth": "password"}[block]
	hash, _ := method[field].(string)
	if hash == "" {
		return "", fmt.Errorf("no stored %s for %s", field, id)
	}
	return hash, nil
}

// testStoredRetry runs a check of the stored secret up to three times. The
// snapshot copies the live database file by file, outside a SQLite
// transaction, so a write during the copy can leave a copy that fails to read
// or holds an older page; a new copy is taken.
func testStoredRetry(check func() error) resource.TestCheckFunc {
	return func(*terraform.State) error {
		var err error
		for attempt := range 3 {
			if attempt > 0 {
				time.Sleep(time.Second)
			}
			if err = check(); err == nil {
				return nil
			}
		}
		return err
	}
}

// testStoredSecretIs checks that the stored pin or password is plain, the
// way the server checks it at login, and keeps its hash.
func testStoredSecretIs(t *testing.T, env *e2eStack, id *string, block, plain string, hash *string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		got, err := testStoredServiceSecret(t, env, *id, block)
		if err != nil {
			return err
		}
		if err := argon2id.Verify(plain, got); err != nil {
			return fmt.Errorf("the stored %s does not match the configured one: %w", block, err)
		}
		*hash = got
		return nil
	})
}

// testStoredSecretKept checks that the stored pin or password hash is the one
// recorded before.
func testStoredSecretKept(t *testing.T, env *e2eStack, id *string, block string, hash *string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		got, err := testStoredServiceSecret(t, env, *id, block)
		if err != nil {
			return err
		}
		if got != *hash {
			return fmt.Errorf("the stored %s changed with the secret left out", block)
		}
		return nil
	})
}

func testReverseProxyServicePasswordAuthNoPassword(rName, domain, peerID string) string {
	return strings.Replace(testReverseProxyServicePasswordAuthUpdated(rName, domain, peerID, ""), "\n      password = \"\"", "", 1)
}

func testReverseProxyServicePinAuthNoPin(rName, domain, peerID string) string {
	return strings.Replace(testReverseProxyServicePinAuth(rName, domain, peerID, ""), "\n      pin     = \"\"", "", 1)
}

// targetsByKey groups the flattened targets of a state by target ID and
// path; a key held by two targets is an error.
func targetsByKey(attrs map[string]string) (map[string]map[string]string, error) {
	byIndex := map[string]map[string]string{}
	for k, v := range attrs {
		rest, ok := strings.CutPrefix(k, "targets.")
		if !ok || rest == "#" {
			continue
		}
		idx, field, ok := strings.Cut(rest, ".")
		if !ok {
			continue
		}
		if byIndex[idx] == nil {
			byIndex[idx] = map[string]string{}
		}
		byIndex[idx][field] = v
	}
	out := map[string]map[string]string{}
	for _, t := range byIndex {
		k := t["target_id"] + " " + t["path"]
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("two targets with ID and path %q", k)
		}
		out[k] = t
	}
	return out, nil
}

// testStoreTargets keeps the resource's targets, keyed by ID and path.
func testStoreTargets(name string, into *map[string]map[string]string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("not found: %s", name)
		}
		var err error
		*into, err = targetsByKey(rs.Primary.Attributes)
		return err
	}
}

// testImportedTargets compares imported targets with the stored ones by ID
// and path, whatever their order.
func testImportedTargets(stored *map[string]map[string]string) resource.ImportStateCheckFunc {
	return func(states []*terraform.InstanceState) error {
		if len(states) != 1 {
			return fmt.Errorf("expected one imported instance, found %d", len(states))
		}
		got, err := targetsByKey(states[0].Attributes)
		if err != nil {
			return err
		}
		// Names only: a value can be a secret (a custom header).
		var diffs []string
		for k, want := range *stored {
			have, ok := got[k]
			if !ok {
				diffs = append(diffs, k+": not imported")
				continue
			}
			for field, v := range want {
				if hv, ok := have[field]; !ok || hv != v {
					diffs = append(diffs, k+": "+field)
				}
			}
			for field := range have {
				if _, ok := want[field]; !ok {
					diffs = append(diffs, k+": "+field)
				}
			}
		}
		for k := range got {
			if _, ok := (*stored)[k]; !ok {
				diffs = append(diffs, k+": not in state")
			}
		}
		if len(diffs) > 0 {
			sort.Strings(diffs)
			return fmt.Errorf("imported targets differ in: %s", strings.Join(diffs, ", "))
		}
		return nil
	}
}

// Test_ReverseProxyService_TLSModeOmitted: a TLS service updated with mode
// and listen_port left out keeps (and sends) tls and its current port, which
// the server requires on every TLS request.
func Test_ReverseProxyService_TLSModeOmitted(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	var createdID string
	config := func(mode string, port int, targetExtra string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name        = %q
  domain      = %q
  %s

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = %d
    protocol    = "tcp"
    %s
  }]

  auth = {}
}`, rName, rName, domain, mode, peerID, port, targetExtra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// A service created outside Terraform, imported into empty
				// state: the read recovers tls with no prior mode, and the
				// next plan keeps it.
				PreConfig: func() {
					mode := api.ServiceRequestModeTls
					port := 15443
					svc, err := testClient().ReverseProxyServices.Create(context.Background(), api.ServiceRequest{
						Name: rName, Domain: domain, Enabled: true, Mode: &mode, ListenPort: &port,
						Targets: &[]api.ServiceTarget{{
							TargetId: peerID, TargetType: api.ServiceTargetTargetTypePeer,
							Port: 5001, Protocol: api.ServiceTargetProtocolTcp, Enabled: true,
						}},
						Auth: &api.ServiceAuthConfig{},
					})
					if err != nil {
						t.Fatalf("create the TLS service: %v", err)
					}
					createdID = svc.Id
				},
				Config:             config("", 5001, ""),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStateKind:    resource.ImportCommandWithID,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 || states[0].ID != createdID || states[0].Attributes["mode"] != "tls" {
						return fmt.Errorf("expected the service imported with mode tls, found %+v", states)
					}
					return nil
				},
			},
			{
				// The imported state matches the configuration.
				Config:   config("", 5001, ""),
				PlanOnly: true,
			},
			{
				// The server keeps an L4 target enabled. With the mode only
				// from state the plan warns (a -replace would create an HTTP
				// service), and the update refuses it before writing.
				Config:      config("", 5002, "enabled = false"),
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*L4 targets are always enabled`),
			},
			{
				Config: config("", 5002, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("mode"), knownvalue.StringExact("tls")),
				}},
				Check: func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if svc.Mode == nil || *svc.Mode != "tls" || len(svc.Targets) != 1 || svc.Targets[0].Port != 5002 {
						return fmt.Errorf("expected a tls service with target port 5002 on the server, found mode %v and %+v", svc.Mode, svc.Targets)
					}
					// listen_port is left out: the update sent the current one.
					if svc.ListenPort == nil || *svc.ListenPort != 15443 {
						return fmt.Errorf("expected listen port 15443 kept, found %v", svc.ListenPort)
					}
					return nil
				},
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_AutoListenPort: listen_port = 0 asks for
// auto-assignment. The state keeps 0 while the server holds the assigned
// port, an update keeps that port, and an import reads it.
func Test_ReverseProxyService_AutoListenPort(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	var createdID string
	var assigned int
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name        = %q
  domain      = %q
  mode        = "tcp"
  listen_port = 0

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 5432
    protocol    = "tcp"
  }]

  auth = {}
}`, rName, name, domain, peerID)
	}
	serverPort := func(want *int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if svc.ListenPort == nil || *svc.ListenPort == 0 {
				return fmt.Errorf("expected an assigned listen port on the server, found %v", svc.ListenPort)
			}
			if *want == 0 {
				*want = *svc.ListenPort
			} else if *svc.ListenPort != *want {
				return fmt.Errorf("expected the listen port %d kept, found %d", *want, *svc.ListenPort)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "listen_port", "0"),
					resource.TestCheckResourceAttr(rNameFull, "port_auto_assigned", "true"),
					serverPort(&assigned),
				),
			},
			{
				// A rename sends 0, which keeps the assigned port.
				Config: config(rName + "-renamed"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "listen_port", "0"),
					serverPort(&assigned),
				),
			},
			{
				// The import reads the assigned port; everything else matches.
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"listen_port"},
			},
			{
				ResourceName: rNameFull,
				ImportState:  true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 || states[0].Attributes["listen_port"] != fmt.Sprint(assigned) || states[0].Attributes["port_auto_assigned"] != "true" {
						return fmt.Errorf("expected the import to read the assigned port %d, found %+v", assigned, states)
					}
					return nil
				},
			},
			{
				// The data source shows the assigned port too.
				Config: config(rName+"-renamed") + fmt.Sprintf(`
data "netbird_reverse_proxy_service" "read" {
  id = %s.id
}`, rNameFull),
				Check: func(s *terraform.State) error {
					got := s.RootModule().Resources["data.netbird_reverse_proxy_service.read"].Primary.Attributes["listen_port"]
					if got != fmt.Sprint(assigned) {
						return fmt.Errorf("expected the data source to show port %d, found %s", assigned, got)
					}
					return nil
				},
			},
		},
	})
}

// Test_ReverseProxyService_ListenPortPlanChecks: a plain plan refuses a
// listen port the server refuses for the mode, before any request, and a
// TLS service with its port is created.
func Test_ReverseProxyService_ListenPortPlanChecks(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(mode, port, protocol string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name        = %q
  domain      = %q
  %s
  %s

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = %q
  }]

  auth = {}
}`, rName, rName, domain, mode, port, peerID, protocol)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config:      config("", "listen_port = 15480", "http"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`HTTP services have no listen port`),
			},
			{
				Config:      config(`mode = "tls"`, "", "tcp"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`TLS needs a listen port`),
			},
			{
				Config:      config(`mode = "tls"`, "listen_port = 0", "tcp"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`TLS needs a listen port`),
			},
			{
				// An HTTP service with a tcp target is stored, but the proxy
				// refuses it: refused at plan time.
				Config:      config("", "", "tcp"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`HTTP targets need http or https`),
			},
			{
				// The server turns every L4 target on: a disabled one on a new
				// TCP service is refused at plan time.
				Config: strings.Replace(config(`mode = "tcp"`, "listen_port = 0", "tcp"),
					"port        = 8080", "port        = 8080\n    enabled     = false", 1),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`L4 targets are always enabled`),
			},
			{
				// A TLS service with its port is created as configured.
				Config: config(`mode = "tls"`, "listen_port = 15444", "tcp"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "tls" || svc.ListenPort == nil || *svc.ListenPort != 15444 {
							return fmt.Errorf("expected a tls service on port 15444, found mode %v port %v", svc.Mode, svc.ListenPort)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplacementModeChecks: a replacement deletes the
// current service before it creates the new one, so a setting the new mode
// does not take must be refused at plan time, while the current service is
// still there. A tainted service plans as a replacement, like -replace: a TCP
// service with proxy_protocol is replaced neither by a UDP nor by an HTTP
// service, and stays on the server untouched.
func Test_ReverseProxyService_ReplacementModeChecks(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(mode, port, protocol string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name        = %q
  domain      = %q
  mode        = %q
  %s

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 5001
    protocol    = %q
    options = {
      proxy_protocol = true
    }
  }]

  auth = {}
}`, rName, rName, domain, mode, port, peerID, protocol)
	}
	tcp := config("tcp", "listen_port = 15437", "tcp")
	// The first service is still on the server, as created.
	untouched := func() {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), firstID)
		if err != nil {
			t.Fatalf("expected the TCP service %s to stay after the refused replacement: %v", firstID, err)
		}
		if svc.Mode == nil || *svc.Mode != "tcp" || len(svc.Targets) != 1 || svc.Targets[0].Options == nil ||
			svc.Targets[0].Options.ProxyProtocol == nil || !*svc.Targets[0].Options.ProxyProtocol {
			t.Fatalf("expected the TCP service with proxy_protocol unchanged, found mode %v targets %+v", svc.Mode, svc.Targets)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: tcp,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "tcp"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.options.proxy_protocol", "true"),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "tcp" || len(svc.Targets) != 1 || svc.Targets[0].Options == nil ||
							svc.Targets[0].Options.ProxyProtocol == nil || !*svc.Targets[0].Options.ProxyProtocol {
							return fmt.Errorf("expected a TCP service with proxy_protocol, found mode %v targets %+v", svc.Mode, svc.Targets)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// NetBird refuses proxy_protocol on a UDP service.
				Config:      config("udp", "listen_port = 15437", "udp"),
				Taint:       []string{rNameFull},
				ExpectError: regexp.MustCompile(`PROXY protocol needs TCP or TLS`),
			},
			{
				// And on an HTTP service.
				PreConfig:   untouched,
				Config:      config("http", "", "http"),
				Taint:       []string{rNameFull},
				ExpectError: regexp.MustCompile(`PROXY protocol needs TCP or TLS`),
			},
			{
				// The service is still tainted, so this replaces it with the
				// same configuration.
				PreConfig: untouched,
				Config:    tcp,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: testRecordID(rNameFull, &createdID),
			},
		},
	})
}

// Test_ReverseProxyService_ReplaceTriggeredModeChange: a replacement through
// replace_triggered_by (as -replace) plans against the current service first,
// with ignore_changes applied, and only then plans the new service. A TCP
// service with ignore_changes = [mode] is replaced by an HTTP service that
// blocks "/": the first pass checks the stored TCP mode and only warns about
// the access action, so the replacement goes ahead.
func Test_ReverseProxyService_ReplaceTriggeredModeChange(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(mode, port, protocol, action string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[2]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[3]q
  mode   = %[2]q
  %[4]s

  targets = [{
    target_id   = %[5]q
    target_type = "peer"
    port        = 8080
    protocol    = %[6]q
    %[7]s
  }]

  auth = {}

  lifecycle {
    ignore_changes       = [mode]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, mode, domain, port, peerID, protocol, action)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("tcp", "listen_port = 15438", "tcp", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "tcp"),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "tcp" || svc.ListenPort == nil || *svc.ListenPort != 15438 {
							return fmt.Errorf("expected a TCP service on port 15438, found mode %v port %v", svc.Mode, svc.ListenPort)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// The trigger changes with the mode, so the service is replaced.
				Config: config("http", "", "http", `access_action = "block"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "http"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.access_action", "block"),
					testCheckGone(testClient().ReverseProxyServices.Get, &firstID),
					func(*terraform.State) error {
						if createdID == firstID {
							return fmt.Errorf("expected a new service, found the ID %s kept", createdID)
						}
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "http" || len(svc.Targets) != 1 || svc.Targets[0].AccessAction == nil ||
							*svc.Targets[0].AccessAction != "block" {
							return fmt.Errorf("expected an HTTP service blocking its target, found mode %v targets %+v", svc.Mode, svc.Targets)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplacementWithoutTargets: a replacement that
// destroys before it creates deletes the current service and then creates the
// new one from the configuration as written, where ignore_changes no longer
// applies. A service with ignore_changes = [targets] plans against its stored
// target, so nothing but the configuration shows that the new service would
// have no target, or one without an ID. The server refuses both, after the
// current service is gone. Both are refused when the configuration is
// validated, and the service and its target are still there afterwards.
func Test_ReverseProxyService_ReplacementWithoutTargets(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(trigger, targets string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[2]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[3]q

  targets = %[4]s

  auth = {}

  lifecycle {
    ignore_changes       = [targets]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, trigger, domain, targets)
	}
	target := func(id string) string {
		return fmt.Sprintf(`[{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]`, id)
	}
	// survives looks the first service up by its ID: a replacement that got
	// as far as the apply has deleted it, whatever the state says.
	survives := func(*terraform.State) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return fmt.Errorf("the service the refused replacement would have deleted: %w", err)
		}
		if len(svc.Targets) != 1 || svc.Targets[0].TargetId != peerID {
			return fmt.Errorf("expected the service to keep its target %s, found %+v", peerID, svc.Targets)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("one", target(peerID)),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_id", peerID),
					survives,
				),
			},
			{
				// The trigger changes, so the service would be replaced.
				Config:      config("two", "[]"),
				ExpectError: noTargets,
			},
			{
				Config:      config("two", target("")),
				ExpectError: blankTargetID,
			},
			{
				// A refused step runs no checks, so this one looks: the first
				// configuration again plans no change, the state still holds
				// the first service and so does the server.
				Config: config("one", target(peerID)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					survives,
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ImportedAutoPortRename: an imported service holds
// its auto-assigned port number in the state. A rename that leaves
// listen_port out, or sets 0 or another port under ignore_changes, keeps both
// the port and the server's assignment flag; configuring the assigned port
// itself pins it.
func Test_ReverseProxyService_ImportedAutoPortRename(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	var createdID string
	var assigned int
	config := func(name, port string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name   = %q
  domain = %q
  %s

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 5432
    protocol    = "tcp"
  }]

  auth = {}
}`, rName, name, domain, port, peerID)
	}
	kept := func(s *terraform.State) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if svc.ListenPort == nil || *svc.ListenPort != assigned || svc.PortAutoAssigned == nil || !*svc.PortAutoAssigned {
			return fmt.Errorf("expected port %d kept as auto-assigned, found port %v, auto-assigned %v", assigned, svc.ListenPort, svc.PortAutoAssigned)
		}
		if got := s.RootModule().Resources[rNameFull].Primary.Attributes["listen_port"]; got != fmt.Sprint(assigned) {
			return fmt.Errorf("expected listen_port %d in the state, found %s", assigned, got)
		}
		return nil
	}
	ignored := `listen_port = 0
  lifecycle {
    ignore_changes = [listen_port]
  }`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					mode := api.ServiceRequestModeTcp
					port := 0
					svc, err := testClient().ReverseProxyServices.Create(context.Background(), api.ServiceRequest{
						Name: rName, Domain: domain, Enabled: true, Mode: &mode, ListenPort: &port,
						Targets: &[]api.ServiceTarget{{
							TargetId: peerID, TargetType: api.ServiceTargetTargetTypePeer,
							Port: 5432, Protocol: api.ServiceTargetProtocolTcp, Enabled: true,
						}},
						Auth: &api.ServiceAuthConfig{},
					})
					if err != nil {
						t.Fatalf("create the TCP service: %v", err)
					}
					createdID = svc.Id
					if svc.ListenPort == nil || *svc.ListenPort == 0 {
						t.Fatalf("expected an assigned port, found %v", svc.ListenPort)
					}
					assigned = *svc.ListenPort
				},
				Config:             config(rName, ""),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
			},
			{
				Config:           config(rName+"-renamed", ""),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            kept,
			},
			{
				Config:           config(rName+"-again", ignored),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            kept,
			},
			{
				// Another port under ignore_changes is not asked for either;
				// 9999 is below the range NetBird assigns from.
				Config:           config(rName+"-third", strings.Replace(ignored, "listen_port = 0", "listen_port = 9999", 1)),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					kept,
					resource.TestCheckResourceAttr(rNameFull, "port_auto_assigned", "true"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// The assigned port configured itself pins it: the server
				// keeps the number and clears the assignment flag. The data
				// source, looked up by domain, gives the number at plan time.
				Config: config(rName+"-pinned", "listen_port = data.netbird_reverse_proxy_service.port.listen_port") + fmt.Sprintf(`
data "netbird_reverse_proxy_service" "port" {
  domain = %q
}`, domain),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "port_auto_assigned", "false"),
					func(s *terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.ListenPort == nil || *svc.ListenPort != assigned || svc.PortAutoAssigned == nil || *svc.PortAutoAssigned {
							return fmt.Errorf("expected port %d pinned, found port %v, auto-assigned %v", assigned, svc.ListenPort, svc.PortAutoAssigned)
						}
						if got := s.RootModule().Resources[rNameFull].Primary.Attributes["listen_port"]; got != fmt.Sprint(assigned) {
							return fmt.Errorf("expected listen_port %d in the state, found %s", assigned, got)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_HTTPTargetProtocolUpdate: an existing HTTP service
// whose target changes to tcp gets a plan warning, and the update refuses it
// before writing, so the server keeps the working http target. Disabling the
// service with the same change goes through, as the proxy does not serve it.
func Test_ReverseProxyService_HTTPTargetProtocolUpdate(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(protocol string, enabled bool) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name    = %q
  domain  = %q
  enabled = %t

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = %q
  }]

  auth = {}
}`, rName, rName, domain, enabled, peerID, protocol)
	}
	onServer := func(protocol string, enabled bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if svc.Enabled != enabled || len(svc.Targets) != 1 || string(svc.Targets[0].Protocol) != protocol {
				return fmt.Errorf("expected enabled %t and one %s target on the server, found %t and %+v", enabled, protocol, svc.Enabled, svc.Targets)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("http", true),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), onServer("http", true)),
			},
			{
				// A warning at plan time, refused at apply.
				Config:      config("tcp", true),
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*HTTP targets need http or https`),
			},
			{
				// Nothing was written: read before this step's apply could
				// reconcile the service.
				PreConfig: func() {
					if err := onServer("http", true)(nil); err != nil {
						t.Fatalf("after the refused update: %v", err)
					}
				},
				Config: config("http", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					onServer("http", true),
				),
			},
			{
				// A disabled tcp target next to the working http one is
				// accepted: the server leaves disabled targets out of the
				// proxy's routes.
				Config: strings.Replace(config("http", true), "  }]", `  }, {
    target_id   = "`+peerID+`"
    target_type = "peer"
    port        = 9090
    protocol    = "tcp"
    path        = "/tcp"
    enabled     = false
  }]`, 1),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if len(svc.Targets) != 2 {
						return fmt.Errorf("expected two targets on the server, found %+v", svc.Targets)
					}
					got := map[string]bool{}
					for _, tg := range svc.Targets {
						got[fmt.Sprintf("%d/%s/%t", tg.Port, tg.Protocol, tg.Enabled)] = true
					}
					if !got["8080/http/true"] || !got["9090/tcp/false"] {
						return fmt.Errorf("expected an enabled http target on 8080 and a disabled tcp one on 9090, found %+v", svc.Targets)
					}
					return nil
				},
			},
			{
				Config:           config("tcp", false),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            onServer("tcp", false),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplaceTriggeredIgnoredTargetType: a replacement
// through replace_triggered_by (as -replace) plans against the current
// service first, with ignore_changes applied, and only then plans the new
// service. A service with a subnet target and ignore_changes =
// [targets[0].target_type] is replaced by one with a peer target whose host
// is left out: the first plan sees the stored subnet type without a host and
// only warns, so the replacement goes ahead.
func Test_ReverseProxyService_ReplaceTriggeredIgnoredTargetType(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(trigger, targetID, targetType, host string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[2]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[3]q
  mode   = "http"

  targets = [{
    target_id   = %[4]q
    target_type = %[5]q
    port        = 8080
    protocol    = "http"
    %[6]s
  }]

  auth = {}

  lifecycle {
    ignore_changes       = [targets[0].target_type]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, trigger, domain, targetID, targetType, host)
	}
	// onServer checks the one target of the current service.
	onServer := func(targetID, targetType string, host func(*string) bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if len(svc.Targets) != 1 || svc.Targets[0].TargetId != targetID || string(svc.Targets[0].TargetType) != targetType ||
				!host(svc.Targets[0].Host) {
				return fmt.Errorf("expected one %s target %s on the server, found %+v", targetType, targetID, svc.Targets)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("subnet", e2eResourceSubnetID(), "subnet", `host = "192.168.10.5"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_type", "subnet"),
					onServer(e2eResourceSubnetID(), "subnet", func(h *string) bool { return h != nil && *h == "192.168.10.5" }),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// The trigger changes with the target, so the service is
				// replaced. The server looks the peer's address up.
				Config: config("peer", peerID, "peer", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstID),
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_type", "peer"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_id", peerID),
					testCheckGone(testClient().ReverseProxyServices.Get, &firstID),
					// The address the server looked up, not its placeholder
					// for a peer it cannot resolve.
					onServer(peerID, "peer", func(h *string) bool {
						peer, err := testClient().Peers.Get(context.Background(), peerID)
						return err == nil && peer.Ip != "" && h != nil && *h == peer.Ip
					}),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplaceTriggeredIgnoredAccessAction: a replacement
// through replace_triggered_by (as -replace) plans against the current
// service first, with ignore_changes applied, and only then plans the new
// service. A service whose target blocks /admin, with ignore_changes =
// [targets[0].access_action], is replaced by one whose target inherits on a
// path that is not a canonical prefix: the first plan sees the kept block on
// the new path, which the server refuses, and only warns, since the action
// is the current target's; the new service is valid and gets created. The
// mode is left out, so the stored HTTP mode is the new service's too and
// cannot be what turns the error into a warning.
func Test_ReverseProxyService_ReplaceTriggeredIgnoredAccessAction(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(path, action string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[3]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[2]q

  targets = [{
    target_id     = %[4]q
    target_type   = "peer"
    port          = 8080
    protocol      = "http"
    path          = %[3]q
    access_action = %[5]q
  }]

  auth = {}

  lifecycle {
    ignore_changes       = [targets[0].access_action]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, domain, path, peerID, action)
	}
	onServer := func(path, action string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if len(svc.Targets) != 1 || svc.Targets[0].Path == nil || *svc.Targets[0].Path != path ||
				svc.Targets[0].AccessAction == nil || string(*svc.Targets[0].AccessAction) != action {
				return fmt.Errorf("expected one target at %s with %s on the server, found %+v", path, action, svc.Targets)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("/admin", "block"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.access_action", "block"),
					onServer("/admin", "block"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// The trigger changes with the path, so the service is
				// replaced.
				Config: config("/legacy//api", "inherit"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstID),
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.path", "/legacy//api"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.access_action", "inherit"),
					testCheckGone(testClient().ReverseProxyServices.Get, &firstID),
					onServer("/legacy//api", "inherit"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplaceTriggeredIgnoredHTTPMode: the same first
// plan of a replacement for a stored HTTP mode. An HTTP service with a peer
// target and ignore_changes = [mode] is replaced by a TCP service with a
// subnet target whose loopback host is a direct upstream: HTTP refuses that
// host for every target type, TCP takes it for a subnet target. The first
// plan, which sees the kept HTTP mode, only warns, and the TCP service gets
// created with that host.
func Test_ReverseProxyService_ReplaceTriggeredIgnoredHTTPMode(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(mode, port, targetID, targetType, protocol, extra string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[2]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[3]q
  mode   = %[2]q
  %[4]s

  targets = [{
    target_id   = %[5]q
    target_type = %[6]q
    port        = 8080
    protocol    = %[7]q
    %[8]s
  }]

  auth = {}

  lifecycle {
    ignore_changes       = [mode]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, mode, domain, port, targetID, targetType, protocol, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("http", "", peerID, "peer", "http", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "http"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// The trigger changes with the mode, so the service is replaced.
				Config: config("tcp", "listen_port = 15447", e2eResourceSubnetID(), "subnet", "tcp",
					`host = "127.0.0.1"
    options = { direct_upstream = true }`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstID),
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "tcp"),
					testCheckGone(testClient().ReverseProxyServices.Get, &firstID),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if svc.Mode == nil || *svc.Mode != "tcp" || len(svc.Targets) != 1 ||
							string(svc.Targets[0].TargetType) != "subnet" || svc.Targets[0].Host == nil ||
							*svc.Targets[0].Host != "127.0.0.1" {
							return fmt.Errorf("expected a TCP service with a subnet target at 127.0.0.1, found mode %v targets %+v",
								svc.Mode, svc.Targets)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_ReplacePrivateKeepsModeChecks: a private service is
// HTTP only, so a replacement that makes the service private cannot take an
// L4 mode, whatever ignore_changes = [mode] keeps or the configuration leaves
// unknown. A public HTTP peer service is replaced through
// replace_triggered_by by a private one with a subnet target whose zoned
// host HTTP refuses, and a mode taken from terraform_data that is not known
// at plan time. The plan must fail: were the host problem a warning because
// an L4 mode takes the host, the replacement would delete the current
// service first and its create would then fail. The same for a valid host
// with proxy_protocol = true, which NetBird refuses on an HTTP service. The
// current service stays.
func Test_ReverseProxyService_ReplacePrivateKeepsModeChecks(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	public := fmt.Sprintf(`private = false

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]`, peerID)
	private := fmt.Sprintf(`private       = true
  access_groups = [%q]

  targets = [{
    target_id   = %q
    target_type = "subnet"
    host        = "fe80::1%%eth0"
    port        = 8080
    protocol    = "http"
  }]`, groupID, e2eResourceSubnetID())
	proxyProtocol := fmt.Sprintf(`private       = true
  access_groups = [%q]

  targets = [{
    target_id   = %q
    target_type = "subnet"
    host        = "192.168.10.5"
    port        = 8080
    protocol    = "http"
    options     = { proxy_protocol = true }
  }]`, groupID, e2eResourceSubnetID())
	config := func(trigger, body string) string {
		return fmt.Sprintf(`
resource "terraform_data" "mode" {
  input            = "http"
  triggers_replace = [%[2]q]
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = %[3]q
  mode   = terraform_data.mode.output
  %[4]s

  auth = {}

  lifecycle {
    ignore_changes       = [mode]
    replace_triggered_by = [terraform_data.mode]
  }
}`, rName, trigger, domain, body)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("a", public),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "mode", "http"),
				),
			},
			{
				Config:      config("b", private),
				ExpectError: regexp.MustCompile(`Host not usable`),
			},
			{
				Config:      config("c", proxyProtocol),
				ExpectError: regexp.MustCompile(`PROXY protocol needs TCP or TLS`),
			},
			{
				// Nothing was applied: the current service is still there,
				// public, with its peer target.
				Config: config("a", public),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &firstID),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), firstID)
						if err != nil {
							return fmt.Errorf("expected the current service to stay: %w", err)
						}
						if (svc.Private != nil && *svc.Private) || len(svc.Targets) != 1 || svc.Targets[0].TargetId != peerID {
							return fmt.Errorf("expected the public service with its peer target, found private %v targets %+v",
								svc.Private, svc.Targets)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_ReplaceTriggeredIgnoredPrivate: a replacement
// through replace_triggered_by (as -replace) plans against the current
// service first, with ignore_changes applied, and only then plans the new
// service. A private service with ignore_changes = [private]:
//   - replaced by another private service whose target bypasses
//     authentication, which NetBird refuses: the first plan only warns, since
//     the kept private = true may not be the new service's, but the create
//     plan refuses it, so nothing is deleted and the current service stays;
//   - replaced by a public service with that target: the first plan only
//     warns, and the public service gets created with the bypass.
func Test_ReverseProxyService_ReplaceTriggeredIgnoredPrivate(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(trigger string, private bool, action string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[2]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name          = %[1]q
  domain        = %[3]q
  private       = %[4]t
  access_groups = [%[5]q]

  targets = [{
    target_id     = %[6]q
    target_type   = "peer"
    port          = 8080
    protocol      = "http"
    access_action = %[7]q
  }]

  auth = {}

  lifecycle {
    ignore_changes       = [private]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, trigger, domain, private, groupID, peerID, action)
	}
	onServer := func(id *string, private bool, action string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), *id)
			if err != nil {
				return err
			}
			if svc.Private == nil || *svc.Private != private || len(svc.Targets) != 1 ||
				svc.Targets[0].AccessAction == nil || string(*svc.Targets[0].AccessAction) != action {
				return fmt.Errorf("expected private %t with one %s target on the server, found private %v targets %+v",
					private, action, svc.Private, svc.Targets)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("a", true, "inherit"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "private", "true"),
					onServer(&createdID, true, "inherit"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config:      config("b", true, "bypass"),
				ExpectError: regexp.MustCompile(`Bypass not allowed on a private service`),
			},
			{
				// Nothing was applied: the current service is still there.
				Config: config("a", true, "inherit"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &firstID),
					onServer(&firstID, true, "inherit"),
				),
			},
			{
				// The trigger changes with private, so the service is
				// replaced by a public one.
				Config: config("c", false, "bypass"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstID),
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "private", "false"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.access_action", "bypass"),
					testCheckGone(testClient().ReverseProxyServices.Get, &firstID),
					onServer(&createdID, false, "bypass"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_PrivateUpdateRefusesBlankGroup: the plan of a
// private service only warns about what private = true causes, since
// ignore_changes may keep it for a public replacement, so Update checks the
// private service it would send. A blank group ID that the server holds and
// that ignore_changes = [access_groups[0]] keeps in a configured list is
// refused with another port, and the server keeps both.
func Test_ReverseProxyService_PrivateUpdateRefusesBlankGroup(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(port int) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name          = %[1]q
  domain        = "%[1]s.%[2]s"
  private       = true
  access_groups = [%[3]q]

  targets = [{
    target_id   = %[4]q
    target_type = "peer"
    port        = %[5]d
    protocol    = "http"
  }]

  auth = {}

  lifecycle {
    ignore_changes = [access_groups[0]]
  }
}`, rName, cluster.Address, groupID, peerID, port)
	}
	onServer := func(port int, groups []string) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if len(svc.Targets) != 1 || svc.Targets[0].Port != port || svc.AccessGroups == nil || !slices.Equal(*svc.AccessGroups, groups) {
			return fmt.Errorf("expected port %d and groups %q on the server, found targets %+v groups %v", port, groups, svc.Targets, svc.AccessGroups)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(8080),
				Check:  testRecordID(rNameFull, &createdID),
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), createdID, func(req *api.ServiceRequest) {
						req.AccessGroups = &[]string{" ", groupID}
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(8081),
				// The plan only warns (private = true may be kept), so the
				// update runs and refuses it before the PUT.
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*Private service not usable`),
			},
			{
				PreConfig: func() {
					if err := onServer(8080, []string{" ", groupID}); err != nil {
						t.Fatal(err)
					}
					if err := changeServiceOutside(context.Background(), createdID, func(req *api.ServiceRequest) {
						req.AccessGroups = &[]string{groupID}
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(8080),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			},
		},
	})
}

// Test_ReverseProxyService_ReplaceUnknownModeNoModeAccepts: a private
// service with ignore_changes = [private, mode] is replaced through
// replace_triggered_by by a public one whose mode comes from terraform_data
// and is not known at plan time. Its subnet target has a zoned host, which
// HTTP refuses, and access_action = "block", which every L4 mode refuses.
// The first plan only warns (the kept private and mode say nothing about the
// new service), but no mode accepts the new one, so its create plan fails
// and the current service stays. The same for a valid subnet host with a
// bypass, which every L4 mode refuses, and a Host custom header, which HTTP
// refuses (every L4 mode refuses any custom header), for a negative
// request_timeout, which every mode refuses, and for a null CIDR in the
// access restrictions, which the request cannot carry.
func Test_ReverseProxyService_ReplaceUnknownModeNoModeAccepts(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	groupID := e2eGroupAllID()
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	current := fmt.Sprintf(`private = true

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]`, peerID)
	replacement := fmt.Sprintf(`private = false

  targets = [{
    target_id     = %q
    target_type   = "subnet"
    host          = "fe80::1%%eth0"
    port          = 8080
    protocol      = "http"
    access_action = "block"
  }]`, e2eResourceSubnetID())
	hostHeader := fmt.Sprintf(`private = false

  targets = [{
    target_id     = %q
    target_type   = "subnet"
    host          = "192.168.10.5"
    port          = 8080
    protocol      = "http"
    access_action = "bypass"
    options       = { custom_headers = { Host = "backend.example" } }
  }]`, e2eResourceSubnetID())
	negativeTimeout := fmt.Sprintf(`private = false

  targets = [{
    target_id     = %q
    target_type   = "subnet"
    host          = "192.168.10.5"
    port          = 8080
    protocol      = "http"
    access_action = "bypass"
    options       = { request_timeout = "-1s" }
  }]`, e2eResourceSubnetID())
	nullCIDR := fmt.Sprintf(`private = false

  access_restrictions = { allowed_cidrs = [null] }

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]`, peerID)
	config := func(trigger, body string) string {
		return fmt.Sprintf(`
resource "terraform_data" "mode" {
  input            = "http"
  triggers_replace = [%[2]q]
}

resource "netbird_reverse_proxy_service" %[1]q {
  name          = %[1]q
  domain        = %[3]q
  mode          = terraform_data.mode.output
  access_groups = [%[4]q]
  %[5]s

  auth = {}

  lifecycle {
    ignore_changes       = [private, mode]
    replace_triggered_by = [terraform_data.mode]
  }
}`, rName, trigger, domain, groupID, body)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("a", current),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "private", "true"),
				),
			},
			{
				Config:      config("b", replacement),
				ExpectError: regexp.MustCompile(`No mode accepts this service`),
			},
			{
				Config:      config("c", hostHeader),
				ExpectError: regexp.MustCompile(`(?s)Error running pre-apply plan.*Custom header not usable`),
			},
			{
				// Every mode refuses a negative timeout (validateTargetOptions,
				// validateL4Target).
				Config:      config("d", negativeTimeout),
				ExpectError: regexp.MustCompile(`(?s)Error running pre-apply plan.*Invalid duration`),
			},
			{
				// The request cannot carry a null CIDR, so the create would
				// fail after the delete.
				Config:      config("e", nullCIDR),
				ExpectError: regexp.MustCompile(`(?s)Error running pre-apply plan.*Null List Value`),
			},
			{
				// Nothing was applied: the current service is still there.
				Config: config("a", current),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &firstID),
					func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), firstID)
						if err != nil {
							return fmt.Errorf("expected the current service to stay: %w", err)
						}
						if svc.Private == nil || !*svc.Private || len(svc.Targets) != 1 || svc.Targets[0].TargetId != peerID {
							return fmt.Errorf("expected the private service with its peer target, found private %v targets %+v",
								svc.Private, svc.Targets)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_MetaAndAccessGroupOrder covers meta and
// terminated, which NetBird reports, and the order of access_groups (#76):
// NetBird keeps the list as sent (a JSON column), so the resource reads the
// server's order and an import of a configuration whose groups do not sort
// plans nothing, while the data source returns the list sorted. An update
// plans meta.created_at and terminated as they are. The status and the
// certificate time, which the proxy reports right after the create, are on
// the data source only.
func Test_ReverseProxyService_MetaAndAccessGroupOrder(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	// Two groups in an order that does not sort.
	lo, hi := e2eGroupAllID(), e2eGroupNotAllID()
	if hi < lo {
		lo, hi = hi, lo
	}
	rNameFull := "netbird_reverse_proxy_service." + rName
	dsName := "data.netbird_reverse_proxy_service." + rName
	var createdID, createdAt string
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name          = %[2]q
  domain        = "%[1]s.%[3]s"
  private       = true
  access_groups = [%[4]q, %[5]q]

  targets = [{
    target_id   = %[6]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {}
}

data "netbird_reverse_proxy_service" %[1]q {
  id = netbird_reverse_proxy_service.%[1]s.id
}`, rName, name, cluster.Address, hi, lo, peerID)
	}
	want := func(svc *api.Service) string { return svc.Meta.CreatedAt.UTC().Format(time.RFC3339Nano) }
	// onServer compares meta and terminated with the server's and checks
	// the groups' order there.
	onServer := func(s *terraform.State) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		attrs := s.RootModule().Resources[rNameFull].Primary.Attributes
		if svc.AccessGroups == nil || !slices.Equal(*svc.AccessGroups, []string{hi, lo}) {
			return fmt.Errorf("expected NetBird to keep the groups in the order sent, found %v", svc.AccessGroups)
		}
		if attrs["meta.created_at"] != want(svc) {
			return fmt.Errorf("expected meta.created_at %s, found %s", want(svc), attrs["meta.created_at"])
		}
		if _, ok := attrs["meta.status"]; ok || attrs["terminated"] != "false" || svc.Terminated == nil || *svc.Terminated {
			return fmt.Errorf("expected no status in the resource and terminated = false, found %v and %q", attrs["meta.status"], attrs["terminated"])
		}
		ds := s.RootModule().Resources[dsName].Primary.Attributes
		if ds["meta.status"] == "" || ds["meta.created_at"] != want(svc) {
			return fmt.Errorf("expected the data source's meta with a status, found %v", ds)
		}
		createdAt = attrs["meta.created_at"]
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "access_groups.0", hi),
					resource.TestCheckResourceAttr(rNameFull, "access_groups.1", lo),
					resource.TestCheckResourceAttr(dsName, "access_groups.0", lo),
					resource.TestCheckResourceAttr(dsName, "access_groups.1", hi),
					resource.TestCheckResourceAttrPair(dsName, "meta.created_at", rNameFull, "meta.created_at"),
					resource.TestCheckResourceAttr(dsName, "terminated", "false"),
					onServer,
				),
			},
			// The import reads the server's order, which is the configured
			// one: nothing to plan.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("meta").AtMapKey("created_at"), knownvalue.NotNull()),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("terminated"), knownvalue.Bool(false)),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						if got := s.RootModule().Resources[rNameFull].Primary.Attributes["meta.created_at"]; got != createdAt {
							return fmt.Errorf("expected meta.created_at %s kept by the update, found %s", createdAt, got)
						}
						return nil
					},
					onServer,
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_PeerTargetHost: NetBird replaces the host of a
// peer target with the peer's NetBird IP, in every mode and also with
// direct_upstream, so a configured host is never used (#51). The plan
// refuses one, and without it the state holds the address NetBird reports
// and the proxy uses.
func Test_ReverseProxyService_PeerTargetHost(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(extra string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = "%[1]s.%[2]s"

  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
    %[4]s
  }]

  auth = {}
}`, rName, cluster.Address, peerID, extra)
	}
	peerAddress := func(s *terraform.State) error {
		peer, err := testClient().Peers.Get(context.Background(), peerID)
		if err != nil {
			return err
		}
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		got := s.RootModule().Resources[rNameFull].Primary.Attributes["targets.0.host"]
		if peer.Ip == "" || got != peer.Ip || len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != peer.Ip {
			return fmt.Errorf("expected the peer's address %s in state and on the server, found %q and %+v", peer.Ip, got, svc.Targets)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config(`host = "10.0.0.5"`), ExpectError: regexp.MustCompile(`Host not used`)},
			{
				Config:      config(`host = "10.0.0.5"` + "\n    options = { direct_upstream = true }"),
				ExpectError: regexp.MustCompile(`Host not used`),
			},
			{
				Config: config(""),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), peerAddress),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_UnknownTargetTypeHostNoTypeTakes: a replacement
// through replace_triggered_by whose target_type comes from terraform_data
// and is not known at plan time, with host = "". A subnet target needs a
// host and a peer, host or domain target takes none, so no type takes it:
// the plan fails, before the destroy-before-create deletes the current
// service, which stays.
func Test_ReverseProxyService_UnknownTargetTypeHostNoTypeTakes(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID, firstID string
	config := func(trigger, host string) string {
		return fmt.Sprintf(`
resource "terraform_data" "type" {
  input            = "peer"
  triggers_replace = [%[2]q]
}

resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = "%[1]s.%[3]s"

  targets = [{
    target_id   = %[4]q
    target_type = terraform_data.type.output
    port        = 8080
    protocol    = "http"
    %[5]s
  }]

  auth = {}

  lifecycle {
    replace_triggered_by = [terraform_data.type]
  }
}`, rName, trigger, cluster.Address, peerID, host)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("a", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID), testRecordID(rNameFull, &firstID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_type", "peer"),
				),
			},
			// At plan: with the type unknown, the host check reads the host as
			// a subnet target's or a cluster target's, the types that take
			// one; on this HTTP service neither takes "".
			{Config: config("b", `host = ""`), ExpectError: regexp.MustCompile(`(?s)Error running pre-apply plan.*Host not usable`)},
			{
				// Nothing was applied: the current service is still there.
				Config:           config("a", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &firstID),
					func(*terraform.State) error {
						_, err := testClient().ReverseProxyServices.Get(context.Background(), firstID)
						return err
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_KeptHostOfAnotherPeer: ignore_changes =
// [targets[0].host] keeps peer1's address while the target moves to peer2.
// NetBird would answer with peer2's address, which contradicts the plan, so
// the plan warns and the update stops before it sends anything: the service
// keeps peer1, and removing the move plans nothing.
func Test_ReverseProxyService_KeptHostOfAnotherPeer(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peer1, peer2 := testPeerID(t, "peer1"), testPeerID(t, "peer2")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(peerID string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = "%[1]s.%[2]s"

  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {}

  lifecycle {
    ignore_changes = [targets[0].host]
  }
}`, rName, cluster.Address, peerID)
	}
	onPeer1 := func() error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if len(svc.Targets) != 1 || svc.Targets[0].TargetId != peer1 {
			return fmt.Errorf("expected the service to keep peer1, found %+v", svc.Targets)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config(peer1), Check: testRecordID(rNameFull, &createdID)},
			{Config: config(peer2), ExpectError: regexp.MustCompile(`(?s)Error running apply.*Host kept from another target`)},
			{
				PreConfig: func() {
					if err := onPeer1(); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config(peer1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
		},
	})
}

// Test_ReverseProxyService_ClusterTarget: a target_type = "cluster" target
// points at a proxy cluster, its target_id the cluster's address (#144).
// NetBird keeps its host, requires direct_upstream in every mode and, on an
// HTTP service, a host; it serves the target only on a cluster whose every
// proxy runs in private mode, as the harness's does. The plan refuses one
// without direct_upstream; one with it is created, read back through the
// API, imported, and its host changes in place.
func Test_ReverseProxyService_ClusterTarget(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(host, options string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = "%[1]s.%[2]s"

  targets = [{
    target_id   = %[2]q
    target_type = "cluster"
    host        = %[3]q
    port        = 8080
    protocol    = "http"
    %[4]s
  }]

  auth = {}
}`, rName, cluster.Address, host, options)
	}
	onServer := func(host string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if len(svc.Targets) != 1 {
				return fmt.Errorf("expected one target, found %+v", svc.Targets)
			}
			tg := svc.Targets[0]
			if string(tg.TargetType) != "cluster" || tg.TargetId != cluster.Address || tg.Host == nil || *tg.Host != host ||
				tg.Options == nil || tg.Options.DirectUpstream == nil || !*tg.Options.DirectUpstream {
				return fmt.Errorf("expected a cluster target on %s with host %s and direct_upstream, found %+v", cluster.Address, host, tg)
			}
			return nil
		}
	}
	direct := "options = { direct_upstream = true }"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config("192.168.10.5", ""), ExpectError: regexp.MustCompile(`Cluster target needs direct_upstream`)},
			{
				Config: config("192.168.10.5", direct),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.target_type", "cluster"),
					resource.TestCheckResourceAttr(rNameFull, "targets.0.host", "192.168.10.5"),
					onServer("192.168.10.5"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: config("192.168.10.6", direct),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "targets.0.host", "192.168.10.6"),
					onServer("192.168.10.6"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_L4ClusterTargetHostKept: a cluster target of a
// TCP, UDP or TLS service whose configuration leaves the host out keeps the
// one it has (#219): NetBird checks no host for it, and an update that left
// the host out would store none, so the proxy would dial ":port". Three
// services with a host are created, the host is taken out of the
// configuration (nothing to plan), then each is renamed, and NetBird still
// holds the host.
func Test_ReverseProxyService_L4ClusterTargetHostKept(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	modes := []struct {
		mode, protocol string
		port           int
	}{{"tcp", "tcp", 15461}, {"udp", "udp", 15462}, {"tls", "tcp", 15463}}
	ids := map[string]*string{}
	for _, m := range modes {
		ids[m.mode] = new(string)
	}
	config := func(suffix, hostLine string) string {
		var b strings.Builder
		for _, m := range modes {
			fmt.Fprintf(&b, `
resource "netbird_reverse_proxy_service" "%[1]s-%[2]s" {
  name        = "%[1]s-%[2]s%[3]s"
  domain      = "%[1]s-%[2]s.%[4]s"
  mode        = %[2]q
  listen_port = %[5]d

  targets = [{
    target_id   = %[4]q
    target_type = "cluster"
    port        = 8080
    protocol    = %[6]q
    %[7]s
    options     = { direct_upstream = true }
  }]

  auth = {}
}
`, rName, m.mode, suffix, cluster.Address, m.port, m.protocol, hostLine)
		}
		return b.String()
	}
	onServer := func(suffix string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			for _, m := range modes {
				svc, err := testClient().ReverseProxyServices.Get(context.Background(), *ids[m.mode])
				if err != nil {
					return err
				}
				if svc.Name != rName+"-"+m.mode+suffix || len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != "10.0.0.8" {
					return fmt.Errorf("expected %s%s with host 10.0.0.8, found %s and %+v", m.mode, suffix, svc.Name, svc.Targets)
				}
			}
			return nil
		}
	}
	var record []resource.TestCheckFunc
	for _, m := range modes {
		record = append(record, testRecordID("netbird_reverse_proxy_service."+rName+"-"+m.mode, ids[m.mode]))
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, m := range modes {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, ids[m.mode])(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("", `host        = "10.0.0.8"`),
				Check:  resource.ComposeAggregateTestCheckFunc(append(record, onServer(""))...),
			},
			{
				// The host taken out of the configuration: kept, nothing to
				// plan.
				Config:           config("", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				// A rename: the update sends the host the targets have.
				Config: config("-renamed", ""),
				Check:  onServer("-renamed"),
			},
		},
	})
}

// Test_ReverseProxyService_ImportedClusterTargetRename: a TCP service with a
// cluster target created outside Terraform, imported with a configuration
// that leaves the host out: nothing to plan, and a rename keeps the host on
// the server (#219).
func Test_ReverseProxyService_ImportedClusterTargetRename(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	var createdID string
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name        = %[2]q
  domain      = %[3]q
  mode        = "tcp"
  listen_port = 15464

  targets = [{
    target_id   = %[4]q
    target_type = "cluster"
    port        = 8080
    protocol    = "tcp"
    options     = { direct_upstream = true }
  }]

  auth = {}
}`, rName, name, domain, cluster.Address)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					mode, port, host, direct := api.ServiceRequestModeTcp, 15464, "10.0.0.8", true
					svc, err := testClient().ReverseProxyServices.Create(context.Background(), api.ServiceRequest{
						Name: rName, Domain: domain, Enabled: true, Mode: &mode, ListenPort: &port,
						Targets: &[]api.ServiceTarget{{TargetId: cluster.Address, TargetType: "cluster", Port: 8080, Protocol: "tcp",
							Enabled: true, Host: &host, Options: &api.ServiceTargetOptions{DirectUpstream: &direct}}},
						Auth: &api.ServiceAuthConfig{},
					})
					if err != nil {
						t.Fatal(err)
					}
					createdID = svc.Id
				},
				Config:             config(rName),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
				ImportStatePersist: true,
			},
			{
				Config:           config(rName),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config: config(rName + "-renamed"),
				Check: func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if svc.Name != rName+"-renamed" || len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != "10.0.0.8" {
						return fmt.Errorf("expected the renamed service to keep host 10.0.0.8, found %s and %+v", svc.Name, svc.Targets)
					}
					return nil
				},
			},
		},
	})
}

// Test_ReverseProxyService_ChangedAfterPlan: an update stops before it
// writes when a setting changed on the server after the plan (#204), here
// pass_host_header, changed outside Terraform between plan and apply of a
// rename: the rename would overwrite it. Left out of the configuration,
// pass_host_header keeps NetBird's value (#212), so the next plan keeps the
// change made outside. The planned result made outside Terraform loses
// nothing, and the update goes ahead; a change that matches the plan in part
// stops it.
func Test_ReverseProxyService_ChangedAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[2]q
  domain = "%[1]s.%[3]s"

  targets = [{
    target_id   = %[4]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
    # Set, so that the plan knows the result: an action left out is
    # NetBird's to decide, and no change made outside can be proven to be
    # the planned result.
    access_action = "inherit"
  }]

  auth = {}
}`, rName, name, cluster.Address, peerID)
	}
	onServer := func(name string, passHostHeader bool) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if svc.Name != name || svc.PassHostHeader == nil || *svc.PassHostHeader != passHostHeader {
			return fmt.Errorf("expected name %s and pass_host_header %t on the server, found %s and %v", name, passHostHeader, svc.Name, svc.PassHostHeader)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(rNameFull, &createdID)},
			{
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						on := true
						req.PassHostHeader = &on
					}},
				}},
				ExpectError: regexp.MustCompile(`(?s)Reverse proxy service changed after the plan.*pass_host_header`),
			},
			{
				// Nothing was written: the name is the old one, and the
				// change made outside is still there.
				PreConfig: func() {
					if err := onServer(rName, true); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					// The planned result, made outside: the rename, with
					// pass_host_header kept at true, which this plan, made
					// after the first change, adopts. The update loses
					// nothing and goes ahead.
					serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						req.Name = rName + "-renamed"
					}},
				}},
				Check: func(*terraform.State) error { return onServer(rName+"-renamed", true) },
			},
			{
				// The rename made outside, with pass_host_header changed
				// too: the plan is done in part, and the update stops.
				Config: config(rName + "-again"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						off := false
						req.Name, req.PassHostHeader = rName+"-again", &off
					}},
				}},
				ExpectError: regexp.MustCompile(`(?s)Reverse proxy service changed after the plan.*- name\n.*- pass_host_header\n`),
			},
			{
				// The next plan starts from the service as it is now and
				// keeps the pass_host_header set outside.
				PreConfig: func() {
					if err := onServer(rName+"-again", false); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-again"),
				Check:  func(*terraform.State) error { return onServer(rName+"-again", false) },
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_ReverseProxyService_PathChangedAfterPlanByBytes: the proxy matches
// request paths by their bytes, so a target path changed on the server to
// another Unicode form (/café composed → decomposed) between plan and apply
// routes other requests, and a rename must not overwrite it (#204, round 5).
// The next plan, after a refresh, shows the path change and applies it, and
// the plan after that is empty: the plan holds the path as NetBird does.
func Test_ReverseProxyService_PathChangedAfterPlanByBytes(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	peerID := testPeerID(t, "peer1")
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	const composed, decomposed = "/caf\u00e9", "/cafe\u0301"
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[2]q
  domain = "%[1]s.%[3]s"

  targets = [{
    target_id   = %[4]q
    target_type = "peer"
    path        = %[5]q
    port        = 8080
    protocol    = "http"
  }]

  auth = {}
}`, rName, name, cluster.Address, peerID, composed)
	}
	onServer := func(name, targetPath string) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if svc.Name != name || len(svc.Targets) != 1 || svc.Targets[0].Path == nil || *svc.Targets[0].Path != targetPath {
			return fmt.Errorf("expected name %s and path %q on the server, found %s and %+v", name, targetPath, svc.Name, svc.Targets)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(rNameFull, &createdID)},
			{
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					serviceChangedOutside{id: &createdID, change: func(req *api.ServiceRequest) {
						p := decomposed
						(*req.Targets)[0].Path = &p
					}},
				}},
				ExpectError: regexp.MustCompile(`(?s)Reverse proxy service changed after the plan.*targets\[0\]\.path`),
			},
			{
				// Nothing was written; the refreshed plan shows the path
				// going back to the configured spelling, with the rename.
				PreConfig: func() {
					if err := onServer(rName, decomposed); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("targets").AtSliceIndex(0).AtMapKey("path"), knownvalue.StringExact(composed)),
				}},
				Check: func(*terraform.State) error { return onServer(rName+"-renamed", composed) },
			},
			{
				Config:           config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
		},
	})
}

// Test_ReverseProxyService_HostUpdateStopsBeforeWrite: on a plan against the
// current service, a host problem that depends on a value the current target
// has too is a warning, since that plan may be the first one of a -replace
// with ignore_changes. An in-place update then stops at apply before it sends
// the update: an HTTP and a TCP service with a subnet target get a URL as
// host together with another port, the apply fails with the provider's own
// error, and both keep host and port on the server. A host left out with
// another port is no problem: the plan keeps the target's host (#219), and
// only the port changes. A last step sends the requests without a host to
// NetBird itself, which refuses them (v0.85.0, v0.84.1: validateSubnetTarget,
// validateL4Target).
func Test_ReverseProxyService_HostUpdateStopsBeforeWrite(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	httpFull := "netbird_reverse_proxy_service." + rName
	tcpFull := httpFull + "-tcp"
	var httpID, tcpID string
	const host = "192.168.10.5"
	// Each argument is the host line and the port of one service's target.
	config := func(httpHost string, httpPort int, tcpHost string, tcpPort int) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[1]q
  domain = "%[1]s.%[2]s"
  mode   = "http"
  auth   = {}

  targets = [{
    target_id   = %[3]q
    target_type = "subnet"
    port        = %[5]d
    protocol    = "http"
    %[4]s
  }]
}

resource "netbird_reverse_proxy_service" "%[1]s-tcp" {
  name        = "%[1]s-tcp"
  domain      = "%[1]s-tcp.%[2]s"
  mode        = "tcp"
  listen_port = 15446
  auth        = {}

  targets = [{
    target_id   = %[3]q
    target_type = "subnet"
    port        = %[7]d
    protocol    = "tcp"
    %[6]s
  }]
}`, rName, cluster.Address, e2eResourceSubnetID(), httpHost, httpPort, tcpHost, tcpPort)
	}
	hostLine := fmt.Sprintf("host = %q", host)
	unchanged := config(hostLine, 8080, hostLine, 5432)
	// kept checks that both services still hold the host and port they
	// were created with.
	kept := func() error {
		for id, port := range map[*string]int{&httpID: 8080, &tcpID: 5432} {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), *id)
			if err != nil {
				return fmt.Errorf("get service: %w", err)
			}
			if len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != host || svc.Targets[0].Port != port {
				return fmt.Errorf("expected service %s to keep one target at %s:%d, found %+v", svc.Name, host, port, svc.Targets)
			}
		}
		return nil
	}
	// afterRefusal is the step after a refused update: the server is read
	// before anything could reconcile it, and the unchanged configuration
	// then plans nothing, which a refresh would not allow after a partial
	// write.
	afterRefusal := func() resource.TestStep {
		return resource.TestStep{
			PreConfig: func() {
				if err := kept(); err != nil {
					t.Fatalf("after the refused update: %v", err)
				}
			},
			Config:           unchanged,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrPtr(httpFull, "id", &httpID),
				resource.TestCheckResourceAttrPtr(tcpFull, "id", &tcpID),
				func(*terraform.State) error { return kept() },
			),
		}
	}
	// keptHost checks that a service whose configuration leaves the host
	// out kept the one it has, on the new port: the plan adopts the host of
	// the same target (#219).
	keptHost := func(id *string, port int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), *id)
			if err != nil {
				return err
			}
			if len(svc.Targets) != 1 || svc.Targets[0].Host == nil || *svc.Targets[0].Host != host || svc.Targets[0].Port != port {
				return fmt.Errorf("expected %s to keep its host on port %d, found %+v", svc.Name, port, svc.Targets)
			}
			return nil
		}
	}
	// back sets the services back to the configuration they started with.
	back := resource.TestStep{Config: unchanged, Check: func(*terraform.State) error { return kept() }}
	// refused is the apply error of the update, raised by the provider; the
	// plan's warning has the same summary under "Warning:".
	refused := func(reason string) *regexp.Regexp {
		return regexp.MustCompile(`(?s)Error running apply.*Error: Host not usable.*` + strings.ReplaceAll(reason, " ", `\s+`))
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: resource.ComposeAggregateTestCheckFunc(
			testCheckGone(testClient().ReverseProxyServices.Get, &httpID),
			testCheckGone(testClient().ReverseProxyServices.Get, &tcpID),
		),
		Steps: []resource.TestStep{
			{
				Config: unchanged,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(httpFull, &httpID),
					testRecordID(tcpFull, &tcpID),
					func(*terraform.State) error { return kept() },
				),
			},
			{
				// The host of the HTTP service's subnet target left out: the
				// plan keeps the target's host, and only the port changes.
				Config: config("", 8081, hostLine, 5432),
				Check:  keptHost(&httpID, 8081),
			},
			back,
			{
				// A URL, which the server would quote in its answer and
				// its log.
				Config:      config(`host = "https://user:s3cr3t@db.lan"`, 8081, hostLine, 5432),
				ExpectError: refused("it contains a space, tab or slash"),
			},
			afterRefusal(),
			{
				// The same for the TCP service.
				Config: config(hostLine, 8080, "", 5433),
				Check:  keptHost(&tcpID, 5433),
			},
			back,
			{
				// NetBird refuses the requests without a host too, before
				// it writes: sent to the API directly, both fail and the
				// services keep their targets.
				PreConfig: func() {
					for id, want := range map[*string]string{&httpID: "empty host", &tcpID: "host is required for subnet targets"} {
						err := changeServiceOutside(context.Background(), *id, func(req *api.ServiceRequest) {
							(*req.Targets)[0].Host = nil
							(*req.Targets)[0].Port = 9000
						})
						if err == nil || !strings.Contains(err.Error(), want) {
							t.Fatalf("expected the server to refuse a subnet target without a host (%q), found %v", want, err)
						}
					}
					if err := kept(); err != nil {
						t.Fatalf("after the requests the server refused: %v", err)
					}
				},
				Config:           unchanged,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{ResourceName: httpFull, ImportState: true, ImportStateVerify: true},
			{ResourceName: tcpFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// NetBird leaves an empty custom_headers map out of its answer. A configured
// {} reads back as {} (the planned form), alone or next to another option.
func Test_ReverseProxyService_EmptyCustomHeaders(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	rNameFull := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	config := func(options string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" "%s" {
  name   = %q
  domain = %q

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8443
    protocol    = "https"
    options     = %s
  }]

  auth = {
    link_auth = {
      enabled = true
    }
  }
}`, rName, rName, domain, peerID, options)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				Config: config(`{ skip_tls_verify = true, custom_headers = {} }`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "targets.0.options.custom_headers.%", "0"),
			},
			{
				Config: config(`{ custom_headers = {} }`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "targets.0.options.custom_headers.%", "0"),
			},
			{
				Config: config(`{ custom_headers = { "X-Custom" = "v" } }`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "targets.0.options.custom_headers.X-Custom", "v"),
			},
			{
				Config: config(`{ custom_headers = {} }`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "targets.0.options.custom_headers.%", "0"),
			},
		},
	})
}

// testServiceTargetHosts reads a service's target hosts from NetBird, ""
// for none, with their target types, IDs, paths and ports.
func testServiceTargetHosts(id string) ([]string, error) {
	svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, tg := range svc.Targets {
		host, p := "", ""
		if tg.Host != nil {
			host = *tg.Host
		}
		if tg.Path != nil {
			p = *tg.Path
		}
		out = append(out, fmt.Sprintf("%s %s %s:%d %s", tg.TargetType, tg.TargetId, host, tg.Port, p))
	}
	return out, nil
}

// testExpectTargets checks a service's targets on the server, each as
// testServiceTargetHosts writes it.
func testExpectTargets(id *string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := testServiceTargetHosts(*id)
		if err != nil {
			return err
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("expected the targets %q on the server, found %q", want, got)
		}
		return nil
	}
}

// Test_ReverseProxyService_L4ClusterTargetWithoutHost: a cluster target of a
// TCP, UDP or TLS service needs no host, and NetBird answers "" for none, so
// the plan holds "" (#219, round 2): created without a host, each service
// applies without an inconsistent result. A host set later is stored, and a
// target_id changed with the host taken out plans "" for the other target
// instead of carrying the host over.
func Test_ReverseProxyService_L4ClusterTargetWithoutHost(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	modes := []struct {
		mode, protocol string
		port           int
	}{{"tcp", "tcp", 15465}, {"udp", "udp", 15466}, {"tls", "tcp", 15467}}
	ids := map[string]*string{}
	for _, m := range modes {
		ids[m.mode] = new(string)
	}
	other := "other-" + cluster.Address
	config := func(targetID, hostLine string) string {
		var b strings.Builder
		for _, m := range modes {
			fmt.Fprintf(&b, `
resource "netbird_reverse_proxy_service" "%[1]s-%[2]s" {
  name        = "%[1]s-%[2]s"
  domain      = "%[1]s-%[2]s.%[3]s"
  mode        = %[2]q
  listen_port = %[4]d

  targets = [{
    target_id   = %[5]q
    target_type = "cluster"
    port        = 8080
    protocol    = %[6]q
    %[7]s
    options     = { direct_upstream = true }
  }]

  auth = {}
}
`, rName, m.mode, cluster.Address, m.port, targetID, m.protocol, hostLine)
		}
		return b.String()
	}
	onServer := func(targetID, host string) resource.TestCheckFunc {
		var checks []resource.TestCheckFunc
		for _, m := range modes {
			checks = append(checks, testExpectTargets(ids[m.mode], fmt.Sprintf("cluster %s %s:8080 ", targetID, host)),
				resource.TestCheckResourceAttr("netbird_reverse_proxy_service."+rName+"-"+m.mode, "targets.0.host", host))
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	var record []resource.TestCheckFunc
	for _, m := range modes {
		record = append(record, testRecordID("netbird_reverse_proxy_service."+rName+"-"+m.mode, ids[m.mode]))
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, m := range modes {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, ids[m.mode])(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config(cluster.Address, ""),
				Check:  resource.ComposeAggregateTestCheckFunc(append(record, onServer(cluster.Address, ""))...),
			},
			{
				Config:           config(cluster.Address, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config: config(cluster.Address, `host        = "10.0.0.8"`),
				Check:  onServer(cluster.Address, "10.0.0.8"),
			},
			{
				// Another target_id, the host taken out: another target, so
				// no host is carried over.
				Config: config(other, ""),
				Check:  onServer(other, ""),
			},
		},
	})
}

// Test_ReverseProxyService_SubnetToClusterHostRemoved: a TCP service's subnet
// target becomes a cluster target with the same target_id and the host taken
// out. The type changed, so it is another target and its host is not
// carried over: in place, and through replace_triggered_by with the
// target_type in ignore_changes, where the new service is created without a
// host and the apply succeeds (#219, round 2).
func Test_ReverseProxyService_SubnetToClusterHostRemoved(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	inPlace := "netbird_reverse_proxy_service." + rName + "-inplace"
	replaced := "netbird_reverse_proxy_service." + rName + "-replaced"
	subnetID := e2eResourceSubnetID()
	var inPlaceID, replacedID, firstReplacedID string
	config := func(trigger, targetType, hostLine, options string) string {
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[6]q
}

resource "netbird_reverse_proxy_service" "%[1]s-inplace" {
  name        = "%[1]s-inplace"
  domain      = "%[1]s-inplace.%[2]s"
  mode        = "tcp"
  listen_port = 15468
  auth        = {}

  targets = [{
    target_id   = %[3]q
    target_type = %[4]q
    port        = 5432
    protocol    = "tcp"
    %[5]s
    %[7]s
  }]
}

resource "netbird_reverse_proxy_service" "%[1]s-replaced" {
  name        = "%[1]s-replaced"
  domain      = "%[1]s-replaced.%[2]s"
  mode        = "tcp"
  listen_port = 15469
  auth        = {}

  targets = [{
    target_id   = %[3]q
    target_type = %[4]q
    port        = 5432
    protocol    = "tcp"
    %[5]s
    %[7]s
  }]

  lifecycle {
    replace_triggered_by = [terraform_data.trigger]
    ignore_changes       = [targets[0].target_type]
  }
}`, rName, cluster.Address, subnetID, targetType, hostLine, trigger, options)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, id := range []*string{&inPlaceID, &replacedID, &firstReplacedID} {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, id)(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("1", "subnet", `host = "10.0.0.8"`, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(inPlace, &inPlaceID),
					testRecordID(replaced, &firstReplacedID),
					testExpectTargets(&inPlaceID, fmt.Sprintf("subnet %s 10.0.0.8:5432 ", subnetID)),
				),
			},
			{
				Config: config("2", "cluster", "", "options = { direct_upstream = true }"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(inPlace, plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction(replaced, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(replaced, &replacedID),
					resource.TestCheckResourceAttrPtr(inPlace, "id", &inPlaceID),
					testExpectTargets(&inPlaceID, fmt.Sprintf("cluster %s :5432 ", subnetID)),
					testExpectTargets(&replacedID, fmt.Sprintf("cluster %s :5432 ", subnetID)),
					func(*terraform.State) error {
						if replacedID == firstReplacedID {
							return fmt.Errorf("expected a new service, found the same ID %s", replacedID)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_ClusterTargetsShareID: two targets of one cluster
// share target_type and target_id, so a position does not tell them apart.
// Reordered with the hosts left out, the in-place update stops before it
// writes (#219, rounds 2 and 3; the plan only warns, as it may be the first
// plan of a replacement): taking each host by position would move a backend
// to the other path. NetBird keeps both hosts where they were. A single target whose port changes with
// its host left out keeps the host.
func Test_ReverseProxyService_ClusterTargetsShareID(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	shared := "netbird_reverse_proxy_service." + rName
	single := shared + "-single"
	var sharedID, singleID string
	target := func(path, hostLine string, port int) string {
		return fmt.Sprintf(`{
    target_id   = %q
    target_type = "cluster"
    path        = %q
    port        = %d
    protocol    = "http"
    %s
    options     = { direct_upstream = true }
  }`, cluster.Address, path, port, hostLine)
	}
	config := func(targets, singleTarget string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %[1]q {
  name    = %[1]q
  domain  = "%[1]s.%[2]s"
  auth    = {}
  targets = [%[3]s]
}

resource "netbird_reverse_proxy_service" "%[1]s-single" {
  name    = "%[1]s-single"
  domain  = "%[1]s-single.%[2]s"
  auth    = {}
  targets = [%[4]s]
}`, rName, cluster.Address, targets, singleTarget)
	}
	a := target("/a", `host = "192.168.10.5"`, 8080)
	b := target("/b", `host = "192.168.10.6"`, 8080)
	created := config(a+", "+b, target("/", `host = "192.168.10.7"`, 8080))
	sharedKept := testExpectTargets(&sharedID,
		fmt.Sprintf("cluster %s 192.168.10.5:8080 /a", cluster.Address), fmt.Sprintf("cluster %s 192.168.10.6:8080 /b", cluster.Address))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, id := range []*string{&sharedID, &singleID} {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, id)(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: created,
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(shared, &sharedID), testRecordID(single, &singleID), sharedKept),
			},
			{
				Config:      config(target("/b", "", 8080)+", "+target("/a", "", 8080), target("/", `host = "192.168.10.7"`, 8080)),
				ExpectError: regexp.MustCompile(`Host needed`),
			},
			{
				// The removed first target: the same.
				Config:      config(target("/b", "", 8080), target("/", `host = "192.168.10.7"`, 8080)),
				ExpectError: regexp.MustCompile(`Host needed`),
			},
			{
				PreConfig: func() {
					if err := sharedKept(nil); err != nil {
						t.Fatalf("after the refused plans: %v", err)
					}
				},
				Config: config(a+", "+b, target("/", "", 8081)),
				Check: resource.ComposeAggregateTestCheckFunc(
					sharedKept,
					testExpectTargets(&singleID, fmt.Sprintf("cluster %s 192.168.10.7:8081 /", cluster.Address)),
				),
			},
		},
	})
}

// Test_ReverseProxyService_ClusterTargetIDNotKnown: a TCP cluster target
// whose host is left out while its target_id comes from another resource,
// not known at plan time. The plan holds the host unknown, and the final
// plan adopts it when the ID turns out the same, or plans "" for another
// one, without an inconsistent final plan (#219, round 2).
func Test_ReverseProxyService_ClusterTargetIDNotKnown(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_service." + rName
	var createdID string
	other := "other-" + cluster.Address
	config := func(ref, targetID, hostLine string) string {
		return fmt.Sprintf(`
resource "terraform_data" "ref" {
  input = %[4]q
}

resource "netbird_reverse_proxy_service" %[1]q {
  name        = %[1]q
  domain      = "%[1]s.%[2]s"
  mode        = "tcp"
  listen_port = 15471
  auth        = {}

  targets = [{
    target_id   = %[3]s
    target_type = "cluster"
    port        = 8080
    protocol    = "tcp"
    %[5]s
    options     = { direct_upstream = true }
  }]
}`, rName, cluster.Address, targetID, ref, hostLine)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("unused", fmt.Sprintf("%q", cluster.Address), `host = "10.0.0.8"`),
				Check:  testRecordID(rNameFull, &createdID),
			},
			{
				// A new terraform_data: its output is not known at plan time,
				// and turns out the same ID.
				Config: config(cluster.Address, "terraform_data.ref.output", ""),
				Check:  testExpectTargets(&createdID, fmt.Sprintf("cluster %s 10.0.0.8:8080 ", cluster.Address)),
			},
			{
				// Replaced with another input: another ID, no host.
				Config: config(other, "terraform_data.ref.output", ""),
				Check:  testExpectTargets(&createdID, fmt.Sprintf("cluster %s :8080 ", other)),
			},
		},
	})
}

// Test_ReverseProxyService_AmbiguousHostReplacement: with replace_triggered_by,
// Terraform plans against the current service first, with the values
// ignore_changes keeps, and only then plans the new service. A host left out
// of targets that share target_type and target_id in that first plan is a
// warning, not the "Host needed" error, so a valid replacement goes through
// (#219, round 3): two subnet targets replaced by one host target while
// ignore_changes keeps targets[0]'s type and ID, and an HTTP service with two
// cluster targets replaced by a TCP service with one, without a host.
func Test_ReverseProxyService_AmbiguousHostReplacement(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	subnetFull := "netbird_reverse_proxy_service." + rName + "-subnet"
	clusterFull := "netbird_reverse_proxy_service." + rName + "-cluster"
	subnetID, hostID := e2eResourceSubnetID(), e2eResourceHostID()
	var subnetFirst, subnetSecond, clusterFirst, clusterSecond string
	two := func(id, targetType string) string {
		return fmt.Sprintf(`[
    { target_id = %[1]q, target_type = %[2]q, path = "/a", host = "192.168.10.5", port = 8080, protocol = "http", options = { direct_upstream = true } },
    { target_id = %[1]q, target_type = %[2]q, path = "/b", host = "192.168.10.6", port = 8080, protocol = "http", options = { direct_upstream = true } },
  ]`, id, targetType)
	}
	config := func(trigger string, replaced bool) string {
		subnetTargets, clusterService := two(subnetID, "subnet"), fmt.Sprintf(`
  targets = %s`, two(cluster.Address, "cluster"))
		if replaced {
			subnetTargets = fmt.Sprintf(`[{ target_id = %q, target_type = "host", port = 8080, protocol = "http" }]`, hostID)
			clusterService = fmt.Sprintf(`
  mode        = "tcp"
  listen_port = 15472
  targets = [{ target_id = %q, target_type = "cluster", port = 8080, protocol = "tcp", options = { direct_upstream = true } }]`, cluster.Address)
		}
		return fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = %[3]q
}

resource "netbird_reverse_proxy_service" "%[1]s-subnet" {
  name    = "%[1]s-subnet"
  domain  = "%[1]s-subnet.%[2]s"
  auth    = {}
  targets = %[4]s

  lifecycle {
    ignore_changes       = [targets[0].target_type, targets[0].target_id]
    replace_triggered_by = [terraform_data.trigger]
  }
}

resource "netbird_reverse_proxy_service" "%[1]s-cluster" {
  name   = "%[1]s-cluster"
  domain = "%[1]s-cluster.%[2]s"
  auth   = {}
  %[5]s

  lifecycle {
    replace_triggered_by = [terraform_data.trigger]
  }
}`, rName, cluster.Address, trigger, subnetTargets, clusterService)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, id := range []*string{&subnetFirst, &subnetSecond, &clusterFirst, &clusterSecond} {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, id)(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("1", false),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(subnetFull, &subnetFirst), testRecordID(clusterFull, &clusterFirst)),
			},
			{
				Config: config("2", true),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(subnetFull, plancheck.ResourceActionDestroyBeforeCreate),
					plancheck.ExpectResourceAction(clusterFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(subnetFull, &subnetSecond),
					testRecordID(clusterFull, &clusterSecond),
					testExpectTargets(&subnetSecond, fmt.Sprintf("host %s 10.0.0.5:8080 ", hostID)),
					testExpectTargets(&clusterSecond, fmt.Sprintf("cluster %s :8080 ", cluster.Address)),
					func(*terraform.State) error {
						if subnetSecond == subnetFirst || clusterSecond == clusterFirst {
							return fmt.Errorf("expected new services, found the same IDs")
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_ReverseProxyService_OmittedHostEdgeCases: the review scenarios of #219
// round 4, for cluster and subnet targets of an HTTP service.
//   - IgnoredHosts: two targets share target_type and target_id, their hosts
//     are left out and kept by ignore_changes; a rename keeps both, as the
//     planned hosts are known, so nothing is ambiguous.
//   - UnknownID, UnknownSibling: a target_id from another resource, not
//     known at plan time, turns out to repeat the other target's pair. The
//     plan holds the host unknown, so the final plan stays consistent, and
//     the update stops before writing ("Host needed"); the service keeps its
//     target.
//
// An expected provider error is matched with "Error:" because Terraform
// prints the plan's warning with the same summary first.
func Test_ReverseProxyService_OmittedHostEdgeCases(t *testing.T) {
	for _, kind := range []string{"cluster", "subnet"} {
		scenarios := []string{"IgnoredHosts"}
		// Only a cluster could take an empty host in a different mode. A subnet
		// at a new index without a host is already invalid in every mode.
		if kind == "cluster" {
			scenarios = append(scenarios, "UnknownID", "UnknownSibling")
		}
		for _, scenario := range scenarios {
			t.Run(kind+"/"+scenario, func(t *testing.T) {
				cluster := testRequireProxyCluster(t)
				targetID := cluster.Address
				if kind == "subnet" {
					targetID = e2eResourceSubnetID()
				}
				quotedID := fmt.Sprintf("%q", targetID)
				name := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
				const addr = "netbird_reverse_proxy_service.s"
				var id string
				target := func(idExpr, path, host string) string {
					h := ""
					if host != "" {
						h = fmt.Sprintf(", host = %q", host)
					}
					return fmt.Sprintf(`{ target_id = %s, target_type = %q, path = %q, protocol = "http", port = 8080, options = { direct_upstream = true }%s }`, idExpr, kind, path, h)
				}
				config := func(suffix, targets, lifecycle, extra string) string {
					return fmt.Sprintf(`
%s
resource "netbird_reverse_proxy_service" "s" {
  name    = "%s%s"
  domain  = "%s.%s"
  mode    = "http"
  auth    = {}
  targets = [%s]
  %s
}
`, extra, name, suffix, name, cluster.Address, targets, lifecycle)
				}
				hostPath := func(i int) tfjsonpath.Path {
					return tfjsonpath.New("targets").AtSliceIndex(i).AtMapKey("host")
				}
				onServer := func(suffix string, hosts ...string) resource.TestCheckFunc {
					return func(*terraform.State) error {
						svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
						if err != nil {
							return err
						}
						if len(svc.Targets) != len(hosts) {
							return fmt.Errorf("expected %s with %d targets, got %s with %d", name+suffix, len(hosts), svc.Name, len(svc.Targets))
						}
						for i, h := range hosts {
							if got := valOr(svc.Targets[i].Host, ""); got != h {
								return fmt.Errorf("targets[%d].host on the server is %q, want %q", i, got, h)
							}
						}
						if svc.Name != name+suffix {
							return fmt.Errorf("service name is %q, want %q", svc.Name, name+suffix)
						}
						return nil
					}
				}
				const a, b, outside = "10.0.0.5", "10.0.0.6", "10.0.0.99"
				first := target(quotedID, "/a", a)
				omit := target(quotedID, "/a", "")
				before := first
				hosts := []string{a}
				dep := fmt.Sprintf(`resource "terraform_data" "ref" { input = %s }`, quotedID)
				const ref = "terraform_data.ref.output"
				update := resource.TestStep{ConfigPlanChecks: updatesInPlace(addr)}
				var after []resource.TestStep
				switch scenario {
				case "IgnoredHosts":
					before += ", " + target(quotedID, "/b", b)
					hosts = append(hosts, b)
					update.Config = config("-new", omit+", "+target(quotedID, "/b", ""),
						`lifecycle { ignore_changes = [targets[0].host, targets[1].host] }`, "")
					update.ConfigPlanChecks.PreApply = append(update.ConfigPlanChecks.PreApply,
						plancheck.ExpectKnownValue(addr, hostPath(0), knownvalue.StringExact(a)),
						plancheck.ExpectKnownValue(addr, hostPath(1), knownvalue.StringExact(b)))
					update.Check = resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttrPtr(addr, "id", &id),
						resource.TestCheckResourceAttr(addr, "targets.0.host", a),
						resource.TestCheckResourceAttr(addr, "targets.1.host", b),
						onServer("-new", a, b))
				case "UnknownID", "UnknownSibling":
					second := target(ref, "/b", "")
					targets := first + ", " + second
					if scenario == "UnknownSibling" {
						targets = target(ref, "/b", b) + ", " + omit
					}
					update.Config = config("", targets, "", dep)
					update.ExpectError = regexp.MustCompile(`Error: Host needed`)
					after = append(after, resource.TestStep{
						PreConfig: func() {
							if err := onServer("", a)(nil); err != nil {
								t.Fatal(err)
							}
						},
						Config: config("", first, "", ""),
						Check:  onServer("", a),
					})
				}
				steps := []resource.TestStep{
					{Config: config("", before, "", ""), Check: resource.ComposeAggregateTestCheckFunc(
						testRecordID(addr, &id), onServer("", hosts...))},
					{ResourceName: addr, ImportState: true, ImportStateVerify: true},
					update,
				}
				resource.Test(t, resource.TestCase{
					PreCheck:                 func() { testEnsureManagementRunning(t) },
					ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
					CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
					Steps:                    append(steps, after...),
				})
			})
		}
	}
}

// Test_ReverseProxyService_AdoptedChangedAfterPlan: enabled, pass_host_header
// and rewrite_redirects left out of the configuration keep NetBird's values
// (#212), and the guard covers them: a rename planned, then one of them
// changed through the API before the apply, stops the apply with nothing
// written. Adopted values the server still holds pass: the rename applies
// and keeps what was set outside Terraform.
func Test_ReverseProxyService_AdoptedChangedAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	address := "netbird_reverse_proxy_service." + rName
	peerID := testPeerID(t, "peer1")
	var id string
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_reverse_proxy_service" %q {
  name   = %q
  domain = %q
  mode   = "http"
  auth   = {}
  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]
}`, rName, name, domain, peerID)
	}
	onServer := func(name string, enabled, pass, rewrite bool) func() error {
		return func() error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
			if err != nil {
				return err
			}
			gotPass := svc.PassHostHeader != nil && *svc.PassHostHeader
			gotRewrite := svc.RewriteRedirects != nil && *svc.RewriteRedirects
			if svc.Name != name || svc.Enabled != enabled || gotPass != pass || gotRewrite != rewrite {
				return fmt.Errorf("on the server: name %q enabled %t pass_host_header %t rewrite_redirects %t, expected %q %t %t %t",
					svc.Name, svc.Enabled, gotPass, gotRewrite, name, enabled, pass, rewrite)
			}
			return nil
		}
	}
	stale := func(change func(*api.ServiceRequest)) resource.TestStep {
		return resource.TestStep{
			Config: config(rName + "-renamed"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				testExpectUpdateInPlace(address), serviceChangedOutside{id: &id, change: change},
			}},
			ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(address, &id)},
			stale(func(req *api.ServiceRequest) { req.Enabled = false }),
			func() resource.TestStep {
				s := stale(func(req *api.ServiceRequest) { req.PassHostHeader = ptr(true) })
				s.PreConfig = func() {
					if err := onServer(rName, false, false, false)(); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				}
				return s
			}(),
			func() resource.TestStep {
				s := stale(func(req *api.ServiceRequest) { req.RewriteRedirects = ptr(true) })
				s.PreConfig = func() {
					if err := onServer(rName, false, true, false)(); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				}
				return s
			}(),
			{
				// Nothing changed since this plan: the adopted values the
				// server holds are no reason to stop, and the rename keeps them.
				PreConfig: func() {
					if err := onServer(rName, false, true, true)(); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "enabled", "false"),
					resource.TestCheckResourceAttr(address, "pass_host_header", "true"),
					resource.TestCheckResourceAttr(address, "rewrite_redirects", "true"),
					func(*terraform.State) error { return onServer(rName+"-renamed", false, true, true)() },
				),
			},
			{Config: config(rName + "-renamed"), PlanOnly: true},
		},
	})
}
