//go:build e2e

package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func Test_Network_Create(t *testing.T) {
	testE2E(t)
	rName := "n" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_network." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Networks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testNetworkResource(rName, `Test`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", `Test`),
					func(s *terraform.State) error {
						nID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						network, err := testClient().Networks.Get(context.Background(), nID)
						if err != nil {
							return err
						}
						if network.Name != rName {
							return fmt.Errorf("Network name mismatch, expected %s, found %s on management server", rName, network.Name)
						}
						// The nil branch has to return before the format below, which
						// dereferences the same pointer: on a server that omits the
						// field this panicked instead of failing the assertion.
						if network.Description == nil {
							return fmt.Errorf("Network description mismatch, expected Test, found none on management server")
						}
						if *network.Description != `Test` {
							return fmt.Errorf("Network description mismatch, expected Test, found %s on management server", *network.Description)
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
		},
	})
}

func Test_Network_Update(t *testing.T) {
	testE2E(t)
	rName := "n" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_network." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Networks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testNetworkResource(rName, `Test`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testNetworkResource(rName, `Test V2`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", `Test V2`),
					func(s *terraform.State) error {
						nID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						network, err := testClient().Networks.Get(context.Background(), nID)
						if err != nil {
							return err
						}
						if network.Name != rName {
							return fmt.Errorf("Network name mismatch, expected %s, found %s on management server", rName, network.Name)
						}
						// The nil branch has to return before the format below, which
						// dereferences the same pointer: on a server that omits the
						// field this panicked instead of failing the assertion.
						if network.Description == nil {
							return fmt.Errorf("Network description mismatch, expected Test V2, found none on management server")
						}
						if *network.Description != `Test V2` {
							return fmt.Errorf("Network description mismatch, expected Test V2, found %s on management server", *network.Description)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_Network_RoutingPeersCount: a router added to the network changes its
// routing peer count without a change to the network itself. The next read
// takes the new count, and the plan stays empty.
func Test_Network_RoutingPeersCount(t *testing.T) {
	testE2E(t)
	rName := "n" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_network." + rName
	dsName := "data.netbird_network." + rName
	peerID := testPeerID(t, "peer1")
	var createdID string
	router := fmt.Sprintf(`
resource "netbird_network_router" "%[1]s" {
  network_id = netbird_network.%[1]s.id
  peer       = %[2]q
}
`, rName, peerID)
	withRouter := testNetworkResource(rName, `Test`) + router
	serverCount := func(want int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			network, err := testClient().Networks.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			return matchPairs(map[string][]any{"routing_peers_count": {want, network.RoutingPeersCount}})
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Networks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testNetworkResource(rName, `Test`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "routing_peers_count", "0"),
					serverCount(0),
				),
			},
			{
				Config: withRouter,
			},
			{
				// The network was read before the router existed; this read
				// is the first to see it.
				Config: withRouter + dataSourceByID("network", rName),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "routing_peers_count", "1"),
					resource.TestCheckResourceAttr(dsName, "routing_peers_count", "1"),
					serverCount(1),
				),
			},
			{
				// An update plans the count as unknown rather than keeping
				// the stored one: the server can change it at any time.
				Config: testNetworkResource(rName, `Test V2`) + router,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("routing_peers_count")),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "description", "Test V2"),
					resource.TestCheckResourceAttr(rNameFull, "routing_peers_count", "1"),
					serverCount(1),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func testNetworkResource(rName, description string) string {
	return fmt.Sprintf(`resource "netbird_network" "%s" {
	name = "%s"
	description = "%s"
}`, rName, rName, description)
}

// Test_Network_DeletedAfterPlan: a network deleted outside Terraform after the
// destroy was planned answers the delete with 404, which counts as deleted;
// the destroy completes.
func Test_Network_DeletedAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "n" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_network." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Networks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testNetworkResource(rName, "Test"),
				Check:  testRecordID(rNameFull, &createdID),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: `resource "terraform_data" "keep" {}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroy),
					deleteBeforeApply{del: testClient().Networks.Delete, id: &createdID},
				}},
			},
		},
	})
}
