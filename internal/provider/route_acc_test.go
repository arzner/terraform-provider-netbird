//go:build e2e

package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func Test_Route_Create(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_route." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Routes.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testRouteResource(rName, e2eGroupAllID(), `null`, `desc`, `null`, testRouteDomains(rName), fmt.Sprintf("[%q]", e2eGroupNotAllID()), `null`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "network_id", rName),
					resource.TestCheckResourceAttr(rNameFull, "groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "groups.0", e2eGroupAllID()),
					resource.TestCheckResourceAttr(rNameFull, "access_control_groups.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "description", "desc"),
					resource.TestCheckNoResourceAttr(rNameFull, "network"),
					resource.TestCheckResourceAttr(rNameFull, "domains.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "domains.0", testRouteDomain(rName)),
					resource.TestCheckResourceAttr(rNameFull, "peer_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "peer_groups.0", e2eGroupNotAllID()),
					resource.TestCheckNoResourceAttr(rNameFull, "peer"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						route, err := testClient().Routes.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"network_id":            {rName, route.NetworkId},
							"groups.#":              {int(1), len(route.Groups)},
							"groups.0":              {e2eGroupAllID(), route.Groups[0]},
							"access_control_groups": {nil, route.AccessControlGroups},
							"description":           {"desc", route.Description},
							"domains.#":             {int(1), len(*route.Domains)},
							"domains.0":             {testRouteDomain(rName), (*route.Domains)[0]},
							"peer_groups.#":         {int(1), len(*route.PeerGroups)},
							"peer_groups.0":         {e2eGroupNotAllID(), (*route.PeerGroups)[0]},
						})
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

func Test_Route_Update(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_route." + rName
	var createdID string
	// Resolved once, up front: the fixture helpers can fail the test, and doing
	// that from inside a Check closure aborts the run mid-apply, before
	// terraform-plugin-testing gets to its destroy step.
	peerID := testPeerID(t, "peer1")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Routes.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testRouteResource(rName, e2eGroupAllID(), `null`, `desc`, `null`, testRouteDomains(rName), fmt.Sprintf("[%q]", e2eGroupNotAllID()), `null`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testRouteResource(rName, e2eGroupNotAllID(), fmt.Sprintf("[%q]", e2eGroupAllID()), `desc-updated`, `"100.10.0.0/16"`, `null`, `null`, fmt.Sprintf("%q", peerID)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "network_id", rName),
					resource.TestCheckResourceAttr(rNameFull, "groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "groups.0", e2eGroupNotAllID()),
					resource.TestCheckResourceAttr(rNameFull, "access_control_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "access_control_groups.0", e2eGroupAllID()),
					resource.TestCheckResourceAttr(rNameFull, "description", "desc-updated"),
					resource.TestCheckResourceAttr(rNameFull, "network", "100.10.0.0/16"),
					resource.TestCheckResourceAttr(rNameFull, "domains.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "peer_groups.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "peer", peerID),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						route, err := testClient().Routes.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"network_id":              {rName, route.NetworkId},
							"groups.#":                {int(1), len(route.Groups)},
							"groups.0":                {e2eGroupNotAllID(), route.Groups[0]},
							"access_control_groups.#": {int(1), len(*route.AccessControlGroups)},
							"access_control_groups.0": {e2eGroupAllID(), (*route.AccessControlGroups)[0]},
							"description":             {"desc-updated", route.Description},
							"domains":                 {nil, route.Domains},
							"network":                 {"100.10.0.0/16", route.Network},
							"peer_group":              {nil, route.PeerGroups},
							"peer":                    {peerID, route.Peer},
						})
					},
				),
			},
		},
	})
}

// testRouteDomain is a domain only the route rName routes. NetBird refuses a
// second route to the same domains for a peer group, and the tests run in
// parallel.
func testRouteDomain(rName string) string {
	return strings.ToLower(rName) + ".example.com"
}

// testRouteDomains is testRouteDomain as the HCL list domains takes.
func testRouteDomains(rName string) string {
	return fmt.Sprintf("[%q]", testRouteDomain(rName))
}

func testRouteResource(rName, groups, aclGroups, description, network, domains, peerGroups, peer string) string {
	return fmt.Sprintf(`resource "netbird_route" "%s" {
  network_id            = "%s"
  groups                = ["%s"]
  access_control_groups = %s
  description           = "%s"
  network               = %s
	domains               = %s
  peer_groups           = %s
	peer                  = %s
}
`, rName, rName, groups, aclGroups, description, network, domains, peerGroups, peer)
}

// Test_Route_EmptyAccessControlGroups: access_control_groups = [] clears the
// groups. NetBird reports no groups as none at all, which the state keeps as
// the configured [] (#215).
func Test_Route_EmptyAccessControlGroups(t *testing.T) {
	testE2E(t)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_route." + rName
	config := func(aclGroups string) string {
		return testRouteResource(rName, e2eGroupAllID(), aclGroups, "", "null", testRouteDomains(rName), fmt.Sprintf("[%q]", e2eGroupNotAllID()), "null")
	}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(fmt.Sprintf("[%q]", e2eGroupNotAllID())), Check: testRecordID(address, &id)},
			{
				Config: config("[]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "access_control_groups.#", "0"),
					func(*terraform.State) error {
						r, err := testClient().Routes.Get(context.Background(), id)
						if err != nil {
							return err
						}
						if r.AccessControlGroups != nil && len(*r.AccessControlGroups) != 0 {
							return fmt.Errorf("access control groups kept: %v", *r.AccessControlGroups)
						}
						return nil
					},
				),
			},
			{Config: config("[]"), PlanOnly: true},
		},
	})
}
