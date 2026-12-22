//go:build e2e

package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// Test_ReverseProxyService_EmptyAuthListsAndCountries (#222): header_auths =
// [] and a bearer's distribution_groups = [] apply and stay [] in state,
// although NetBird v0.85.2 answers without them, so the plans after apply and
// refresh are empty; a rename from that state applies too. A country code not
// in upper case, which NetBird would store upper-cased, is refused at plan.
func Test_ReverseProxyService_EmptyAuthListsAndCountries(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	const addr = "netbird_reverse_proxy_service.s"
	for name, auth := range map[string]string{
		"header auths":        `{ header_auths = [] }`,
		"bearer groups":       `{ bearer_auth = { enabled = true, distribution_groups = [] } }`,
		"both with countries": `{ header_auths = [], bearer_auth = { enabled = true, distribution_groups = [] } }`,
	} {
		t.Run(name, func(t *testing.T) {
			n := "ea" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			var id string
			config := func(suffix, countries string) string {
				restrictions := ""
				if countries != "" {
					restrictions = fmt.Sprintf("access_restrictions = { allowed_countries = [%q] }", countries)
				}
				return fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
  name   = "%[1]s%[2]s"
  domain = "%[1]s.%[3]s"
  mode   = "http"
  auth   = %[4]s
  targets = [{ target_id = %[5]q, target_type = "peer", protocol = "http", port = 8080 }]
  %[6]s
}`, n, suffix, cluster.Address, auth, peer, restrictions)
			}
			countries := ""
			if name == "both with countries" {
				countries = "US"
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{
						Config:      config("", "us"),
						PlanOnly:    true,
						ExpectError: regexp.MustCompile(`Country code not in upper case[\s\S]*Write "US"`),
					},
					{Config: config("", countries), Check: testRecordID(addr, &id)},
					{
						Config:           config("", countries),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
					},
					{
						Config:           config("-renamed", countries),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}},
						Check:            resource.TestCheckResourceAttr(addr, "name", n+"-renamed"),
					},
				},
			})
		})
	}
}
