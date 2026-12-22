//go:build e2e

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// Test_ReverseProxyService_SharedEndpointDurationSpelling (#137, case 1): two
// targets on one peer, port, protocol and path, with durations NetBird answers
// in Go's spelling ("2m" as "2m0s"). Each keeps its configured spelling, so
// the plans after apply and refresh stay empty. An import has no stored
// spelling to keep and reads 2m0s and 1m30s; the plans after it:
// Test_ReverseProxyService_SharedEndpointDurationImport.
func Test_ReverseProxyService_SharedEndpointDurationSpelling(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	rName := "sp" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	const addr = "netbird_reverse_proxy_service.s"
	var id string
	config := fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
  name   = %[1]q
  domain = "%[1]s.%[2]s"
  mode   = "http"
  auth   = {}
  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    protocol    = "http"
    port        = 8080
    path        = "/"
    options     = { request_timeout = "2m" }
  }, {
    target_id   = %[3]q
    target_type = "peer"
    protocol    = "http"
    port        = 8080
    path        = "/"
    enabled     = false
    options     = { request_timeout = "90s" }
  }]
}`, rName, cluster.Address, peer)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(testRecordID(addr, &id),
					resource.TestCheckResourceAttr(addr, "targets.0.options.request_timeout", "2m"),
					resource.TestCheckResourceAttr(addr, "targets.1.options.request_timeout", "90s")),
			},
			{
				// A refresh reads the server's 2m0s and 1m30s.
				Config:           config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				// An import keeps no spelling: it reads NetBird's.
				ResourceName: addr, ImportState: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 || states[0].Attributes["targets.0.options.request_timeout"] != "2m0s" ||
						states[0].Attributes["targets.1.options.request_timeout"] != "1m30s" {
						return fmt.Errorf("expected the import to read 2m0s and 1m30s, found %v", states)
					}
					return nil
				},
			},
		},
	})
}
