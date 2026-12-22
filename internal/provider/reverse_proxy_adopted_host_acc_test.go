//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_ReverseProxyService_AdoptedHostChangedAfterPlan: a cluster or subnet
// target whose configuration leaves the host out plans the host it has
// (adoptOmittedHosts). When the host is changed through the API between
// that plan, a rename, and its apply, the changed-after-plan guard refuses
// the update before any PUT, and the host set outside stays; a new plan
// adopts that host and renames (#144, review of #219 round 4).
func Test_ReverseProxyService_AdoptedHostChangedAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	const addr = "netbird_reverse_proxy_service.s"
	const adopted, outside = "10.0.0.5", "10.0.0.99"
	for _, kind := range []string{"cluster", "subnet"} {
		t.Run(kind, func(t *testing.T) {
			targetID := cluster.Address
			if kind == "subnet" {
				targetID = e2eResourceSubnetID()
			}
			relay := newWriteRelay(t)
			name := "ah" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			var id string
			config := func(suffix, hostLine string) string {
				return relay.provider() + fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
  name    = "%[1]s%[2]s"
  domain  = "%[1]s.%[3]s"
  mode    = "http"
  auth    = {}
  targets = [{
    target_id   = %[4]q
    target_type = %[5]q
    path        = "/a"
    protocol    = "http"
    port        = 8080
    options     = { direct_upstream = true }
    %[6]s
  }]
}`, name, suffix, cluster.Address, targetID, kind, hostLine)
			}
			onServer := func(suffix, host string) func() error {
				return func() error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
					if err != nil {
						return err
					}
					if svc.Name != name+suffix || len(svc.Targets) != 1 || valOr(svc.Targets[0].Host, "") != host {
						return fmt.Errorf("expected %s with host %q on the server, found %s with %d targets, %v",
							name+suffix, host, svc.Name, len(svc.Targets), svc.Targets)
					}
					return nil
				}
			}
			host := tfjsonpath.New("targets").AtSliceIndex(0).AtMapKey("host")
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{
						Config: config("", fmt.Sprintf("host        = %q", adopted)),
						Check: resource.ComposeTestCheckFunc(testRecordID(addr, &id),
							func(*terraform.State) error { return onServer("", adopted)() }),
					},
					{
						// The rename leaves the host out: the plan adopts the
						// current one, then the host is changed outside.
						Config: config("-new", ""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							testExpectUpdateInPlace(addr),
							plancheck.ExpectKnownValue(addr, host, knownvalue.StringExact(adopted)),
							serviceChangedOutside{id: &id, change: func(r *api.ServiceRequest) {
								h := outside
								(*r.Targets)[0].Host = &h
							}},
							afterPlan(onServer("", outside)),
							afterPlan(func() error { relay.puts.Store(0); return nil }),
						}},
						ExpectError: regexp.MustCompile(`Reverse proxy service changed after the plan[\s\S]*- targets\[0\]\.host`),
					},
					{
						PreConfig: func() {
							if n := relay.puts.Load(); n != 0 {
								t.Fatalf("expected no PUT from the refused update, found %d", n)
							}
							if err := onServer("", outside)(); err != nil {
								t.Fatal(err)
							}
						},
						// A new plan adopts the host set outside.
						Config: config("-new", ""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectKnownValue(addr, host, knownvalue.StringExact(outside)),
						}},
						Check: resource.ComposeTestCheckFunc(resource.TestCheckResourceAttr(addr, "targets.0.host", outside),
							func(*terraform.State) error { return onServer("-new", outside)() },
							func(*terraform.State) error {
								if n := relay.puts.Load(); n != 1 {
									return fmt.Errorf("expected the rename written with one PUT, found %d", n)
								}
								return nil
							}),
					},
				},
			})
		})
	}
}
