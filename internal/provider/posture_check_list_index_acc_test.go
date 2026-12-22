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

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_PostureCheck_ListIndexIgnoreChanges: NetBird stores the processes,
// locations and ranges of a posture check in the order it was given and
// returns them in that order. ignore_changes on one element of these lists
// keeps that element by index, so a read must not move the others: an
// element changed outside Terraform stays at its index, the next plan is
// empty, a dependent replace_triggered_by does not fire, and an update
// sends the changed element instead of losing it (#237).
func Test_PostureCheck_ListIndexIgnoreChanges(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	config := func(description string) string {
		return fmt.Sprintf(`resource "netbird_posture_check" %[1]q {
  name        = %[1]q
  description = %[2]q

  geo_location_check {
    action = "allow"
    locations = [
      { country_code = "EG", city_name = "Cairo" },
      { country_code = "DE", city_name = "Berlin" },
    ]
  }

  peer_network_range_check {
    action = "deny"
    ranges = ["10.2.0.0/16", "10.1.0.0/16"]
  }

  process_check {
    linux_path = "/z"
  }

  process_check {
    linux_path = "/a"
  }

  lifecycle {
    ignore_changes = [
      process_check[0].linux_path,
      peer_network_range_check.ranges[0],
      geo_location_check.locations[0],
    ]
  }
}

resource "terraform_data" "dependent" {
  input = "x"

  lifecycle {
    replace_triggered_by = [netbird_posture_check.%[1]s]
  }
}`, rName, description)
	}
	var id string
	// The first element of each list changed outside Terraform.
	changeFirst := func() {
		pc, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		checks := pc.Checks
		y := "/y"
		checks.ProcessCheck.Processes[0].LinuxPath = &y
		checks.PeerNetworkRangeCheck.Ranges[0] = "10.3.0.0/16"
		checks.GeoLocationCheck.Locations[0].CityName = nil
		checks.GeoLocationCheck.Locations[0].CountryCode = "FR"
		if _, err := testClient().PostureChecks.Update(context.Background(), id, api.PostureCheckUpdate{
			Name: pc.Name, Description: valOr(pc.Description, ""), Checks: &checks,
		}); err != nil {
			t.Fatal(err)
		}
	}
	inState := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(address, "process_check.0.linux_path", "/y"),
		resource.TestCheckResourceAttr(address, "process_check.1.linux_path", "/a"),
		resource.TestCheckResourceAttr(address, "peer_network_range_check.ranges.0", "10.3.0.0/16"),
		resource.TestCheckResourceAttr(address, "peer_network_range_check.ranges.1", "10.1.0.0/16"),
		resource.TestCheckResourceAttr(address, "geo_location_check.locations.0.country_code", "FR"),
		resource.TestCheckResourceAttr(address, "geo_location_check.locations.1.city_name", "Berlin"),
	)
	// The server holds the changed elements and the configured ones, in
	// order.
	onServer := func(*terraform.State) error {
		pc, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			return err
		}
		c := pc.Checks
		p := c.ProcessCheck.Processes
		if len(p) != 2 || valOr(p[0].LinuxPath, "") != "/y" || valOr(p[1].LinuxPath, "") != "/a" {
			return fmt.Errorf("expected processes /y, /a, found %+v", p)
		}
		if r := c.PeerNetworkRangeCheck.Ranges; len(r) != 2 || r[0] != "10.3.0.0/16" || r[1] != "10.1.0.0/16" {
			return fmt.Errorf("expected ranges 10.3.0.0/16, 10.1.0.0/16, found %v", r)
		}
		if l := c.GeoLocationCheck.Locations; len(l) != 2 || l[0].CountryCode != "FR" || l[1].CountryCode != "DE" {
			return fmt.Errorf("expected locations FR, DE, found %+v", l)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
		Steps: []resource.TestStep{
			{Config: config("first"), Check: testRecordID(address, &id)},
			{PreConfig: changeFirst, RefreshState: true, Check: inState},
			{Config: config("first"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			{
				Config: config("second"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(inState, onServer),
			},
		},
	})
}
