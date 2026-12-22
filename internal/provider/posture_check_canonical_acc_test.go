//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_PostureCheck_EmptyCityName: NetBird stores a city as a string and
// leaves an empty one out when it answers, so a "" sent reads back as left
// out. A "" in the final plan, after ignore_changes, is refused before the
// write (the plan only warns, #225); a "" ignore_changes keeps out of the
// request, a destroy, an import and count = 0 work as before (#244).
func Test_PostureCheck_EmptyCityName(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	config := func(count, description, city, ignore string) string {
		lifecycle := ""
		if ignore != "" {
			lifecycle = fmt.Sprintf("\n  lifecycle {\n    ignore_changes = %s\n  }", ignore)
		}
		if count != "" {
			count = "\n  count       = " + count
		}
		return fmt.Sprintf("resource \"netbird_posture_check\" %q {%s\n  name        = %q\n  description = %q\n  geo_location_check {\n    action    = \"allow\"\n    locations = [{ country_code = \"DE\"%s }]\n  }%s\n}", rName, count, rName, description, city, lifecycle)
	}
	empty, set := ", city_name = \"\"", ", city_name = \"Berlin\""
	ignoreCity := "[geo_location_check.locations[0].city_name]"
	refusal := regexp.MustCompile(`(?s)geo_location_check\.locations\[0\]\.city_name\s+is\s+empty`)
	var id string
	var snapshot []byte
	named := func() ([]api.PostureCheck, error) {
		checks, err := testClient().PostureChecks.List(context.Background())
		var out []api.PostureCheck
		for _, c := range checks {
			if c.Name == rName {
				out = append(out, c)
			}
		}
		return out, err
	}
	none := func() {
		if checks, err := named(); err != nil || len(checks) != 0 {
			t.Fatalf("expected no posture check named %s, found %+v (%v)", rName, checks, err)
		}
	}
	take := func(*terraform.State) error {
		pc, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			return err
		}
		snapshot, err = json.Marshal(pc)
		return err
	}
	untouched := func() {
		pc, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if now, _ := json.Marshal(pc); string(now) != string(snapshot) {
			t.Fatalf("the refused update wrote the posture check: before %s, after %s", snapshot, now)
		}
	}
	server := func(description, city string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			pc, err := testClient().PostureChecks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if pc.Description == nil || *pc.Description != description || pc.Checks.GeoLocationCheck == nil || len(pc.Checks.GeoLocationCheck.Locations) != 1 {
				return fmt.Errorf("expected description %q and one location, found %+v", description, pc)
			}
			if got := valOr(pc.Checks.GeoLocationCheck.Locations[0].CityName, ""); got != city {
				return fmt.Errorf("expected city %q, found %q", city, got)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if checks, err := named(); err != nil || len(checks) != 0 {
				return fmt.Errorf("expected no posture check named %s, found %+v (%v)", rName, checks, err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			// A disabled resource is not checked.
			{Config: config("0", "first", empty, ""), PlanOnly: true},
			// A create with "" is refused before the POST.
			{PreConfig: none, Config: config("", "first", empty, ""), ExpectError: refusal},
			// city_name null in state, "" ignored: no change, and an update
			// of another attribute does not send it.
			{PreConfig: none, Config: config("", "first", "", ""), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), server("first", ""))},
			{Config: config("", "first", empty, ignoreCity), PlanOnly: true},
			{Config: config("", "second", empty, ignoreCity), Check: server("second", "")},
			// city_name "Berlin" in state, "" ignored.
			{Config: config("", "second", set, ""), Check: server("second", "Berlin")},
			{Config: config("", "second", empty, ignoreCity), PlanOnly: true},
			{Config: config("", "third", empty, ignoreCity), Check: resource.ComposeAggregateTestCheckFunc(server("third", "Berlin"), take)},
			{Config: config("", "third", empty, "[geo_location_check]"), PlanOnly: true},
			{Config: config("", "third", empty, "all"), PlanOnly: true},
			{RefreshState: true, Check: server("third", "Berlin")},
			// Imports with the "" ignored.
			{Config: config("", "third", empty, ignoreCity), ResourceName: address, ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }},
			{Config: config("", "third", empty, ignoreCity), ResourceName: address, ImportState: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }, ImportStateKind: resource.ImportBlockWithID},
			// A "" the final plan sends is refused before the PUT.
			{Config: config("", "fifth", empty, ""), ExpectError: refusal},
			// A destroy with "" in the configuration goes through.
			{PreConfig: untouched, Config: config("", "fifth", empty, ""), Destroy: true},
			// count 1 -> 0 with "" in the configuration destroys it.
			{PreConfig: none, Config: config("1", "first", "", ""), Check: testRecordID(address+".0", &id)},
			{Config: config("0", "first", empty, "")},
		},
	})
}

// Test_PostureCheck_RangeSpelling: NetBird parses each range and returns it
// in its canonical form, which for IPv6 is lower case and compressed. The
// resource keeps the configured spelling of a range the server holds in that
// form, index by index, so a create and an update are consistent and a
// refresh plans nothing; an import reads the canonical form. The check for
// changes after the plan compares ranges as prefixes. IPv4 has one spelling
// NetBird accepts, host bits included (#244).
func Test_PostureCheck_RangeSpelling(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	config := func(description string, ranges ...string) string {
		return fmt.Sprintf("resource \"netbird_posture_check\" %q {\n  name        = %q\n  description = %q\n  peer_network_range_check {\n    action = \"allow\"\n    ranges = %s\n  }\n}", rName, rName, description, hclList(ranges))
	}
	var id string
	put := func(ranges ...string) error {
		pc, err := testClient().PostureChecks.Get(ctx, id)
		if err != nil {
			return err
		}
		c := pc.Checks
		c.PeerNetworkRangeCheck.Ranges = ranges
		_, err = testClient().PostureChecks.Update(ctx, id, api.PostureCheckUpdate{Name: rName, Description: valOr(pc.Description, ""), Checks: &c})
		return err
	}
	server := func(description string, ranges ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			pc, err := testClient().PostureChecks.Get(ctx, id)
			if err != nil {
				return err
			}
			if valOr(pc.Description, "") != description || pc.Checks.PeerNetworkRangeCheck == nil || !slices.Equal(pc.Checks.PeerNetworkRangeCheck.Ranges, ranges) {
				return fmt.Errorf("expected %q with %q on the server, found %+v", description, ranges, pc.Checks.PeerNetworkRangeCheck)
			}
			return nil
		}
	}
	state := func(ranges ...string) resource.TestCheckFunc {
		checks := []resource.TestCheckFunc{resource.TestCheckResourceAttr(address, "peer_network_range_check.ranges.#", fmt.Sprint(len(ranges)))}
		for i, r := range ranges {
			checks = append(checks, resource.TestCheckResourceAttr(address, fmt.Sprintf("peer_network_range_check.ranges.%d", i), r))
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	const v6, v6c = "2001:0DB8:0000::/48", "2001:db8::/48"
	const v6b, v6bc = "2001:0DB8:0002::/48", "2001:db8:2::/48"
	const v4host = "10.1.2.3/16"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
		Steps: []resource.TestStep{
			// The create is consistent: the state keeps the spelling, the
			// server holds the canonical form.
			{Config: config("first", v6, v4host), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), state(v6, v4host), server("first", v6c, v4host))},
			{Config: config("first", v6, v4host), PlanOnly: true},
			{RefreshState: true, Check: state(v6, v4host)},
			// An update of another attribute: the guard finds the server's
			// canonical form the same prefix as the state's spelling.
			{Config: config("second", v6, v4host), Check: resource.ComposeAggregateTestCheckFunc(state(v6, v4host), server("second", v6c, v4host))},
			// The canonical spelling in the configuration is a change of
			// spelling only: it writes the same prefix.
			{Config: config("second", v6c, v4host), Check: resource.ComposeAggregateTestCheckFunc(state(v6c, v4host), server("second", v6c, v4host))},
			{Config: config("second", v6, v4host), Check: resource.ComposeAggregateTestCheckFunc(state(v6, v4host), server("second", v6c, v4host))},
			// A saved plan whose new range the server already holds in
			// canonical form applies.
			{
				Config: config("third", v6b, v4host),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(func() error { return put(v6bc, v4host) }),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(state(v6b, v4host), server("third", v6bc, v4host)),
			},
			// One whose range the server changed to a third prefix stops.
			{
				Config: config("fourth", v6, v4host),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(func() error { return put("2001:db8:3::/48", v4host) }),
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: server("third", "2001:db8:3::/48", v4host)},
			{Config: config("fifth", v6, v4host), Check: resource.ComposeAggregateTestCheckFunc(state(v6, v4host), server("fifth", v6c, v4host))},
			// An import has no spelling to keep: it reads the canonical
			// form, so this configuration plans a change of spelling.
			{
				Config: config("fifth", v6, v4host), ResourceName: address, ImportState: true,
				ImportStateCheck: testImportedAttrs(&id, map[string]string{"peer_network_range_check.ranges.0": v6c, "peer_network_range_check.ranges.1": v4host}),
			},
		},
	})
}
