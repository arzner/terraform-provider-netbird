//go:build e2e

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

// Test_PostureCheck_ListIndexServerOrder: NetBird stores the processes,
// locations, ranges and CA certificates of a posture check in the order it
// was given and returns them in that order, so the read takes that order
// (#237). ignore_changes on one index then keeps the element the server holds
// there, also with duplicates, an insert or a removal, and the check for
// changes after the plan compares the server's lists with the plan by index:
// a saved plan the server already holds applies, and one whose ignored index
// the server changed after the plan stops. All four lists sit in one
// resource here; Test_PostureCheck_ListIndexPerList runs each on its own. The same letter is one process,
// location, range and CA entry in the plan, the state and on the server.
// Cases from the #241 review.
func Test_PostureCheck_ListIndexServerOrder(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	const address = "netbird_posture_check.x"
	cas := []string{testCA, testCA2, testCA + "\n" + testCA2, testCA2 + "\n" + testCA}
	slices.Sort(cas)
	codes := []string{"CA", "DE", "FR", "US"}
	prefix := func(i byte) string { return fmt.Sprintf("10.%d.0.0/16", i+1) }
	for _, tc := range []struct {
		title, before, config, live string
		index                       int
		saved                       bool
		wantErr                     string
	}{
		{"ordinary", "ca", "ca", "ba", 0, false, ""},
		{"first_duplicate_changed", "cc", "cc", "ac", 0, false, ""},
		{"second_duplicate_changed", "cc", "cc", "ca", 1, false, ""},
		{"insert", "ac", "abc", "abc", 1, false, ""},
		{"remove_and_change", "abc", "bd", "bd", 1, false, ""},
		{"remove_duplicate", "cac", "ac", "ac", 0, false, ""},
		{"overlap", "ab", "bc", "bc", 0, false, ""},
		{"saved_insert", "ac", "abc", "abc", 0, true, ""},
		{"saved_duplicate", "cc", "ac", "ac", 1, true, ""},
		// The server moved and changed the list after the plan: the
		// ignored index 0 holds b now, neither c nor the planned c.
		{"saved_move_and_edit", "cba", "cad", "bcd", 0, true, `changed after the plan`},
	} {
		t.Run(tc.title, func(t *testing.T) {
			name := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			var id string
			config := func(s string) string {
				var procs, locations, ranges, certs []string
				for _, v := range []byte(s) {
					i := v - 'a'
					procs = append(procs, fmt.Sprintf("process_check { linux_path = \"/%c\" }", v))
					locations = append(locations, fmt.Sprintf("{ country_code = %q }", codes[i]))
					ranges = append(ranges, fmt.Sprintf("%q", prefix(i)))
					certs = append(certs, fmt.Sprintf("%q", cas[i]))
				}
				return fmt.Sprintf(`resource "netbird_posture_check" "x" {
  name = %[1]q
  %[2]s
  geo_location_check {
    action = "allow"
    locations = [%[3]s]
  }
  peer_network_range_check {
    action = "allow"
    ranges = [%[4]s]
  }
  certificate_check { ca_certificates = [%[5]s] }
  lifecycle {
    ignore_changes = [
      process_check[%[6]d].linux_path, geo_location_check.locations[%[6]d].country_code,
      peer_network_range_check.ranges[%[6]d], certificate_check.ca_certificates[%[6]d]
    ]
  }
}`, name, strings.Join(procs, "\n"), strings.Join(locations, ","), strings.Join(ranges, ","), strings.Join(certs, ","), tc.index)
			}
			onServer := func(*terraform.State) error {
				pc, err := testClient().PostureChecks.Get(ctx, id)
				if err != nil {
					return err
				}
				c := pc.Checks
				n := len(tc.live)
				if len(c.ProcessCheck.Processes) != n || len(c.GeoLocationCheck.Locations) != n || len(c.PeerNetworkRangeCheck.Ranges) != n || len(c.CertificateCheck.CaCertificates) != n {
					return fmt.Errorf("expected %d values on the server in each list", n)
				}
				for j, v := range []byte(tc.live) {
					i := v - 'a'
					if valOr(c.ProcessCheck.Processes[j].LinuxPath, "") != "/"+string(v) || c.GeoLocationCheck.Locations[j].CountryCode != codes[i] || c.PeerNetworkRangeCheck.Ranges[j] != prefix(i) || c.CertificateCheck.CaCertificates[j] != cas[i] {
						return fmt.Errorf("expected %c at index %d on the server", v, j)
					}
				}
				return nil
			}
			change := func() error {
				pc, err := testClient().PostureChecks.Get(ctx, id)
				if err != nil {
					return err
				}
				c := pc.Checks
				c.ProcessCheck.Processes = nil
				c.GeoLocationCheck.Locations = nil
				c.PeerNetworkRangeCheck.Ranges = nil
				c.CertificateCheck.CaCertificates = nil
				for _, v := range []byte(tc.live) {
					i := v - 'a'
					path := "/" + string(v)
					c.ProcessCheck.Processes = append(c.ProcessCheck.Processes, api.Process{LinuxPath: &path})
					c.GeoLocationCheck.Locations = append(c.GeoLocationCheck.Locations, api.Location{CountryCode: codes[i]})
					c.PeerNetworkRangeCheck.Ranges = append(c.PeerNetworkRangeCheck.Ranges, prefix(i))
					c.CertificateCheck.CaCertificates = append(c.CertificateCheck.CaCertificates, cas[i])
				}
				_, err = testClient().PostureChecks.Update(ctx, id, api.PostureCheckUpdate{Name: name, Description: valOr(pc.Description, ""), Checks: &c})
				if err != nil {
					return err
				}
				return onServer(nil)
			}
			checks := []resource.TestCheckFunc{onServer}
			for j, v := range []byte(tc.live) {
				i := v - 'a'
				checks = append(checks,
					resource.TestCheckResourceAttr(address, fmt.Sprintf("process_check.%d.linux_path", j), "/"+string(v)),
					resource.TestCheckResourceAttr(address, fmt.Sprintf("geo_location_check.locations.%d.country_code", j), codes[i]),
					resource.TestCheckResourceAttr(address, fmt.Sprintf("peer_network_range_check.ranges.%d", j), prefix(i)),
					resource.TestCheckResourceAttr(address, fmt.Sprintf("certificate_check.ca_certificates.%d", j), cas[i]))
			}
			steps := []resource.TestStep{{Config: config(tc.before), Check: testRecordID(address, &id)}}
			next := resource.TestStep{
				Config: config(tc.config),
				Check:  resource.ComposeAggregateTestCheckFunc(checks...),
			}
			if tc.wantErr != "" {
				next.Check = nil
				next.ExpectError = regexp.MustCompile(tc.wantErr)
			}
			if tc.saved {
				next.ConfigPlanChecks.PreApply = []plancheck.PlanCheck{testExpectUpdateInPlace(address), afterPlan(change)}
			} else {
				next.PreConfig = func() {
					if err := change(); err != nil {
						t.Fatal(err)
					}
				}
				next.ConfigPlanChecks.PreApply = []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}
			}
			steps = append(steps, next)
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
				Steps:                    steps,
			})
		})
	}
}

// Test_PostureCheck_ListServerOrderImport: an import reads the server's order,
// so a configuration in an order other than sorted plans nothing after it,
// while the data sources, which have no prior order, report the lists sorted
// (#237).
func Test_PostureCheck_ListServerOrderImport(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	cas := []string{testCA, testCA2}
	slices.Sort(cas)
	cfg := fmt.Sprintf(`resource "netbird_posture_check" %[1]q {
  name = %[1]q
  geo_location_check {
    action    = "allow"
    locations = [{ country_code = "US" }, { country_code = "DE" }]
  }
  peer_network_range_check {
    action = "deny"
    ranges = ["10.2.0.0/16", "10.1.0.0/16"]
  }
  certificate_check {
    ca_certificates = [%[2]q, %[3]q]
  }
  process_check {
    linux_path = "/z"
  }
  process_check {
    linux_path = "/a"
  }
}`, rName, cas[1], cas[0])
	ds := fmt.Sprintf(`
data "netbird_posture_check" "one" {
  id = netbird_posture_check.%[1]s.id
}

data "netbird_posture_checks" "all" {
  name = %[1]q
}`, rName)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
		Steps: []resource.TestStep{
			{Config: cfg, Check: testRecordID(address, &id)},
			{Config: cfg, ResourceName: address, ImportState: true, ImportStateVerify: true},
			{Config: cfg, ResourceName: address, ImportState: true, ImportStateKind: resource.ImportBlockWithID,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }},
			{
				Config: cfg + ds,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "process_check.0.linux_path", "/z"),
					resource.TestCheckResourceAttr(address, "geo_location_check.locations.0.country_code", "US"),
					resource.TestCheckResourceAttr(address, "peer_network_range_check.ranges.0", "10.2.0.0/16"),
					resource.TestCheckResourceAttr(address, "certificate_check.ca_certificates.0", cas[1]),
					resource.TestCheckResourceAttr("data.netbird_posture_check.one", "process_check.0.linux_path", "/a"),
					resource.TestCheckResourceAttr("data.netbird_posture_check.one", "geo_location_check.locations.0.country_code", "DE"),
					resource.TestCheckResourceAttr("data.netbird_posture_check.one", "peer_network_range_check.ranges.0", "10.1.0.0/16"),
					resource.TestCheckResourceAttr("data.netbird_posture_check.one", "certificate_check.ca_certificates.0", cas[0]),
					resource.TestCheckResourceAttr("data.netbird_posture_checks.all", "posture_checks.0.process_check.0.linux_path", "/a"),
					resource.TestCheckResourceAttr("data.netbird_posture_checks.all", "posture_checks.0.peer_network_range_check.ranges.0", "10.1.0.0/16"),
				),
			},
		},
	})
}

// Test_PostureCheck_ListIndexPerList runs each of the four lists on its own,
// so one list cannot stop an update another would let through (#241 review
// round 2). NetBird stores a reorder, so the resource reads the server's
// order exactly: a reorder on the server is a change, a configuration in the
// server's order plans nothing and updates, and the check for changes after
// the plan compares every list in order, strings included. The letters are
// elements of the list, in the plan, the state and on the server.
func Test_PostureCheck_ListIndexPerList(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	cas := []string{testCA, testCA2, testCA + "\n" + testCA2, testCA2 + "\n" + testCA}
	slices.Sort(cas)
	const address = "netbird_posture_check.x"
	for _, kind := range []string{"linux_path", "country_code", "city_name", "ranges", "ca_certificates"} {
		values := map[string][]string{
			"linux_path":      {"/a", "/b", "/c", "/d"},
			"country_code":    {"CA", "DE", "FR", "US"},
			"city_name":       {"Berlin", "Frankfurt", "Munich", "Stuttgart"},
			"ranges":          {"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16"},
			"ca_certificates": cas,
		}[kind]
		ignored := map[string]string{
			"linux_path":      "process_check[0].linux_path",
			"country_code":    "geo_location_check.locations[0].country_code",
			"city_name":       "geo_location_check.locations[0].city_name",
			"ranges":          "peer_network_range_check.ranges[0]",
			"ca_certificates": "certificate_check.ca_certificates[0]",
		}[kind]
		expand := func(s string) []string {
			var out []string
			for _, v := range strings.TrimPrefix(s, "-") {
				out = append(out, values[v-'a'])
			}
			return out
		}
		quoted := func(s string) string {
			var out []string
			for _, v := range expand(s) {
				out = append(out, fmt.Sprintf("%q", v))
			}
			return "[" + strings.Join(out, ", ") + "]"
		}
		for _, tc := range []struct {
			title, start, config, beforePlan, afterPlan string
			ignore                                      bool
			// want is the server's list after the apply, "-" for none;
			// "" when the apply stops with "changed after the plan" and
			// leaves it. An empty start or config has no block (no
			// process_check blocks for linux_path), and "-" after the plan
			// removes the block on the server.
			want string
		}{
			// Saved plans: the server changes between plan and apply.
			{"move_edit", "cba", "cad", "", "bcd", true, ""},
			{"third", "ca", "ba", "", "da", false, ""},
			{"exact_insert", "ac", "abc", "", "abc", true, "abc"},
			{"exact_duplicate", "cc", "ac", "", "ac", false, "ac"},
			{"saved_swap", "ac", "ab", "", "ca", true, ""},
			{"saved_duplicate_swap", "cc", "cb", "", "bc", true, ""},
			{"saved_partial", "cab", "cdd", "", "cdb", true, "cdd"},
			// The server changes before the plan, and the configuration
			// follows it: no change is planned, and an update of the
			// description goes through.
			{"reorder_then_update", "ac", "ca", "ca", "", false, "ca"},
			{"adopt_swap", "ac", "ca", "ca", "", true, "ca"},
			{"duplicate_changed", "cc", "cc", "ac", "", true, "ac"},
			// A block added or removed by the plan, with the server holding
			// part of it after the plan (#241 review round 3): each index
			// holds the state's or the planned value, or none.
			{"add_exact", "", "ab", "", "ab", false, "ab"},
			{"add_prefix", "", "ab", "", "a", false, "ab"},
			{"add_prefix_ignore", "", "ab", "", "a", true, "ab"},
			{"add_swap", "", "ab", "", "ba", false, ""},
			{"add_third", "", "ab", "", "c", false, ""},
			{"remove_exact", "ab", "", "", "-", false, "-"},
			{"remove_prefix", "ab", "", "", "a", false, "-"},
			{"remove_prefix_ignore", "ab", "", "", "a", true, "-"},
			{"remove_swap", "ab", "", "", "ba", false, ""},
			{"remove_third", "ab", "", "", "c", false, ""},
		} {
			t.Run(kind+"/"+tc.title, func(t *testing.T) {
				name := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
				var id string
				config := func(s, description string) string {
					// The version check keeps the posture check valid
					// without the list's block.
					body := "  netbird_version_check {\n    min_version = \"0.40.0\"\n  }\n"
					switch {
					case s == "" && kind != "linux_path":
					case kind == "ranges":
						body += "  peer_network_range_check {\n    action = \"allow\"\n    ranges = " + quoted(s) + "\n  }\n"
					case kind == "ca_certificates":
						body += "  certificate_check {\n    ca_certificates = " + quoted(s) + "\n  }\n"
					case kind == "country_code" || kind == "city_name":
						var ls []string
						for _, v := range expand(s) {
							l := fmt.Sprintf("{ country_code = %q }", v)
							if kind == "city_name" {
								l = fmt.Sprintf("{ country_code = \"DE\", city_name = %q }", v)
							}
							ls = append(ls, l)
						}
						body += "  geo_location_check {\n    action    = \"allow\"\n    locations = [" + strings.Join(ls, ", ") + "]\n  }\n"
					default:
						for _, v := range expand(s) {
							body += fmt.Sprintf("  process_check {\n    linux_path = %q\n  }\n", v)
						}
					}
					lifecycle := ""
					if tc.ignore {
						lifecycle = "  lifecycle {\n    ignore_changes = [" + ignored + "]\n  }\n"
					}
					return fmt.Sprintf("resource \"netbird_posture_check\" \"x\" {\n  name        = %q\n  description = %q\n%s%s}\n", name, description, body, lifecycle)
				}
				// server returns the list and the description NetBird holds.
				server := func() ([]string, string, error) {
					pc, err := testClient().PostureChecks.Get(ctx, id)
					if err != nil {
						return nil, "", err
					}
					c := pc.Checks
					var list []string
					switch kind {
					case "ranges":
						if c.PeerNetworkRangeCheck != nil {
							list = c.PeerNetworkRangeCheck.Ranges
						}
					case "ca_certificates":
						if c.CertificateCheck != nil {
							list = c.CertificateCheck.CaCertificates
						}
					case "country_code", "city_name":
						if c.GeoLocationCheck == nil {
							break
						}
						for _, l := range c.GeoLocationCheck.Locations {
							if kind == "country_code" {
								list = append(list, l.CountryCode)
							} else {
								list = append(list, valOr(l.CityName, ""))
							}
						}
					default:
						if c.ProcessCheck == nil {
							break
						}
						for _, p := range c.ProcessCheck.Processes {
							list = append(list, valOr(p.LinuxPath, ""))
						}
					}
					return list, valOr(pc.Description, ""), nil
				}
				put := func(s string) error {
					pc, err := testClient().PostureChecks.Get(ctx, id)
					if err != nil {
						return err
					}
					c := pc.Checks
					switch kind {
					case "ranges":
						c.PeerNetworkRangeCheck = &api.PeerNetworkRangeCheck{Action: api.PeerNetworkRangeCheckActionAllow, Ranges: expand(s)}
						if s == "-" {
							c.PeerNetworkRangeCheck = nil
						}
					case "ca_certificates":
						c.CertificateCheck = &api.CertificateCheck{CaCertificates: expand(s)}
						if s == "-" {
							c.CertificateCheck = nil
						}
					case "country_code", "city_name":
						c.GeoLocationCheck = &api.GeoLocationCheck{Action: api.GeoLocationCheckActionAllow}
						if s == "-" {
							c.GeoLocationCheck = nil
							break
						}
						for _, v := range expand(s) {
							l := api.Location{CountryCode: v}
							if kind == "city_name" {
								l = api.Location{CountryCode: "DE", CityName: &v}
							}
							c.GeoLocationCheck.Locations = append(c.GeoLocationCheck.Locations, l)
						}
					default:
						c.ProcessCheck = &api.ProcessCheck{}
						if s == "-" {
							c.ProcessCheck = nil
							break
						}
						for _, v := range expand(s) {
							c.ProcessCheck.Processes = append(c.ProcessCheck.Processes, api.Process{LinuxPath: &v})
						}
					}
					_, err = testClient().PostureChecks.Update(ctx, id, api.PostureCheckUpdate{Name: name, Description: valOr(pc.Description, ""), Checks: &c})
					return err
				}
				holds := func(s, description string) resource.TestCheckFunc {
					return func(*terraform.State) error {
						list, desc, err := server()
						if err != nil {
							return err
						}
						if !slices.Equal(list, expand(s)) || desc != description {
							return fmt.Errorf("expected %q with description %q on the server, found %.30q with %q", s, description, list, desc)
						}
						return nil
					}
				}
				steps := []resource.TestStep{{Config: config(tc.start, "first"), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), holds(tc.start, "first"))}}
				if tc.beforePlan != "" {
					steps = append(steps,
						resource.TestStep{
							PreConfig: func() {
								if err := put(tc.beforePlan); err != nil {
									t.Fatal(err)
								}
							},
							Config:           config(tc.config, "first"),
							ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
						},
						resource.TestStep{Config: config(tc.config, "second"), Check: holds(tc.want, "second")})
				} else {
					step := resource.TestStep{
						Config: config(tc.config, "second"),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							testExpectUpdateInPlace(address), afterPlan(func() error { return put(tc.afterPlan) }),
						}},
					}
					if tc.want == "" {
						step.ExpectError = regexp.MustCompile(`changed after the plan`)
						steps = append(steps, step)
						steps = append(steps, resource.TestStep{
							// Nothing was written: the server keeps its
							// list and the first description.
							RefreshState:       true,
							ExpectNonEmptyPlan: true,
							Check:              holds(tc.afterPlan, "first"),
						})
					} else {
						step.Check = holds(tc.want, "second")
						steps = append(steps, step)
					}
				}
				resource.Test(t, resource.TestCase{
					PreCheck:                 func() { testEnsureManagementRunning(t) },
					ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
					CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
					Steps:                    steps,
				})
			})
		}
	}
}

// Test_PostureCheck_ListOrderOldState: v0.2.0 sorted the four lists on import,
// so its state can hold them sorted while NetBird holds them in the
// configuration's order. The refresh reads the server's order, so the same
// configuration then plans nothing (#241 review round 2).
//
// It needs v0.2.0 built locally: NB_E2E_V020_PROVIDER_DIR is the directory
// of its binary, which a dev_overrides block serves for arzner/netbird (the
// registry has no such provider).
func Test_PostureCheck_ListOrderOldState(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	cas := []string{testCA, testCA2}
	slices.Sort(cas)
	cfg := fmt.Sprintf(`resource "netbird_posture_check" %[1]q {
  name = %[1]q
  geo_location_check {
    action    = "allow"
    locations = [{ country_code = "US" }, { country_code = "DE" }]
  }
  peer_network_range_check {
    action = "deny"
    ranges = ["10.2.0.0/16", "10.1.0.0/16"]
  }
  certificate_check {
    ca_certificates = [%[2]q, %[3]q]
  }
  process_check {
    linux_path = "/z"
  }
  process_check {
    linux_path = "/a"
  }
}`, rName, cas[1], cas[0])
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: "registry.terraform.io/arzner/netbird", VersionConstraint: "0.2.0"}}
	var id string
	serverOrder := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(address, "process_check.0.linux_path", "/z"),
		resource.TestCheckResourceAttr(address, "geo_location_check.locations.0.country_code", "US"),
		resource.TestCheckResourceAttr(address, "peer_network_range_check.ranges.0", "10.2.0.0/16"),
		resource.TestCheckResourceAttr(address, "certificate_check.ca_certificates.0", cas[1]),
	)
	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testEnsureManagementRunning(t) },
		CheckDestroy: testCheckGone(testClient().PostureChecks.Get, &id),
		Steps: []resource.TestStep{
			{
				// NetBird holds the configuration's order; v0.2.0
				// imports it sorted.
				PreConfig: func() {
					z, a := "/z", "/a"
					check, err := testClient().PostureChecks.Create(context.Background(), api.PostureCheckUpdate{Name: rName, Checks: &api.Checks{
						GeoLocationCheck:      &api.GeoLocationCheck{Action: api.GeoLocationCheckActionAllow, Locations: []api.Location{{CountryCode: "US"}, {CountryCode: "DE"}}},
						PeerNetworkRangeCheck: &api.PeerNetworkRangeCheck{Action: api.PeerNetworkRangeCheckActionDeny, Ranges: []string{"10.2.0.0/16", "10.1.0.0/16"}},
						CertificateCheck:      &api.CertificateCheck{CaCertificates: []string{cas[1], cas[0]}},
						ProcessCheck:          &api.ProcessCheck{Processes: []api.Process{{LinuxPath: &z}, {LinuxPath: &a}}},
					}})
					if err != nil {
						t.Fatal(err)
					}
					id = check.Id
				},
				ExternalProviders: legacy,
				// An import as the first step gets no required_providers
				// block from the harness.
				Config:             "terraform {\n  required_providers {\n    netbird = { source = \"arzner/netbird\" }\n  }\n}\n" + cfg,
				ResourceName:       address,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return id, nil },
				ImportStateCheck: testImportedAttrs(&id, map[string]string{
					"process_check.0.linux_path":                  "/a",
					"geo_location_check.locations.0.country_code": "DE",
					"peer_network_range_check.ranges.0":           "10.1.0.0/16",
					"certificate_check.ca_certificates.0":         cas[0],
				}),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   cfg,
				ConfigPlanChecks:         resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check:                    serverOrder,
			},
		},
	})
}
