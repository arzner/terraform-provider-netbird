//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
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

func Test_PostureCheck_Create(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_posture_check." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPostureCheckResource(rName, `posture_check`, `0.40.0`, `15`, `10`, `12`, `6.8.0`, `2531`, `EG`, `Cairo`, `allow`, `15.160.0.0/16`, `deny`, `/root`, `C:\\process.exe`, `/macpath`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", "posture_check"),
					resource.TestCheckResourceAttr(rNameFull, "netbird_version_check.min_version", "0.40.0"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.android_min_version", "15"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.ios_min_version", "10"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.darwin_min_version", "12"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.linux_min_kernel_version", "6.8.0"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.windows_min_kernel_version", "2531"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.0.country_code", "EG"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.0.city_name", "Cairo"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.action", "allow"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.ranges.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.ranges.0", "15.160.0.0/16"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.action", "deny"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.linux_path", "/root"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.windows_path", "C:\\process.exe"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.mac_path", "/macpath"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						pCheck, err := testClient().PostureChecks.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"name":                                        {rName, pCheck.Name},
							"netbird_version_check.min_version":           {"0.40.0", pCheck.Checks.NbVersionCheck.MinVersion},
							"os_version_check.android_min_version":        {"15", pCheck.Checks.OsVersionCheck.Android.MinVersion},
							"os_version_check.ios_min_version":            {"10", pCheck.Checks.OsVersionCheck.Ios.MinVersion},
							"os_version_check.darwin_min_version":         {"12", pCheck.Checks.OsVersionCheck.Darwin.MinVersion},
							"os_version_check.linux_min_kernel_version":   {"6.8.0", pCheck.Checks.OsVersionCheck.Linux.MinKernelVersion},
							"os_version_check.windows_min_kernel_version": {"2531", pCheck.Checks.OsVersionCheck.Windows.MinKernelVersion},
							"geo_location_check.locations.#":              {int(1), len(pCheck.Checks.GeoLocationCheck.Locations)},
							"geo_location_check.locations.0.country_code": {"EG", pCheck.Checks.GeoLocationCheck.Locations[0].CountryCode},
							"geo_location_check.locations.0.city_name":    {"Cairo", *pCheck.Checks.GeoLocationCheck.Locations[0].CityName},
							"geo_location_check.action":                   {"allow", string(pCheck.Checks.GeoLocationCheck.Action)},
							"peer_network_range_check.ranges.#":           {int(1), len(pCheck.Checks.PeerNetworkRangeCheck.Ranges)},
							"peer_network_range_check.ranges.0":           {"15.160.0.0/16", pCheck.Checks.PeerNetworkRangeCheck.Ranges[0]},
							"peer_network_range_check.action":             {"deny", string(pCheck.Checks.PeerNetworkRangeCheck.Action)},
							"process_check.#":                             {int(1), len(pCheck.Checks.ProcessCheck.Processes)},
							"process_check.0.linux_path":                  {"/root", pCheck.Checks.ProcessCheck.Processes[0].LinuxPath},
							"process_check.0.windows_path":                {"C:\\process.exe", pCheck.Checks.ProcessCheck.Processes[0].WindowsPath},
							"process_check.0.mac_path":                    {"/macpath", pCheck.Checks.ProcessCheck.Processes[0].MacPath},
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

func Test_PostureCheck_Update(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_posture_check." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPostureCheckResource(rName, `posture_check`, `0.40.0`, `15`, `10`, `12`, `6.8.0`, `2531`, `EG`, `Cairo`, `allow`, `15.160.0.0/16`, `deny`, `/root`, `C:\\process.exe`, `/macpath`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testPostureCheckResource(rName, `posture_check_updated`, `0.45.0`, `16`, `11`, `13`, `6.9.0`, `2532`, `US`, `Florida`, `deny`, `16.160.0.0/16`, `allow`, `/rootnt`, `C:\\processnt.exe`, `/macpathnt`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", "posture_check_updated"),
					resource.TestCheckResourceAttr(rNameFull, "netbird_version_check.min_version", "0.45.0"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.android_min_version", "16"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.ios_min_version", "11"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.darwin_min_version", "13"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.linux_min_kernel_version", "6.9.0"),
					resource.TestCheckResourceAttr(rNameFull, "os_version_check.windows_min_kernel_version", "2532"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.0.country_code", "US"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.locations.0.city_name", "Florida"),
					resource.TestCheckResourceAttr(rNameFull, "geo_location_check.action", "deny"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.ranges.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.ranges.0", "16.160.0.0/16"),
					resource.TestCheckResourceAttr(rNameFull, "peer_network_range_check.action", "allow"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.linux_path", "/rootnt"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.windows_path", "C:\\processnt.exe"),
					resource.TestCheckResourceAttr(rNameFull, "process_check.0.mac_path", "/macpathnt"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						pCheck, err := testClient().PostureChecks.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name":                                        {rName, pCheck.Name},
							"netbird_version_check.min_version":           {"0.45.0", pCheck.Checks.NbVersionCheck.MinVersion},
							"os_version_check.android_min_version":        {"16", pCheck.Checks.OsVersionCheck.Android.MinVersion},
							"os_version_check.ios_min_version":            {"11", pCheck.Checks.OsVersionCheck.Ios.MinVersion},
							"os_version_check.darwin_min_version":         {"13", pCheck.Checks.OsVersionCheck.Darwin.MinVersion},
							"os_version_check.linux_min_kernel_version":   {"6.9.0", pCheck.Checks.OsVersionCheck.Linux.MinKernelVersion},
							"os_version_check.windows_min_kernel_version": {"2532", pCheck.Checks.OsVersionCheck.Windows.MinKernelVersion},
							"geo_location_check.locations.#":              {int(1), len(pCheck.Checks.GeoLocationCheck.Locations)},
							"geo_location_check.locations.0.country_code": {"US", pCheck.Checks.GeoLocationCheck.Locations[0].CountryCode},
							"geo_location_check.locations.0.city_name":    {"Florida", *pCheck.Checks.GeoLocationCheck.Locations[0].CityName},
							"geo_location_check.action":                   {"deny", string(pCheck.Checks.GeoLocationCheck.Action)},
							"peer_network_range_check.ranges.#":           {int(1), len(pCheck.Checks.PeerNetworkRangeCheck.Ranges)},
							"peer_network_range_check.ranges.0":           {"16.160.0.0/16", pCheck.Checks.PeerNetworkRangeCheck.Ranges[0]},
							"peer_network_range_check.action":             {"allow", string(pCheck.Checks.PeerNetworkRangeCheck.Action)},
							"process_check.#":                             {int(1), len(pCheck.Checks.ProcessCheck.Processes)},
							"process_check.0.linux_path":                  {"/rootnt", pCheck.Checks.ProcessCheck.Processes[0].LinuxPath},
							"process_check.0.windows_path":                {"C:\\processnt.exe", pCheck.Checks.ProcessCheck.Processes[0].WindowsPath},
							"process_check.0.mac_path":                    {"/macpathnt", pCheck.Checks.ProcessCheck.Processes[0].MacPath},
						})
					},
				),
			},
		},
	})
}

func testPostureCheckResource(rName, desc, nbVersion, andVersion, iosVersion, macVersion, linuxVersion, winVersion, country, city, geoAction, netRange, netRangeAction, processLinux, processWindows, processMac string) string {
	return fmt.Sprintf(`resource "netbird_posture_check" "%s" {
  name        = "%s"
  description = "%s"

  netbird_version_check {
    min_version = "%s"
  }

  os_version_check {
    android_min_version        = "%s"
    ios_min_version            = "%s"
    darwin_min_version         = "%s"
    linux_min_kernel_version   = "%s"
    windows_min_kernel_version = "%s"
  }

  geo_location_check {
    locations = [
      {
        country_code = "%s"
				city_name    = "%s"
      }
    ]
    action = "%s"
  }

  peer_network_range_check {
    ranges = [
      "%s"
    ]

    action = "%s"
  }

  process_check {
    linux_path   = "%s"
    windows_path = "%s"
		mac_path     = "%s"
  }
}`, rName, rName, desc, nbVersion, andVersion, iosVersion, macVersion, linuxVersion, winVersion, country, city, geoAction, netRange, netRangeAction, processLinux, processWindows, processMac)
}

// Test_PostureCheck_CertificateCheck creates a posture check that requires a
// peer certificate chaining to one of two test CAs, checks the server keeps
// both strings byte for byte, reads the data source, imports it,
// and replaces the certificate check with a version check in place.
func Test_PostureCheck_CertificateCheck(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_posture_check." + rName
	var createdID string
	// A fresh read (import) sorts the list, so the configuration uses that order.
	cas := []string{testCA, testCA2}
	slices.Sort(cas)
	withCert := fmt.Sprintf(`resource "netbird_posture_check" %q {
  name        = %q
  description = "certificate check"
  certificate_check {
    ca_certificates = [%q, %q]
  }
}
data "netbird_posture_check" "test" {
  id = netbird_posture_check.%s.id
}`, rName, rName, cas[0], cas[1], rName)
	withVersion := fmt.Sprintf(`resource "netbird_posture_check" %q {
  name        = %q
  description = "certificate check"
  netbird_version_check {
    min_version = "0.40.0"
  }
}`, rName, rName)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: withCert,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "certificate_check.ca_certificates.#", "2"),
					resource.TestCheckResourceAttr(rNameFull, "certificate_check.ca_certificates.0", cas[0]),
					resource.TestCheckResourceAttr(rNameFull, "certificate_check.ca_certificates.1", cas[1]),
					resource.TestCheckResourceAttr("data.netbird_posture_check.test", "certificate_check.ca_certificates.#", "2"),
					func(s *terraform.State) error {
						pc, err := testClient().PostureChecks.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						got := []string(nil)
						if pc.Checks.CertificateCheck != nil {
							got = pc.Checks.CertificateCheck.CaCertificates
						}
						if !slices.Equal(got, cas) {
							return fmt.Errorf("certificate check on the server: expected both CAs byte for byte, found %d entries", len(got))
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config:           withVersion,
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: func(s *terraform.State) error {
					pc, err := testClient().PostureChecks.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if pc.Checks.CertificateCheck != nil {
						return fmt.Errorf("certificate check still on the server")
					}
					return nil
				},
			},
		},
	})
}

// Test_PostureCheck_EmptyDescription: the server reports "" for a check
// without a description; left out on create it stays null, "" stays "", and
// left out on update it keeps the server's description.
func Test_PostureCheck_EmptyDescription(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_posture_check." + rName
	var createdID string
	config := func(description string) string {
		return fmt.Sprintf(`resource "netbird_posture_check" %q {
  name = %q
  %s
  netbird_version_check {
    min_version = "0.40.0"
  }
}`, rName, rName, description)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckNoResourceAttr(rNameFull, "description"),
				),
			},
			{
				Config: config(`description = ""`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "description", ""),
			},
			{
				Config: config(`description = "set"`),
				Check:  resource.TestCheckResourceAttr(rNameFull, "description", "set"),
			},
			{
				// Left out, it keeps what NetBird holds (#215).
				Config: config(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "description", "set"),
					func(*terraform.State) error {
						pc, err := testClient().PostureChecks.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if pc.Description == nil || *pc.Description != "set" {
							return fmt.Errorf("description on the server: expected %q, found %v", "set", pc.Description)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// "" clears it on the server.
				Config: config(`description = ""`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "description", ""),
					func(*terraform.State) error {
						pc, err := testClient().PostureChecks.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if pc.Description != nil && *pc.Description != "" {
							return fmt.Errorf("description on the server: expected empty, found %q", *pc.Description)
						}
						return nil
					},
				),
			},
			{
				// The data source reports what the server holds: "".
				Config: config(`description = ""`) + fmt.Sprintf(`
data "netbird_posture_check" "lookup" {
  id = netbird_posture_check.%s.id
}`, rName),
				Check: resource.TestCheckResourceAttr("data.netbird_posture_check.lookup", "description", ""),
			},
		},
	})
}

// Test_PostureCheck_RequiredFieldsRefusedBeforeWrite: a present check block
// that leaves out a field NetBird requires, or a version or range NetBird
// does not parse, warns at plan, and the apply stops before creating
// anything (#218). A sensitive value is not shown.
func Test_PostureCheck_RequiredFieldsRefusedBeforeWrite(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(body string) string {
		return fmt.Sprintf("resource \"netbird_posture_check\" %q {\n  name = %q\n%s\n}", rName, rName, body)
	}
	// Nothing was created: NetBird got no POST.
	created := func() error {
		checks, err := testClient().PostureChecks.List(context.Background())
		if err != nil {
			return err
		}
		for _, c := range checks {
			if c.Name == rName {
				return fmt.Errorf("the refused apply created posture check %s", c.Id)
			}
		}
		return nil
	}
	noneNamed := func() {
		if err := created(); err != nil {
			t.Fatal(err)
		}
	}
	var steps []resource.TestStep
	for _, tc := range []struct{ body, want string }{
		{"", `at least one check`},
		{"  netbird_version_check {}", `netbird_version_check needs min_version`},
		{"  os_version_check {}", `os_version_check needs at least one OS`},
		{"  geo_location_check {\n    locations = [{ country_code = \"DE\" }]\n  }", `geo_location_check needs action`},
		{"  geo_location_check {\n    action = \"allow\"\n  }", `geo_location_check needs locations`},
		{"  peer_network_range_check {\n    ranges = [\"10.0.0.0/8\"]\n  }", `peer_network_range_check needs action`},
		{"  peer_network_range_check {\n    action = \"deny\"\n  }", `peer_network_range_check needs ranges`},
		{"  process_check {}", `process_check\[0\] needs a path`},
		{"  process_check {\n    linux_path = \"\"\n  }", `(?s)process_check\[0\]\.linux_path\s+is\s+empty`},
		// NetBird's version parsing (go-version) and CIDR parsing
		// (netip.ParsePrefix) refuse these too.
		{"  netbird_version_check {\n    min_version = \"bad!1\"\n  }", `(?s)netbird_version_check.min_version.*not a version`},
		{"  os_version_check {\n    linux_min_kernel_version = \"5.10 \"\n  }", `(?s)os_version_check.linux_min_kernel_version.*not a version`},
		{"  peer_network_range_check {\n    action = \"deny\"\n    ranges = [\"\"]\n  }", `(?s)peer_network_range_check.ranges\[0\].*not a CIDR`},
		{"  peer_network_range_check {\n    action = \"deny\"\n    ranges = [\"10.0.0.0\"]\n  }", `(?s)peer_network_range_check.ranges\[0\].*not a CIDR`},
	} {
		steps = append(steps, resource.TestStep{PreConfig: noneNamed, Config: config(tc.body), ExpectError: regexp.MustCompile(tc.want)})
	}
	// A sensitive value is not shown: the error must not contain "§",
	// which only the value has.
	sensitive := func(value, body string) string {
		return fmt.Sprintf("variable \"secret\" {\n  type      = string\n  sensitive = true\n  default   = %q\n}\n\n%s", value, config(body))
	}
	for _, tc := range []struct{ value, body, want string }{
		{"1.§", "  netbird_version_check {\n    min_version = var.secret\n  }", `netbird_version_check.min_version`},
		{"10.§", "  os_version_check {\n    windows_min_kernel_version = var.secret\n  }", `os_version_check.windows_min_kernel_version`},
		{"10.0.0.§/8", "  peer_network_range_check {\n    action = \"deny\"\n    ranges = [var.secret]\n  }", `peer_network_range_check.ranges\[0\]`},
		// No version in it at all, a country code that is not two letters,
		// and an action other than allow or deny: the schema validators,
		// which fail the plan, do not show them either.
		{"§", "  netbird_version_check {\n    min_version = var.secret\n  }", `Invalid NetBird Version`},
		{"D§", "  geo_location_check {\n    action    = \"allow\"\n    locations = [{ country_code = var.secret }]\n  }", `Invalid country code`},
		{"allow§", "  geo_location_check {\n    action    = var.secret\n    locations = [{ country_code = \"DE\" }]\n  }", `geo_location_check.action value must be one of`},
		{"deny§", "  peer_network_range_check {\n    action = var.secret\n    ranges = [\"10.0.0.0/8\"]\n  }", `peer_network_range_check.action value must be one of`},
	} {
		steps = append(steps, resource.TestStep{PreConfig: noneNamed, Config: sensitive(tc.value, tc.body),
			ExpectError: regexp.MustCompile(`(?s)^[^§]*` + tc.want + `[^§]*$`)})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             func(*terraform.State) error { return created() },
		Steps:                    steps,
	})
}

// Test_PostureCheck_RequiredFieldsIgnoreChanges: the rules check the final
// plan, after ignore_changes, so a configuration that leaves a check to the
// state keeps working, including import and destroy (#218).
func Test_PostureCheck_RequiredFieldsIgnoreChanges(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	config := func(description, body, ignore string) string {
		lifecycle := ""
		if ignore != "" {
			lifecycle = fmt.Sprintf("\n  lifecycle {\n    ignore_changes = [%s]\n  }", ignore)
		}
		return fmt.Sprintf("resource \"netbird_posture_check\" %q {\n  name        = %q\n  description = %q\n%s%s\n}", rName, rName, description, body, lifecycle)
	}
	version := "  netbird_version_check {\n    min_version = \"0.40.0\"\n  }"
	var id string
	kept := func(*terraform.State) error {
		pc, err := testClient().PostureChecks.Get(context.Background(), id)
		if err != nil {
			return err
		}
		if pc.Checks.NbVersionCheck == nil || pc.Checks.NbVersionCheck.MinVersion != "0.40.0" {
			return fmt.Errorf("the version check was not kept: %+v", pc.Checks)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().PostureChecks.Get, &id),
		Steps: []resource.TestStep{
			{Config: config("first", version, ""), Check: testRecordID(address, &id)},
			// The block left to the state: the update keeps it.
			{Config: config("second", "", "netbird_version_check"), Check: kept},
			// min_version left to the state.
			{Config: config("third", "  netbird_version_check {}", "netbird_version_check.min_version"), Check: kept},
			// Imports with the block left to the state.
			{Config: config("third", "", "netbird_version_check"), ResourceName: address, ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }},
			{Config: config("third", "", "netbird_version_check"), ResourceName: address, ImportState: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }, ImportStateKind: resource.ImportBlockWithID},
			// A disabled resource needs no checks, and its removal destroys
			// the posture check.
			{Config: fmt.Sprintf("resource \"netbird_posture_check\" %q {\n  count = 0\n  name  = %q\n}", rName, rName)},
		},
	})
}

// Test_PostureCheck_RequiredFieldsFinalPlan: ignore_changes that leaves a
// final plan NetBird refuses (no check, an OS check without an OS, a process
// without a path) only warns at plan, like every rule here; a
// -replace or replace_triggered_by is planned as that update first. A plain
// update stops at apply before writing anything, a destroy goes through, and
// both kinds of replacement create the posture check the configuration
// describes.
func Test_PostureCheck_RequiredFieldsFinalPlan(t *testing.T) {
	testE2E(t)
	for name, tc := range map[string]struct {
		created, body, ignore, want string
		replaced                    func(api.Checks) bool // the checks body creates
	}{
		"no check left": {
			created: "  geo_location_check {\n    action    = \"allow\"\n    locations = [{ country_code = \"DE\" }]\n  }",
			body:    "  netbird_version_check {\n    min_version = \"0.40.0\"\n  }",
			ignore:  "netbird_version_check", want: `at least one check`,
			replaced: func(c api.Checks) bool {
				return c.NbVersionCheck != nil && c.NbVersionCheck.MinVersion == "0.40.0" && c.GeoLocationCheck == nil
			},
		},
		// The ignored attribute is null in the state, and the one the
		// state has is no longer configured.
		"os check without an OS": {
			created: "  os_version_check {\n    darwin_min_version = \"13.0\"\n  }",
			body:    "  os_version_check {\n    linux_min_kernel_version = \"5.10\"\n  }",
			ignore:  "os_version_check.linux_min_kernel_version", want: `os_version_check needs at least one OS`,
			replaced: func(c api.Checks) bool {
				return c.OsVersionCheck != nil && c.OsVersionCheck.Linux != nil && c.OsVersionCheck.Linux.MinKernelVersion == "5.10" && c.OsVersionCheck.Darwin == nil
			},
		},
		"process without a path": {
			created: "  process_check {\n    mac_path = \"/Applications/x\"\n  }",
			body:    "  process_check {\n    linux_path = \"/usr/bin/x\"\n  }",
			ignore:  "process_check[0].linux_path", want: `process_check\[0\] needs a path`,
			replaced: func(c api.Checks) bool {
				if c.ProcessCheck == nil || len(c.ProcessCheck.Processes) != 1 {
					return false
				}
				p := c.ProcessCheck.Processes[0]
				return p.LinuxPath != nil && *p.LinuxPath == "/usr/bin/x" && (p.MacPath == nil || *p.MacPath == "")
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_posture_check." + rName
			config := func(trigger, body, ignore string) string {
				return fmt.Sprintf(`resource "terraform_data" "trigger" {
  input = %q
}

resource "netbird_posture_check" %q {
  name = %q
%s
  lifecycle {
    ignore_changes       = [%s]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, trigger, rName, rName, body, ignore)
			}
			var id, firstID string
			var ids []string
			record := func(*terraform.State) error {
				ids = append(ids, id)
				return nil
			}
			var snapshot []byte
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
					t.Fatalf("the posture check %s is gone after the refused update: %v", id, err)
				}
				if now, _ := json.Marshal(pc); string(now) != string(snapshot) {
					t.Fatalf("the refused update wrote the posture check: before %s, after %s", snapshot, now)
				}
			}
			replaced := func(*terraform.State) error {
				pc, err := testClient().PostureChecks.Get(context.Background(), id)
				if err != nil {
					return err
				}
				if !tc.replaced(pc.Checks) {
					return fmt.Errorf("the replacement does not hold the configured checks: %+v", pc.Checks)
				}
				return nil
			}
			gone := func(s *terraform.State) error {
				for _, i := range ids {
					if err := testCheckGone(testClient().PostureChecks.Get, &i)(s); err != nil {
						return err
					}
				}
				return nil
			}
			create := resource.TestStep{
				Config: config("1", tc.created, tc.ignore),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), testRecordID(address, &firstID), record, take),
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             gone,
				Steps: []resource.TestStep{
					create,
					// A plain update: the plan warns, the apply stops
					// before writing.
					{Config: config("1", tc.body, tc.ignore), ExpectError: regexp.MustCompile(tc.want)},
					// The refresh that destroy runs first only warns too.
					{PreConfig: untouched, Config: config("1", tc.body, tc.ignore), Destroy: true, Check: gone},
					create,
					// replace_triggered_by creates the configured checks.
					{
						Config: config("2", tc.body, tc.ignore),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(testIDChanged(address, &firstID), testRecordID(address, &id), record, replaced),
					},
					// Back to the first checks, then a taint, planned like
					// -replace.
					{Config: config("2", tc.created, ""), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &firstID), take)},
					{
						Config: config("2", tc.body, tc.ignore),
						Taint:  []string{address},
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(testIDChanged(address, &firstID), testRecordID(address, &id), record, replaced),
					},
				},
			})
		})
	}
}

// Test_PostureCheck_RequiredFieldsDestroy: the refresh before a destroy may
// plan a create (null prior state) for a posture check Terraform replaces,
// whose final plan ignore_changes leaves without a check. The rules only
// warn, so the destroy goes through: after a replace_triggered_by change, a
// taint, and with the posture check gone from NetBird.
func Test_PostureCheck_RequiredFieldsDestroy(t *testing.T) {
	testE2E(t)
	for _, name := range []string{"replace_triggered_by", "taint", "deleted outside"} {
		t.Run(name, func(t *testing.T) {
			rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_posture_check." + rName
			config := func(trigger, body string) string {
				return fmt.Sprintf(`resource "terraform_data" "trigger" {
  input = %q
}

resource "netbird_posture_check" %q {
  name = %q
%s
  lifecycle {
    ignore_changes       = [netbird_version_check]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, trigger, rName, rName, body)
			}
			var id string
			steps := []resource.TestStep{
				{Config: config("1", "  netbird_version_check {\n    min_version = \"0.40.0\"\n  }"), Check: testRecordID(address, &id)},
				// The block left to the state: nothing to change.
				{Config: config("1", ""), PlanOnly: true},
			}
			switch name {
			case "replace_triggered_by":
				steps = append(steps, resource.TestStep{Config: config("2", ""), Destroy: true})
			case "taint":
				steps = append(steps,
					resource.TestStep{Config: config("1", ""), Taint: []string{address}, PlanOnly: true, ExpectNonEmptyPlan: true},
					resource.TestStep{Config: config("1", ""), Destroy: true})
			default:
				steps = append(steps, resource.TestStep{
					PreConfig: func() {
						if err := testClient().PostureChecks.Delete(context.Background(), id); err != nil {
							t.Fatal(err)
						}
					},
					Config: config("1", ""), Destroy: true,
				})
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

// Test_PostureCheck_RequiredFieldsInvalidReplacement: a replacement whose new
// posture check NetBird would refuse (the version block left to
// ignore_changes and removed from the configuration, so the create has no
// check) is refused by Create without a POST. Terraform destroys the current
// posture check first, as it did before #218 with NetBird refusing the
// create; with create_before_destroy the current one stays (and a
// replacement needs a new name, as NetBird refuses a second posture check
// with the same one).
func Test_PostureCheck_RequiredFieldsInvalidReplacement(t *testing.T) {
	testE2E(t)
	for _, tc := range []struct {
		name                string
		taint, beforeDelete bool
	}{
		{"replace_triggered_by", false, false},
		{"taint", true, false},
		{"replace_triggered_by with create_before_destroy", false, true},
		{"taint with create_before_destroy", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_posture_check." + rName
			config := func(trigger, name, body string) string {
				return fmt.Sprintf(`resource "terraform_data" "trigger" {
  input = %q
}

resource "netbird_posture_check" %q {
  name = %q
%s
  lifecycle {
    create_before_destroy = %t
    ignore_changes        = [netbird_version_check]
    replace_triggered_by  = [terraform_data.trigger]
  }
}`, trigger, rName, name, body, tc.beforeDelete)
			}
			version := "  netbird_version_check {\n    min_version = \"0.40.0\"\n  }"
			var id, firstID string
			// The posture checks named rName, or rName and a suffix, on the
			// server.
			named := func() ([]api.PostureCheck, error) {
				checks, err := testClient().PostureChecks.List(context.Background())
				var out []api.PostureCheck
				for _, c := range checks {
					if strings.HasPrefix(c.Name, rName) {
						out = append(out, c)
					}
				}
				return out, err
			}
			afterRefusal := func() {
				checks, err := named()
				if err != nil {
					t.Fatal(err)
				}
				if !tc.beforeDelete {
					// The current one was destroyed, and nothing created.
					if len(checks) != 0 {
						t.Fatalf("expected no posture check named %s after the refused create, found %+v", rName, checks)
					}
					return
				}
				// The current one stays as it was, and nothing was created.
				if len(checks) != 1 || checks[0].Id != firstID || checks[0].Checks.NbVersionCheck == nil || checks[0].Checks.NbVersionCheck.MinVersion != "0.40.0" {
					t.Fatalf("expected only the current posture check %s, unchanged, found %+v", firstID, checks)
				}
			}
			refused := resource.TestStep{Config: config("1", rName, ""), ExpectError: regexp.MustCompile(`at least one check`)}
			if tc.taint {
				refused.Taint = []string{address}
			} else {
				refused.Config = config("2", rName, "")
			}
			trigger := "1"
			if !tc.taint {
				trigger = "2"
			}
			// NetBird refuses a second posture check with the same name, so
			// with create_before_destroy a replacement needs a new name.
			name := rName
			if tc.beforeDelete {
				name = rName + "b"
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: func(s *terraform.State) error {
					if checks, err := named(); err != nil || len(checks) != 0 {
						return fmt.Errorf("expected no posture check named %s, found %+v (%v)", rName, checks, err)
					}
					return nil
				},
				Steps: []resource.TestStep{
					{Config: config("1", rName, version), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), testRecordID(address, &firstID))},
					// The block left to the state: nothing to change.
					{Config: config("1", rName, ""), PlanOnly: true},
					refused,
					// A configuration NetBird accepts creates the posture
					// check again, or, with create_before_destroy, renames or
					// replaces the current one.
					{PreConfig: afterRefusal, Config: config(trigger, name, version), Check: testRecordID(address, &id)},
				},
			})
		})
	}
}

// Test_PostureCheck_EmptyProcessPath: NetBird stores a process path as a
// string and reports "" for a path left out too, so a "" sent reads back as
// left out. A "" in the final plan, after ignore_changes, is refused before
// the write (the plan only warns, #225); a "" ignore_changes keeps out of the
// request, a destroy, an import and count = 0 work as before (#227).
func Test_PostureCheck_EmptyProcessPath(t *testing.T) {
	testE2E(t)
	rName := "pc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_posture_check." + rName
	config := func(count, description, mac, ignore string) string {
		lifecycle := ""
		if ignore != "" {
			lifecycle = fmt.Sprintf("\n  lifecycle {\n    ignore_changes = %s\n  }", ignore)
		}
		if count != "" {
			count = "\n  count       = " + count
		}
		return fmt.Sprintf("resource \"netbird_posture_check\" %q {%s\n  name        = %q\n  description = %q\n  process_check {\n    linux_path = \"/a\"\n%s  }%s\n}", rName, count, rName, description, mac, lifecycle)
	}
	empty, set := "    mac_path   = \"\"\n", "    mac_path   = \"/m\"\n"
	ignoreMac := "[process_check[0].mac_path]"
	var id string
	var snapshot []byte
	// The posture checks named rName on the server.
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
	server := func(description, mac string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			pc, err := testClient().PostureChecks.Get(context.Background(), id)
			if err != nil {
				return err
			}
			if pc.Description == nil || *pc.Description != description || pc.Checks.ProcessCheck == nil || len(pc.Checks.ProcessCheck.Processes) != 1 {
				return fmt.Errorf("expected description %q and one process, found %+v", description, pc)
			}
			p := pc.Checks.ProcessCheck.Processes[0]
			if p.LinuxPath == nil || *p.LinuxPath != "/a" || p.MacPath == nil || *p.MacPath != mac {
				return fmt.Errorf("expected linux /a and mac %q, found %+v", mac, p)
			}
			return nil
		}
	}
	steps := []resource.TestStep{
		// A disabled resource is not checked.
		{Config: config("0", "first", empty, ""), PlanOnly: true},
		// A create with "" is refused before the POST.
		{PreConfig: none, Config: config("", "first", empty, ""), ExpectError: regexp.MustCompile(`(?s)process_check\[0\]\.mac_path\s+is\s+empty`)},
		// mac_path null in state, "" ignored: no change, and an update of
		// another attribute does not send it.
		{PreConfig: none, Config: config("", "first", "", ""), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), server("first", ""))},
		{Config: config("", "first", empty, ignoreMac), PlanOnly: true},
		{Config: config("", "second", empty, ignoreMac), Check: server("second", "")},
		// mac_path "/m" in state, "" ignored.
		{Config: config("", "second", set, ""), Check: server("second", "/m")},
		{Config: config("", "second", empty, ignoreMac), PlanOnly: true},
		{Config: config("", "third", empty, ignoreMac), Check: resource.ComposeAggregateTestCheckFunc(server("third", "/m"), take)},
		{Config: config("", "third", empty, "[process_check]"), PlanOnly: true},
		{Config: config("", "third", empty, "all"), PlanOnly: true},
		{Config: config("", "third", empty, ignoreMac), PlanOnly: true},
		{RefreshState: true, Check: server("third", "/m")},
		// Imports with the "" ignored.
		{Config: config("", "third", empty, ignoreMac), ResourceName: address, ImportState: true, ImportStateVerify: true,
			ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }},
		{Config: config("", "third", empty, ignoreMac), ResourceName: address, ImportState: true,
			ImportStateIdFunc: func(*terraform.State) (string, error) { return id, nil }, ImportStateKind: resource.ImportBlockWithID},
		// A "" the final plan sends is refused before the PUT.
		{Config: config("", "fifth", empty, ""), ExpectError: regexp.MustCompile(`(?s)process_check\[0\]\.mac_path\s+is\s+empty`)},
		// A destroy with "" in the configuration goes through.
		{PreConfig: untouched, Config: config("", "fifth", empty, ""), Destroy: true},
		// count 1 -> 0 with "" in the configuration destroys it.
		{PreConfig: none, Config: config("1", "first", "", ""), Check: testRecordID(address+".0", &id)},
		{Config: config("0", "first", empty, "")},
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
		Steps: steps,
	})
}
