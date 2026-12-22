//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_DNSZone_Create(t *testing.T) {
	testE2E(t)
	rName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(rName) + ".local"
	rNameFull := "netbird_dns_zone." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testDNSZoneResource(rName, domain, true, false, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "enable_search_domain", "false"),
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

func Test_DNSZone_Update(t *testing.T) {
	testE2E(t)
	rName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(rName) + ".local"
	rNameFull := "netbird_dns_zone." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testDNSZoneResource(rName, domain, true, false, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "enable_search_domain", "false"),
				),
			},
			{
				ResourceName: rName,
				Config:       testDNSZoneResource(rName, domain, false, true, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "false"),
					resource.TestCheckResourceAttr(rNameFull, "enable_search_domain", "true"),
				),
			},
		},
	})
}

func Test_DNSZone_DataSource(t *testing.T) {
	testE2E(t)
	rName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(rName) + ".local"
	dsNameFull := "data.netbird_dns_zone." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testDNSZoneResourceAndDataSource(rName, domain, true, false, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(dsNameFull, "id"),
					resource.TestCheckResourceAttr(dsNameFull, "name", rName),
					resource.TestCheckResourceAttr(dsNameFull, "domain", domain),
					resource.TestCheckResourceAttr(dsNameFull, "enabled", "true"),
					resource.TestCheckResourceAttr(dsNameFull, "enable_search_domain", "false"),
				),
			},
		},
	})
}

// Test_DNSZone_DomainReplaces: the server refuses to change a zone's domain,
// so a new domain replaces the zone, and its records with it.
func Test_DNSZone_DomainReplaces(t *testing.T) {
	testE2E(t)
	zoneName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	zoneFull := "netbird_dns_zone." + zoneName
	recordFull := "netbird_dns_record." + rName
	var firstZone, zoneID, firstRecord string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				// A new zone needs distribution_groups.
				Config:      strings.Replace(testDNSRecordResource(zoneName, "before.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "", 1),
				ExpectError: regexp.MustCompile(`Distribution groups required`),
			},
			{
				Config: testDNSRecordResource(zoneName, "before.local", rName, "www", "A", "192.168.1.1", 300),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(zoneFull, &firstZone),
					testRecordID(recordFull, &firstRecord),
				),
			},
			{
				// A domain the server refuses fails the plan, so the zone
				// is not deleted for a create that cannot succeed.
				Config:      testDNSRecordResource(zoneName, "after.local.", rName, "www", "A", "192.168.1.1", 300),
				ExpectError: regexp.MustCompile(`Invalid zone domain`),
			},
			{
				// So do no groups, an empty set, a null or empty group and a
				// name the server refuses, on a replacement.
				Config:      strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "", 1),
				ExpectError: regexp.MustCompile(`Distribution groups required`),
			},
			{
				Config:      strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "distribution_groups = []", 1),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value.*distribution_groups`),
			},
			{
				Config:      strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "distribution_groups = [null]", 1),
				ExpectError: regexp.MustCompile(`(?s)Null Set Value.*distribution_groups`),
			},
			{
				Config:      strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), `distribution_groups = [""]`, 1),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Length.*distribution_groups`),
			},
			{
				Config:      strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("name                = %q", zoneName), fmt.Sprintf("name                = %q", strings.Repeat("n", 256)), 1),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Length.*name`),
			},
			{
				// A group that does not exist fails the create of the new
				// zone; with create_before_destroy on the zone and on the
				// record, the old ones are untouched.
				Config: strings.Replace(strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300),
					fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "distribution_groups = [\"nosuchgroup0000000000\"]\n  lifecycle {\n    create_before_destroy = true\n  }", 1),
					"  ttl     = 300\n}", "  ttl     = 300\n  lifecycle {\n    create_before_destroy = true\n  }\n}", 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(zoneFull, plancheck.ResourceActionCreateBeforeDestroy),
					plancheck.ExpectResourceAction(recordFull, plancheck.ResourceActionCreateBeforeDestroy),
				}},
				ExpectError: regexp.MustCompile(`(?s)Error creating DNS zone.*nosuchgroup0000000000 not found`),
			},
			{
				// The old zone and its record are still there.
				PreConfig: func() {
					zone, err := testClient().DNSZones.GetZone(context.Background(), firstZone)
					if err != nil {
						t.Fatalf("the old zone is gone: %v", err)
					}
					if zone.Domain != "before.local" {
						t.Fatalf("expected the old zone's domain, found %s", zone.Domain)
					}
					if _, err := testClient().DNSZones.GetRecord(context.Background(), firstZone, firstRecord); err != nil {
						t.Fatalf("the old zone's record is gone: %v", err)
					}
				},
				Config:   testDNSRecordResource(zoneName, "before.local", rName, "www", "A", "192.168.1.1", 300),
				PlanOnly: true,
			},
			{
				// Left out on an in-place change, the groups are kept.
				Config:   testDNSRecordResource(zoneName, "before.local", rName, "www", "A", "192.168.1.1", 300),
				PlanOnly: true,
			},
			{
				Config: strings.Replace(testDNSRecordResource(zoneName, "before.local", rName, "www", "A", "192.168.1.1", 300), fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "enable_search_domain = true", 1),
				Check: func(*terraform.State) error {
					zone, err := testClient().DNSZones.GetZone(context.Background(), firstZone)
					if err != nil {
						return err
					}
					if !zone.EnableSearchDomain || len(zone.DistributionGroups) != 1 || zone.DistributionGroups[0] != e2eGroupAllID() {
						return fmt.Errorf("expected search domain on and the group kept, found %v %v", zone.EnableSearchDomain, zone.DistributionGroups)
					}
					return nil
				},
			},
			{
				// The new zone's group is created by the same apply, so its
				// ID is not known at plan time.
				Config: strings.Replace(testDNSRecordResource(zoneName, "after.local", rName, "www", "A", "192.168.1.1", 300),
					fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "distribution_groups = [netbird_group.zone.id]", 1) + fmt.Sprintf(`
resource "netbird_group" "zone" {
  name = %q
}
`, zoneName+"-group"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(zoneFull, plancheck.ResourceActionDestroyBeforeCreate),
					plancheck.ExpectResourceAction(recordFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(zoneFull, &zoneID),
					resource.TestCheckResourceAttr(zoneFull, "domain", "after.local"),
					resource.TestCheckResourceAttr(recordFull, "name", "www.after.local"),
					func(s *terraform.State) error {
						if zoneID == firstZone {
							return fmt.Errorf("the zone kept its ID %s; expected a replacement", zoneID)
						}
						zone, err := testClient().DNSZones.GetZone(context.Background(), zoneID)
						if err != nil {
							return err
						}
						if zone.Domain != "after.local" {
							return fmt.Errorf("domain on the server: expected after.local, found %s", zone.Domain)
						}
						groupID := s.RootModule().Resources["netbird_group.zone"].Primary.ID
						if !slices.Equal(zone.DistributionGroups, []string{groupID}) {
							return fmt.Errorf("distribution groups on the server: expected [%s], found %v", groupID, zone.DistributionGroups)
						}
						recordID := s.RootModule().Resources[recordFull].Primary.ID
						if recordID == firstRecord {
							return fmt.Errorf("the record kept its ID %s; expected a new one in the new zone", recordID)
						}
						found := false
						for _, rec := range zone.Records {
							found = found || (rec.Id == recordID && rec.Name == "www.after.local")
						}
						if !found {
							return fmt.Errorf("the new zone does not hold record %s (www.after.local): %+v", recordID, zone.Records)
						}
						return testCheckGone(testClient().DNSZones.GetZone, &firstZone)(s)
					},
				),
			},
			{
				// Only the domain changes and the group, known now, stays: the
				// new zone holds it.
				Config: strings.Replace(testDNSRecordResource(zoneName, "again.local", rName, "www", "A", "192.168.1.1", 300),
					fmt.Sprintf("distribution_groups = [%q]", e2eGroupAllID()), "distribution_groups = [netbird_group.zone.id]", 1) + fmt.Sprintf(`
resource "netbird_group" "zone" {
  name = %q
}
`, zoneName+"-group"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(zoneFull, plancheck.ResourceActionDestroyBeforeCreate),
					plancheck.ExpectResourceAction("netbird_group.zone", plancheck.ResourceActionNoop),
				}},
				Check: func(s *terraform.State) error {
					id := s.RootModule().Resources[zoneFull].Primary.ID
					if id == zoneID {
						return fmt.Errorf("the zone kept its ID %s; expected a replacement", id)
					}
					if err := testCheckGone(testClient().DNSZones.GetZone, &zoneID)(s); err != nil {
						return err
					}
					zoneID = id // the zone CheckDestroy looks for
					zone, err := testClient().DNSZones.GetZone(context.Background(), id)
					if err != nil {
						return err
					}
					groupID := s.RootModule().Resources["netbird_group.zone"].Primary.ID
					if zone.Domain != "again.local" || !slices.Equal(zone.DistributionGroups, []string{groupID}) {
						return fmt.Errorf("new zone on the server: expected again.local with [%s], found %s with %v", groupID, zone.Domain, zone.DistributionGroups)
					}
					return nil
				},
			},
			{ResourceName: zoneFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_DNSZone_UnknownDomainReplaces: a domain not known at plan time plans the
// replacement of the zone, also when it resolves to the domain the zone has.
// With the default order the zone is deleted with every record it holds; with
// create_before_destroy the create fails, as the old zone still holds the
// domain, and nothing is deleted.
//
// terraform_data stands in for any value read during the apply:
// triggers_replace replaces it, so its output is unknown while planning and
// the same domain afterwards.
func Test_DNSZone_UnknownDomainReplaces(t *testing.T) {
	testE2E(t)
	rName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_dns_zone." + rName
	domain := strings.ToLower(rName) + ".local"
	config := func(trigger, lifecycle string) string {
		return fmt.Sprintf(`
resource "terraform_data" "domain" {
  input            = %[2]q
  triggers_replace = %[3]q
}

resource "netbird_dns_zone" %[1]q {
  name                = %[1]q
  domain              = terraform_data.domain.output
  distribution_groups = [%[4]q]
%[5]s}
`, rName, domain, trigger, e2eGroupAllID(), lifecycle)
	}
	var firstZone, outsideRecord, zoneID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				Config: config("first", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &firstZone),
					testRecordID(rNameFull, &zoneID),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					// A record this configuration does not manage.
					func(*terraform.State) error {
						record, err := testClient().DNSZones.CreateRecord(context.Background(), firstZone, api.DNSRecordRequest{
							Name:    "outside." + domain,
							Type:    api.DNSRecordTypeA,
							Content: "192.0.2.1",
							Ttl:     300,
						})
						if err != nil {
							return fmt.Errorf("create a record outside Terraform: %w", err)
						}
						outsideRecord = record.Id
						return nil
					},
				),
			},
			{
				Config: config("second", "  lifecycle {\n    create_before_destroy = true\n  }\n"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("domain")),
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionCreateBeforeDestroy),
				}},
				ExpectError: regexp.MustCompile(`(?s)Error creating DNS zone.*already\s+exists`),
			},
			{
				// The zone and the record added outside Terraform are still
				// there; the default order then deletes both.
				PreConfig: func() {
					zone, err := testClient().DNSZones.GetZone(context.Background(), firstZone)
					if err != nil {
						t.Fatalf("the zone is gone after the refused create: %v", err)
					}
					if zone.Domain != domain {
						t.Fatalf("expected the zone's domain %s, found %s", domain, zone.Domain)
					}
					if _, err := testClient().DNSZones.GetRecord(context.Background(), firstZone, outsideRecord); err != nil {
						t.Fatalf("the record added outside Terraform is gone after the refused create: %v", err)
					}
				},
				Config: config("third", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("domain")),
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstZone),
					testRecordID(rNameFull, &zoneID),
					resource.TestCheckResourceAttr(rNameFull, "domain", domain),
					testCheckGone(testClient().DNSZones.GetZone, &firstZone),
					// The server looks a record up by zone and record ID
					// without asking for the zone first, so a record left
					// behind under the deleted zone would still be found.
					testCheckGone(func(ctx context.Context, id string) (*api.DNSRecord, error) {
						return testClient().DNSZones.GetRecord(ctx, firstZone, id)
					}, &outsideRecord),
					func(*terraform.State) error {
						zone, err := testClient().DNSZones.GetZone(context.Background(), zoneID)
						if err != nil {
							return err
						}
						if zone.Domain != domain {
							return fmt.Errorf("domain on the server: expected %s, found %s", domain, zone.Domain)
						}
						records, err := testClient().DNSZones.ListRecords(context.Background(), zoneID)
						if err != nil {
							return err
						}
						if len(records) != 0 {
							return fmt.Errorf("expected the new zone without records, found %+v", records)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_DNSZone_NameByteLimit: the server measures a zone name in bytes and
// refuses more than 255, so the plan does too. 256 bytes in 128 characters
// would pass a count of characters, and 255 bytes would fail a lower limit.
func Test_DNSZone_NameByteLimit(t *testing.T) {
	testE2E(t)
	rName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_dns_zone." + rName
	domain := strings.ToLower(rName) + ".local"
	longest := strings.Repeat("n", 255)
	twoByte := strings.Repeat("é", 128)
	config := func(name string) string {
		return fmt.Sprintf(`
resource "netbird_dns_zone" %q {
  name                = %q
  domain              = %q
  distribution_groups = [%q]
}
`, rName, name, domain, e2eGroupAllID())
	}
	var zoneID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				// The server refuses the 128 characters itself, which is what
				// the plan check stands for.
				PreConfig: func() {
					zone, err := testClient().DNSZones.CreateZone(context.Background(), api.ZoneRequest{
						Name:               twoByte,
						Domain:             domain,
						DistributionGroups: []string{e2eGroupAllID()},
					})
					if err == nil {
						t.Cleanup(func() {
							if err := testClient().DNSZones.DeleteZone(context.Background(), zone.Id); err != nil {
								t.Errorf("delete zone %s, which the server accepted with the long name: %v", zone.Id, err)
							}
						})
						t.Fatalf("the server accepted a zone name of %d bytes in %d characters", len(twoByte), utf8.RuneCountInString(twoByte))
					}
					if !strings.Contains(err.Error(), "exceeds maximum length") {
						t.Fatalf("expected the server to refuse the name for its length, found: %v", err)
					}
				},
				Config:      config(twoByte),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Length.*got:\s+256`),
			},
			{
				Config:      config(longest + "n"),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Value Length.*got:\s+256`),
			},
			{
				Config: config(longest),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &zoneID),
					resource.TestCheckResourceAttr(rNameFull, "name", longest),
					func(*terraform.State) error {
						zone, err := testClient().DNSZones.GetZone(context.Background(), zoneID)
						if err != nil {
							return err
						}
						if zone.Name != longest {
							return fmt.Errorf("name on the server: expected %d bytes, found %d: %q", len(longest), len(zone.Name), zone.Name)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

func testDNSZoneResource(name, domain string, enabled, enableSearchDomain bool, distributionGroups string) string {
	return fmt.Sprintf(`
resource "netbird_dns_zone" "%s" {
  name                 = "%s"
  domain               = "%s"
  enabled              = %t
  enable_search_domain = %t
  distribution_groups  = %s
}
`, name, name, domain, enabled, enableSearchDomain, distributionGroups)
}

func testDNSZoneResourceAndDataSource(name, domain string, enabled, enableSearchDomain bool, distributionGroups string) string {
	return testDNSZoneResource(name, domain, enabled, enableSearchDomain, distributionGroups) + fmt.Sprintf(`
data "netbird_dns_zone" "%s" {
  name = netbird_dns_zone.%s.name
}
`, name, name)
}
