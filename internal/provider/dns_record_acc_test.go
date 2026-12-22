//go:build e2e

package provider

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

func Test_DNSRecord_Create(t *testing.T) {
	testE2E(t)
	zoneName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(zoneName) + ".local"
	rNameFull := "netbird_dns_record." + rName
	var zoneID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				Config: testDNSRecordResource(zoneName, domain, rName, "www", "A", "192.168.1.1", 300),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordAttr(rNameFull, "zone_id", &zoneID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttrSet(rNameFull, "zone_id"),
					resource.TestCheckResourceAttr(rNameFull, "name", "www."+domain),
					resource.TestCheckResourceAttr(rNameFull, "type", "A"),
					resource.TestCheckResourceAttr(rNameFull, "content", "192.168.1.1"),
					resource.TestCheckResourceAttr(rNameFull, "ttl", "300"),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateIdFunc: testDNSRecordImportStateIdFunc(rNameFull),
				ImportStateVerify: true,
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
		},
	})
}

func Test_DNSRecord_Update(t *testing.T) {
	testE2E(t)
	zoneName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(zoneName) + ".local"
	rNameFull := "netbird_dns_record." + rName
	var zoneID, recordID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				// An explicit 0 is created as 0, not taken for unset.
				Config: testDNSRecordResource(zoneName, domain, rName, "api", "A", "192.168.1.2", 0),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordAttr(rNameFull, "zone_id", &zoneID),
					testRecordID(rNameFull, &recordID),
					resource.TestCheckResourceAttr(rNameFull, "name", "api."+domain),
					testDNSRecordTTLOnServer(rNameFull, &zoneID, 0),
				),
			},
			{
				// TTLs outside 60 to 86400, which the server accepts, up to the
				// provider limit; a TTL change updates the record in place.
				Config: testDNSRecordResource(zoneName, domain, rName, "api", "A", "192.168.1.2", 172800),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &recordID),
					testDNSRecordTTLOnServer(rNameFull, &zoneID, 172800),
				),
			},
			{
				Config: testDNSRecordResource(zoneName, domain, rName, "api", "A", "192.168.1.2", maxDNSRecordTTL),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &recordID),
					testDNSRecordTTLOnServer(rNameFull, &zoneID, maxDNSRecordTTL),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: testDNSRecordImportStateIdFuncSep(rNameFull, ":"), // deprecated, still taken
			},
			{
				Config: testDNSRecordResource(zoneName, domain, rName, "www", "A", "192.168.1.1", 600),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &recordID),
					resource.TestCheckResourceAttr(rNameFull, "name", "www."+domain),
					resource.TestCheckResourceAttr(rNameFull, "content", "192.168.1.1"),
					testDNSRecordTTLOnServer(rNameFull, &zoneID, 600),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: testDNSRecordImportStateIdFunc(rNameFull),
			},
			{
				// The record's destroy deletes it, not the zone's.
				Config: fmt.Sprintf(`
resource "netbird_dns_zone" "%s" {
  name                = "%s"
  domain              = %q
  distribution_groups = [%q]
}
`, zoneName, zoneName, domain, e2eGroupAllID()),
				Check: func(*terraform.State) error {
					_, err := testClient().DNSZones.GetRecord(context.Background(), zoneID, recordID)
					if !netbird.IsNotFound(err) {
						return fmt.Errorf("expected record %s deleted, found error %v", recordID, err)
					}
					return nil
				},
			},
		},
	})
}

// testDNSRecordTTLOnServer checks the record's TTL in state and on the
// server.
func testDNSRecordTTLOnServer(name string, zoneID *string, want int) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(name, "ttl", strconv.Itoa(want)),
		resource.TestCheckResourceAttrWith(name, "id", func(id string) error {
			rec, err := testClient().DNSZones.GetRecord(context.Background(), *zoneID, id)
			if err != nil {
				return err
			}
			if rec.Ttl != want {
				return fmt.Errorf("TTL on the server: expected %d, found %d", want, rec.Ttl)
			}
			return nil
		}),
	)
}

func Test_DNSRecord_CNAME(t *testing.T) {
	testE2E(t)
	zoneName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(zoneName) + ".local"
	rNameFull := "netbird_dns_record." + rName
	var zoneID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNSZones.GetZone, &zoneID),
		Steps: []resource.TestStep{
			{
				Config: testDNSRecordResource(zoneName, domain, rName, "mail", "CNAME", "mail.example.com", 300),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordAttr(rNameFull, "zone_id", &zoneID),
					resource.TestCheckResourceAttr(rNameFull, "name", "mail."+domain),
					resource.TestCheckResourceAttr(rNameFull, "type", "CNAME"),
					resource.TestCheckResourceAttr(rNameFull, "content", "mail.example.com"),
				),
			},
		},
	})
}

func Test_DNSRecord_DataSource(t *testing.T) {
	testE2E(t)
	zoneName := "z" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rName := "r" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Zone domains are unique in an account, and the tests run in parallel.
	domain := strings.ToLower(zoneName) + ".local"
	dsNameFull := "data.netbird_dns_record." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testDNSRecordResourceAndDataSource(zoneName, domain, rName, "test", "A", "10.0.0.1", 300),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(dsNameFull, "id"),
					resource.TestCheckResourceAttrSet(dsNameFull, "zone_id"),
					resource.TestCheckResourceAttr(dsNameFull, "name", "test."+domain),
					resource.TestCheckResourceAttr(dsNameFull, "type", "A"),
					resource.TestCheckResourceAttr(dsNameFull, "content", "10.0.0.1"),
				),
			},
		},
	})
}

func testDNSRecordResource(zoneName, domain, recordName, recordSubdomain, recordType, recordContent string, ttl int) string {
	return fmt.Sprintf(`
resource "netbird_dns_zone" "%s" {
  name                = "%s"
  domain              = "%s"
  distribution_groups = [%q]
}

resource "netbird_dns_record" "%s" {
  zone_id = netbird_dns_zone.%s.id
  name    = "%s.%s"
  type    = "%s"
  content = "%s"
  ttl     = %d
}
`, zoneName, zoneName, domain, e2eGroupAllID(), recordName, zoneName, recordSubdomain, domain, recordType, recordContent, ttl)
}

func testDNSRecordResourceAndDataSource(zoneName, domain, recordName, recordSubdomain, recordType, recordContent string, ttl int) string {
	return testDNSRecordResource(zoneName, domain, recordName, recordSubdomain, recordType, recordContent, ttl) + fmt.Sprintf(`
data "netbird_dns_record" "%s" {
  zone_id = netbird_dns_zone.%s.id
  name    = netbird_dns_record.%s.name
  type    = netbird_dns_record.%s.type
}
`, recordName, zoneName, recordName, recordName)
}

func testDNSRecordImportStateIdFunc(resourceName string) resource.ImportStateIdFunc {
	return testDNSRecordImportStateIdFuncSep(resourceName, "/")
}

// testDNSRecordImportStateIdFuncSep joins the zone's and the record's IDs
// with sep: "/", or the deprecated ":" (#209).
func testDNSRecordImportStateIdFuncSep(resourceName, sep string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return "", fmt.Errorf("not found: %s", resourceName)
		}

		zoneId := rs.Primary.Attributes["zone_id"]
		id := rs.Primary.ID

		if zoneId == "" || id == "" {
			return "", fmt.Errorf("zone_id or id is not set")
		}

		return zoneId + sep + id, nil
	}
}
