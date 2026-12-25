//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_NameserverGroup_Create(t *testing.T) {
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_nameserver_group." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testNameserverGroupResource(rName, `1.1.1.1`, `53`, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					func(s *terraform.State) error {
						gID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						nsGroup, err := testClient().DNS.GetNameserverGroup(context.Background(), gID)
						if err != nil {
							return err
						}
						if nsGroup.Name != rName {
							return fmt.Errorf("NameserverGroup name mismatch, expected %s, found %s on management server", rName, nsGroup.Name)
						}
						if len(nsGroup.Nameservers) != 1 {
							return fmt.Errorf("NameserverGroup Nameservers mismatch, expected 1, found %d", len(nsGroup.Nameservers))
						}
						if nsGroup.Nameservers[0].Ip != `1.1.1.1` {
							return fmt.Errorf("NameserverGroup Nameservers.0.Ip mismatch, expected 1.1.1.1, found %s", nsGroup.Nameservers[0].Ip)
						}
						if nsGroup.Nameservers[0].NsType != `udp` {
							return fmt.Errorf("NameserverGroup Nameservers.0.NsType mismatch, expected udp, found %s", nsGroup.Nameservers[0].NsType)
						}
						if nsGroup.Nameservers[0].Port != 53 {
							return fmt.Errorf("NameserverGroup Nameservers.0.Port mismatch, expected 53, found %d", nsGroup.Nameservers[0].Port)
						}
						if len(nsGroup.Groups) != 1 {
							return fmt.Errorf("NameserverGroup Groups mismatch, expected 1, found %d", len(nsGroup.Groups))
						}
						if nsGroup.Groups[0] != e2eGroupAllID() {
							return fmt.Errorf("NameserverGroup Groups.0 mismatch, expected %s, found %s", e2eGroupAllID(), nsGroup.Groups[0])
						}
						return nil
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

func Test_NameserverGroup_Update(t *testing.T) {
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_nameserver_group." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testNameserverGroupResource(rName, `1.1.1.1`, `53`, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testNameserverGroupResource(rName, `8.8.8.8`, `5353`, fmt.Sprintf("[%q]", e2eGroupNotAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					func(s *terraform.State) error {
						gID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						nsGroup, err := testClient().DNS.GetNameserverGroup(context.Background(), gID)
						if err != nil {
							return err
						}
						if nsGroup.Name != rName {
							return fmt.Errorf("NameserverGroup name mismatch, expected %s, found %s on management server", rName, nsGroup.Name)
						}
						if len(nsGroup.Nameservers) != 1 {
							return fmt.Errorf("NameserverGroup Nameservers mismatch, expected 1, found %d", len(nsGroup.Nameservers))
						}
						if nsGroup.Nameservers[0].Ip != `8.8.8.8` {
							return fmt.Errorf("NameserverGroup Nameservers.0.Ip mismatch, expected 8.8.8.8, found %s", nsGroup.Nameservers[0].Ip)
						}
						if nsGroup.Nameservers[0].NsType != `udp` {
							return fmt.Errorf("NameserverGroup Nameservers.0.NsType mismatch, expected udp, found %s", nsGroup.Nameservers[0].NsType)
						}
						if nsGroup.Nameservers[0].Port != 5353 {
							return fmt.Errorf("NameserverGroup Nameservers.0.Port mismatch, expected 5353, found %d", nsGroup.Nameservers[0].Port)
						}
						if len(nsGroup.Groups) != 1 {
							return fmt.Errorf("NameserverGroup Groups mismatch, expected 1, found %d", len(nsGroup.Groups))
						}
						if nsGroup.Groups[0] != e2eGroupNotAllID() {
							return fmt.Errorf("NameserverGroup Groups.0 mismatch, expected %s, found %s", e2eGroupNotAllID(), nsGroup.Groups[0])
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_NameserverGroup_FourNameservers: NetBird takes more than three
// nameservers in a group since v0.86.0. A group is created with four, read back
// by an import and both data sources, and changed in place: a fifth nameserver,
// another order, and back to three.
func Test_NameserverGroup_FourNameservers(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_nameserver_group." + rName
	four := []string{"10.53.0.1:53", "10.53.0.2:5353", "10.53.0.3:53", "10.53.0.4:54"}
	five := append(slices.Clone(four), "10.53.0.5:53")
	reordered := []string{five[4], five[2], five[0], five[3], five[1]}
	dataSources := fmt.Sprintf(`
data "netbird_nameserver_group" "test" {
  id = %[1]s.id
}
data "netbird_nameserver_groups" "test" {
  name = %[1]s.name
}`, rNameFull)
	var createdID string
	holds := func(want []string) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
			nameserversInState(rNameFull, "nameservers", want),
			nameserversInState("data.netbird_nameserver_group.test", "nameservers", want),
			nameserversInState("data.netbird_nameserver_groups.test", "nameserver_groups.0.nameservers", want),
			nameserversOnServer(&createdID, want),
		)
	}
	config := func(servers []string) string { return nameserversConfig(rName, servers) + dataSources }
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps: []resource.TestStep{
			{Config: config(four), Check: resource.ComposeTestCheckFunc(testRecordID(rNameFull, &createdID), holds(four))},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{Config: config(five), ConfigPlanChecks: updatesInPlace(rNameFull), Check: holds(five)},
			{Config: config(reordered), ConfigPlanChecks: updatesInPlace(rNameFull), Check: holds(reordered)},
			{Config: config(four[:3]), ConfigPlanChecks: updatesInPlace(rNameFull), Check: holds(four[:3])},
			{Config: config(four), ConfigPlanChecks: updatesInPlace(rNameFull), Check: holds(four)},
		},
	})
}

// Test_NameserverGroup_FourthNameserver adds a fourth nameserver on every
// supported line. A server before v0.86.0 refuses the create and the update,
// the error says which release takes more than three, and the group keeps the
// three it has.
func Test_NameserverGroup_FourthNameserver(t *testing.T) {
	allowed := testNetBirdHas(t, "0.86")
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_nameserver_group." + rName
	four := []string{"10.53.0.1:53", "10.53.0.2:53", "10.53.0.3:53", "10.53.0.4:53"}
	three := four[:3]
	var createdID string
	refused := regexp.MustCompile(`NetBird\s+before\s+0\.86\s+accepts\s+at\s+most\s+three\s+nameservers`)
	steps := []resource.TestStep{
		{Config: nameserversConfig(rName, three), Check: resource.ComposeTestCheckFunc(
			testRecordID(rNameFull, &createdID), nameserversOnServer(&createdID, three))},
	}
	if allowed {
		steps = append(steps, resource.TestStep{Config: nameserversConfig(rName, four), ConfigPlanChecks: updatesInPlace(rNameFull),
			Check: nameserversOnServer(&createdID, four)})
	} else {
		steps = append([]resource.TestStep{{Config: nameserversConfig(rName, four), ExpectError: refused}}, steps...)
		steps = append(steps,
			resource.TestStep{Config: nameserversConfig(rName, four), ExpectError: refused},
			resource.TestStep{Config: nameserversConfig(rName, three), PlanOnly: true, PreConfig: func() {
				if err := nameserversOnServer(&createdID, three)(nil); err != nil {
					t.Fatal(err)
				}
			}})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps:                    steps,
	})
}

// nameserversConfig is a nameserver group with these nameservers, each "ip:port".
func nameserversConfig(rName string, servers []string) string {
	var list strings.Builder
	for _, s := range servers {
		ip, port, _ := strings.Cut(s, ":")
		fmt.Fprintf(&list, "    { ip = %q, ns_type = \"udp\", port = %s },\n", ip, port)
	}
	return fmt.Sprintf(`resource "netbird_nameserver_group" "%[1]s" {
  name        = "%[1]s"
  groups      = [%[2]q]
  nameservers = [
%[3]s  ]
}`, rName, e2eGroupAllID(), list.String())
}

// nameserversInState checks the nameservers a resource or data source holds in
// the state under attr, in order.
func nameserversInState(address, attr string, want []string) resource.TestCheckFunc {
	checks := []resource.TestCheckFunc{resource.TestCheckResourceAttr(address, attr+".#", fmt.Sprint(len(want)))}
	for i, s := range want {
		ip, port, _ := strings.Cut(s, ":")
		at := fmt.Sprintf("%s.%d.", attr, i)
		checks = append(checks,
			resource.TestCheckResourceAttr(address, at+"ip", ip),
			resource.TestCheckResourceAttr(address, at+"port", port),
			resource.TestCheckResourceAttr(address, at+"ns_type", "udp"))
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// nameserversOnServer checks the nameservers NetBird holds for the group, in order.
func nameserversOnServer(id *string, want []string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		group, err := testClient().DNS.GetNameserverGroup(context.Background(), *id)
		if err != nil {
			return fmt.Errorf("get nameserver group %s: %w", *id, err)
		}
		var got []string
		for _, ns := range group.Nameservers {
			if ns.NsType != api.NameserverNsTypeUdp {
				return fmt.Errorf("nameserver %s on the server: expected udp, found %s", ns.Ip, ns.NsType)
			}
			got = append(got, fmt.Sprintf("%s:%d", ns.Ip, ns.Port))
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("nameservers on the server: expected %v, found %v", want, got)
		}
		return nil
	}
}

// ns_type is always "udp": it is the schema default and the only transport the
// nameserver API accepts today.

func testNameserverGroupResource(rName, ip, port, groups string) string {
	return fmt.Sprintf(`resource "netbird_nameserver_group" "%s" {
	name = "%s"
	nameservers = [
		{
			ip = "%s"
			ns_type = "udp"
			port = %s
		}
	]
	groups = %s
}`, rName, rName, ip, port, groups)
}

// Test_NameserverGroup_SingleLabelDomain: match domains without a dot, such
// as "lan", are accepted by the server and now by the plan; a wildcard is
// refused at plan time, as the server would.
func Test_NameserverGroup_SingleLabelDomain(t *testing.T) {
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_nameserver_group." + rName
	var createdID string
	config := func(domains string) string {
		return fmt.Sprintf(`resource "netbird_nameserver_group" "%s" {
  name                   = "%s"
  nameservers            = [{ ip = "1.1.1.1", ns_type = "udp", port = 53 }]
  groups                 = [%q]
  primary                = false
  domains                = %s
  search_domains_enabled = true
}`, rName, rName, e2eGroupAllID(), domains)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().DNS.GetNameserverGroup, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(`["lan"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "domains.#", "1"),
					domainsOnServer(&createdID, "lan"),
				),
			},
			{
				// A wildcard is refused at plan time. Not the last step, so the
				// teardown runs with a valid configuration.
				Config:      config(`["*.lan"]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Invalid domain name.*Wildcards are not allowed`),
			},
			{
				// A null element would drop every domain; refused at plan time.
				Config:      config(`["lan", null]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Null List Value`),
			},
			{
				// Updated in place, with a 255-character name too; listed in
				// the order an import reads them.
				Config:           config(fmt.Sprintf(`[%q, "consul.", "lan"]`, longDomain())),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "domains.#", "3"),
					domainsOnServer(&createdID, longDomain(), "consul.", "lan"),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// domainsOnServer checks the group's match domains on the server.
func domainsOnServer(id *string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		ns, err := testClient().DNS.GetNameserverGroup(context.Background(), *id)
		if err != nil {
			return err
		}
		got := slices.Clone(ns.Domains)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return fmt.Errorf("domains on the server: expected %v, found %v", want, got)
		}
		return nil
	}
}
