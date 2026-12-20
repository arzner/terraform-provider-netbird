//go:build e2e

package provider

import (
	"context"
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

func Test_DNSSettings_Create(t *testing.T) {
	testE2E(t)
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_dns_settings." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testDNSSettingsResource(rName, "[]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.#", "0"),
				),
			},
		},
	})
}

func Test_DNSSettings_Update(t *testing.T) {
	testE2E(t)
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_dns_settings." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testDNSSettingsResource(rName, "[]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.#", "0"),
				),
			},
			{
				ResourceName: rName,
				Config:       testDNSSettingsResource(rName, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.0", e2eGroupAllID()),
				),
			},
		},
	})
}

func Test_DNSSettings_Delete(t *testing.T) {
	testE2E(t)
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_dns_settings." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testDNSSettingsResource(rName, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "disabled_management_groups.0", e2eGroupAllID()),
				),
			},
			{
				ResourceName: rName,
				Config:       testDNSSettingsResource(rName, fmt.Sprintf("[%q]", e2eGroupAllID())),
				Destroy:      true,
				Check: func(s *terraform.State) error {
					settings, err := testClient().DNS.GetSettings(context.Background())
					if err != nil {
						return err
					}
					if len(settings.DisabledManagementGroups) != 1 || settings.DisabledManagementGroups[0] != e2eGroupAllID() {
						return fmt.Errorf("shouldn't change anything on delete")
					}
					return nil
				},
			},
		},
	})

}

func testDNSSettingsResource(rName, disabledManagementGroups string) string {
	return fmt.Sprintf(`resource "netbird_dns_settings" "%s" {
		disabled_management_groups = %s
	}`, rName, disabledManagementGroups)
}

// Test_DNSSettings_ChangedAfterPlan: ignore_changes keeps the first of the
// disabled management groups while the configuration changes the second, and
// the kept group changes on the server between plan and apply. The update
// would write the stale first group back, so it stops and writes nothing.
func Test_DNSSettings_ChangedAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_dns_settings." + rName
	config := func(groups, lifecycle string) string {
		return fmt.Sprintf(`
resource "netbird_group" "a" {
  name  = "%[1]s-a"
  peers = []
}

resource "netbird_group" "b" {
  name  = "%[1]s-b"
  peers = []
}

resource "netbird_group" "c" {
  name  = "%[1]s-c"
  peers = []
}

resource "netbird_dns_settings" %[1]q {
  disabled_management_groups = %[2]s
%[3]s}`, rName, groups, lifecycle)
	}
	var ids map[string]string
	record := func(s *terraform.State) error {
		ids = map[string]string{}
		for _, g := range []string{"a", "b", "c"} {
			ids[g] = s.RootModule().Resources["netbird_group."+g].Primary.ID
		}
		return nil
	}
	onServer := func(want ...string) error {
		settings, err := testClient().DNS.GetSettings(context.Background())
		if err != nil {
			return err
		}
		if !slices.Equal(settings.DisabledManagementGroups, want) {
			return fmt.Errorf("disabled management groups on the server: expected %v, found %v", want, settings.DisabledManagementGroups)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(fmt.Sprintf("[%q, netbird_group.a.id]", e2eGroupNotAllID()), ""),
				Check:  record,
			},
			{
				Config: config("[netbird_group.b.id, netbird_group.c.id]",
					"  lifecycle {\n    ignore_changes = [disabled_management_groups[0]]\n  }\n"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					afterPlan(func() error {
						_, err := testClient().DNS.UpdateSettings(context.Background(), api.PutApiDnsSettingsJSONRequestBody{
							DisabledManagementGroups: []string{ids["b"], ids["a"]},
						})
						return err
					}),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
			{
				PreConfig: func() {
					if err := onServer(ids["b"], ids["a"]); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config("[]", ""),
				Check:  func(*terraform.State) error { return onServer() },
			},
		},
	})
}
