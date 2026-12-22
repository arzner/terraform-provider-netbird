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
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_Policy_Create_Groups(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPolicyResourceGroups(rName, rName, "desc", "accept", "udp", e2eGroupAllID(), e2eGroupNotAllID(), "443"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", "desc"),
					resource.TestCheckResourceAttr(rNameFull, "rule.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.action", "accept"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.0", "443"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.0", e2eGroupAllID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.0", e2eGroupNotAllID()),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						policy, err := testClient().Policies.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"Name":                    {rName, policy.Name},
							"Description":             {"desc", policy.Description},
							"Rules.#":                 {int(1), len(policy.Rules)},
							"Rules[0].Action":         {"accept", string(policy.Rules[0].Action)},
							"Rules[0].Ports.#":        {int(1), len(*policy.Rules[0].Ports)},
							"Rules[0].Ports.0":        {"443", (*policy.Rules[0].Ports)[0]},
							"Rules[0].Sources.#":      {int(1), len(*policy.Rules[0].Sources)},
							"Rules[0].Sources.0":      {e2eGroupAllID(), (*policy.Rules[0].Sources)[0].Id},
							"Rules[0].Destinations.#": {int(1), len(*policy.Rules[0].Destinations)},
							"Rules[0].Destinations.0": {e2eGroupNotAllID(), (*policy.Rules[0].Destinations)[0].Id},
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

func Test_Policy_Create_Resources(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPolicyResourceResources(rName, rName, "desc", "accept", "udp", e2eResourceSubnetID(), "subnet", e2eResourceDomainID(), "domain", "1000", "2000"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", "desc"),
					resource.TestCheckResourceAttr(rNameFull, "rule.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.action", "accept"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.source_resource.id", e2eResourceSubnetID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.source_resource.type", "subnet"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destination_resource.id", e2eResourceDomainID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destination_resource.type", "domain"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.0.start", "1000"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.0.end", "2000"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						policy, err := testClient().Policies.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"Name":                            {rName, policy.Name},
							"Description":                     {"desc", policy.Description},
							"Rules.#":                         {int(1), len(policy.Rules)},
							"Rules[0].Action":                 {"accept", string(policy.Rules[0].Action)},
							"Rules[0].Sources.#":              {nil, policy.Rules[0].Sources},
							"Rules[0].Destinations.#":         {nil, policy.Rules[0].Destinations},
							"Rules[0].SourceResource.ID":      {e2eResourceSubnetID(), policy.Rules[0].SourceResource.Id},
							"Rules[0].DestinationResource.ID": {e2eResourceDomainID(), policy.Rules[0].DestinationResource.Id},
							"Rules[0].PortRanges.#":           {int(1), len(*policy.Rules[0].PortRanges)},
							"Rules[0].PortRanges.0.Start":     {int(1000), (*policy.Rules[0].PortRanges)[0].Start},
							"Rules[0].PortRanges.0.End":       {int(2000), (*policy.Rules[0].PortRanges)[0].End},
						})
					},
				),
			},
		},
	})

}

func Test_Policy_Update_Groups(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPolicyResourceGroups(rName, rName, "desc", "accept", "udp", e2eGroupAllID(), e2eGroupNotAllID(), "443"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testPolicyResourceGroups(rName, rName, "desc-updated", "drop", "tcp", e2eGroupNotAllID(), e2eGroupAllID(), "80"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "description", "desc-updated"),
					resource.TestCheckResourceAttr(rNameFull, "rule.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.action", "drop"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.0", "80"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.0", e2eGroupNotAllID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.0", e2eGroupAllID()),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						policy, err := testClient().Policies.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"Name":                    {rName, policy.Name},
							"Description":             {"desc-updated", policy.Description},
							"Rules.#":                 {int(1), len(policy.Rules)},
							"Rules[0].Action":         {"drop", string(policy.Rules[0].Action)},
							"Rules[0].Sources.#":      {int(1), len(*policy.Rules[0].Sources)},
							"Rules[0].Sources.0":      {e2eGroupNotAllID(), (*policy.Rules[0].Sources)[0].Id},
							"Rules[0].Destinations.#": {int(1), len(*policy.Rules[0].Destinations)},
							"Rules[0].Destinations.0": {e2eGroupAllID(), (*policy.Rules[0].Destinations)[0].Id},
							"Rules[0].Ports.#":        {int(1), len(*policy.Rules[0].Ports)},
							"Rules[0].Ports.0":        {"80", (*policy.Rules[0].Ports)[0]},
						})
					},
				),
			},
		},
	})
}

func Test_Policy_Update_Resources(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPolicyResourceGroups(rName, rName, "desc", "accept", "udp", e2eGroupAllID(), e2eGroupNotAllID(), "80"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testPolicyResourceResources(rName, rName, "desc", "accept", "udp", e2eResourceSubnetID(), "subnet", e2eResourceDomainID(), "domain", "1", "100"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "rule.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.action", "accept"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.ports.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.sources.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.source_resource.id", e2eResourceSubnetID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.source_resource.type", "subnet"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destination_resource.id", e2eResourceDomainID()),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destination_resource.type", "domain"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destinations.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.0.start", "1"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.port_ranges.0.end", "100"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						policy, err := testClient().Policies.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"Name":                            {rName, policy.Name},
							"Description":                     {"desc", policy.Description},
							"Rules.#":                         {int(1), len(policy.Rules)},
							"Rules[0].Action":                 {"accept", string(policy.Rules[0].Action)},
							"Rules[0].Sources.#":              {nil, policy.Rules[0].Sources},
							"Rules[0].Destinations.#":         {nil, policy.Rules[0].Destinations},
							"Rules[0].SourceResource.ID":      {e2eResourceSubnetID(), policy.Rules[0].SourceResource.Id},
							"Rules[0].DestinationResource.ID": {e2eResourceDomainID(), policy.Rules[0].DestinationResource.Id},
							"Rules[0].PortRanges.#":           {int(1), len(*policy.Rules[0].PortRanges)},
							"Rules[0].PortRanges.0.Start":     {int(1), (*policy.Rules[0].PortRanges)[0].Start},
							"Rules[0].PortRanges.0.End":       {int(100), (*policy.Rules[0].PortRanges)[0].End},
						})
					},
				),
			},
		},
	})
}

func testPolicyResourceGroups(rName, name, description, rAction, rProt, rSource, rDest, port string) string {
	return fmt.Sprintf(`resource "netbird_policy" "%s" {
	name    = "%s"
	description = "%s"
	enabled = true

	rule {
		action        = "%s"
		bidirectional = true
		enabled       = true
		protocol      = "%s"
		name          = "%s"
		sources       = ["%s"]
		destinations  = ["%s"]
		ports         = ["%s"]
	}
}`, rName, name, description, rAction, rProt, name, rSource, rDest, port)
}

func testPolicyResourceResources(rName, name, description, rAction, rProt, rSourceID, rSourceType, rDestID, rDestType, pStart, pEnd string) string {
	return fmt.Sprintf(`resource "netbird_policy" "%s" {
	name        = "%s"
	description = "%s"
	enabled     = true

	rule {
		action                = "%s"
		bidirectional         = true
		enabled               = true
		protocol              = "%s"
		name                  = "%s"
		source_resource       = {
			id = "%s"
			type = "%s"
		}
		destination_resource  = {
			id = "%s"
			type = "%s"
		}
		port_ranges = [
			{
				start = %s
				end   = %s
			}
		]
	}
}`, rName, name, description, rAction, rProt, name, rSourceID, rSourceType, rDestID, rDestType, pStart, pEnd)
}

// Test_Policy_AuthorizedGroups: the server needs an authorized_groups entry
// for every source group of a netbird-ssh rule and accepts other keys.
func Test_Policy_AuthorizedGroups(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	configRule := func(sources, destinations, groups string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = %s
    destinations      = %s
    authorized_groups = %s
  }
}`, rName, rName, rName, sources, destinations, groups)
	}
	source, destination := fmt.Sprintf("[%q]", e2eGroupNotAllID()), fmt.Sprintf("[%q]", e2eGroupAllID())
	config := func(groups string) string { return configRule(source, destination, groups) }
	nullList := regexp.MustCompile(`Null List Value`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// A null group ID is refused at plan time, in either list.
				Config:      configRule(`[null]`, destination, fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: nullList,
			},
			{
				Config:      configRule(source, `[null]`, fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: nullList,
			},
			{
				// A null entry would be stored as every local user.
				Config:      config(fmt.Sprintf(`{ %q = null }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Local users required`),
			},
			{
				Config:      config(fmt.Sprintf(`{ %q = [null] }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Local user required`),
			},
			{
				// The server ignores the map on any other protocol, so it is
				// refused at plan time.
				Config: strings.Replace(config(fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupNotAllID())),
					`"netbird-ssh"`, `"tcp"`, 1),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`authorized_groups needs netbird-ssh`),
			},
			{
				// An empty key names no group.
				Config:      config(fmt.Sprintf(`{ %q = ["root"], "" = ["admin"] }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)authorized_groups.*string\s+length\s+must\s+be\s+at\s+least\s+1`),
			},
			{
				// The source group has no entry: refused at plan time.
				Config:      config(fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`authorized_groups incomplete`),
			},
			{
				// An entry for the source and one more key: the server takes both.
				Config: config(fmt.Sprintf(`{ %q = ["root"], %q = ["admin"] }`, e2eGroupNotAllID(), e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].AuthorizedGroups == nil {
							return fmt.Errorf("expected one rule with authorized groups, found %+v", policy.Rules)
						}
						got := *policy.Rules[0].AuthorizedGroups
						if !slices.Equal(got[e2eGroupNotAllID()], []string{"root"}) || !slices.Equal(got[e2eGroupAllID()], []string{"admin"}) {
							return fmt.Errorf("authorized groups on the server: %v", got)
						}
						return nil
					},
				),
			},
			{
				// The extra entry changes in place; the policy keeps its ID.
				Config: config(fmt.Sprintf(`{ %q = ["root"], %q = ["admin", "ops"] }`, e2eGroupNotAllID(), e2eGroupAllID())),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.authorized_groups.%", "2"),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].AuthorizedGroups == nil {
							return fmt.Errorf("expected one rule with authorized groups, found %+v", policy.Rules)
						}
						got := *policy.Rules[0].AuthorizedGroups
						if !slices.Equal(got[e2eGroupAllID()], []string{"admin", "ops"}) || len(got) != 2 {
							return fmt.Errorf("authorized groups on the server: %v", got)
						}
						return nil
					},
				),
			},
			// Imported, the whole map comes back, extra entry included.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// An empty map: the server leaves it out of the response and
				// the configured {} stays.
				Config: config("{}"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups"), knownvalue.MapExact(map[string]knownvalue.Check{})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].AuthorizedGroups != nil {
							return fmt.Errorf("expected the restrictions cleared on the server, found %+v", policy.Rules)
						}
						return nil
					},
				),
			},
			{
				// An entry with no users, unlike an empty map, limits the
				// logins to its group's users, as any local user.
				Config: config(fmt.Sprintf(`{ %q = [] }`, e2eGroupNotAllID())),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups"),
						knownvalue.MapExact(map[string]knownvalue.Check{e2eGroupNotAllID(): knownvalue.ListExact([]knownvalue.Check{})})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].AuthorizedGroups == nil {
							return fmt.Errorf("expected one rule with authorized groups, found %+v", policy.Rules)
						}
						got := *policy.Rules[0].AuthorizedGroups
						if users, ok := got[e2eGroupNotAllID()]; !ok || len(users) != 0 || len(got) != 1 {
							return fmt.Errorf("authorized groups on the server: %v", got)
						}
						return nil
					},
				),
			},
			{
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				// ImportStateVerify takes an empty list for a missing one.
				ImportStateCheck: testImportedAttr("rule.0.authorized_groups."+e2eGroupNotAllID()+".#", "0"),
			},
			{
				// No source groups: the server returns the empty list as
				// null, and the configured [] stays.
				Config: configRule(`[]`, destination, fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupAllID())),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("sources"), knownvalue.ListExact([]knownvalue.Check{})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].Sources != nil && len(*policy.Rules[0].Sources) != 0 {
							return fmt.Errorf("expected a rule with no sources, found %+v", policy.Rules)
						}
						return nil
					},
				),
			},
			{
				// No destination groups, the same way, read by the data source
				// too.
				Config: configRule(source, `[]`, fmt.Sprintf(`{ %q = ["root"] }`, e2eGroupNotAllID())) + fmt.Sprintf(`
data "netbird_policy" %[1]q {
  id = netbird_policy.%[1]s.id
}`, rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("destinations"), knownvalue.ListExact([]knownvalue.Check{})),
					statecheck.ExpectKnownValue("data.netbird_policy."+rName, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("destinations"), knownvalue.ListExact([]knownvalue.Check{})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 {
							return fmt.Errorf("expected one rule, found %+v", policy.Rules)
						}
						r := policy.Rules[0]
						if r.Destinations != nil && len(*r.Destinations) != 0 || r.DestinationResource != nil {
							return fmt.Errorf("expected a rule with no destination, found %+v", r)
						}
						return nil
					},
				),
			},
			// Imported, the empty list comes back as one.
			{
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				ImportStateCheck: testImportedAttr("rule.0.destinations.#", "0"),
			},
		},
	})
}

// testImportedAttr checks an attribute of the imported instance.
func testImportedAttr(key, want string) resource.ImportStateCheckFunc {
	return func(is []*terraform.InstanceState) error {
		if len(is) != 1 {
			return fmt.Errorf("expected one imported instance, found %d", len(is))
		}
		if got, ok := is[0].Attributes[key]; !ok || got != want {
			return fmt.Errorf("imported %s: expected %q, found %q (set %v)", key, want, got, ok)
		}
		return nil
	}
}

// Test_Policy_AuthorizedGroupsIgnoredSource: with ignore_changes on sources,
// the plan keeps the source from the state while the configuration names
// another, so the entries are checked on the plan.
func Test_Policy_AuthorizedGroupsIgnoredSource(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	config := func(source, groups string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%q]
    destinations      = [%q]
    authorized_groups = %s
  }

  lifecycle {
    ignore_changes = [rule[0].sources]
  }
}`, rName, rName, rName, source, e2eGroupAllID(), groups)
	}
	first, second := e2eGroupNotAllID(), e2eGroupAllID()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(first, fmt.Sprintf(`{ %q = ["root"] }`, first)),
				Check:  testRecordID(rNameFull, &createdID),
			},
			{
				// The configuration names another source, but the plan keeps
				// the first, which the map covers: the update goes through.
				Config: config(second, fmt.Sprintf(`{ %q = ["admin"] }`, first)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].AuthorizedGroups == nil {
							return fmt.Errorf("expected one rule with authorized groups, found %+v", policy.Rules)
						}
						if got := *policy.Rules[0].AuthorizedGroups; !slices.Equal(got[first], []string{"admin"}) {
							return fmt.Errorf("authorized groups on the server: %v", got)
						}
						return nil
					},
				),
			},
			{
				// The import reads the source kept by ignore_changes.
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				ImportStateCheck: testImportedAttr("rule.0.sources.0", first),
			},
			{
				// The map covers only the configured source, not the one the
				// plan keeps.
				Config:      config(second, fmt.Sprintf(`{ %q = ["root"] }`, second)),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`authorized_groups incomplete`),
			},
		},
	})
}

// Test_Policy_AuthorizedGroupsIgnoredSourceReplace pins a known limitation: a
// forced replacement (here replace_triggered_by, planned by Terraform like
// -replace) is first planned as an update, where ignore_changes keeps the
// stored source and the configuration is sent with it. The provider cannot
// tell that plan from a plain update, which the server would refuse, so a map
// keyed by the new source is refused although the replacement would send that
// source. Taking the source out of ignore_changes for the apply replaces it.
func Test_Policy_AuthorizedGroupsIgnoredSourceReplace(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID, firstID string
	config := func(trigger, source, ignore string) string {
		return fmt.Sprintf(`resource "terraform_data" "trigger" {
  input = %q
}

resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%q]
    destinations      = [%q]
    authorized_groups = { %q = ["root"] }
  }

  lifecycle {
    ignore_changes       = [%s]
    replace_triggered_by = [terraform_data.trigger]
  }
}`, trigger, rName, rName, rName, source, e2eGroupAllID(), source, ignore)
	}
	first, second := e2eGroupNotAllID(), e2eGroupAllID()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("1", first, "rule[0].sources"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(rNameFull, &firstID),
				),
			},
			{
				// The replacement would create the rule with the second source
				// and its entry, but the update planned first keeps the first.
				Config:      config("2", second, "rule[0].sources"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`authorized_groups incomplete`),
			},
			{
				// Without ignore_changes on sources, the replacement goes through.
				Config: config("2", second, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionReplace)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					testIDChanged(rNameFull, &firstID),
					testRecordID(rNameFull, &createdID),
					testPolicyServerHas(&createdID, rName, map[string][]string{second: {"root"}}),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if s := policy.Rules[0].Sources; s == nil || len(*s) != 1 || (*s)[0].Id != second {
							return fmt.Errorf("sources on the server: %+v", s)
						}
						return nil
					},
					testCheckGone(testClient().Policies.Get, &firstID),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_Policy_AuthorizedGroupsImportEmpty pins a known limitation: the server
// leaves an empty map out of the response, so an imported netbird-ssh rule
// without restrictions reads authorized_groups as null, and a configuration
// with {} plans one update that sends the same permissions. The applied {} is
// kept from then on.
func Test_Policy_AuthorizedGroupsImportEmpty(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%q]
    destinations      = [%q]
    authorized_groups = {}
  }
}`, rName, rName, rName, source, destination)
	authorizedGroupsPath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// A rule without restrictions, created outside Terraform.
				PreConfig: func() {
					policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
						Name: rName, Enabled: true,
						Rules: []api.PolicyRuleUpdate{{
							Name: rName, Action: api.PolicyRuleUpdateActionAccept, Enabled: true,
							Protocol:     api.PolicyRuleUpdateProtocolNetbirdSsh,
							Sources:      &[]string{source},
							Destinations: &[]string{destination},
						}},
					})
					if err != nil {
						t.Fatalf("could not create the policy to import: %v", err)
					}
					createdID = *policy.Id
				},
				Config:             config,
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
				ImportStateCheck:   testImportedAttrAbsent("rule.0.authorized_groups.%"),
			},
			{
				// The import read null, so {} plans one in-place update.
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						testExpectUpdateInPlace(rNameFull),
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{})),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					testPolicyServerHas(&createdID, rName, nil),
				),
			},
			{
				// After that apply the {} is kept: nothing more is planned.
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{})),
				},
			},
			{
				// The import still reads null; an empty map counts as unset in the
				// comparison with the state.
				ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				ImportStateCheck: testImportedAttrAbsent("rule.0.authorized_groups.%"),
			},
		},
	})
}

// testImportedAttrAbsent checks that the single imported instance has no
// value for key.
func testImportedAttrAbsent(key string) resource.ImportStateCheckFunc {
	return func(is []*terraform.InstanceState) error {
		if len(is) != 1 {
			return fmt.Errorf("expected one imported instance, found %d", len(is))
		}
		if got, ok := is[0].Attributes[key]; ok {
			return fmt.Errorf("imported %s: expected no value, found %q", key, got)
		}
		return nil
	}
}

// Test_Policy_AuthorizedGroupsIgnoredProtocol: with ignore_changes on the
// protocol, the plan keeps tcp, which the server ignores the map for.
func Test_Policy_AuthorizedGroupsIgnoredProtocol(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	var createdID string
	config := func(protocol, groups string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name          = %q
    action        = "accept"
    bidirectional = false
    enabled       = true
    protocol      = %q
    ports         = ["22"]
    sources       = [%q]
    destinations  = [%q]
    %s
  }

  lifecycle {
    ignore_changes = [rule[0].protocol]
  }
}`, rName, rName, rName, protocol, e2eGroupNotAllID(), e2eGroupAllID(), groups)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("tcp", ""),
				Check:  testRecordID("netbird_policy."+rName, &createdID),
			},
			{
				ResourceName: "netbird_policy." + rName, ImportState: true, ImportStateVerify: true,
				ImportStateCheck: testImportedAttr("rule.0.protocol", "tcp"),
			},
			{
				Config:      config("netbird-ssh", fmt.Sprintf(`authorized_groups = { %q = ["root"] }`, e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`authorized_groups needs netbird-ssh`),
			},
		},
	})
}

// Test_Policy_AuthorizedGroupsLeftOut: an imported netbird-ssh policy whose
// configuration leaves authorized_groups out keeps the map the server has
// when it is updated. The update replaces the rule, and a request without the
// map would lift the SSH restrictions; an explicit {} still lifts them.
func Test_Policy_AuthorizedGroupsLeftOut(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := func(name, protocol, sources, groups string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name          = %q
    action        = "accept"
    bidirectional = false
    enabled       = true
    protocol      = %q
    sources       = %s
    destinations  = [%q]
    %s
  }
}`, rName, name, rName, protocol, sources, destination, groups)
	}
	sources := fmt.Sprintf("[%q]", source)
	restricted := map[string][]string{source: {"root"}, destination: {"admin"}}
	tightened := map[string][]string{source: {"root"}}
	restrictedValue := knownvalue.MapExact(map[string]knownvalue.Check{
		source:      knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("root")}),
		destination: knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("admin")}),
	})
	tightenedValue := knownvalue.MapExact(map[string]knownvalue.Check{
		source: knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("root")}),
	})
	authorizedGroupsPath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups")
	serverHas := func(name string, want map[string][]string) resource.TestCheckFunc {
		return testPolicyServerHas(&createdID, name, want)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// The policy is created outside Terraform and imported.
				PreConfig: func() {
					policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
						Name: rName, Enabled: true,
						Rules: []api.PolicyRuleUpdate{{
							Name: rName, Action: api.PolicyRuleUpdateActionAccept, Enabled: true,
							Protocol:         api.PolicyRuleUpdateProtocolNetbirdSsh,
							Sources:          &[]string{source},
							Destinations:     &[]string{destination},
							AuthorizedGroups: &restricted,
						}},
					})
					if err != nil {
						t.Fatalf("could not create the policy to import: %v", err)
					}
					createdID = *policy.Id
				},
				Config:             config(rName, "netbird-ssh", sources, ""),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
			},
			{
				// Only the name changes: the plan keeps the map, and the server
				// still has it after the update.
				Config: config(rName+"-renamed", "netbird-ssh", sources, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, restrictedValue),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, restrictedValue),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-renamed", restricted),
				),
			},
			{
				// The map changes on the server between plan and apply: the
				// planned map would overwrite it, so the update stops.
				Config: config(rName+"-second", "netbird-ssh", sources, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, restrictedValue),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &tightened }},
					},
				},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+th(is|e)\s+plan`),
			},
			{
				// Nothing was written; a new plan keeps the changed map.
				PreConfig: func() {
					if err := serverHas(rName+"-renamed", tightened)(nil); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName+"-second", "netbird-ssh", sources, ""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, tightenedValue),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-second", tightened),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// A new source the stored map has no entry for: the plan leaves
				// the map unknown, and the update refuses it before writing.
				Config: config(rName+"-second", "netbird-ssh", fmt.Sprintf("[%q, %q]", source, destination), ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectUnknownValue(rNameFull, authorizedGroupsPath)},
				},
				ExpectError: regexp.MustCompile(`(?s)missing:\s+` + destination + `.*left\s+out\s+of\s+the\s+configuration`),
			},
			{
				// A source known only at apply: the plan leaves the map unknown
				// in both planning passes, since the source could be one the map
				// does not cover, and the update sends the map the server has by
				// then, here one set between plan and apply that covers it.
				PreConfig: func() {
					if err := serverHas(rName+"-second", tightened)(nil); err != nil {
						t.Fatalf("the refused update wrote: %v", err)
					}
				},
				Config: config(rName+"-second", "netbird-ssh", fmt.Sprintf("[%q, terraform_data.source.output]", source), "") + fmt.Sprintf(`
resource "terraform_data" "source" {
  input = %q
}`, destination),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectUnknownValue(rNameFull, authorizedGroupsPath),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &restricted }},
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, restrictedValue),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-second", restricted),
				),
			},
			{
				// A saved plan moving the rule to tcp drops the map; a map
				// changed on the server after that plan would be lost with
				// it, so the update stops.
				Config: config(rName+"-second", "tcp", sources, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) {
							r.AuthorizedGroups = &map[string][]string{source: {"root"}, destination: {"ops"}}
						}},
					},
				},
				ExpectError: regexp.MustCompile(`rule\[0\]\.authorized_groups`),
			},
			{
				// The server keeps the map only for netbird-ssh: a rule that
				// moves to tcp drops it, without a plan error.
				Config:           config(rName+"-second", "tcp", sources, ""),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.Null()),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-second", nil),
				),
			},
			{
				// Back to netbird-ssh with the map left out: nothing is stored, so
				// the plan leaves the map unknown, and the update sends the map
				// the server has by then, here one set between plan and apply.
				Config: config(rName+"-third", "netbird-ssh", sources, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectUnknownValue(rNameFull, authorizedGroupsPath),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) {
							r.Protocol = api.PolicyRuleUpdateProtocolNetbirdSsh
							r.AuthorizedGroups = &tightened
						}},
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, tightenedValue),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-third", tightened),
				),
			},
			{
				// With sources left out as well, the rule keeps its sources,
				// and so the map that covers them is planned too.
				Config: config(rName+"-fourth", "netbird-ssh", "null", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("sources"),
							knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(source)})),
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, tightenedValue),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-fourth", tightened),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if s := policy.Rules[0].Sources; s == nil || len(*s) != 1 || (*s)[0].Id != source {
							return fmt.Errorf("sources on the server: expected [%s], found %+v", source, s)
						}
						return nil
					},
				),
			},
			{
				// An explicit {} still lifts the restrictions.
				Config: config(rName+"-third", "netbird-ssh", sources, "authorized_groups = {}"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					serverHas(rName+"-third", nil),
				),
			},
		},
	})
}

// Test_Policy_AuthorizedGroupsIgnoredMap: with ignore_changes on
// authorized_groups, the plan holds the stored map (unknown with none stored)
// while the update gets the configured one, which it must not send: the
// update keeps the map the server has, as for a map left out.
func Test_Policy_AuthorizedGroupsIgnoredMap(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%q]
    destinations      = [%q]
    authorized_groups = { %q = ["admin"] }
  }

  lifecycle {
    ignore_changes = [rule[0].authorized_groups]
  }
}`, rName, name, rName, source, destination, source)
	}
	set := map[string][]string{source: {"root"}}
	changed := map[string][]string{source: {"root", "ops"}}
	authorizedGroupsPath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// A rule without restrictions, created outside Terraform.
				PreConfig: func() {
					policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
						Name: rName, Enabled: true,
						Rules: []api.PolicyRuleUpdate{{
							Name: rName, Action: api.PolicyRuleUpdateActionAccept, Enabled: true,
							Protocol:     api.PolicyRuleUpdateProtocolNetbirdSsh,
							Sources:      &[]string{source},
							Destinations: &[]string{destination},
						}},
					})
					if err != nil {
						t.Fatalf("could not create the policy to import: %v", err)
					}
					createdID = *policy.Id
				},
				Config:             config(rName),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
			},
			{
				// None stored: the plan leaves the map unknown, and the update
				// sends the map set on the server between plan and apply, not
				// the configured one.
				Config: config(rName + "-renamed"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectUnknownValue(rNameFull, authorizedGroupsPath),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &set }},
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					testPolicyServerHas(&createdID, rName+"-renamed", set),
				),
			},
			{
				// The plan holds the stored map; it changes on the server
				// between plan and apply, so the update stops.
				Config: config(rName + "-second"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{
							source: knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("root")}),
						})),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &changed }},
					},
				},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+th(is|e)\s+plan`),
			},
			{
				// Nothing was written; a new plan keeps the changed map.
				PreConfig: func() {
					if err := testPolicyServerHas(&createdID, rName+"-renamed", changed)(nil); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName + "-second"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					testPolicyServerHas(&createdID, rName+"-second", changed),
					// root keeps its index from the state (#243).
					resource.TestCheckResourceAttr(rNameFull, "rule.0.authorized_groups."+source+".0", "root"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.authorized_groups."+source+".1", "ops"),
				),
			},
			{
				// An import has no prior list: the names are sorted by their
				// bytes.
				ResourceName: rNameFull, ImportState: true,
				ImportStateCheck: testImportedAttrs(&createdID, map[string]string{
					"name": rName + "-second",
					"rule.0.authorized_groups." + source + ".0": "ops",
					"rule.0.authorized_groups." + source + ".1": "root",
				}),
			},
		},
	})
}

// Test_Policy_AuthorizedGroupsIgnoredKeys: the update checks the server
// against the stored map, not the plan. With ignore_changes on the map and
// {} in the configuration, the plan holds the stored {} as configured; a
// restriction made on the server after the plan stops the update. With
// ignore_changes on one key, the plan keeps that key's stored users and
// changes another key; the server still has the stored map, so the change
// is sent.
func Test_Policy_AuthorizedGroupsIgnoredKeys(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := func(name, groups, ignore string) string {
		lifecycle := ""
		if ignore != "" {
			lifecycle = fmt.Sprintf(`

  lifecycle {
    ignore_changes = [%s]
  }`, ignore)
		}
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name              = %q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%q]
    destinations      = [%q]
    authorized_groups = %s
  }%s
}`, rName, name, rName, source, destination, groups, lifecycle)
	}
	ignoreMap := "rule[0].authorized_groups"
	ignoreSource := fmt.Sprintf("rule[0].authorized_groups[%q]", source)
	restricted := map[string][]string{source: {"root"}}
	edited := map[string][]string{source: {"root"}, destination: {"admin"}}
	authorizedGroupsPath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("authorized_groups")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// {} is stored as configured.
				Config: config(rName, "{}", ""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testPolicyServerHas(&createdID, rName, nil),
				),
			},
			{
				// Configuration, state and plan all hold {}; the rule is
				// restricted on the server between plan and apply, so the
				// rename stops instead of lifting the restriction.
				Config: config(rName+"-renamed", "{}", ignoreMap),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{})),
						policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &restricted }},
					},
				},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+th(is|e)\s+plan`),
			},
			{
				// Nothing was written; a new plan keeps the restriction.
				PreConfig: func() {
					if err := testPolicyServerHas(&createdID, rName, restricted)(nil); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName+"-renamed", "{}", ignoreMap),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					testPolicyServerHas(&createdID, rName+"-renamed", restricted),
				),
			},
			{
				// The source's key is ignored (the configuration names other
				// users) and another key is added: the plan keeps the stored
				// users and adds the key, and the update sends both.
				Config: config(rName+"-renamed", fmt.Sprintf(`{ %q = ["other"], %q = ["admin"] }`, source, destination), ignoreSource),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(rNameFull, authorizedGroupsPath, knownvalue.MapExact(map[string]knownvalue.Check{
							source:      knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("root")}),
							destination: knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("admin")}),
						})),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					testPolicyServerHas(&createdID, rName+"-renamed", edited),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// testPolicyServerHas checks the name of a one-rule policy and its rule's
// authorized_groups on the server, users in any order; nil means no map.
func testPolicyServerHas(id *string, name string, want map[string][]string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		policy, err := testClient().Policies.Get(context.Background(), *id)
		if err != nil {
			return err
		}
		if policy.Name != name || len(policy.Rules) != 1 {
			return fmt.Errorf("expected policy %q with one rule, found %q with %+v", name, policy.Name, policy.Rules)
		}
		var got map[string][]string
		if g := policy.Rules[0].AuthorizedGroups; g != nil && len(*g) > 0 {
			got = *g
		}
		if len(got) != len(want) {
			return fmt.Errorf("authorized groups on the server: %v, expected %v", got, want)
		}
		// The users of a group are a set: the provider sends them in the
		// stored order.
		for k, users := range want {
			gotUsers, wantUsers := slices.Clone(got[k]), slices.Clone(users)
			slices.Sort(gotUsers)
			slices.Sort(wantUsers)
			if _, ok := got[k]; !ok || !slices.Equal(gotUsers, wantUsers) {
				return fmt.Errorf("authorized groups on the server: %v, expected %v", got, want)
			}
		}
		return nil
	}
}

// policyRuleChangedOutside changes the rule of a policy through the API, as an
// administrator would between plan and apply; the rule keeps its ID.
type policyRuleChangedOutside struct {
	id     *string
	change func(*api.PolicyRuleUpdate)
}

func (c policyRuleChangedOutside) CheckPlan(ctx context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	policy, err := testClient().Policies.Get(ctx, *c.id)
	if err != nil {
		resp.Error = err
		return
	}
	ids := func(groups *[]api.GroupMinimum) *[]string {
		if groups == nil {
			return nil
		}
		out := []string{}
		for _, g := range *groups {
			out = append(out, g.Id)
		}
		return &out
	}
	req := api.PolicyUpdate{Name: policy.Name, Description: policy.Description, Enabled: policy.Enabled,
		SourcePostureChecks: &policy.SourcePostureChecks}
	for _, r := range policy.Rules {
		rule := api.PolicyRuleUpdate{
			Id: r.Id, Name: r.Name, Description: r.Description, Action: api.PolicyRuleUpdateAction(r.Action),
			Bidirectional: r.Bidirectional, Enabled: r.Enabled, Protocol: api.PolicyRuleUpdateProtocol(r.Protocol),
			Ports: r.Ports, PortRanges: r.PortRanges, AuthorizedGroups: r.AuthorizedGroups,
			Sources: ids(r.Sources), Destinations: ids(r.Destinations),
			SourceResource: r.SourceResource, DestinationResource: r.DestinationResource,
		}
		c.change(&rule)
		req.Rules = append(req.Rules, rule)
	}
	_, resp.Error = testClient().Policies.Update(ctx, *c.id, api.PutApiPoliciesPolicyIdJSONRequestBody(req))
}

// Test_Policy_EmptyGroupLists: a rule with sources = [] or destinations = []
// (for example from an empty variable) applies and plans no change; the
// server reports no groups as null.
func Test_Policy_EmptyGroupLists(t *testing.T) {
	testE2E(t)
	for _, side := range []string{"sources", "destinations"} {
		t.Run(side, func(t *testing.T) {
			rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			rNameFull := "netbird_policy." + rName
			var createdID string
			// The other side keeps a group.
			config := func(groups string) string {
				c := testPolicyResourceGroups(rName, rName, "desc", "accept", "tcp", "SOURCES", "DESTINATIONS", "443")
				if side == "sources" {
					c = strings.Replace(c, `["DESTINATIONS"]`, fmt.Sprintf("[%q]", e2eGroupNotAllID()), 1)
					return strings.Replace(c, `["SOURCES"]`, groups, 1)
				}
				c = strings.Replace(c, `["SOURCES"]`, fmt.Sprintf("[%q]", e2eGroupNotAllID()), 1)
				return strings.Replace(c, `["DESTINATIONS"]`, groups, 1)
			}
			onServer := func(want ...string) resource.TestCheckFunc {
				return func(*terraform.State) error {
					policy, err := testClient().Policies.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if len(policy.Rules) != 1 {
						return fmt.Errorf("expected one rule, found %d", len(policy.Rules))
					}
					groups := policy.Rules[0].Sources
					if side == "destinations" {
						groups = policy.Rules[0].Destinations
					}
					var got []string
					if groups != nil {
						for _, g := range *groups {
							got = append(got, g.Id)
						}
					}
					if !slices.Equal(got, want) {
						return fmt.Errorf("%s on the server: expected %v, found %v", side, want, got)
					}
					return nil
				}
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
				Steps: []resource.TestStep{
					{
						Config: config("[]"),
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(side), knownvalue.ListExact([]knownvalue.Check{})),
						},
						Check: resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), onServer()),
					},
					{
						Config: config(fmt.Sprintf("[%q]", e2eGroupAllID())),
						Check:  onServer(e2eGroupAllID()),
					},
					{
						Config: config("[]"),
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(side), knownvalue.ListExact([]knownvalue.Check{})),
						},
						Check: onServer(),
					},
					{
						// Imported, the empty list reads back as it was.
						ResourceName:      rNameFull,
						ImportState:       true,
						ImportStateVerify: true,
					},
					{
						// Imported through an import block, the configuration
						// plans no change.
						Config:          config("[]"),
						ResourceName:    rNameFull,
						ImportState:     true,
						ImportStateKind: resource.ImportBlockWithID,
					},
					{
						// The data source reads the empty list.
						Config: config("[]") + fmt.Sprintf(`
data "netbird_policy" "read" {
  id = netbird_policy.%s.id
}
`, rName),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop)}},
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue("data.netbird_policy.read", tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(side), knownvalue.ListExact([]knownvalue.Check{})),
						},
					},
				},
			})
		})
	}
}

// Test_Policy_EmptyPorts: a rule with ports = [] or port_ranges = [] keeps the
// empty list. The server stores no ports for either and leaves them out of the
// response, so the read used to turn the planned [] into null and fail the
// apply.
func Test_Policy_EmptyPorts(t *testing.T) {
	testE2E(t)
	for _, attribute := range []string{"ports", "port_ranges"} {
		t.Run(attribute, func(t *testing.T) {
			rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			rNameFull := "netbird_policy." + rName
			var createdID string
			set := `ports = ["443"]`
			if attribute == "port_ranges" {
				set = `port_ranges = [{ start = 8000, end = 8080 }]`
			}
			// portsLine is the ports line of the rule, or nothing to leave
			// both lists out.
			config := func(portsLine string) string {
				return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name         = %q
    action       = "accept"
    protocol     = "tcp"
    sources      = [%q]
    destinations = [%q]
    %s
  }
}`, rName, rName, rName, e2eGroupAllID(), e2eGroupNotAllID(), portsLine)
			}
			empty := config(attribute + " = []")
			emptyInState := statecheck.ExpectKnownValue(rNameFull,
				tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(attribute), knownvalue.ListExact([]knownvalue.Check{}))
			// onServer checks the ports of the rule on the server, as the
			// ports and the ranges the request sends for set.
			onServer := func(want bool) resource.TestCheckFunc {
				return func(*terraform.State) error {
					policy, err := testClient().Policies.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if len(policy.Rules) != 1 {
						return fmt.Errorf("expected one rule, found %d", len(policy.Rules))
					}
					r := policy.Rules[0]
					var ports []string
					var ranges []api.RulePortRange
					if r.Ports != nil {
						ports = *r.Ports
					}
					if r.PortRanges != nil {
						ranges = *r.PortRanges
					}
					switch {
					case !want && (len(ports) > 0 || len(ranges) > 0):
						return fmt.Errorf("expected no ports on the server, found %v and %v", ports, ranges)
					case want && attribute == "ports" && (!slices.Equal(ports, []string{"443"}) || len(ranges) > 0):
						return fmt.Errorf("expected port 443 on the server, found %v and %v", ports, ranges)
					case want && attribute == "port_ranges" &&
						(len(ports) > 0 || !slices.Equal(ranges, []api.RulePortRange{{Start: 8000, End: 8080}})):
						return fmt.Errorf("expected the range 8000-8080 on the server, found %v and %v", ports, ranges)
					}
					return nil
				}
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
				Steps: []resource.TestStep{
					{
						Config:            empty,
						ConfigStateChecks: []statecheck.StateCheck{emptyInState},
						Check:             resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), onServer(false)),
					},
					{
						Config:           config(set),
						ConfigPlanChecks: updatesInPlace(rNameFull),
						Check:            onServer(true),
					},
					{
						Config:            empty,
						ConfigPlanChecks:  updatesInPlace(rNameFull),
						ConfigStateChecks: []statecheck.StateCheck{emptyInState},
						Check:             onServer(false),
					},
					{
						// Refreshed, the empty list stays.
						Config:            empty,
						ConfigPlanChecks:  resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
						ConfigStateChecks: []statecheck.StateCheck{emptyInState},
					},
					{
						// The data source reads null as well.
						Config: empty + fmt.Sprintf(`
data "netbird_policy" "read" {
  id = netbird_policy.%s.id
}
`, rName),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop)}},
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue("data.netbird_policy.read", tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(attribute), knownvalue.Null()),
						},
					},
				},
			})

			// An import has no planned spelling and reads null: with the list
			// left out, the configuration plans no change, and with [] it
			// plans one update in place, after which nothing more is planned.
			createdID = ""
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
				Steps: []resource.TestStep{
					{
						// A rule with an empty list, created outside Terraform.
						PreConfig: func() {
							rule := api.PolicyRuleUpdate{
								Name: rName, Action: api.PolicyRuleUpdateActionAccept, Enabled: true, Bidirectional: true,
								Protocol:     api.PolicyRuleUpdateProtocolTcp,
								Sources:      &[]string{e2eGroupAllID()},
								Destinations: &[]string{e2eGroupNotAllID()},
							}
							if attribute == "ports" {
								rule.Ports = &[]string{}
							} else {
								rule.PortRanges = &[]api.RulePortRange{}
							}
							policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
								Name: rName, Enabled: true, Rules: []api.PolicyRuleUpdate{rule},
							})
							if err != nil {
								t.Fatalf("could not create the policy to import: %v", err)
							}
							createdID = *policy.Id
						},
						Config:             config(""),
						ResourceName:       rNameFull,
						ImportState:        true,
						ImportStatePersist: true,
						ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
						ImportStateCheck:   testImportedAttrAbsent("rule.0." + attribute + ".#"),
					},
					{
						Config:           config(""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
					},
					{
						Config: empty,
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							testExpectUpdateInPlace(rNameFull),
							plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(attribute), knownvalue.ListExact([]knownvalue.Check{})),
						}},
						ConfigStateChecks: []statecheck.StateCheck{emptyInState},
						Check:             onServer(false),
					},
					{
						Config:            empty,
						ConfigPlanChecks:  resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
						ConfigStateChecks: []statecheck.StateCheck{emptyInState},
					},
				},
			})
		})
	}
}

// Test_Policy_EmptyRuleDescription: description = "" on a policy and a rule
// reads back as "" (it used to read as null and fail the apply), and a
// description left out stays null.
func Test_Policy_EmptyRuleDescription(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	config := func(policyDescription, ruleDescription string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true
  %s

  rule {
    name          = %q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "all"
    sources       = [%q]
    destinations  = [%q]
    %s
  }
}`, rName, rName, policyDescription, rName, e2eGroupAllID(), e2eGroupAllID(), ruleDescription)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// Left out: null in state, empty on the server, null on import.
				Config: config("", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckNoResourceAttr(rNameFull, "description"),
					resource.TestCheckNoResourceAttr(rNameFull, "rule.0.description"),
					func(*terraform.State) error {
						p, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						empty := func(v *string) bool { return v == nil || *v == "" }
						if !empty(p.Description) || len(p.Rules) != 1 || !empty(p.Rules[0].Description) {
							return fmt.Errorf("expected empty descriptions on the server, found %v", p)
						}
						return nil
					},
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// Only the rule's description set to "": the two map separately.
				Config: config("", `description = ""`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(rNameFull, "description"),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.description", ""),
				),
			},
			{
				Config: config(`description = ""`, `description = ""`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "description", ""),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.description", ""),
				),
			},
			{
				// Refreshed, both stay "".
				Config:           config(`description = ""`, `description = ""`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
		},
	})

	// An import has no planned spelling and reads null: with both
	// descriptions left out, the configuration plans no change, and with ""
	// it plans one update in place, after which nothing more is planned.
	createdID = ""
	empty := config(`description = ""`, `description = ""`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				// A policy with empty descriptions, created outside Terraform.
				PreConfig: func() {
					policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
						Name: rName, Description: valPtr(""), Enabled: true,
						Rules: []api.PolicyRuleUpdate{{
							Name: rName, Description: valPtr(""), Action: api.PolicyRuleUpdateActionAccept,
							Bidirectional: true, Enabled: true, Protocol: api.PolicyRuleUpdateProtocolAll,
							Sources:      &[]string{e2eGroupAllID()},
							Destinations: &[]string{e2eGroupAllID()},
						}},
					})
					if err != nil {
						t.Fatalf("could not create the policy to import: %v", err)
					}
					createdID = *policy.Id
				},
				Config:             config("", ""),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return createdID, nil },
				ImportStateCheck: func(is []*terraform.InstanceState) error {
					if err := testImportedAttrAbsent("description")(is); err != nil {
						return err
					}
					return testImportedAttrAbsent("rule.0.description")(is)
				},
			},
			{
				Config:           config("", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config: empty,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("description"), knownvalue.StringExact("")),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("description"), knownvalue.StringExact("")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "description", ""),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.description", ""),
				),
			},
			{
				Config:           empty,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "description", ""),
					resource.TestCheckResourceAttr(rNameFull, "rule.0.description", ""),
				),
			},
		},
	})
}

// Test_Policy_RuleSides: the server refuses a rule without a source or a
// destination selector, so a create that leaves both selectors of a side out
// fails at plan. A selector known only at apply still plans and is created.
// On an update, a side the configuration leaves out keeps the selector the
// rule has, a group list or a resource.
func Test_Policy_RuleSides(t *testing.T) {
	testE2E(t)
	for _, side := range []string{"sources", "destinations"} {
		t.Run(side, func(t *testing.T) {
			rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			rNameFull := "netbird_policy." + rName
			var createdID string
			other := "destinations"
			sideResource, resourceID, resourceType := "source_resource", e2eResourceSubnetID(), "subnet"
			if side == "destinations" {
				other = "sources"
				sideResource, resourceID, resourceType = "destination_resource", e2eResourceDomainID(), "domain"
			}
			resourceLine := fmt.Sprintf("%s = { id = %q, type = %q }", sideResource, resourceID, resourceType)
			// selector is the line for side, or nothing to leave it out.
			config := func(name, selector string) string {
				return fmt.Sprintf(`resource "terraform_data" "group" {
  input = [%q]
}

resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name     = %q
    action   = "accept"
    protocol = "all"
    %s = [%q]
    %s
  }
}`, e2eGroupAllID(), rName, name, rName, other, e2eGroupNotAllID(), selector)
			}
			// onServer checks the side on the server: the group, or with
			// an empty group the resource.
			onServer := func(group, resourceID string) resource.TestCheckFunc {
				return func(*terraform.State) error {
					policy, err := testClient().Policies.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if len(policy.Rules) != 1 {
						return fmt.Errorf("expected one rule, found %d", len(policy.Rules))
					}
					groups, res := policy.Rules[0].Sources, policy.Rules[0].SourceResource
					if side == "destinations" {
						groups, res = policy.Rules[0].Destinations, policy.Rules[0].DestinationResource
					}
					var got []string
					if groups != nil {
						for _, g := range *groups {
							got = append(got, g.Id)
						}
					}
					var want []string
					if group != "" {
						want = []string{group}
					}
					if !slices.Equal(got, want) {
						return fmt.Errorf("%s on the server: expected %v, found %v", side, want, got)
					}
					gotResource := ""
					if res != nil {
						gotResource = res.Id
					}
					if gotResource != resourceID {
						return fmt.Errorf("%s on the server: expected %q, found %q", sideResource, resourceID, gotResource)
					}
					return nil
				}
			}
			sidePath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(side)
			resourcePath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey(sideResource)
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
				Steps: []resource.TestStep{
					{
						// Neither selector of the side: refused at plan, before
						// the server is asked.
						Config:      config(rName, ""),
						PlanOnly:    true,
						ExpectError: regexp.MustCompile(`(?s)Rule needs ` + side + `.*` + sideResource),
					},
					{
						// Known only at apply, the side plans and is created.
						Config: config(rName, side+" = terraform_data.group.output"),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectUnknownValue(rNameFull, sidePath),
							// The groups could still resolve to null, so the
							// resource is not planned null yet.
							plancheck.ExpectUnknownValue(rNameFull, resourcePath),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(
							testRecordID(rNameFull, &createdID),
							resource.TestCheckResourceAttr(rNameFull, "rule.0."+side+".0", e2eGroupAllID()),
							onServer(e2eGroupAllID(), ""),
						),
					},
					{
						// Left out on an update with another change, the side
						// keeps its groups instead of planning them unknown
						// and sending none.
						Config: config(rName+"-renamed", ""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
							plancheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(e2eGroupAllID())})),
							plancheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.Null()),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(
							resource.TestCheckResourceAttr(rNameFull, "name", rName+"-renamed"),
							onServer(e2eGroupAllID(), ""),
						),
					},
					{
						// The groups change on the server between plan and
						// apply: the kept groups would overwrite them, so the
						// update stops.
						Config: config(rName+"-second", ""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(e2eGroupAllID())})),
							policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) {
								if side == "sources" {
									r.Sources = &[]string{e2eGroupNotAllID()}
								} else {
									r.Destinations = &[]string{e2eGroupNotAllID()}
								}
							}},
						}},
						ExpectError: regexp.MustCompile(`rule\[0\]\.` + side),
					},
					{
						// Nothing was written; a new plan keeps the changed groups.
						PreConfig: func() {
							if err := onServer(e2eGroupNotAllID(), "")(nil); err != nil {
								t.Fatalf("the stopped update wrote: %v", err)
							}
						},
						Config: config(rName+"-second", ""),
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(e2eGroupNotAllID())})),
						},
						Check: resource.ComposeAggregateTestCheckFunc(
							resource.TestCheckResourceAttr(rNameFull, "name", rName+"-second"),
							onServer(e2eGroupNotAllID(), ""),
						),
					},
					{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
					{
						// Switching to the resource drops the groups, and the
						// plan says so.
						Config: config(rName, resourceLine),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
							plancheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.Null()),
						}},
						ConfigStateChecks: []statecheck.StateCheck{statecheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.Null())},
						Check:             onServer("", resourceID),
					},
					{
						// Left out again, the side keeps the resource.
						Config: config(rName+"-renamed", ""),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
							plancheck.ExpectKnownValue(rNameFull, sidePath, knownvalue.Null()),
							plancheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.ObjectExact(map[string]knownvalue.Check{
								"id":   knownvalue.StringExact(resourceID),
								"type": knownvalue.StringExact(resourceType),
							})),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(
							resource.TestCheckResourceAttr(rNameFull, "name", rName+"-renamed"),
							onServer("", resourceID),
						),
					},
					{
						// Switching back to an empty group list drops the
						// resource, and the plan says so.
						Config: config(rName, side+" = []"),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.Null()),
						}},
						ConfigStateChecks: []statecheck.StateCheck{statecheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.Null())},
						Check:             onServer("", ""),
					},
					{
						Config:            config(rName, fmt.Sprintf("%s = [%q]", side, e2eGroupAllID())),
						ConfigStateChecks: []statecheck.StateCheck{statecheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.Null())},
						Check:             onServer(e2eGroupAllID(), ""),
					},
					{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
				},
			})
		})
	}
}

// Test_Policy_RuleSideIgnoredSelector: with ignore_changes on source_resource,
// the configured resource is ignored and the plan keeps the stored groups. A
// change of those groups on the server between plan and apply stops the
// update instead of being overwritten.
func Test_Policy_RuleSideIgnoredSelector(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	sourcesPath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("sources")
	config := func(name, selector, lifecycle string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name         = %q
    action       = "accept"
    protocol     = "tcp"
    ports        = ["22"]
    destinations = [%q]
    %s
  }
  %s
}`, rName, name, rName, e2eGroupNotAllID(), selector, lifecycle)
	}
	ignored := config(rName+"-renamed", fmt.Sprintf("source_resource = { id = %q, type = %q }", e2eResourceSubnetID(), "subnet"),
		"lifecycle {\n    ignore_changes = [rule[0].source_resource]\n  }")
	onServer := func(name, group string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			policy, err := testClient().Policies.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if policy.Name != name || len(policy.Rules) != 1 {
				return fmt.Errorf("expected policy %q with one rule, found %q with %d", name, policy.Name, len(policy.Rules))
			}
			r := policy.Rules[0]
			if r.SourceResource != nil || r.Sources == nil || len(*r.Sources) != 1 || (*r.Sources)[0].Id != group {
				return fmt.Errorf("expected sources [%s] and no source resource, found %+v and %+v", group, r.Sources, r.SourceResource)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName, fmt.Sprintf("sources = [%q]", e2eGroupAllID()), ""),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), onServer(rName, e2eGroupAllID())),
			},
			{
				// The ignored resource leaves the groups kept; they change on
				// the server after the plan, so the update stops.
				Config: ignored,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectKnownValue(rNameFull, sourcesPath, knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(e2eGroupAllID())})),
					policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.Sources = &[]string{e2eGroupNotAllID()} }},
				}},
				ExpectError: regexp.MustCompile(`rule\[0\]\.sources`),
			},
			{
				// Nothing was written; a new plan keeps the changed groups.
				PreConfig: func() {
					if err := onServer(rName, e2eGroupNotAllID())(nil); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: ignored,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, sourcesPath, knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(e2eGroupNotAllID())})),
				},
				Check: onServer(rName+"-renamed", e2eGroupNotAllID()),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_Policy_RuleSideEmptyResourceID: the server accepts and returns a
// source resource with an empty ID, and an update compares it as stored: an
// unchanged one passes, and one set on the server after the plan stops an
// update that would write the stored empty group list back.
func Test_Policy_RuleSideEmptyResourceID(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	resourcePath := tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("source_resource")
	config := func(name, selector string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name         = %q
    action       = "accept"
    protocol     = "all"
    destinations = [%q]
    %s
  }
}`, rName, name, rName, e2eGroupNotAllID(), selector)
	}
	emptyID := `source_resource = { id = "", type = "subnet" }`
	// onServer checks the name and the source side: no groups, and the
	// resource type, or "" for none.
	onServer := func(name, resourceType string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			policy, err := testClient().Policies.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if policy.Name != name || len(policy.Rules) != 1 {
				return fmt.Errorf("expected policy %q with one rule, found %q with %d", name, policy.Name, len(policy.Rules))
			}
			r := policy.Rules[0]
			if r.Sources != nil && len(*r.Sources) > 0 {
				return fmt.Errorf("expected no source groups, found %+v", *r.Sources)
			}
			got := ""
			if r.SourceResource != nil {
				if r.SourceResource.Id != "" {
					return fmt.Errorf("expected a source resource without an ID, found %+v", *r.SourceResource)
				}
				got = string(r.SourceResource.Type)
			}
			if got != resourceType {
				return fmt.Errorf("source resource type: expected %q, found %q", resourceType, got)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName, emptyID),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, resourcePath, knownvalue.ObjectExact(map[string]knownvalue.Check{
						"id": knownvalue.StringExact(""), "type": knownvalue.StringExact("subnet"),
					})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), onServer(rName, "subnet")),
			},
			{
				// Unchanged, the resource matches the live one.
				Config:           config(rName+"-renamed", emptyID),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            onServer(rName+"-renamed", "subnet"),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: config(rName, "sources = []"),
				Check:  onServer(rName, ""),
			},
			{
				// The resource is set on the server after the plan: writing
				// the stored empty group list would drop it, so the update
				// stops.
				Config: config(rName+"-renamed", "sources = []"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) {
						r.Sources = nil
						r.SourceResource = &api.Resource{Id: "", Type: "subnet"}
					}},
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+th(is|e)\s+plan`),
			},
			{
				// Nothing was written; a new plan switches back to the groups.
				PreConfig: func() {
					if err := onServer(rName, "subnet")(nil); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: config(rName+"-renamed", "sources = []"),
				Check:  onServer(rName+"-renamed", ""),
			},
		},
	})
}

// Test_Policy_DuplicateGroups: the server stores a rule's group lists as
// sent but answers with each source group once (toPolicyResponse, v0.84.1 and
// v0.85.2), so sources = [g, g] read back as [g] and failed the apply with an
// inconsistent result. Duplicate sources are refused at plan time, by index,
// without the ID (#243). The server
// returns destinations as stored, so a duplicate there round-trips and stays
// accepted.
func Test_Policy_DuplicateGroups(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	config := func(sources, destinations []string) string {
		quote := func(ids []string) string {
			q := make([]string, len(ids))
			for i, id := range ids {
				q[i] = fmt.Sprintf("%q", id)
			}
			return "[" + strings.Join(q, ", ") + "]"
		}
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true

  rule {
    name         = %q
    action       = "accept"
    protocol     = "all"
    sources      = %s
    destinations = %s
  }
}`, rName, rName, rName, quote(sources), quote(destinations))
	}
	all, notAll := e2eGroupAllID(), e2eGroupNotAllID()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config:      config([]string{all, all}, []string{notAll}),
				ExpectError: regexp.MustCompile(`(?s)Source group listed twice.*rule\[0\]\.sources\[1\]\s+is\s+the\s+group\s+at\s+rule\[0\]\.sources\[0\]`),
			},
			{
				Config: config([]string{all}, []string{notAll, notAll}),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("destinations"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(notAll), knownvalue.StringExact(notAll)})),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					func(*terraform.State) error {
						policy, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						if len(policy.Rules) != 1 || policy.Rules[0].Destinations == nil {
							return fmt.Errorf("expected one rule with destinations, found %+v", policy.Rules)
						}
						var got []string
						for _, g := range *policy.Rules[0].Destinations {
							got = append(got, g.Id)
						}
						if !slices.Equal(got, []string{notAll, notAll}) {
							return fmt.Errorf("destinations on the server: expected %v, found %v", []string{notAll, notAll}, got)
						}
						return nil
					},
				),
			},
			{
				// An update to duplicate sources is refused as well, and
				// nothing changes on the server.
				Config:      config([]string{all, all}, []string{notAll, notAll}),
				ExpectError: regexp.MustCompile(`(?s)Source group listed twice.*rule\[0\]\.sources\[1\]\s+is\s+the\s+group\s+at\s+rule\[0\]\.sources\[0\]`),
			},
			{
				Config:           config([]string{all}, []string{notAll, notAll}),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}

// Test_Policy_MissingIDs: the server stores a policy without the group and
// posture check IDs that name no object (validatePolicy, v0.84.1 and v0.85.2)
// and answers with what it stored. The apply fails with an error on each
// attribute that names its missing IDs, instead of "Provider produced
// inconsistent result", and the state takes the policy the server has: a
// failed create is replaced by the next apply, and a failed update leaves the
// stored values in state, in the configured order.
func Test_Policy_MissingIDs(t *testing.T) {
	testE2E(t)
	all, notAll := e2eGroupAllID(), e2eGroupNotAllID()
	// first sorts before second, so [second, first] tells the configured
	// order from a sorted one.
	first, second := min(all, notAll), max(all, notAll)
	missingID := func(prefix string) string {
		return prefix + strings.ToLower(acctest.RandStringFromCharSet(10, acctest.CharSetAlpha))
	}
	ids := func(v ...string) string {
		q := make([]string, len(v))
		for i, id := range v {
			q[i] = fmt.Sprintf("%q", id)
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	config := func(rName, sources, destinations, postureChecks string) string {
		if postureChecks != "" {
			postureChecks = "source_posture_checks = " + postureChecks
		}
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true
  %s

  rule {
    name         = %q
    action       = "accept"
    protocol     = "all"
    sources      = %s
    destinations = %s
  }
}`, rName, rName, postureChecks, rName, sources, destinations)
	}
	// wantDiag is an error the apply has to report: on the attribute whose
	// line Terraform quotes, with the detail naming the missing ID.
	type wantDiag struct{ attribute, kind, id string }
	// diagnosticsCheck is an ErrorCheck that passes when the error holds
	// each wanted diagnostic and no inconsistent result. Terraform wraps the
	// output, so whitespace is collapsed before matching.
	diagnosticsCheck := func(want *[]wantDiag) func(error) error {
		return func(err error) error {
			msg := strings.Join(strings.Fields(err.Error()), " ")
			if len(*want) == 0 || strings.Contains(msg, "inconsistent result") {
				return err
			}
			diagnostics := strings.Split(msg, "Error: ")
			for _, w := range *want {
				detail := fmt.Sprintf("The server has no %s with the ID %s and stored the policy without it.", w.kind, w.id)
				found := false
				for _, d := range diagnostics {
					found = found || strings.Contains(d, w.attribute+" = [") && strings.Contains(d, detail)
				}
				if !found {
					return fmt.Errorf("expected an error on %s saying %q: %w", w.attribute, detail, err)
				}
			}
			return nil
		}
	}
	failIfApplied := func(*terraform.State) error { return fmt.Errorf("expected the apply to fail") }
	// policiesNamed counts the policies named rName on the server.
	policiesNamed := func(rName string, want int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			policies, err := testClient().Policies.List(context.Background())
			if err != nil {
				return err
			}
			n := 0
			for _, p := range policies {
				if p.Name == rName {
					n++
				}
			}
			if n != want {
				return fmt.Errorf("expected %d policies named %s on the server, found %d", want, rName, n)
			}
			return nil
		}
	}

	t.Run("create", func(t *testing.T) {
		rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		rNameFull := "netbird_policy." + rName
		missingSource, missingCheck := missingID("nosource"), missingID("nocheck")
		var createdID string
		var want []wantDiag
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
			ErrorCheck:               diagnosticsCheck(&want),
			Steps: []resource.TestStep{
				{
					// A null posture check or port is refused at plan time,
					// instead of being sent as a list without its elements.
					Config:      config(rName, ids(all), ids(notAll), fmt.Sprintf("[null, %q]", missingCheck)),
					ExpectError: regexp.MustCompile(`Null List Value`),
				},
				{
					Config: strings.Replace(config(rName, ids(all), ids(notAll), ""), `protocol     = "all"`,
						"protocol = \"tcp\"\n    ports    = [null, \"443\"]", 1),
					ExpectError: regexp.MustCompile(`Null List Value`),
				},
				{
					PreConfig: func() {
						want = []wantDiag{{"sources", "group", missingSource}, {"source_posture_checks", "posture check", missingCheck}}
					},
					Config: config(rName, ids(all, missingSource), ids(notAll), ids(missingCheck)),
					Check:  failIfApplied,
				},
				{
					// The failed create left the policy on the server and in
					// state, tainted: this apply replaces it.
					PreConfig: func() { want = nil },
					Config:    config(rName, ids(all), ids(notAll), ""),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionDestroyBeforeCreate),
					}},
					Check: resource.ComposeAggregateTestCheckFunc(testRecordID(rNameFull, &createdID), policiesNamed(rName, 1)),
				},
				{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			},
		})
	})

	t.Run("update", func(t *testing.T) {
		rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
		rNameFull := "netbird_policy." + rName
		missingSource, missingDestination, missingCheck := missingID("nosource"), missingID("nodest"), missingID("nocheck")
		var createdID string
		var want []wantDiag
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
			ErrorCheck:               diagnosticsCheck(&want),
			// Plans read the state as the last apply wrote it.
			AdditionalCLIOptions: &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
			Steps: []resource.TestStep{
				{
					Config: config(rName, ids(all), ids(notAll), ""),
					Check:  testRecordID(rNameFull, &createdID),
				},
				{
					// The sources change to another group and the
					// destinations gain one, next to the missing IDs.
					PreConfig: func() {
						want = []wantDiag{
							{"sources", "group", missingSource},
							{"destinations", "group", missingDestination},
							{"source_posture_checks", "posture check", missingCheck},
						}
					},
					Config: config(rName, ids(notAll, missingSource), ids(second, missingDestination, first), ids(missingCheck)),
					Check:  failIfApplied,
				},
				{
					// The server has the update without the missing IDs, and
					// so has the state, in the configured order: the
					// configuration without them plans no change.
					PreConfig: func() {
						want = nil
						p, err := testClient().Policies.Get(context.Background(), createdID)
						if err != nil {
							t.Fatalf("read the policy: %v", err)
						}
						groupIDs := func(g *[]api.GroupMinimum) []string {
							var ret []string
							if g != nil {
								for _, x := range *g {
									ret = append(ret, x.Id)
								}
							}
							return ret
						}
						if len(p.Rules) != 1 || !slices.Equal(groupIDs(p.Rules[0].Sources), []string{notAll}) ||
							!slices.Equal(groupIDs(p.Rules[0].Destinations), []string{second, first}) || len(p.SourcePostureChecks) != 0 {
							t.Fatalf("expected the update without the missing IDs on the server, found %+v", p)
						}
					},
					Config:           config(rName, ids(notAll), ids(second, first), ""),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
					ConfigStateChecks: []statecheck.StateCheck{
						statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("sources"),
							knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(notAll)})),
						statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("destinations"),
							knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(second), knownvalue.StringExact(first)})),
						statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("source_posture_checks"), knownvalue.ListExact([]knownvalue.Check{})),
					},
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
						policiesNamed(rName, 1),
					),
				},
			},
		})
	})
}

// Test_Policy_EmptyPostureChecks: an update that only changes
// source_posture_checks from none to [] is one the server finds equal to the
// stored policy (Policy.Equal matches the lists as elements, v0.84.1 and
// v0.85.2), so it writes nothing and keeps none, which a read reports as null.
// The planned [] is kept, as for the other empty lists of the policy.
func Test_Policy_EmptyPostureChecks(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	config := func(postureChecks string) string {
		return fmt.Sprintf(`resource "netbird_policy" %q {
  name    = %q
  enabled = true
  %s

  rule {
    name         = %q
    action       = "accept"
    protocol     = "all"
    sources      = [%q]
    destinations = [%q]
  }
}`, rName, rName, postureChecks, rName, e2eGroupAllID(), e2eGroupNotAllID())
	}
	empty := config("source_posture_checks = []")
	emptyInState := statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("source_posture_checks"), knownvalue.ListExact([]knownvalue.Check{}))
	noneOnServer := func(*terraform.State) error {
		p, err := testClient().Policies.Get(context.Background(), createdID)
		if err != nil {
			return err
		}
		if len(p.SourcePostureChecks) != 0 {
			return fmt.Errorf("expected no posture checks on the server, found %v", p.SourcePostureChecks)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(rNameFull, tfjsonpath.New("source_posture_checks"), knownvalue.Null()),
				},
				Check: testRecordID(rNameFull, &createdID),
			},
			{
				Config:            empty,
				ConfigPlanChecks:  updatesInPlace(rNameFull),
				ConfigStateChecks: []statecheck.StateCheck{emptyInState},
				Check:             noneOnServer,
			},
			{
				// Refreshed, the empty list stays.
				Config:            empty,
				ConfigPlanChecks:  resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				ConfigStateChecks: []statecheck.StateCheck{emptyInState},
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}
