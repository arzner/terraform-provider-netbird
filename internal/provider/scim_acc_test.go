//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func Test_Scim_Create(t *testing.T) {
	// Skip before testE2E: these need a cloud-only feature, and standing the
	// deployment up for a test that never runs costs an image build and a
	// container start for nothing.
	t.Skip("skipping cloud test")
	rName := "scim" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_scim." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			return testCheckGone(testClient().SCIM.Get, &createdID)(s)
		},
		Steps: []resource.TestStep{
			{
				// Created disabled: the create request has no enabled field, so
				// an update disables it, which must keep the prefix and filters.
				ResourceName: rName,
				Config:       testScimResource(rName, "okta", `"okta-scim"`, `false`, `["eng"]`, `["users"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "false"),
					resource.TestCheckResourceAttrSet(rNameFull, "auth_token"),
					resource.TestCheckResourceAttrSet(rNameFull, "last_synced_at"),
					resource.TestCheckResourceAttr(rNameFull, "provider_name", "okta"),
					resource.TestCheckResourceAttr(rNameFull, "prefix", "okta-scim"),
					resource.TestCheckResourceAttr(rNameFull, "group_prefixes.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "group_prefixes.0", "eng"),
					resource.TestCheckResourceAttr(rNameFull, "user_group_prefixes.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "user_group_prefixes.0", "users"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						scim, err := testClient().SCIM.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"provider":              {"okta", scim.Provider},
							"prefix":                {"okta-scim", scim.Prefix},
							"enabled":               {false, scim.Enabled},
							"group_prefixes.#":      {1, len(scim.GroupPrefixes)},
							"group_prefixes.0":      {"eng", scim.GroupPrefixes[0]},
							"user_group_prefixes.#": {1, len(scim.UserGroupPrefixes)},
							"user_group_prefixes.0": {"users", scim.UserGroupPrefixes[0]},
						})
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth_token"},
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
		},
	})
}

func Test_Scim_Update(t *testing.T) {
	// Skip before testE2E: these need a cloud-only feature, and standing the
	// deployment up for a test that never runs costs an image build and a
	// container start for nothing.
	t.Skip("skipping cloud test")
	rName := "scim" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_scim." + rName
	var createdID, token string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			return testCheckGone(testClient().SCIM.Get, &createdID)(s)
		},
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testScimResource(rName, "okta", `"okta-scim"`, `null`, `["eng"]`, `["users"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordAttr(rNameFull, "auth_token", &token),
				),
			},
			{
				// A new prefix is set in place: the integration keeps its ID and
				// the token the identity provider uses.
				ResourceName: rName,
				Config:       testScimResource(rName, "okta", `"okta-renamed"`, `null`, `["eng"]`, `["users"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					// Compared without printing either token.
					resource.TestCheckResourceAttrWith(rNameFull, "auth_token", func(v string) error {
						if v != token {
							return fmt.Errorf("the token changed")
						}
						return nil
					}),
					resource.TestCheckResourceAttr(rNameFull, "prefix", "okta-renamed"),
					func(*terraform.State) error {
						scim, err := testClient().SCIM.Get(context.Background(), createdID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{"prefix": {"okta-renamed", scim.Prefix}})
					},
				),
			},
			{
				ResourceName: rName,
				Config:       testScimResource(rName, "okta", `"okta-renamed"`, `false`, `["eng", "product"]`, `[]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					// Updated in place: still the integration created first.
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					resource.TestCheckResourceAttr(rNameFull, "provider_name", "okta"),
					resource.TestCheckResourceAttr(rNameFull, "enabled", "false"),
					resource.TestCheckResourceAttr(rNameFull, "group_prefixes.#", "2"),
					resource.TestCheckResourceAttr(rNameFull, "group_prefixes.0", "eng"),
					resource.TestCheckResourceAttr(rNameFull, "group_prefixes.1", "product"),
					resource.TestCheckResourceAttr(rNameFull, "user_group_prefixes.#", "0"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						scim, err := testClient().SCIM.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"provider":              {"okta", scim.Provider},
							"enabled":               {false, scim.Enabled},
							"group_prefixes.#":      {2, len(scim.GroupPrefixes)},
							"group_prefixes.0":      {"eng", scim.GroupPrefixes[0]},
							"group_prefixes.1":      {"product", scim.GroupPrefixes[1]},
							"user_group_prefixes.#": {0, len(scim.UserGroupPrefixes)},
						})
					},
				),
			},
			{
				// The updated integration imports as Terraform holds it; the
				// API returns only a masked token.
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"auth_token"},
			},
		},
	})
}

func testScimResource(rName, provider, prefix, enabled, groupPrefixes, userGroupPrefixes string) string {
	return fmt.Sprintf(`resource "netbird_scim" "%s" {
  provider_name         = "%s"
  prefix                = %s
  enabled               = %s
  group_prefixes        = %s
  user_group_prefixes   = %s
}
`, rName, provider, prefix, enabled, groupPrefixes, userGroupPrefixes)
}

// Test_Scim_NullFilterElement: a null element in either filter is refused at
// plan time, before any request; the request could not carry it and would
// drop the whole list. It needs no SCIM support on the server.
func Test_Scim_NullFilterElement(t *testing.T) {
	testE2E(t)
	rName := "scim" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	nullList := regexp.MustCompile(`Null List Value`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      testScimResource(rName, "okta", `"okta-scim"`, `true`, `["eng", null]`, `["users"]`),
				PlanOnly:    true,
				ExpectError: nullList,
			},
			{
				Config:      testScimResource(rName, "okta", `"okta-scim"`, `true`, `["eng"]`, `["users", null]`),
				PlanOnly:    true,
				ExpectError: nullList,
			},
		},
	})
}
