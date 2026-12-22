// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Policy_AuthorizedGroupsLocalUserNotNFC (#232): a netbird-ssh rule
// created through the API with a local user name spelled with U+212A
// KELVIN SIGN, which NetBird matches against the peers' accounts by its
// bytes, is imported; the state and the configuration hold its NFC form,
// "Kate". An update that only changes the description keeps NetBird's
// spelling, and the next plan is empty. A configuration that replaces the
// name sends the configured one.
func Test_Policy_AuthorizedGroupsLocalUserNotNFC(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	const kelvin = "\u212Aate"
	var id string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := func(description, user string) string {
		return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[2]q
  enabled     = true

  rule {
    name              = %[1]q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%[3]q]
    destinations      = [%[4]q]
    authorized_groups = { %[3]q = [%[5]q] }
  }
}`, rName, description, source, destination, user)
	}
	serverHas := func(user string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil {
				return err
			}
			want := map[string][]string{source: {user}}
			var got map[string][]string
			if len(p.Rules) == 1 && p.Rules[0].AuthorizedGroups != nil {
				got = *p.Rules[0].AuthorizedGroups
			}
			if !reflect.DeepEqual(got, want) {
				return fmt.Errorf("expected the server to hold the local users %+q, found %+q", want, got)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &id),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					groups := map[string][]string{source: {kelvin}}
					policy, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{
						Name: rName, Description: ptr("first"), Enabled: true,
						Rules: []api.PolicyRuleUpdate{{
							Name: rName, Action: api.PolicyRuleUpdateActionAccept, Enabled: true,
							Protocol:         api.PolicyRuleUpdateProtocolNetbirdSsh,
							Sources:          &[]string{source},
							Destinations:     &[]string{destination},
							AuthorizedGroups: &groups,
						}},
					})
					if err != nil {
						t.Fatalf("could not create the policy to import: %v", err)
					}
					id = *policy.Id
				},
				Config:             config("first", "Kate"),
				ResourceName:       address,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return id, nil },
			},
			{
				Config: config("second", "Kate"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "rule.0.authorized_groups."+source+".0", "Kate"),
					serverHas(kelvin),
				),
			},
			{Config: config("second", "Kate"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			{Config: config("second", "root"), Check: serverHas("root")},
			{Config: config("second", "root"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
		},
	})
}
