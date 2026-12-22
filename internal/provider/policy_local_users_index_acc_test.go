// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Policy_LocalUsersIndexAfterServerChange (#243): with ignore_changes
// on index 0 of a rule's local users, a change of that index outside
// Terraform keeps the user NetBird holds there. NetBird keeps the names as
// a set, so the refresh sorted them on any change: ["charlie", "alice"]
// configured, the server changed to ["bob", "alice"], a refresh read
// ["alice", "bob"], and the plan sent ["alice", "alice"], dropping bob. Now
// alice keeps her index and bob takes index 0, so the plan is empty, and a
// later update keeps bob.
func Test_Policy_LocalUsersIndexAfterServerChange(t *testing.T) {
	testE2E(t)
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_policy." + rName
	var createdID string
	source, destination := e2eGroupNotAllID(), e2eGroupAllID()
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name    = %[2]q
  enabled = true

  rule {
    name              = %[1]q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%[3]q]
    destinations      = [%[4]q]
    authorized_groups = { %[3]q = ["charlie", "alice"] }
  }

  lifecycle {
    ignore_changes = [rule[0].authorized_groups[%[3]q][0]]
  }
}`, rName, name, source, destination)
	}
	users := "rule.0.authorized_groups." + source
	changed := map[string][]string{source: {"bob", "alice"}}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testPolicyServerHas(&createdID, rName, map[string][]string{source: {"charlie", "alice"}}),
				),
			},
			{
				PreConfig: func() {
					var resp plancheck.CheckPlanResponse
					policyRuleChangedOutside{id: &createdID, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &changed }}.
						CheckPlan(context.Background(), plancheck.CheckPlanRequest{}, &resp)
					if resp.Error != nil {
						t.Fatal(resp.Error)
					}
				},
				Config:           config(rName),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, users+".0", "bob"),
					resource.TestCheckResourceAttr(rNameFull, users+".1", "alice"),
					testPolicyServerHas(&createdID, rName, changed),
				),
			},
			{
				// An update of another attribute keeps bob.
				Config: config(rName + "-renamed"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, users+".0", "bob"),
					testPolicyServerHas(&createdID, rName+"-renamed", changed),
				),
			},
		},
	})
}
