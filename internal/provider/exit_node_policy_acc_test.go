//go:build e2e

// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The tests of a policy that leaves the exit node it targets. NetBird deletes
// the policy with the exit node, and Terraform destroys an exit node before
// it updates a policy that no longer refers to it, so the update creates the
// policy again when it is gone with its exit node, and updates it otherwise.

// testReplaceableExitNode is an exit node that is replaced when trigger
// changes.
func testReplaceableExitNode(name, peer, trigger string) string {
	return fmt.Sprintf("resource \"terraform_data\" %q {\n  input = %q\n}\n", name, trigger) +
		testExitNodeConfig(name, name, fmt.Sprintf("  lifecycle {\n    replace_triggered_by = [terraform_data.%s]\n  }", name), peer)
}

// testIDKept is testIDChanged's opposite.
func testIDKept(address string, previous *string) resource.TestCheckFunc {
	return resource.TestCheckResourceAttrPtr(address, "id", previous)
}

// updatesPolicy checks that the policy is updated, with an ID the plan leaves
// open.
func updatesPolicy(address string, more ...plancheck.PlanCheck) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: append([]plancheck.PlanCheck{
		testExpectUpdateInPlace(address), plancheck.ExpectUnknownValue(address, tfjsonpath.New("id")),
	}, more...)}
}

func identityFollows(address string) []statecheck.StateCheck {
	return []statecheck.StateCheck{statecheck.ExpectIdentityValueMatchesState(address, tfjsonpath.New("id"))}
}

// Test_ExitNode_PolicyLeavesIt: the policy is created again when the exit
// node goes in the same apply, for another exit node, for a group and when the
// exit node is replaced, and is updated under its ID when the exit node stays.
func Test_ExitNode_PolicyLeavesIt(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 2)
	policy, nodeA, nodeB := "netbird_policy."+rName, "netbird_exit_node."+rName+"a", "netbird_exit_node."+rName+"b"
	a := func(trigger string) string { return testReplaceableExitNode(rName+"a", peers[0], trigger) }
	b := testReplaceableExitNode(rName+"b", peers[1], "1")
	to := func(node string) string { return testExitPolicyConfig(rName, node+".id") }
	groups := testDestinationPolicyConfig(rName, fmt.Sprintf("destinations  = [%q]", e2eGroupAllID()))
	var policyID, aID, bID string
	targets := func(node string, nodeID *string) resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, nodeID), testPolicyTargets(&policyID, nodeID))
	}
	// onGroups checks the policy on the server.
	onGroups := func(*terraform.State) error {
		p, err := testClient().Policies.Get(context.Background(), policyID)
		if err != nil {
			return err
		}
		if p.Rules[0].DestinationResource != nil || p.Rules[0].Destinations == nil || !sameIDSet(*p.Rules[0].Destinations, e2eGroupAllID()) {
			return fmt.Errorf("expected the policy to target the group, found %+v", p.Rules[0])
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID),
			testExitNodeGone(&aID), testExitNodeGone(&bID)),
		Steps: []resource.TestStep{
			{Config: a("1") + to(nodeA), Check: targets(nodeA, &aID)},
			{Config: a("1") + to(nodeA), PlanOnly: true},
			// The exit node is replaced.
			{Config: a("2") + to(nodeA), ConfigPlanChecks: updatesPolicy(policy, replaces{address: nodeA}), ConfigStateChecks: identityFollows(policy),
				Check: resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), targets(nodeA, &aID))},
			{Config: a("2") + to(nodeA), PlanOnly: true},
			// Another exit node, with the first one destroyed.
			{Config: b + to(nodeB), ConfigPlanChecks: updatesPolicy(policy, plancheck.ExpectResourceAction(nodeA, plancheck.ResourceActionDestroy)),
				Check: resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), targets(nodeB, &bID))},
			// Between two exit nodes that stay.
			{Config: a("1") + b + to(nodeB), Check: testRecordID(nodeA, &aID)},
			{Config: a("1") + b + to(nodeA), ConfigPlanChecks: updatesPolicy(policy), ConfigStateChecks: identityFollows(policy),
				Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), targets(nodeA, &aID))},
			// To a group and back, with the exit node staying.
			{Config: a("1") + groups, ConfigPlanChecks: updatesPolicy(policy), Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), onGroups)},
			{Config: a("1") + to(nodeA), ConfigPlanChecks: updatesInPlace(policy), Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), targets(nodeA, &aID))},
			// To a group, with the exit node destroyed, and back to a new one.
			{Config: groups, ConfigPlanChecks: updatesPolicy(policy),
				Check: resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), testRecordID(policy, &policyID), onGroups)},
			{Config: groups, PlanOnly: true},
			{Config: a("1") + to(nodeA), ConfigPlanChecks: updatesInPlace(policy), Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), targets(nodeA, &aID))},
		},
	})
}

// Test_ExitNode_PolicyRulesUnknown: a dynamic rule block over the ID of a
// replaced exit node leaves the whole rule list unknown in the plan. What the
// configuration leaves out survives that the policy is created again.
func Test_ExitNode_PolicyRulesUnknown(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	ctx := context.Background()
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peer := testExitPeers(t, rName, 1)[0]
	check, err := testClient().PostureChecks.Create(ctx, api.PostureCheckUpdate{Name: rName, Checks: &api.Checks{NbVersionCheck: &api.NBVersionCheck{MinVersion: "0.40.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().PostureChecks.Delete(ctx, check.Id) })
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	config := func(trigger string) string {
		return testReplaceableExitNode(rName, peer, trigger) + fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name = %[1]q
  dynamic "rule" {
    for_each = netbird_exit_node.%[1]s.id != "" ? [netbird_exit_node.%[1]s.id] : []
    content {
      name          = "r"
      bidirectional = false
      sources       = [%[2]q]
      destination_resource = {
        id   = rule.value
        type = "exit_node"
      }
    }
  }
}
`, rName, e2eGroupNotAllID())
	}
	var policyID, nodeID string
	recorded := resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID), testPolicyTargets(&policyID, &nodeID))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID)),
		Steps: []resource.TestStep{
			{Config: config("1"), Check: recorded},
			{
				PreConfig: func() {
					p, err := testClient().Policies.Get(ctx, policyID)
					if err != nil {
						t.Fatal(err)
					}
					r := p.Rules[0]
					if _, err := testClient().Policies.Update(ctx, policyID, api.PutApiPoliciesPolicyIdJSONRequestBody{
						Name: p.Name, Description: ptr("set elsewhere"), Enabled: false, SourcePostureChecks: &[]string{check.Id},
						Rules: []api.PolicyRuleUpdate{{Id: r.Id, Name: r.Name, Enabled: r.Enabled, Bidirectional: r.Bidirectional, Action: api.PolicyRuleUpdateAction(r.Action),
							Protocol: api.PolicyRuleUpdateProtocol(r.Protocol), Sources: groupIDs(r.Sources), DestinationResource: r.DestinationResource}},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: config("2"), ConfigPlanChecks: updatesPolicy(policy, replaces{address: node}), ConfigStateChecks: identityFollows(policy),
				Check: resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), recorded, func(*terraform.State) error {
					p, err := testClient().Policies.Get(ctx, policyID)
					if err != nil {
						return err
					}
					if valOr(p.Description, "") != "set elsewhere" || p.Enabled || !slices.Equal(p.SourcePostureChecks, []string{check.Id}) {
						return fmt.Errorf("the values left out of the configuration were lost: %+v", p)
					}
					return nil
				}),
			},
			{Config: config("2"), PlanOnly: true},
		},
	})
}

// Test_ExitNode_PolicyDestinationUnknown: a destination known only at the
// apply can turn out null, which keeps the stored one, or the same exit node.
// Neither interrupts the policy: nothing is written to it.
func Test_ExitNode_PolicyDestinationUnknown(t *testing.T) {
	testRequireNetBird(t, "0.86")
	env := testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peer := testExitPeers(t, rName, 1)[0]
	proxy := newPolicyWrites(t, env.ManagementURL)
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	config := func(trigger, choice, read string) string {
		return fmt.Sprintf(`provider "netbird" {
  management_url = %[2]q
}

resource "terraform_data" "choice" {
  input = %[3]q
}

resource "terraform_data" "read" {
  input = %[4]q
}

data "netbird_exit_node" "read" {
  name       = netbird_exit_node.%[1]s.name
  depends_on = [terraform_data.read]
}
`, rName, proxy.URL, choice, read) + testReplaceableExitNode(rName, peer, trigger) +
			testDestinationPolicyConfig(rName, `destination_resource = terraform_data.choice.output == "none" ? null : {
      id   = data.netbird_exit_node.read.id
      type = "exit_node"
    }`)
	}
	var policyID, nodeID, goneID string
	recorded := resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID), testPolicyTargets(&policyID, &nodeID))
	reset := func() { proxy.count(true) }
	untouched := resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), testPolicyTargets(&policyID, &nodeID), func(*terraform.State) error {
		if n := proxy.count(false); n != 0 {
			return fmt.Errorf("expected no write to the policy, counted %d", n)
		}
		return nil
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID)),
		Steps: []resource.TestStep{
			{Config: config("1", "node", "1"), Check: recorded},
			// The data source is read at the apply and ends in the same ID.
			{PreConfig: reset, Config: config("1", "node", "2"), ConfigPlanChecks: updatesPolicy(policy), Check: untouched},
			// The destination turns out null.
			{PreConfig: reset, Config: config("1", "none", "2"), ConfigPlanChecks: updatesPolicy(policy), Check: untouched},
			{Config: config("1", "none", "2"), PlanOnly: true},
			{Config: config("1", "node", "2"), Check: untouched},
			// It turns out null while the same apply replaces the exit node:
			// there is no destination to keep, and nothing is written.
			{PreConfig: func() { reset(); goneID = policyID }, Config: config("2", "none", "2"), ConfigPlanChecks: updatesPolicy(policy, replaces{address: node}),
				ExpectError: regexp.MustCompile(`(?s)Exit\s+node\s+not\s+found`)},
			{
				PreConfig: func() {
					if n := proxy.count(false); n != 0 {
						t.Fatalf("the refused update wrote to the policy %d times", n)
					}
					testAfter(t, testCheckGone(testClient().Policies.Get, &goneID))
				},
				Config: config("2", "node", "2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policy, plancheck.ResourceActionCreate)}},
				Check: recorded,
			},
		},
	})
}

// Test_ExitNode_CreateBeforeDestroyConflict: NetBird refuses a second exit
// node with the name and the peer of the first, and nothing is deleted: the
// policy, which is not create_before_destroy, stays too.
func Test_ExitNode_CreateBeforeDestroyConflict(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 2)
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	config := func(name, peer, trigger string) string {
		return fmt.Sprintf("resource \"terraform_data\" %q {\n  input = %q\n}\n", rName, trigger) +
			testExitNodeConfig(rName, name, fmt.Sprintf("  lifecycle {\n    replace_triggered_by  = [terraform_data.%s]\n    create_before_destroy = true\n  }", rName), peer) +
			testExitPolicyConfig(rName, node+".id")
	}
	var policyID, nodeID, oldNode string
	recorded := resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID), testPolicyTargets(&policyID, &nodeID))
	stays := func() { testAfter(t, testPolicyTargets(&policyID, &nodeID)); oldNode = nodeID }
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID), testExitNodeGone(&oldNode)),
		Steps: []resource.TestStep{
			{Config: config(rName, peers[0], "1"), Check: recorded},
			{Config: config(rName, peers[1], "2"), ExpectError: regexp.MustCompile(`(?s)exit\s+node\s+with\s+name\s+\S+\s+already\s+exists`)},
			{PreConfig: stays, Config: config(rName+"-2", peers[0], "3"), ExpectError: regexp.MustCompile(`(?s)already\s+belongs\s+to\s+exit\s+node`)},
			// With another name and peer the policy moves over in place.
			{PreConfig: stays, Config: config(rName+"-2", peers[1], "4"), ConfigPlanChecks: updatesPolicy(policy),
				Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), testIDChanged(node, &nodeID), recorded)},
		},
	})
}

// Test_ExitNode_PolicyDeletedElsewhere: a policy that is gone while its exit
// node is still there was deleted by someone else, and is not created again
// behind the plan's back.
func Test_ExitNode_PolicyDeletedElsewhere(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	exitNode := testExitNodeConfig(rName, rName, "", testExitPeers(t, rName, 1)...)
	groups := testDestinationPolicyConfig(rName, fmt.Sprintf("destinations  = [%q]", e2eGroupAllID()))
	var policyID, nodeID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID)),
		Steps: []resource.TestStep{
			{Config: exitNode + testExitPolicyConfig(rName, node+".id"), Check: resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID))},
			{Config: exitNode + groups,
				ConfigPlanChecks: updatesPolicy(policy, afterPlan(func() error {
					if policyID == "" {
						return errors.New("the policy was not recorded")
					}
					return testClient().Policies.Delete(context.Background(), policyID)
				})),
				ExpectError: regexp.MustCompile(`(?s)Error\s+reading\s+Policy.*not\s+found`)},
			{Config: exitNode, Check: testIDKept(node, &nodeID)},
		},
	})
}
