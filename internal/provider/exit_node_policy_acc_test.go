//go:build e2e

// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// The tests of an exit node that is replaced or destroyed while a policy
// targets it. NetBird deletes the policy with the exit node, and Terraform
// destroys an exit node before it updates a policy that no longer refers to
// it. The provider never creates the policy again by itself; the settings the
// description of netbird_exit_node names have Terraform do it.

// testReplaceableExitNode is an exit node that is replaced when trigger
// changes; lifecycle is a further line for its lifecycle block.
func testReplaceableExitNode(rName, name, peer, trigger, description, lifecycle string) string {
	return fmt.Sprintf("resource \"terraform_data\" %q {\n  input = %q\n}\n", rName, trigger) +
		testExitNodeConfig(rName, name, fmt.Sprintf("  description = %q\n  lifecycle {\n    replace_triggered_by = [terraform_data.%s]\n    %s\n  }", description, rName, lifecycle), peer)
}

// testWithLifecycle adds a lifecycle block with one line to the policy of
// testDestinationPolicyConfig.
func testWithLifecycle(policy, line string) string {
	return strings.TrimSuffix(policy, "}\n") + "  lifecycle {\n    " + line + "\n  }\n}\n"
}

// testIDKept is testIDChanged's opposite.
func testIDKept(address string, previous *string) resource.TestCheckFunc {
	return resource.TestCheckResourceAttrPtr(address, "id", previous)
}

// Test_ExitNode_ReplacedWithPolicy: replace_triggered_by with the exit node's
// id replaces the policy together with the exit node, and not when the exit
// node is updated, which a reference to the whole resource does.
func Test_ExitNode_ReplacedWithPolicy(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peer := testExitPeers(t, rName, 1)[0]
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	config := func(trigger, description, reference string) string {
		return testReplaceableExitNode(rName, rName, peer, trigger, description, "") +
			testWithLifecycle(testExitPolicyConfig(rName, node+".id"), "replace_triggered_by = ["+reference+"]")
	}
	var policyID, nodeID string
	recorded := resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID), testPolicyTargets(&policyID, &nodeID))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID)),
		Steps: []resource.TestStep{
			{Config: config("1", "a", node+".id"), Check: recorded},
			{Config: config("1", "b", node+".id"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(node), plancheck.ExpectResourceAction(policy, plancheck.ResourceActionNoop)}},
				Check: resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), testIDKept(node, &nodeID), testPolicyTargets(&policyID, &nodeID))},
			{Config: config("2", "b", node+".id"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{replaces{address: node}, replaces{address: policy}}},
				Check:            resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), testIDChanged(node, &nodeID), recorded)},
			{Config: config("2", "b", node+".id"), PlanOnly: true},
			{Config: config("2", "c", node),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(node), replaces{address: policy}}},
				Check:            resource.ComposeTestCheckFunc(testIDChanged(policy, &policyID), testIDKept(node, &nodeID), recorded)},
		},
	})
}

// Test_ExitNode_CreateBeforeDestroy: with another name and another peer the
// new exit node is created first, and the policy moves over in place. With the
// name or the peer of the first NetBird refuses it, and nothing is deleted.
func Test_ExitNode_CreateBeforeDestroy(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 2)
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	config := func(name, peer, trigger string) string {
		return testReplaceableExitNode(rName, name, peer, trigger, "", "create_before_destroy = true") + testExitPolicyConfig(rName, node+".id")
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
			{PreConfig: stays, Config: config(rName+"-2", peers[1], "4"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{replaces{address: node}, testExpectUpdateInPlace(policy)}},
				Check:            resource.ComposeTestCheckFunc(testIDKept(policy, &policyID), testIDChanged(node, &nodeID), recorded)},
			{Config: config(rName+"-2", peers[1], "4"), PlanOnly: true},
		},
	})
}

// Test_ExitNode_PolicyDeletedWithIt: without one of the two settings an apply
// that replaces or destroys the exit node and updates the policy stops, and
// writes no policy; the next apply creates it. When the policy has no change
// in the plan, the apply succeeds and only the next one creates it.
func Test_ExitNode_PolicyDeletedWithIt(t *testing.T) {
	testRequireNetBird(t, "0.86")
	env := testE2E(t)
	rName := "x" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peer := testExitPeers(t, rName, 1)[0]
	proxy := newPolicyWrites(t, env.ManagementURL)
	policy, node := "netbird_policy."+rName, "netbird_exit_node."+rName
	provider := fmt.Sprintf("provider \"netbird\" {\n  management_url = %q\n}\n", proxy.URL)
	onNode := func(trigger, policy string) string {
		return provider + testReplaceableExitNode(rName, rName, peer, trigger, "", "") + policy
	}
	target := testExitPolicyConfig(rName, node+".id")
	groups := testDestinationPolicyConfig(rName, fmt.Sprintf("destinations  = [%q]", e2eGroupAllID()))
	var policyID, nodeID, goneID string
	recorded := resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), testRecordID(node, &nodeID), testPolicyTargets(&policyID, &nodeID))
	reset := func() { proxy.count(true); goneID = policyID }
	// deleted checks that NetBird deleted the policy and the provider wrote
	// none.
	deleted := func() {
		testAfter(t, testCheckGone(testClient().Policies.Get, &goneID))
		if n := proxy.count(false); n != 0 {
			t.Fatalf("expected no write to a policy, counted %d", n)
		}
	}
	explained := regexp.MustCompile(`(?s)Policy\s+deleted\s+with\s+its\s+exit\s+node.*Apply\s+again`)
	creates := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(policy, plancheck.ResourceActionCreate)}}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testCheckGone(testClient().Policies.Get, &policyID), testExitNodeGone(&nodeID)),
		Steps: []resource.TestStep{
			{Config: onNode("1", target), Check: recorded},
			{PreConfig: reset, Config: onNode("2", target),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{replaces{address: node}, testExpectUpdateInPlace(policy)}},
				ExpectError:      explained},
			{PreConfig: deleted, Config: onNode("2", target), ConfigPlanChecks: creates, Check: recorded},
			// The exit node is replaced, and the policy ignores its new ID.
			{PreConfig: reset, Config: onNode("3", testWithLifecycle(target, "ignore_changes = [rule[0].destination_resource]")),
				ConfigPlanChecks:   resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{replaces{address: node}, plancheck.ExpectResourceAction(policy, plancheck.ResourceActionNoop)}},
				ExpectNonEmptyPlan: true},
			{PreConfig: deleted, Config: onNode("3", target), ConfigPlanChecks: creates, Check: recorded},
			// The exit node is destroyed, and the policy points to a group.
			{PreConfig: reset, Config: provider + groups,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(node, plancheck.ResourceActionDestroy), testExpectUpdateInPlace(policy)}},
				ExpectError: explained},
			{PreConfig: deleted, Config: provider + groups, ConfigPlanChecks: creates,
				Check: resource.ComposeTestCheckFunc(testRecordID(policy, &policyID), func(*terraform.State) error {
					p, err := testClient().Policies.Get(context.Background(), policyID)
					if err != nil {
						return err
					}
					if p.Rules[0].DestinationResource != nil || p.Rules[0].Destinations == nil || !sameIDSet(*p.Rules[0].Destinations, e2eGroupAllID()) {
						return fmt.Errorf("expected the policy to target the group, found %+v", p.Rules[0])
					}
					return nil
				})},
			{Config: provider + groups, PlanOnly: true},
		},
	})
}
