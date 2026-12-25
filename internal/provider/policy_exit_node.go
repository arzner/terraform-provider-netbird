// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// exitNodeWithoutID reports a destination of type exit_node whose ID is known
// to be null or blank: NetBird would store it, and no lookup can check it.
func exitNodeWithoutID(rules types.List) diag.Diagnostics {
	var diags diag.Diagnostics
	if rules.IsNull() || rules.IsUnknown() {
		return diags
	}
	for i := range rules.Elements() {
		dest, ok := listElementObject(rules, i).Attributes()["destination_resource"].(types.Object)
		if !ok || objectStringAttr(dest, "type").ValueString() != exitNodeResourceType {
			continue
		}
		if id := objectStringAttr(dest, "id"); !id.IsUnknown() && strings.TrimSpace(id.ValueString()) == "" {
			diags.AddError("Exit node ID required",
				fmt.Sprintf("rule[%d].destination_resource has the type %q, but its id is null or blank: set the ID of the exit node.", i, exitNodeResourceType))
		}
	}
	return diags
}

// checkExitNodeDestination lets a policy with an exit node destination be
// written only after an answer that proves the exit node exists. NetBird
// checks neither the type nor the ID: a server before v0.86 stores the policy
// (policies_handler.go, v0.85.2), and every version matches the ID against
// the network resources whatever the type says (convertPolicyRow in
// network_map_db, v0.86.0 and v0.85.2), so a wrong ID can open one of those.
// A denied permission proves only that the API is there; a token may manage
// policies without reading exit nodes, so that is a warning. A permission
// check that failed itself stops the write (lacksPermission).
func checkExitNodeDestination(ctx context.Context, client *netbird.Client, rules []api.PolicyRuleUpdate) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, rule := range rules {
		dest := rule.DestinationResource
		if dest == nil || dest.Type != api.ResourceTypeExitNode {
			continue
		}
		at := fmt.Sprintf("rule[%d].destination_resource", i)
		_, err := exitNodesAPI{client}.Get(ctx, dest.Id)
		switch {
		case err == nil:
		case lacksPermission(err):
			diags.AddWarning("Exit node not checked",
				fmt.Sprintf("The token may not read exit nodes, so the provider could not check that the exit node in %s exists. "+
					"NetBird does not check it either: a wrong ID is stored, and matches a network resource with that ID.", at))
		case errors.Is(err, errNoExitNodes):
			addAPIError(&diags, "Exit node destination not supported by the server",
				withPrefix(at+" is an exit node, and the policy was not written", err))
		case errors.Is(err, errExitNodeGone):
			diags.AddError("Exit node not found",
				fmt.Sprintf("NetBird has no exit node with the ID in %s, or no longer has it. The policy was not written: "+
					"NetBird would store it, and match the ID against its network resources. Set the ID of an exit node.", at))
		default:
			addAPIError(&diags, "Exit node not checked",
				withPrefix(fmt.Sprintf("checking that the exit node in %s exists failed, and the policy was not written", at), err))
		}
	}
	return diags
}

// deletedWithExitNode reports, and explains, that err is the 404 for a policy
// NetBird deleted together with the exit node it targeted (DeleteExitNode,
// v0.86.0). Terraform destroys an exit node before it updates a policy that no
// longer refers to it, so this can happen within one apply. The update does
// not create the policy again: a create has other defaults than an update, and
// what changed on the server after the plan is lost with the policy.
func (r *Policy) deletedWithExitNode(ctx context.Context, prior PolicyModel, err error, diags *diag.Diagnostics) bool {
	dest, ok := listElementObject(prior.Rules, 0).Attributes()["destination_resource"].(types.Object)
	if !netbird.IsNotFound(err) || !ok || objectStringAttr(dest, "type").ValueString() != exitNodeResourceType {
		return false
	}
	if _, err := (exitNodesAPI{r.client}).Get(ctx, objectStringAttr(dest, "id").ValueString()); !errors.Is(err, errExitNodeGone) {
		return false
	}
	diags.AddError("Policy deleted with its exit node",
		"NetBird deleted the policy together with the exit node it targeted, so there is nothing to update, and nothing was "+
			"written. Apply again: the refresh drops the policy from the state, and Terraform creates it from the "+
			"configuration alone. So first write every setting the policy needs into the configuration: both sides of the rule, "+
			"without which it is not created, and settings made outside the configuration, such as enabled = false, "+
			"source_posture_checks or a rule's authorized_groups, which otherwise get the defaults. The documentation of netbird_exit_node says how to replace an exit node together with its "+
			"policies in one apply.")
	return true
}
