// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A policy that targets an exit node lives as long as the exit node: NetBird
// deletes the policies of an exit node with it (DeleteExitNode, v0.86.0), and
// Terraform destroys an exit node before it updates a policy that no longer
// refers to it. So an update that leaves an exit node can find the policy
// gone. It then creates the policy again, under a new ID. A replacement would
// not do: it interrupts a policy whose exit node stays, and it cannot follow
// a destination that is known only at the apply.

// exitNodeDestination is the ID of the exit node the first rule targets, and
// false when it targets something else. A policy has one rule here.
func exitNodeDestination(rules types.List) (string, bool) {
	dest, ok := listElementObject(rules, 0).Attributes()["destination_resource"].(types.Object)
	if !ok || objectStringAttr(dest, "type").ValueString() != exitNodeResourceType {
		return "", false
	}
	return objectStringAttr(dest, "id").ValueString(), true
}

// planIDOfPolicyLeavingExitNode plans the ID of a stored policy as unknown
// when the update may have to create the policy again: its destination is an
// exit node the plan does not keep for certain, as with another destination,
// one known only at the apply, or a rule list that is.
func (r *Policy) planIDOfPolicyLeavingExitNode(ctx context.Context, req resource.ModifyPlanRequest, planned types.List, resp *resource.ModifyPlanResponse) {
	var prior types.List
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("rule"), &prior)...)
	id, targets := exitNodeDestination(prior)
	if resp.Diagnostics.HasError() || !targets {
		return
	}
	was := listElementObject(prior, 0).Attributes()["destination_resource"]
	now := listElementObject(planned, 0).Attributes()["destination_resource"]
	if now != nil && was.Equal(now) && !r.keepsGoneExitNode(ctx, req, id) {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), types.StringUnknown())...)
}

// keepsGoneExitNode reports whether the configuration leaves both destination
// selectors out, which keeps the stored exit node, while that exit node is
// gone. Selectors known only at the apply can turn out so after the same apply
// destroyed the exit node; without a change in the plan Terraform would then
// call no update, and the apply would succeed with the policy gone. The
// update refuses the write instead (checkExitNodeDestination). A lookup that
// fails says nothing here.
func (r *Policy) keepsGoneExitNode(ctx context.Context, req resource.ModifyPlanRequest, id string) bool {
	if r.client == nil {
		return false
	}
	var configured types.List
	if d := req.Config.GetAttribute(ctx, path.Root("rule"), &configured); d.HasError() || configured.IsNull() || configured.IsUnknown() {
		return false
	}
	attrs := listElementObject(configured, 0).Attributes()
	for _, selector := range ruleSides[1] {
		if v := attrs[selector]; v == nil || !v.IsNull() {
			return false
		}
	}
	_, err := exitNodesAPI{r.client}.Get(ctx, id)
	return errors.Is(err, errExitNodeGone)
}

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
// NetBird's denial proves only that the API is there; a token may manage
// policies without reading exit nodes, so that is a warning.
func checkExitNodeDestination(ctx context.Context, client *netbird.Client, rules []api.PolicyRuleUpdate) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, rule := range rules {
		dest := rule.DestinationResource
		if dest == nil || dest.Type != api.ResourceTypeExitNode {
			continue
		}
		at := fmt.Sprintf("rule[%d].destination_resource", i)
		_, err := exitNodesAPI{client}.Get(ctx, dest.Id)
		var denial netbirdDenial
		switch {
		case err == nil:
		case isOutermost(err, &denial):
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

// goneWithExitNode returns nil when the exit node the stored policy targets is
// gone, which took the policy with it. Otherwise it returns the error for the
// policy's 404: while the exit node is there, someone else deleted the policy.
func (r *Policy) goneWithExitNode(ctx context.Context, prior PolicyModel, gone error) error {
	id, _ := exitNodeDestination(prior.Rules)
	_, err := exitNodesAPI{r.client}.Get(ctx, id)
	switch {
	case errors.Is(err, errExitNodeGone):
		return nil
	case err == nil:
		return gone
	}
	return withPrefix("the policy is gone, and checking whether its exit node is gone too failed", err)
}

// createAgain creates the planned policy after NetBird deleted the stored one
// with its exit node, and stores it under its new ID. Values the configuration
// leaves out are planned from the state already, but for an
// authorized_groups map the plan leaves unknown: an update takes it from the
// policy NetBird holds, and this takes it from the state, since a rule without
// it would let every user log in.
func (r *Policy) createAgain(ctx context.Context, policyReq api.PolicyUpdate, prior, data PolicyModel, private privateGetter, resp *resource.UpdateResponse) {
	stored, d := r.storedAuthorizedGroups(ctx, policyReq.Rules, prior, data, private)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(keepLiveAuthorizedGroups(netbirdSSHRules(policyReq.Rules), policyReq.Rules, data, prior, stored)...)
	resp.Diagnostics.Append(plannedKeyProblems(policyReq.Rules, func(int) bool { return false })...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, err := r.client.Policies.Create(ctx, policyReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating the policy again",
			withPrefix("NetBird deleted the policy with the exit node it targeted, and creating it again failed", err))
		return
	}
	resp.Diagnostics.Append(policyAPIToTerraform(ctx, policy, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	_, d = r.recordLocalUsersWritten(ctx, resp.Private, policy, data.Rules, false)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, policyStoredIDLists(policy), policyPriorIDLists(ctx, data))...)
	resp.Diagnostics.Append(missingPolicyIDs(policyReq.Rules, policyReq.SourcePostureChecks, policy)...)
}

// storedAuthorizedGroups is the policy as the state holds it, as far as the
// authorized_groups maps go. A map the request takes from it, unknown in the
// plan or kept by it, has to be NetBird's bytes: one the refresh recorded with
// others holds a name Terraform normalized, which would match another account.
func (r *Policy) storedAuthorizedGroups(ctx context.Context, rules []api.PolicyRuleUpdate, prior, planned PolicyModel, private privateGetter) (*api.Policy, diag.Diagnostics) {
	stored := &api.Policy{}
	for i := range prior.Rules.Elements() {
		rule := listElementObject(prior.Rules, i)
		groups, _ := stateAuthorizedGroups(ctx, rule.Attributes()["authorized_groups"])
		stored.Rules = append(stored.Rules, api.PolicyRule{Id: objectStringAttr(rule, "id").ValueStringPointer(), AuthorizedGroups: groups})
	}
	if isNilPrivate(private) {
		return stored, nil
	}
	record, diags := loadLocalUsersRecord(ctx, private)
	for i, rule := range stored.Rules {
		if i >= len(rules) || rules[i].Protocol != api.PolicyRuleUpdateProtocolNetbirdSsh || rule.Id == nil {
			continue
		}
		plannedGroups, _ := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if !plannedGroups.IsUnknown() && !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		if read, ok := record[*rule.Id]; ok && read.Read != localUsersDigest(rule.AuthorizedGroups) {
			diags.AddError("Local user name not representable",
				fmt.Sprintf("NetBird deleted the policy with the exit node it targeted. Its rule[%d].authorized_groups held a name or an order "+
					"the state does not hold as NetBird had it, so the provider did not create the policy again. Set authorized_groups in the "+
					"configuration, then run plan again.", i))
		}
	}
	return stored, diags
}
