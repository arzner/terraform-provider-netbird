// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/objectvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &Policy{}
var _ resource.ResourceWithImportState = &Policy{}
var _ resource.ResourceWithValidateConfig = &Policy{}
var _ resource.ResourceWithModifyPlan = &Policy{}

// sourcesWithoutAuthorizedUsers lists the source groups a non-empty
// authorized_groups has no entry for: the server requires one for each
// source of a netbird-ssh rule and accepts extra keys
// (policies_handler.go, v0.83.2 and v0.82.1). An empty map is not checked.
func sourcesWithoutAuthorizedUsers(sources *[]string, groups types.Map) []string {
	if sources == nil || groups.IsNull() || groups.IsUnknown() {
		return nil
	}
	entries := groups.Elements() // a copy on every call
	if len(entries) == 0 {
		return nil
	}
	var missing []string
	for _, s := range *sources {
		if _, ok := entries[s]; !ok {
			missing = append(missing, s)
		}
	}
	return missing
}

// ValidateConfig refuses null local users in authorized_groups and a
// source group a rule's configured sources list twice (sourceListedTwice,
// naming indexes only, unlike listvalidator.UniqueValues, which prints the
// value). The checks across attributes are made on the plan (ModifyPlan),
// where ignore_changes has already put back the values from the state; so
// is the source check again, for a repeat that only the plan shows.
func (r *Policy) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var rules types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rule"), &rules)...)
	if resp.Diagnostics.HasError() || rules.IsNull() || rules.IsUnknown() {
		return
	}
	resp.Diagnostics.Append(sourceListedTwice(rules, false)...)
	for i, e := range rules.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		groups, _ := attrs["authorized_groups"].(types.Map)
		if groups.IsNull() || groups.IsUnknown() {
			continue
		}
		at := path.Root("rule").AtListIndex(i).AtName("authorized_groups")
		for k, v := range groups.Elements() {
			if v.IsNull() {
				resp.Diagnostics.AddAttributeError(at.AtMapKey(k), "Local users required",
					"A null list would be stored as an empty one, which allows every local user; set the users, or [] to allow every local user.")
				continue
			}
			list, ok := v.(types.List)
			if !ok || list.IsUnknown() {
				continue
			}
			for j, u := range list.Elements() {
				if u.IsNull() {
					resp.Diagnostics.AddAttributeError(at.AtMapKey(k).AtListIndex(j), "Local user required",
						"A local user name cannot be null.")
				}
			}
		}
	}
}

// checkAuthorizedSources reports the known sources a non-empty
// authorized_groups has no entry for.
func checkAuthorizedSources(attrs map[string]attr.Value, at path.Path) diag.Diagnostics {
	var diags diag.Diagnostics
	groups, _ := attrs["authorized_groups"].(types.Map)
	sources, _ := attrs["sources"].(types.List)
	if sources.IsNull() || sources.IsUnknown() {
		return nil
	}
	var known []string
	for _, s := range sources.Elements() {
		if str, ok := s.(types.String); ok && !str.IsNull() && !str.IsUnknown() {
			known = append(known, str.ValueString())
		}
	}
	if missing := sourcesWithoutAuthorizedUsers(&known, groups); len(missing) > 0 {
		diags.AddAttributeError(at, "authorized_groups incomplete",
			fmt.Sprintf("The server needs an entry for every group in sources when authorized_groups is set; missing: %s.", strings.Join(missing, ", ")))
	}
	return diags
}

// ModifyPlan checks that a new rule has both sides, and authorized_groups
// against the planned rule: only for netbird-ssh, and with an entry for every
// source. The plan, not the configuration, holds what is sent: ignore_changes
// can keep a protocol or a source from the state.
func (r *Policy) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	if req.State.Raw.IsNull() {
		resp.Diagnostics.Append(checkRuleSides(ctx, req.Config)...)
	}
	var rules types.List
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("rule"), &rules)...)
	if resp.Diagnostics.HasError() || rules.IsNull() || rules.IsUnknown() {
		return
	}
	if !req.State.Raw.IsNull() {
		var prior types.List
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("rule"), &prior)...)
		if resp.Diagnostics.HasError() {
			return
		}
		resp.RequiresReplace.Append(exitNodeDestinationsLeft(prior, rules)...)
	}
	// What Create and Update refuse only warns here: the plan never fails
	// on it, so a replacement or a destroy is not blocked. The diagnostics
	// are not tied to the attribute, so Terraform does not print the
	// configuration line, which holds the resource ID, and does not point
	// at a value ignore_changes leaves out of the plan.
	for _, d := range policyPlanProblems(rules) {
		resp.Diagnostics.AddWarning(d.Summary(), d.Detail()+" The apply stops before writing such a policy.")
	}
	resp.Diagnostics.Append(policyResourceTypeWarnings(rules)...)
	for i, e := range rules.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		groups, _ := attrs["authorized_groups"].(types.Map)
		if groups.IsNull() || groups.IsUnknown() {
			continue
		}
		// The plan never fails on a key the apply refuses: Terraform also
		// plans the create of a replacement, and the refresh before a
		// destroy, with this, so it only warns.
		resp.Diagnostics.Append(keyNotNFCWarning(groups, i)...)
		at := path.Root("rule").AtListIndex(i).AtName("authorized_groups")
		// The schema refuses an empty key in the configuration; ignore_changes
		// can still keep one from the state. A map left out of the
		// configuration is the server's own and is sent back as it is.
		if _, ok := groups.Elements()[""]; ok && !authorizedGroupsLeftOut(ctx, req.Config, at) {
			resp.Diagnostics.AddAttributeError(at, "authorized_groups has an empty key",
				"A group ID cannot be empty: it names no group, so the server stores an entry no peer applies.")
		}
		protocol, _ := attrs["protocol"].(types.String)
		if !protocol.IsNull() && !protocol.IsUnknown() && protocol.ValueString() != "netbird-ssh" {
			resp.Diagnostics.AddAttributeError(at, "authorized_groups needs netbird-ssh",
				fmt.Sprintf("authorized_groups applies only to protocol netbird-ssh, and the server ignores it for %q.", protocol.ValueString()))
			continue
		}
		// With the protocol not known yet, only netbird-ssh can take the
		// map, so the source entries are checked already.
		resp.Diagnostics.Append(checkAuthorizedSources(attrs, at)...)
	}
}

// policyResourceTypes are the types NetBird v0.86.0 knows for the resource
// selector of a rule (ResourceType.Valid); v0.85.2 knows all but exit_node
// (checkExitNodeDestination). NetBird stores a selector of any type as given.
// A destination of another type can work by its network resource ID
// (ResourcePoliciesMap), but may be ignored: when another policy selects the
// same network resource, NetBird replaces the restored entry (decode.go), and
// a peer ID with another type reaches no peer. So the plan warns about it,
// without refusing it. Test_SpecConformance compares the table with the
// spec's enum.
var policyResourceTypes = acceptedStrings{values: []string{"domain", exitNodeResourceType, "host", "peer", "subnet"}}

// exitNodeResourceType is the type of a destination that is an exit node.
const exitNodeResourceType = string(api.ResourceTypeExitNode)

// policySourceResourceTypes are the types NetBird uses a source resource
// with: only a peer. For a source resource of another type it looks the
// source up in the rule's source groups, which a rule with a source
// resource has none of, so the plan warns about it.
var policySourceResourceTypes = acceptedStrings{values: []string{"peer"}}

// exitNodeDestinationsLeft returns the destination resources of the prior
// rules that are an exit node the plan does not keep: another resource, none,
// or one known only at the apply, as when the exit node itself is replaced.
// They force a replacement of the policy. NetBird deletes the policies of an
// exit node with it (DeleteExitNode, v0.86.0), and Terraform destroys an exit
// node before it updates a policy that no longer refers to it, so an update
// would find the policy gone. A replacement is ordered the other way round:
// the policy is destroyed first and created last. The plan cannot tell
// whether the exit node stays, so it replaces the policy then too.
func exitNodeDestinationsLeft(prior, planned types.List) path.Paths {
	var out path.Paths
	for i := range prior.Elements() {
		was, ok := listElementObject(prior, i).Attributes()["destination_resource"].(types.Object)
		if !ok || objectStringAttr(was, "type").ValueString() != exitNodeResourceType {
			continue
		}
		if now := listElementObject(planned, i).Attributes()["destination_resource"]; now == nil || !was.Equal(now) {
			out.Append(path.Root("rule").AtListIndex(i).AtName("destination_resource"))
		}
	}
	return out
}

// checkExitNodeDestination stops a write of a policy that targets an exit
// node on a server without exit nodes: one before v0.86 stores the policy
// without an error (policies_handler.go, v0.85.2), and it grants nothing. On
// v0.86 an ID that names no exit node is stored as well, which is a warning.
// Any other failure of the lookup, such as a token that may not read exit
// nodes, leaves the decision to the write.
func checkExitNodeDestination(ctx context.Context, client *netbird.Client, rules []api.PolicyRuleUpdate) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, rule := range rules {
		dest := rule.DestinationResource
		if dest == nil || dest.Type != api.ResourceTypeExitNode || dest.Id == "" {
			continue
		}
		_, err := exitNodesAPI{client}.Get(ctx, dest.Id)
		switch {
		case errors.Is(err, errNoExitNodes):
			addAPIError(&diags, "Exit node destination not supported by the server",
				withPrefix(fmt.Sprintf("rule[%d].destination_resource is an exit node, and nothing was written", i), err))
		case netbird.IsNotFound(err):
			diags.AddWarning("Exit node not found",
				fmt.Sprintf("NetBird has no exit node with the ID in rule[%d].destination_resource. It stores the policy without checking the ID, "+
					"and the policy grants nothing.", i))
		}
	}
	return diags
}

// policyResourceTypeRule is how the resource types are checked, for the
// schema descriptions.
const policyResourceTypeRule = "A `type` left null in a configured resource would be sent as `\"\"`, so the final plan, after `ignore_changes`, is checked: the plan may warn about it, and the apply stops before writing such a policy; it never fails the plan, so a replacement or a destroy is not blocked by it. " +
	"For a `-replace` or `replace_triggered_by`, Terraform may show only the diagnostics of the update it plans first, and a replacement whose new policy has a null `type` destroys the current one before the create is refused; set `lifecycle { create_before_destroy = true }` on a policy whose configuration relies on `ignore_changes` to keep the current one."

// policySelectorTypes calls visit with the path and the known type of each
// known resource selector of the planned rules: null for a type left null.
func policySelectorTypes(rules types.List, visit func(at string, side string, t types.String)) {
	if rules.IsNull() || rules.IsUnknown() {
		return
	}
	for i, e := range rules.Elements() {
		rule, ok := e.(types.Object)
		if !ok || rule.IsNull() || rule.IsUnknown() {
			continue
		}
		for _, side := range []string{"source_resource", "destination_resource"} {
			selector, ok := rule.Attributes()[side].(types.Object)
			if !ok || selector.IsNull() || selector.IsUnknown() {
				continue
			}
			t, ok := selector.Attributes()["type"].(types.String)
			if !ok || t.IsUnknown() {
				continue
			}
			visit(fmt.Sprintf("rule[%d].%s.type", i, side), side, t)
		}
	}
}

// policyPlanProblems lists what the request would send wrongly in the
// planned rules: a resource selector whose type is null, which the request
// sends as "" and the state then reads back as "" instead of null, and a
// source group listed twice (sourceListedTwice). The diagnostics name the
// attribute in the text and are not tied to it, so Terraform does not print
// the configuration line, which holds the resource ID. Unknown values pass.
func policyPlanProblems(rules types.List) diag.Diagnostics {
	var diags diag.Diagnostics
	policySelectorTypes(rules, func(at, _ string, t types.String) {
		if t.IsNull() {
			diags.AddError("Resource type required",
				fmt.Sprintf("%s is null: the request would send it as an empty type, which NetBird stores; set the type of the resource.", at))
		}
	})
	diags.Append(sourceListedTwice(rules, true)...)
	return diags
}

// sourceListedTwice reports a group the rules' sources list more than once,
// at its later index (#243): the configured rules (ValidateConfig) or, with
// planned, the planned ones. NetBird reports each source group once, so the
// rule would not read back as planned, and the apply would end with an
// inconsistent result after writing. ignore_changes on one index can plan a
// repeat the configuration does not have, when the group the state holds
// there is also configured at another index, and a group whose ID is
// unknown until the apply can turn out to repeat another; Create and Update
// then refuse it before the write. A replacement creates the policy from
// the configuration, so ignore_changes repeats nothing in it, but a repeat
// that shows only at the apply is refused after the current policy was
// destroyed, unless create_before_destroy is set. Destinations and
// source_posture_checks are not checked: NetBird keeps them as given,
// repeats included. Unknown values pass. The message names indexes, never
// the group.
func sourceListedTwice(rules types.List, planned bool) diag.Diagnostics {
	var diags diag.Diagnostics
	if rules.IsNull() || rules.IsUnknown() {
		return diags
	}
	for i := range rules.Elements() {
		sources, ok := listElementObject(rules, i).Attributes()["sources"].(types.List)
		if !ok || sources.IsNull() || sources.IsUnknown() {
			continue
		}
		first := map[string]int{}
		for j, e := range sources.Elements() {
			g, ok := e.(types.String)
			if !ok || g.IsNull() || g.IsUnknown() {
				continue
			}
			if k, seen := first[g.ValueString()]; seen {
				detail := fmt.Sprintf("rule[%[1]d].sources[%[2]d] is the group at rule[%[1]d].sources[%[3]d]: list each source group once. "+
					"NetBird reports each source group once, so the rule would not read back as configured.", i, j, k)
				if planned {
					detail = fmt.Sprintf("rule[%[1]d].sources[%[2]d] is the group at rule[%[1]d].sources[%[3]d] in the plan: list each source group once. "+
						"NetBird reports each source group once, so the rule would not read back as planned. With ignore_changes on "+
						"an index, the group the state holds there counts too.", i, j, k)
				}
				diags.AddError(sourceListedTwiceSummary, detail)
				continue
			}
			first[g.ValueString()] = j
		}
	}
	return diags
}

// sourceListedTwiceSummary is the summary of the provider's rule for a
// source group listed twice.
const sourceListedTwiceSummary = "Source group listed twice"

// policyResourceTypeWarnings warns about a resource selector of a type
// NetBird does not use it with, without repeating the value: a destination
// of a type it does not know, and a source of a type other than a peer.
// Neither is refused: NetBird stores both, and a destination of another type
// works by its resource ID.
func policyResourceTypeWarnings(rules types.List) diag.Diagnostics {
	var diags diag.Diagnostics
	policySelectorTypes(rules, func(at, side string, t types.String) {
		switch {
		case t.IsNull():
		case side == "source_resource" && !policySourceResourceTypes.accepts(t.ValueString()):
			diags.AddWarning("Source resource not used as a resource",
				fmt.Sprintf("%s is not %q: NetBird uses a source resource only as a peer, and for another type looks the source up in the rule's source groups, which a rule with a source resource has none of, so the rule may match no source.", at, policySourceResourceTypes.values[0]))
		case side == "destination_resource" && !policyResourceTypes.accepts(t.ValueString()):
			diags.AddWarning("Unknown resource type",
				fmt.Sprintf("%s is not one of the resource types %q. NetBird stores this type without checking it. A destination with an unknown type can work by network resource ID, but may be ignored, including when another policy selects the same resource. Set the resource's actual type. A future NetBird version may reject an unknown type.", at, policyResourceTypes.values))
		}
	})
	return diags
}

// ruleSides pairs the two selectors of each side of a rule.
var ruleSides = [][2]string{{"sources", "source_resource"}, {"destinations", "destination_resource"}}

// checkRuleSides reports the rules of a new policy whose configuration leaves
// both selectors of a side out: the server refuses a rule without a source or
// a destination (policies_handler.go, v0.83.2 and v0.84.1). Only policy
// creation is checked, and an unknown value can still be set at apply.
func checkRuleSides(ctx context.Context, config tfsdk.Config) diag.Diagnostics {
	var diags diag.Diagnostics
	if config.Raw.IsNull() {
		return nil
	}
	var rules types.List
	diags.Append(config.GetAttribute(ctx, path.Root("rule"), &rules)...)
	if diags.HasError() || rules.IsNull() || rules.IsUnknown() {
		return diags
	}
	for i, e := range rules.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		for _, side := range ruleSides {
			groups, res := attrs[side[0]], attrs[side[1]]
			if groups == nil || res == nil || !groups.IsNull() || !res.IsNull() {
				continue
			}
			diags.AddAttributeError(path.Root("rule").AtListIndex(i), "Rule needs "+side[0],
				fmt.Sprintf("Set %s or %s: the server refuses a rule without either.", side[0], side[1]))
		}
	}
	return diags
}

// keepStoredRuleSide plans the selectors of a rule side the configuration
// does not set. Optional and Computed, they would plan unknown on any update.
// While the configuration leaves both selectors of a side out, the stored ones
// are planned: a request without a selector for the side is refused by the
// server (policies_handler.go, v0.83.2 and v0.84.1). While it sets the other
// selector, this one is planned null, which is what the server reports and
// what it needs, since it refuses both selectors on one side.
type keepStoredRuleSide struct{}

func (keepStoredRuleSide) Description(context.Context) string {
	return "Keeps the stored selectors of a rule side while the configuration leaves both of them out, and plans a selector null while the configuration sets the other."
}

func (m keepStoredRuleSide) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (keepStoredRuleSide) PlanModifyList(ctx context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if !req.PlanValue.IsUnknown() {
		return
	}
	switch planRuleSide(ctx, req.Config, req.State, req.Path, &resp.Diagnostics) {
	case ruleSideStored:
		resp.PlanValue = req.StateValue
	case ruleSideNull:
		resp.PlanValue = types.ListNull(req.PlanValue.ElementType(ctx))
	}
}

func (keepStoredRuleSide) PlanModifyObject(ctx context.Context, req planmodifier.ObjectRequest, resp *planmodifier.ObjectResponse) {
	if !req.PlanValue.IsUnknown() {
		return
	}
	switch planRuleSide(ctx, req.Config, req.State, req.Path, &resp.Diagnostics) {
	case ruleSideStored:
		resp.PlanValue = req.StateValue
	case ruleSideNull:
		resp.PlanValue = types.ObjectNull(req.PlanValue.AttributeTypes(ctx))
	}
}

// ruleSidePlan is how keepStoredRuleSide plans a selector.
type ruleSidePlan int

const (
	// ruleSideUnknown leaves the planned value as it is.
	ruleSideUnknown ruleSidePlan = iota
	// ruleSideStored plans the stored value.
	ruleSideStored
	// ruleSideNull plans null.
	ruleSideNull
)

// planRuleSide decides how the selector at this path is planned. An
// unknown other selector could still resolve to null, so it decides nothing.
func planRuleSide(ctx context.Context, config tfsdk.Config, state tfsdk.State, at path.Path, diags *diag.Diagnostics) ruleSidePlan {
	if config.Raw.IsNull() {
		return ruleSideUnknown
	}
	rule := at.ParentPath()
	for _, side := range ruleSides {
		own, other := rule.AtName(side[0]), rule.AtName(side[1])
		if at.Equal(other) {
			own, other = other, own
		} else if !at.Equal(own) {
			continue
		}
		var ownValue, otherValue attr.Value
		diags.Append(config.GetAttribute(ctx, own, &ownValue)...)
		diags.Append(config.GetAttribute(ctx, other, &otherValue)...)
		if diags.HasError() || !ownValue.IsNull() || otherValue.IsUnknown() {
			return ruleSideUnknown
		}
		if !otherValue.IsNull() {
			return ruleSideNull
		}
		if state.Raw.IsNull() {
			return ruleSideUnknown
		}
		var storedGroups types.List
		var storedResource types.Object
		diags.Append(state.GetAttribute(ctx, rule.AtName(side[0]), &storedGroups)...)
		diags.Append(state.GetAttribute(ctx, rule.AtName(side[1]), &storedResource)...)
		if diags.HasError() {
			return ruleSideUnknown
		}
		// A rule beyond the stored ones reads as null in the state.
		if !storedGroups.IsNull() && !storedGroups.IsUnknown() ||
			!storedResource.IsNull() && !storedResource.IsUnknown() {
			return ruleSideStored
		}
		return ruleSideUnknown
	}
	return ruleSideUnknown
}

const keptAuthorizedGroupsHint = "authorized_groups is left out of the configuration or ignored, so the rule keeps the map the server has; set it to cover every source, or to {} to lift the restrictions."

// authorizedGroupsLeftOut reports whether the configuration leaves the map at
// this path out.
func authorizedGroupsLeftOut(ctx context.Context, config tfsdk.Config, at path.Path) bool {
	if config.Raw.IsNull() {
		return false
	}
	var groups types.Map
	if d := config.GetAttribute(ctx, at, &groups); d.HasError() {
		return false
	}
	return groups.IsNull()
}

// keepStoredAuthorizedGroups plans a left-out authorized_groups of a rule that
// stays netbird-ssh as the stored map. The update replaces the rule, and a
// request without the map lifts the SSH restrictions of the rule. A stored
// map without an entry for a planned source stays unknown: the update refuses
// it against the live map, while a replacement, planned first as an update,
// creates the new rule without one. So does a map while a source is unknown:
// the source known at apply could be one the map does not cover, and a map
// once planned known must stay known.
type keepStoredAuthorizedGroups struct{}

func (keepStoredAuthorizedGroups) Description(context.Context) string {
	return "Keeps the stored map while the configuration leaves it out and the rule stays netbird-ssh."
}

func (m keepStoredAuthorizedGroups) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (keepStoredAuthorizedGroups) PlanModifyMap(ctx context.Context, req planmodifier.MapRequest, resp *planmodifier.MapResponse) {
	if req.State.Raw.IsNull() || !req.ConfigValue.IsNull() || !req.PlanValue.IsUnknown() ||
		req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return
	}
	// The server keeps a map only on netbird-ssh rules; a rule that moves to
	// another protocol drops it. An unknown protocol is left to the update.
	var protocol types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, req.Path.ParentPath().AtName("protocol"), &protocol)...)
	if protocol.IsUnknown() || protocol.ValueString() != string(api.PolicyRuleProtocolNetbirdSsh) {
		return
	}
	var sources types.List
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, req.Path.ParentPath().AtName("sources"), &sources)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Plan modifiers see the plan before the others ran, so sources that
	// keepStoredRuleSide plans are still unknown here.
	sourcesPath := req.Path.ParentPath().AtName("sources")
	if sources.IsUnknown() {
		switch planRuleSide(ctx, req.Config, req.State, sourcesPath, &resp.Diagnostics) {
		case ruleSideStored:
			resp.Diagnostics.Append(req.State.GetAttribute(ctx, sourcesPath, &sources)...)
		case ruleSideNull:
			sources = types.ListNull(types.StringType)
		}
	}
	if resp.Diagnostics.HasError() || sources.IsUnknown() {
		return
	}
	var known []string
	for _, v := range sources.Elements() {
		str, ok := v.(types.String)
		if !ok || str.IsUnknown() {
			return
		}
		known = append(known, str.ValueString())
	}
	if len(sourcesWithoutAuthorizedUsers(&known, req.StateValue)) > 0 {
		return
	}
	resp.PlanValue = req.StateValue
}

const portStringRegex = "^([0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$"

func NewPolicy() resource.Resource {
	return &Policy{}
}

// Policy defines the resource implementation.
type Policy struct {
	client *netbird.Client
}

// PolicyModel describes the resource data model.
type PolicyModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Description         types.String `tfsdk:"description"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	SourcePostureChecks types.List   `tfsdk:"source_posture_checks"`
	Rules               types.List   `tfsdk:"rule"`
}

type PolicyRuleModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Description         types.String `tfsdk:"description"`
	Action              types.String `tfsdk:"action"`
	Protocol            types.String `tfsdk:"protocol"`
	Ports               types.List   `tfsdk:"ports"`
	PortRanges          types.List   `tfsdk:"port_ranges"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	Bidirectional       types.Bool   `tfsdk:"bidirectional"`
	Sources             types.List   `tfsdk:"sources"`
	SourceResource      types.Object `tfsdk:"source_resource"`
	Destinations        types.List   `tfsdk:"destinations"`
	DestinationResource types.Object `tfsdk:"destination_resource"`
	AuthorizedGroups    types.Map    `tfsdk:"authorized_groups"`
}

func (p PolicyRuleModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"id":          types.StringType,
			"name":        types.StringType,
			"description": types.StringType,
			"action":      types.StringType,
			"protocol":    types.StringType,
			"ports": types.ListType{
				ElemType: types.StringType,
			},
			"port_ranges": types.ListType{
				ElemType: PolicyRulePortRangeModel{}.TFType(),
			},
			"enabled":       types.BoolType,
			"bidirectional": types.BoolType,
			"sources": types.ListType{
				ElemType: types.StringType,
			},
			"source_resource": PolicyRuleResourceModel{}.TFType(),
			"destinations": types.ListType{
				ElemType: types.StringType,
			},
			"destination_resource": PolicyRuleResourceModel{}.TFType(),
			"authorized_groups": types.MapType{
				ElemType: types.ListType{ElemType: types.StringType},
			},
		},
	}
}

type PolicyRuleResourceModel struct {
	Id   types.String `tfsdk:"id"`
	Type types.String `tfsdk:"type"`
}

func (p PolicyRuleResourceModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"id":   types.StringType,
			"type": types.StringType,
		},
	}
}

type PolicyRulePortRangeModel struct {
	Start types.Int32 `tfsdk:"start"`
	End   types.Int32 `tfsdk:"end"`
}

func (p PolicyRulePortRangeModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"start": types.Int32Type,
			"end":   types.Int32Type,
		},
	}
}

func (r *Policy) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *Policy) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and Manage Policies",
		MarkdownDescription: "Create and Manage Policies, See [NetBird Docs](https://docs.netbird.io/how-to/manage-network-access#policies) for more information.",

		Blocks: map[string]schema.Block{
			"rule": schema.ListNestedBlock{
				Validators: []validator.List{listvalidator.SizeBetween(1, 1)},
				NestedObject: schema.NestedBlockObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "Policy ID",
							Computed:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "Policy Name",
							Required:            true,
						},
						"description": schema.StringAttribute{
							MarkdownDescription: "Policy description. Left out of the configuration, the rule has no description; one set in NetBird is removed by the next update of the policy.",
							Optional:            true,
						},
						"action": schema.StringAttribute{
							MarkdownDescription: "Policy Rule Action (accept|drop). Left out of the configuration, it is `accept`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             stringdefault.StaticString("accept"),
							Validators:          []validator.String{stringvalidator.OneOf("accept", "drop")},
						},
						"protocol": schema.StringAttribute{
							MarkdownDescription: "Policy Rule Protocol (tcp|udp|icmp|all|netbird-ssh). Left out of the configuration, it is `all`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             stringdefault.StaticString("all"),
							Validators:          []validator.String{stringvalidator.OneOf("tcp", "udp", "icmp", "all", "netbird-ssh")},
						},
						"ports": schema.ListAttribute{
							MarkdownDescription: "Policy Rule Ports (mutually exclusive with port_ranges). Left out, together with `port_ranges`, the rule applies to every port; ports set in NetBird are removed by the next update of the policy. NetBird keeps the ports in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there.",
							ElementType:         types.StringType,
							Optional:            true,
							Computed:            true,
							Validators:          []validator.List{listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("port_ranges")), listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.RegexMatches(regexp.MustCompile(portStringRegex), "Port outside range 0 to 65535"))},
						},
						"port_ranges": schema.ListNestedAttribute{
							MarkdownDescription: "Policy Rule Port Ranges (mutually exclusive with ports). Left out, together with `ports`, the rule applies to every port; port ranges set in NetBird are removed by the next update of the policy. NetBird keeps the ranges in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there.",
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"start": schema.Int32Attribute{
										Required:   true,
										Validators: []validator.Int32{int32validator.Between(0, 65535)},
									},
									"end": schema.Int32Attribute{
										Required:   true,
										Validators: []validator.Int32{int32validator.Between(0, 65535)},
									},
								},
							},
							Optional:   true,
							Computed:   true,
							Validators: []validator.List{listvalidator.NoNullValues(), listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("ports"))},
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Policy Rule Enabled. Left out of the configuration, it is `true`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(true),
						},
						"bidirectional": schema.BoolAttribute{
							MarkdownDescription: "Policy Rule Bidirectional. Left out of the configuration, it is `true`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(true),
						},
						"sources": schema.ListAttribute{
							MarkdownDescription: "Policy Rule Source Groups (mutually exclusive with source_resource). With `sources` and `source_resource` both left out of the configuration of an existing rule, the rule keeps its source selector. Each group can be listed once: NetBird reports a source group once however often it is listed, so the rule would not read back as planned. A group listed twice in the configuration is refused, naming the indexes, not the group. A group listed twice only in the final plan, after `ignore_changes`, is refused before the write (the plan may warn): `ignore_changes` on one index plans that when the group the state holds there is also configured at another index, and a group whose ID is known only at the apply can turn out to be listed twice. A replacement (`-replace`, `replace_triggered_by`, a tainted policy) creates the policy from the configuration, so `ignore_changes` repeats no group in it, whatever the plan of the update showed; but a repeat that shows only at the apply destroys the current policy before the create is refused. Set `lifecycle { create_before_destroy = true }` on a policy whose sources are known only at the apply to keep the current one in that case. NetBird keeps the IDs in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there.",
							ElementType:         types.StringType,
							Optional:            true,
							Computed:            true,
							Validators:          []validator.List{listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("source_resource")), listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
							PlanModifiers:       []planmodifier.List{keepStoredRuleSide{}},
						},
						"source_resource": schema.ObjectAttribute{
							MarkdownDescription: "Policy Rule Source Resource (mutually exclusive with sources). With `sources` and `source_resource` both left out of the configuration of an existing rule, the rule keeps its source selector. NetBird uses a source resource only of `type` `peer`: for another type it looks the source up in the rule's source groups, which a rule with a source resource has none of, so the plan warns about it. " + policyResourceTypeRule,
							AttributeTypes: map[string]attr.Type{
								"id":   types.StringType,
								"type": types.StringType,
							},
							Optional:      true,
							Computed:      true,
							Validators:    []validator.Object{objectvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("sources"))},
							PlanModifiers: []planmodifier.Object{keepStoredRuleSide{}},
						},
						"destinations": schema.ListAttribute{
							MarkdownDescription: "Policy Rule Destination Groups (mutually exclusive with destination_resource). With `destinations` and `destination_resource` both left out of the configuration of an existing rule, the rule keeps its destination selector. NetBird keeps the IDs in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there.",
							ElementType:         types.StringType,
							Optional:            true,
							Computed:            true,
							Validators:          []validator.List{listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("destination_resource")), listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
							PlanModifiers:       []planmodifier.List{keepStoredRuleSide{}},
						},
						"destination_resource": schema.ObjectAttribute{
							MarkdownDescription: "Policy Rule Destination Resource (mutually exclusive with destinations). With `destinations` and `destination_resource` both left out of the configuration of an existing rule, the rule keeps its destination selector. NetBird knows the `type` values `domain`, `exit_node`, `host`, `peer` and `subnet`, and stores another type without checking it; the plan warns about it: a destination with an unknown type can work by network resource ID, but may be ignored, including when another policy selects the same resource. Set the resource's actual type; a future NetBird version may reject an unknown type. With the type `exit_node` and the ID of a `netbird_exit_node`, the rule lets its sources use that exit node. Requires NetBird 0.86 or newer; on an older server the apply stops before it writes the policy, which that server would store without effect. NetBird takes such a rule only as the only one of its policy, which it always is here, and deletes the policy when the exit node is deleted. So a policy whose destination is an exit node is replaced, not updated, when that destination changes, also when the exit node itself is replaced and its new ID is known only at the apply: Terraform then deletes the policy before the exit node and creates it after the new one. " + policyResourceTypeRule,
							AttributeTypes: map[string]attr.Type{
								"id":   types.StringType,
								"type": types.StringType,
							},
							Optional:      true,
							Computed:      true,
							Validators:    []validator.Object{objectvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("destinations"))},
							PlanModifiers: []planmodifier.Object{keepStoredRuleSide{}},
						},
						"authorized_groups": schema.MapAttribute{
							MarkdownDescription: "Map of group IDs to the local users their members may log in as over SSH, as granted by this rule (other rules can grant more, such as an `accept` rule for protocol `all` to a peer with SSH enabled, and the destination applies these mappings only with SSH authentication on); an empty list allows every local user. When set and not empty, it needs an entry for every group in `sources`, and any other key authorizes its group's users too. Empty, or not set on a new rule, every active NetBird user (not only those in `sources`) may log in as any local user; left out of the configuration of an existing netbird-ssh rule, the map the rule has is kept, and `{}` lifts the restrictions. This decides who may log in, not which peers can connect, which the rule's sources and action decide. With the server and peers on one version, an enabled `drop` rule authorizes these logins on 0.83 but not on 0.84 and later, and with mixed versions the result can follow either, so do not rely on a `drop` rule to deny SSH logins; a temporary SSH access policy created by the server names its user itself, but an update through this resource drops that user (the policy API does not carry it), so do not manage such a policy here. With `ignore_changes` on `sources`, a forced replacement (`-replace`, `replace_triggered_by`) is planned first as an update that keeps the stored sources, so a non-empty map that omits a stored source is rejected during planning; take `sources` out of `ignore_changes` for that apply. An imported rule without restrictions reads this map as null (the server leaves an empty map out), so a configuration with `{}` plans one update that sends the same permissions. NetBird matches local user names against the peers' accounts by their bytes and keeps names and keys as given, while Terraform keeps every string in Unicode normal form C (NFC) by its own Unicode tables, which can differ from the provider's (each follows the Go version it is built with). A refresh reads the map as NetBird holds it, the names of each group in NetBird's order (which keeps them as given), so an index names the user NetBird holds there. NetBird does not store an update that only reorders a group's names (the apply warns \"Order not stored\"), so the next plan shows the reorder again: change the order together with another attribute, or use NetBird's order in the configuration. A refresh warns about a name or key not in NFC (such as a K written as U+212A KELVIN SIGN), with characters newer than the provider's tables, or with a run of 30 or more combining characters. An update whose plan keeps the map (left out, ignored, or as the state holds it) sends it as NetBird holds it, byte for byte. An update that changes the map stops before writing anything while NetBird holds such a name or key (\"Local user name not representable\"), as the state may show it with other bytes and NetBird would then match another account: correct the spelling in NetBird. Setting `{}`, which removes the whole map, also works, but an enabled rule without a map lets every active NetBird user log in as any local user: set `enabled = false` in the same apply, and `enabled = true` again with the new map in the next. An update whose plan keeps the map also stops when NetBird holds a key the state lacks that Terraform merged with another by its Unicode tables (\"Ambiguous authorized_groups keys in NetBird\"), and a create or update stops before writing a key not in NFC by the provider's tables, also one NetBird holds that the update would send as it is (correct it in NetBird). The plan warns about a planned key of that kind but does not fail, since Terraform plans the create of a replacement and the refresh before a destroy with it too: a replacement (`-replace`, `replace_triggered_by`) whose new policy has such a key deletes the current policy before its create is refused, unless `lifecycle { create_before_destroy = true }` is set, and with `ignore_changes` on the map the plan may not warn. An update that keeps the map and that NetBird answers with the map it sent returns the planned map, so a plan made by a CLI with other Unicode tables than the one that wrote the state applies consistently; the next refresh reads NetBird's bytes. An update also compares the map NetBird holds with the one the refresh its plan was made from read, by its bytes and in NetBird's order, and stops if it changed (\"Policy changed after the plan\"); for a rule that has or had a map, a state written by an older provider version, or changed by one since, first needs a refresh (\"Policy not recorded\"), unless the plan keeps the map while the state holds NetBird's, which is then sent as NetBird holds it. A provider and a CLI with different Unicode tables cannot confirm the state of a map NetBird holds with a key or name the CLI normalizes into a form that is neither NetBird's bytes nor their NFC by the provider's tables (with a character Unicode 16 or later composes or gave a combining class): an update then stops with \"Policy not recorded\", also after a refresh, and writes nothing (only one with `-refresh=false` whose record a build with the tables of the CLI wrote can still confirm the state, and then sends NetBird's bytes); correct the spelling in NetBird, or use a provider built with the Unicode tables of the CLI. Only applicable when protocol is `netbird-ssh`.",
							ElementType:         types.ListType{ElemType: types.StringType},
							Optional:            true,
							Computed:            true,
							// An empty key matches no group, and a peer reads a map
							// without groups as no restriction at all.
							// A null list, or a null in one, would fail the
							// conversion to the request.
							Validators: []validator.Map{
								mapvalidator.NoNullValues(),
								mapvalidator.ValueListsAre(listvalidator.NoNullValues()),
								mapvalidator.KeysAre(stringvalidator.LengthAtLeast(1)),
							},
							PlanModifiers: []planmodifier.Map{keepStoredAuthorizedGroups{}},
						},
					},
				},
			},
		},

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Policy ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Policy Name",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Policy Description. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Policy enabled. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true), boolplanmodifier.UseStateForUnknown()},
			},
			"source_posture_checks": schema.ListAttribute{
				MarkdownDescription: "Posture checks associated with policy. Left out of the configuration, a new policy gets none and an existing one keeps the ones it has (an update rebuilds the policy, so the provider sends them). `[]` removes them; NetBird reports none as absent, so after an import a configured `[]` takes one apply that leaves the membership unchanged. NetBird keeps the IDs in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{adoptNull(types.ListType{ElemType: types.StringType})},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
		},
	}
}

func (r *Policy) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

// policyDataSourceAPIToTerraform is policyAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func policyDataSourceAPIToTerraform(ctx context.Context, v *api.Policy, data *PolicyModel) diag.Diagnostics {
	ret := policyAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.SourcePostureChecks: types.ListNull(types.StringType),
	})...)
	var d diag.Diagnostics
	data.Rules, d = keepSortedIn(ctx, data.Rules, "sources")
	ret.Append(d...)
	data.Rules, d = keepSortedIn(ctx, data.Rules, "destinations")
	ret.Append(d...)
	data.Rules, d = keepSortedIn(ctx, data.Rules, "ports")
	ret.Append(d...)
	data.Rules, d = keepSortedIn(ctx, data.Rules, "port_ranges")
	ret.Append(d...)
	data.Rules, d = sortedLocalUsers(ctx, data.Rules)
	ret.Append(d...)
	return ret
}

func policyAPIToTerraform(ctx context.Context, policy *api.Policy, data *PolicyModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var diag diag.Diagnostics
	data.Id = types.StringValue(*policy.Id)
	data.Name = types.StringValue(policy.Name)
	data.Description = emptyAsPrior(data.Description, policy.Description)
	data.Enabled = types.BoolValue(policy.Enabled)
	// An update that only changes the list from none to [] is one the server
	// finds equal to the stored policy and does not write (Policy.Equal, v0.85.2),
	// so it keeps reporting null: a planned or stored [] stays.
	if policy.SourcePostureChecks == nil {
		data.SourcePostureChecks = emptyListAsPrior(data.SourcePostureChecks, types.StringType)
	} else {
		data.SourcePostureChecks, diag = apiOrderSubsetList(ctx, data.SourcePostureChecks, policy.SourcePostureChecks)
		ret.Append(diag...)
	}
	var rulesList []PolicyRuleModel
	for i, r := range policy.Rules {
		prior := listElementObject(data.Rules, i)
		ruleModel := PolicyRuleModel{
			Id:            types.StringValue(*r.Id),
			Name:          types.StringValue(r.Name),
			Action:        types.StringValue(string(r.Action)),
			Protocol:      types.StringValue(string(r.Protocol)),
			Enabled:       types.BoolValue(r.Enabled),
			Bidirectional: types.BoolValue(r.Bidirectional),
			Description:   emptyAsPrior(objectStringAttr(prior, "description"), r.Description),
		}
		if r.Sources != nil && len(*r.Sources) > 0 {
			var sources []string
			for _, v := range *r.Sources {
				sources = append(sources, v.Id)
			}
			ruleModel.Sources, diag = apiOrderSubsetList(ctx, objectListAttr(prior, "sources"), sources)
			ret.Append(diag...)
		} else {
			// The server reports no groups as null. Each side needs groups or a
			// resource (policies_handler.go, v0.84.1 and v0.83.2), so without a
			// resource the rule selects an empty group list.
			ruleModel.Sources = types.ListNull(types.StringType)
			if r.SourceResource == nil {
				ruleModel.Sources = types.ListValueMust(types.StringType, []attr.Value{})
			}
		}
		if r.Destinations != nil && len(*r.Destinations) > 0 {
			var destinations []string
			for _, v := range *r.Destinations {
				destinations = append(destinations, v.Id)
			}
			ruleModel.Destinations, diag = apiOrderSubsetList(ctx, objectListAttr(prior, "destinations"), destinations)
			ret.Append(diag...)
		} else {
			ruleModel.Destinations = types.ListNull(types.StringType)
			if r.DestinationResource == nil {
				ruleModel.Destinations = types.ListValueMust(types.StringType, []attr.Value{})
			}
		}
		// The server stores an empty ports or port_ranges list as none and
		// leaves it out (policies_handler.go, v0.85.2).
		if r.Ports != nil && len(*r.Ports) > 0 {
			ruleModel.Ports, diag = apiOrderStringList(ctx, objectListAttr(prior, "ports"), *r.Ports)
			ret.Append(diag...)
		} else {
			ruleModel.Ports = emptyListAsPrior(objectListAttr(prior, "ports"), types.StringType)
		}
		if r.PortRanges != nil && len(*r.PortRanges) > 0 {
			var portRanges []PolicyRulePortRangeModel
			for _, v := range *r.PortRanges {
				portRanges = append(portRanges, PolicyRulePortRangeModel{
					Start: types.Int32Value(int32(v.Start)),
					End:   types.Int32Value(int32(v.End)),
				})
			}
			ruleModel.PortRanges, diag = types.ListValueFrom(ctx, PolicyRulePortRangeModel{}.TFType(), portRanges)
			ret.Append(diag...)
			ruleModel.PortRanges, diag = apiOrderList(ctx, objectListAttr(prior, "port_ranges"), ruleModel.PortRanges)
			ret.Append(diag...)
		} else {
			ruleModel.PortRanges = emptyListAsPrior(objectListAttr(prior, "port_ranges"), PolicyRulePortRangeModel{}.TFType())
		}
		if r.SourceResource != nil {
			ruleModel.SourceResource, diag = types.ObjectValueFrom(ctx, PolicyRuleResourceModel{}.TFType().AttrTypes, PolicyRuleResourceModel{
				Id:   types.StringValue(r.SourceResource.Id),
				Type: types.StringValue(string(r.SourceResource.Type)),
			})
			ret.Append(diag...)
		} else {
			ruleModel.SourceResource = types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes)
		}
		if r.DestinationResource != nil {
			ruleModel.DestinationResource, diag = types.ObjectValueFrom(ctx, PolicyRuleResourceModel{}.TFType().AttrTypes, PolicyRuleResourceModel{
				Id:   types.StringValue(r.DestinationResource.Id),
				Type: types.StringValue(string(r.DestinationResource.Type)),
			})
			ret.Append(diag...)
		} else {
			ruleModel.DestinationResource = types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes)
		}
		mapElemType := types.ListType{ElemType: types.StringType}
		if r.AuthorizedGroups != nil && len(*r.AuthorizedGroups) > 0 {
			ret.Append(checkNFCKeys("authorized_groups", *r.AuthorizedGroups)...)
			mapValues := map[string]attr.Value{}
			for k, v := range *r.AuthorizedGroups {
				if v == nil {
					v = []string{} // every local user, as an empty list
				}
				// NetBird's names, as its bytes and in its order, which it
				// keeps as given, so an index names the user NetBird holds
				// there (#243); Terraform normalizes them with its own
				// tables.
				listVal, d := types.ListValueFrom(ctx, types.StringType, v)
				ret.Append(d...)
				mapValues[k] = listVal
			}
			ruleModel.AuthorizedGroups, diag = types.MapValue(mapElemType, mapValues)
			ret.Append(diag...)
		} else {
			// The server leaves an empty map out of the response: a planned
			// or stored empty map stays empty.
			ruleModel.AuthorizedGroups = types.MapNull(mapElemType)
			if priorGroups, ok := prior.Attributes()["authorized_groups"].(types.Map); ok && r.Protocol == api.PolicyRuleProtocolNetbirdSsh &&
				!priorGroups.IsNull() && !priorGroups.IsUnknown() && len(priorGroups.Elements()) == 0 {
				ruleModel.AuthorizedGroups = types.MapValueMust(mapElemType, map[string]attr.Value{})
			}
		}
		rulesList = append(rulesList, ruleModel)
	}

	data.Rules, diag = types.ListValueFrom(ctx, PolicyRuleModel{}.TFType(), rulesList)
	ret.Append(diag...)
	return ret
}

func policyRulesTerraformToAPI(ctx context.Context, data *PolicyModel) ([]api.PolicyRuleUpdate, diag.Diagnostics) {
	var rules []api.PolicyRuleUpdate
	var ret diag.Diagnostics
	for i, r := range data.Rules.Elements() {
		ruleObject, ok := r.(types.Object)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d] expected to be types.Object, found %T", i, r))
			return nil, ret
		}
		ruleAction, ok := ruleObject.Attributes()["action"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].action expected to be types.String, found %T", i, ruleObject.Attributes()["action"]))
			return nil, ret
		}
		ruleBidirectional, ok := ruleObject.Attributes()["bidirectional"].(types.Bool)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].bidirectional expected to be types.Bool, found %T", i, ruleObject.Attributes()["bidirectional"]))
			return nil, ret
		}
		ruleEnabled, ok := ruleObject.Attributes()["enabled"].(types.Bool)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].enabled expected to be types.Bool, found %T", i, ruleObject.Attributes()["enabled"]))
			return nil, ret
		}
		ruleName, ok := ruleObject.Attributes()["name"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].name expected to be types.String, found %T", i, ruleObject.Attributes()["name"]))
			return nil, ret
		}
		ruleProtocol, ok := ruleObject.Attributes()["protocol"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].protocol expected to be types.String, found %T", i, ruleObject.Attributes()["protocol"]))
			return nil, ret
		}
		ruleID, ok := ruleObject.Attributes()["id"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].id expected to be types.String, found %T", i, ruleObject.Attributes()["id"]))
			return nil, ret
		}
		rule := api.PolicyRuleUpdate{
			Id:            ruleID.ValueStringPointer(),
			Action:        api.PolicyRuleUpdateAction(ruleAction.ValueString()),
			Bidirectional: ruleBidirectional.ValueBool(),
			Enabled:       ruleEnabled.ValueBool(),
			Name:          ruleName.ValueString(),
			Protocol:      api.PolicyRuleUpdateProtocol(ruleProtocol.ValueString()),
		}
		if v, ok := ruleObject.Attributes()["description"].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
			rule.Description = v.ValueStringPointer()
		}
		if v, ok := ruleObject.Attributes()["destination_resource"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
			if _, ok := v.Attributes()["id"]; ok {
				rID, ok := v.Attributes()["id"].(types.String)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].destination_resource.id expected to be types.String, found %T", i, v.Attributes()["id"]))
					return nil, ret
				}
				rType, ok := v.Attributes()["type"].(types.String)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].destination_resource.type expected to be types.String, found %T", i, v.Attributes()["id"]))
					return nil, ret
				}
				rule.DestinationResource = &api.Resource{
					Id:   rID.ValueString(),
					Type: api.ResourceType(rType.ValueString()),
				}
			}
		}
		if v, ok := ruleObject.Attributes()["source_resource"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
			if _, ok := v.Attributes()["id"]; ok {
				rID, ok := v.Attributes()["id"].(types.String)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].source_resource.id expected to be types.String, found %T", i, v.Attributes()["id"]))
					return nil, ret
				}
				rType, ok := v.Attributes()["type"].(types.String)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].source_resource.type expected to be types.String, found %T", i, v.Attributes()["id"]))
					return nil, ret
				}
				rule.SourceResource = &api.Resource{
					Id:   rID.ValueString(),
					Type: api.ResourceType(rType.ValueString()),
				}
			}
		}
		if v, ok := ruleObject.Attributes()["sources"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var d diag.Diagnostics
			rule.Sources, d = stringListPointer(ctx, v, path.Root("rule").AtListIndex(i).AtName("sources"))
			if ret.Append(d...); d.HasError() {
				return nil, ret
			}
		}
		if v, ok := ruleObject.Attributes()["destinations"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var d diag.Diagnostics
			rule.Destinations, d = stringListPointer(ctx, v, path.Root("rule").AtListIndex(i).AtName("destinations"))
			if ret.Append(d...); d.HasError() {
				return nil, ret
			}
		}
		if v, ok := ruleObject.Attributes()["ports"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var d diag.Diagnostics
			rule.Ports, d = stringListPointer(ctx, v, path.Root("rule").AtListIndex(i).AtName("ports"))
			if ret.Append(d...); d.HasError() {
				return nil, ret
			}
		}
		if v, ok := ruleObject.Attributes()["port_ranges"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			portRanges := []api.RulePortRange{}
			for j, k := range v.Elements() {
				portRange, ok := k.(types.Object)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].port_ranges[%d] expected to be types.Object, found %T", i, j, k))
					return nil, ret
				}
				prStart, ok := portRange.Attributes()["start"].(types.Int32)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].port_ranges[%d].start expected to be types.Int32, found %T", i, j, portRange.Attributes()["start"]))
					return nil, ret
				}
				prEnd, ok := portRange.Attributes()["end"].(types.Int32)
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].port_ranges[%d].end expected to be types.Int32, found %T", i, j, portRange.Attributes()["end"]))
					return nil, ret
				}
				portRanges = append(portRanges, api.RulePortRange{
					Start: int(prStart.ValueInt32()),
					End:   int(prEnd.ValueInt32()),
				})
			}
			rule.PortRanges = &portRanges
		}
		if v, ok := ruleObject.Attributes()["authorized_groups"].(types.Map); ok && !v.IsNull() && !v.IsUnknown() {
			if ruleProtocol.ValueString() != "netbird-ssh" {
				ret.AddError("Invalid Configuration", fmt.Sprintf(`rule[%d]: "authorized_groups" can only be set when protocol is "netbird-ssh"`, i))
				return nil, ret
			}
			if missing := sourcesWithoutAuthorizedUsers(rule.Sources, v); len(missing) > 0 {
				ret.AddError("Invalid Configuration", fmt.Sprintf(`rule[%d]: authorized_groups needs an entry for every group in "sources"; missing: %s`, i, strings.Join(missing, ", ")))
				return nil, ret
			}
			ag := make(map[string][]string)
			for k, val := range v.Elements() {
				listVal, ok := val.(types.List)
				if ok && listVal.IsNull() {
					ret.AddError("Invalid Configuration", fmt.Sprintf(`rule[%d]: authorized_groups[%q] is null, which the server would store as every local user`, i, k))
					return nil, ret
				}
				if !ok {
					ret.AddError("Unexpected Value", fmt.Sprintf("data.Rules[%d].authorized_groups[%s] expected to be types.List, found %T", i, k, val))
					return nil, ret
				}
				// A list that does not convert (a null user) must not be sent:
				// the server reads an empty list as every local user.
				var users []string
				if d := listVal.ElementsAs(ctx, &users, false); d.HasError() {
					ret.Append(d...)
					return nil, ret
				}
				ag[k] = users
			}
			rule.AuthorizedGroups = &ag
		}

		rules = append(rules, rule)
	}

	return rules, ret
}

func (r *Policy) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data PolicyModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	// Refused before any API call, as ModifyPlan warned.
	if resp.Diagnostics.Append(policyPlanProblems(data.Rules)...); resp.Diagnostics.HasError() {
		return
	}

	rules, d := policyRulesTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	postureChecks, d := stringListPointer(ctx, data.SourcePostureChecks, path.Root("source_posture_checks"))
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	policyReq := api.PostApiPoliciesJSONRequestBody{
		Name:                data.Name.ValueString(),
		Description:         data.Description.ValueStringPointer(),
		Enabled:             data.Enabled.ValueBool(),
		SourcePostureChecks: postureChecks,
		Rules:               rules,
	}

	if d := plannedKeyProblems(rules, func(int) bool { return false }); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	if resp.Diagnostics.Append(checkExitNodeDestination(ctx, r.client, rules)...); resp.Diagnostics.HasError() {
		return
	}
	policy, err := r.client.Policies.Create(ctx, policyReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating policy", err)
		return
	}

	resp.Diagnostics.Append(policyAPIToTerraform(ctx, policy, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	_, d = r.recordLocalUsersWritten(ctx, resp.Private, policy, data.Rules, false)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, policyStoredIDLists(policy), policyPriorIDLists(ctx, data))...)
	resp.Diagnostics.Append(missingPolicyIDs(rules, policyReq.SourcePostureChecks, policy)...)
}

// recordLocalUsersWritten reads the policy back after a write and records
// its local user names (saveLocalUsersRead), bound to the rules of state,
// the rules written to the state, whose map the read back holds exactly, in
// its order. NetBird does not store an update that only reorders a group's
// names (Policy.Equal): the read back then holds the previous order, and the
// rule is recorded unbound, as the state holds an order NetBird did not
// store, which no record may back; the next refresh reads NetBird's order,
// and the plan shows the reorder again (#243). So is a rule another client
// changed between the write and the read. When the read fails it removes the
// record, so the next refresh reads NetBird's order and the next update
// without a refresh refuses. It returns the policy read back for the other
// checks of the write, nil when the read failed, which adds nothing else:
// the write itself succeeded. Without a private state it reads only when
// needRead, for those checks.
func (r *Policy) recordLocalUsersWritten(ctx context.Context, private privateSetter, written *api.Policy, state types.List, needRead bool) (*api.Policy, diag.Diagnostics) {
	if written == nil || written.Id == nil || isNilPrivate(private) && !needRead {
		return nil, nil
	}
	stored, err := r.client.Policies.Get(ctx, *written.Id)
	if err != nil {
		return nil, saveLocalUsersRead(ctx, private, nil, state)
	}
	return stored, saveLocalUsersRead(ctx, private, stored, state)
}

// policyRuleIDs is the ID of each rule of m, by index, "" where unknown.
func policyRuleIDs(m PolicyModel) []string {
	ids := make([]string, len(m.Rules.Elements()))
	for i := range ids {
		if id := objectStringAttr(listElementObject(m.Rules, i), "id"); !id.IsNull() && !id.IsUnknown() {
			ids[i] = id.ValueString()
		}
	}
	return ids
}

func (r *Policy) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data PolicyModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.IsNull() {
		return
	}

	policy, err := r.client.Policies.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting Policy", err)
		}
		return
	}

	resp.Diagnostics.Append(policyReadInNetBirdOrder(ctx, req.Private, policy, &data)...)
	resp.Diagnostics.Append(policyAPIToTerraform(ctx, policy, &data)...)
	resp.Diagnostics.Append(localUserNameWarnings(policy)...)
	resp.Diagnostics.Append(saveLocalUsersRead(ctx, resp.Private, policy, data.Rules)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, policyStoredIDLists(policy), policyPriorIDLists(ctx, data))...)
}

func (r *Policy) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, req.Private, resp)
}

// update is Update with the private state it reads the record of the local
// user names from (policyLocalUsersRecordKey), which a test provides as it
// cannot build the framework's.
func (r *Policy) update(ctx context.Context, req resource.UpdateRequest, private privateGetter, resp *resource.UpdateResponse) {
	var data PolicyModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	// Refused before any API call, as ModifyPlan warned.
	if resp.Diagnostics.Append(policyPlanProblems(data.Rules)...); resp.Diagnostics.HasError() {
		return
	}

	rules, d := policyRulesTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	postureChecks, d := stringListPointer(ctx, data.SourcePostureChecks, path.Root("source_posture_checks"))
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	policyReq := api.PolicyUpdate{
		Name:                data.Name.ValueString(),
		Description:         data.Description.ValueStringPointer(),
		Enabled:             data.Enabled.ValueBool(),
		SourcePostureChecks: postureChecks,
		Rules:               rules,
	}
	if resp.Diagnostics.Append(checkExitNodeDestination(ctx, r.client, rules)...); resp.Diagnostics.HasError() {
		return
	}

	var policy *api.Policy
	var err error
	var priorModel, plannedModel PolicyModel // of an update
	updated := false
	var reordered []idListOrder
	var usersReordered []localUsersReorder
	if data.Id.IsNull() || data.Id.IsUnknown() || data.Id.ValueString() == "" {
		if d := plannedKeyProblems(rules, func(int) bool { return false }); d.HasError() {
			resp.Diagnostics.Append(d...)
			return
		}
		policy, err = r.client.Policies.Create(ctx, policyReq)
	} else {
		var prior PolicyModel
		resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
		if resp.Diagnostics.HasError() {
			return
		}
		live, getErr := r.client.Policies.Get(ctx, data.Id.ValueString())
		if getErr != nil {
			addAPIError(&resp.Diagnostics, "Error reading Policy", getErr)
			return
		}
		// The local user names are compared with the record of the
		// refresh by their bytes: Terraform holds them in its own NFC, which
		// may not be the provider's, so the shared guard, which compares in
		// NFC, leaves them out.
		record, d := localUsersReadOf(ctx, private, prior.Rules, live)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() || localUsersChangedAfterPlan(record, rules, prior, data, live, &resp.Diagnostics) {
			return
		}
		// The rules are compared by rule ID. An authorized_groups map the
		// plan leaves unknown on a netbird-ssh rule is the server's, and
		// keepLiveAuthorizedGroups sends it as the server has it.
		liveModel := prior
		resp.Diagnostics.Append(policyAPIToTerraform(ctx, live, &liveModel)...)
		liveModel.Rules, d = withStoredAuthorizedGroups(ctx, liveModel.Rules, prior.Rules)
		resp.Diagnostics.Append(d...)
		guardReq := req
		guardReq.Plan, d = policyPlanAsSent(ctx, req.Plan, data)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() || guardChangedAfterPlan(ctx, "netbird_policy", "policy", guardReq, &liveModel, &resp.Diagnostics, changedAfterPlanOptions{}) ||
			idListsChangedAfterPlan(ctx, private, "policy", policyStoredIDLists(live), policyPriorIDLists(ctx, prior), &resp.Diagnostics) {
			return
		}
		// A changed map is refused while the live one holds a key or a
		// local user name the state may show with other bytes; a map the
		// plan keeps is sent as NetBird holds it, byte for byte.
		if d := localUsersNotVouched(prior, data, live); d.HasError() {
			resp.Diagnostics.Append(d...)
			return
		}
		sendLiveAuthorizedGroups(rules, prior, data, live)
		resp.Diagnostics.Append(keepLiveAuthorizedGroups(netbirdSSHRules(rules), rules, data, prior, live)...)
		if resp.Diagnostics.HasError() {
			return
		}
		// The keys of the request are checked as the result will be, also
		// those sent as NetBird holds them (a map kept or unknown).
		if d := plannedKeyProblems(rules, func(i int) bool {
			planned, _ := listElementObject(data.Rules, i).Attributes()["authorized_groups"].(types.Map)
			return planned.IsUnknown() || authorizedGroupsKept(prior, data, i)
		}); d.HasError() {
			resp.Diagnostics.Append(d...)
			return
		}
		priorModel, plannedModel, updated = prior, data, true
		reordered = reorderedIDLists(policyRequestIDLists(policyReq), policyStoredIDLists(live))
		usersReordered = reorderedLocalUsers(policyReq.Rules, policyRuleIDs(prior), live)
		policy, err = r.client.Policies.Update(ctx, data.Id.ValueString(), api.PutApiPoliciesPolicyIdJSONRequestBody(policyReq))
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Policy", err)
		return
	}

	resp.Diagnostics.Append(policyAPIToTerraform(ctx, policy, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if updated {
		data.Rules, d = keepPlannedAuthorizedGroups(ctx, data.Rules, rules, priorModel, plannedModel, policy)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	// One read after the write verifies the local users, and shows a new
	// order NetBird did not store, as the answer is the request. A failed
	// read warns about nothing, as the update itself succeeded, and removes
	// the records of the order.
	stored, d := r.recordLocalUsersWritten(ctx, resp.Private, policy, data.Rules, len(reordered) > 0 || len(usersReordered) > 0)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(missingPolicyIDs(rules, policyReq.SourcePostureChecks, policy)...)
	if len(reordered) == 0 && len(usersReordered) == 0 {
		resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, policyStoredIDLists(policy), policyPriorIDLists(ctx, data))...)
		return
	}
	var storedLists []idListOrder
	if stored != nil {
		storedLists = policyStoredIDLists(stored)
		orderNotStored(&resp.Diagnostics, keptPreviousOrder(reordered, storedLists), "netbird_policy", "policy",
			"To store the new order, change another attribute of the policy, such as its description, in the same apply, "+
				"or replace the policy.")
		localUsersOrderNotStored(&resp.Diagnostics, keptLocalUsersOrder(usersReordered, stored))
	}
	if len(reordered) == 0 {
		resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, policyStoredIDLists(policy), policyPriorIDLists(ctx, data))...)
		return
	}
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, writtenIDLists(policyRequestIDLists(policyReq), reordered, storedLists), policyPriorIDLists(ctx, data))...)
}

// policyReadInNetBirdOrder clears, before a refresh maps policy into data,
// the prior value of each list of policyStoredIDLists the order record does
// not back (idListsInNetBirdOrder), so that it is read in NetBird's order: a
// rule's lists by the index of the rule, as the mapping matches prior rules.
func policyReadInNetBirdOrder(ctx context.Context, private privateGetter, policy *api.Policy, data *PolicyModel) diag.Diagnostics {
	inOrder, diags := idListsInNetBirdOrder(ctx, private, policyStoredIDLists(policy), policyPriorIDLists(ctx, *data))
	if len(inOrder) == 0 {
		return diags
	}
	if inOrder[path.Root("source_posture_checks").String()] {
		data.SourcePostureChecks = types.ListNull(types.StringType)
	}
	if data.Rules.IsNull() || data.Rules.IsUnknown() {
		return diags
	}
	rules := slices.Clone(data.Rules.Elements())
	for i := range rules {
		rule := listElementObject(data.Rules, i)
		attrs := maps.Clone(rule.Attributes())
		changed := false
		for _, name := range []string{"sources", "destinations", "ports", "port_ranges"} {
			l, ok := attrs[name].(types.List)
			if ok && inOrder[path.Root("rule").AtListIndex(i).AtName(name).String()] {
				attrs[name], changed = types.ListNull(l.ElementType(ctx)), true
			}
		}
		if !changed {
			continue
		}
		obj, d := types.ObjectValue(rule.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		rules[i] = obj
	}
	l, d := types.ListValue(data.Rules.ElementType(ctx), rules)
	diags.Append(d...)
	if !d.HasError() {
		data.Rules = l
	}
	return diags
}

// policyPriorIDLists are policyStoredIDLists as the state holds them.
func policyPriorIDLists(ctx context.Context, m PolicyModel) []idListOrder {
	lists := []idListOrder{{path.Root("source_posture_checks"), listIDs(ctx, m.SourcePostureChecks)}}
	for i := range m.Rules.Elements() {
		rule := listElementObject(m.Rules, i)
		at := path.Root("rule").AtListIndex(i)
		lists = append(lists, idListOrder{at.AtName("sources"), listIDs(ctx, objectListAttr(rule, "sources"))},
			idListOrder{at.AtName("destinations"), listIDs(ctx, objectListAttr(rule, "destinations"))},
			idListOrder{at.AtName("ports"), listIDs(ctx, objectListAttr(rule, "ports"))},
			idListOrder{at.AtName("port_ranges"), statePortRanges(ctx, objectListAttr(rule, "port_ranges"))})
	}
	return lists
}

// policyRequestIDLists are the posture check and rule group IDs an update
// sends, at the attributes they map to.
func policyRequestIDLists(req api.PolicyUpdate) []idListOrder {
	var lists []idListOrder
	if req.SourcePostureChecks != nil {
		lists = append(lists, idListOrder{path.Root("source_posture_checks"), *req.SourcePostureChecks})
	}
	for i, rule := range req.Rules {
		at := path.Root("rule").AtListIndex(i)
		if rule.Sources != nil {
			lists = append(lists, idListOrder{at.AtName("sources"), *rule.Sources})
		}
		if rule.Destinations != nil {
			lists = append(lists, idListOrder{at.AtName("destinations"), *rule.Destinations})
		}
		if rule.Ports != nil {
			lists = append(lists, idListOrder{at.AtName("ports"), *rule.Ports})
		}
		if rule.PortRanges != nil {
			lists = append(lists, idListOrder{at.AtName("port_ranges"), apiPortRangeList(rule.PortRanges)})
		}
	}
	return lists
}

// policyStoredIDLists are policyRequestIDLists for a policy NetBird holds.
func policyStoredIDLists(p *api.Policy) []idListOrder {
	groupIDs := func(groups *[]api.GroupMinimum) []string {
		var ids []string
		if groups != nil {
			for _, g := range *groups {
				ids = append(ids, g.Id)
			}
		}
		return ids
	}
	lists := []idListOrder{{path.Root("source_posture_checks"), p.SourcePostureChecks}}
	for i, rule := range p.Rules {
		at := path.Root("rule").AtListIndex(i)
		lists = append(lists, idListOrder{at.AtName("sources"), groupIDs(rule.Sources)}, idListOrder{at.AtName("destinations"), groupIDs(rule.Destinations)})
		var ports []string
		if rule.Ports != nil {
			ports = *rule.Ports
		}
		lists = append(lists, idListOrder{at.AtName("ports"), ports}, idListOrder{at.AtName("port_ranges"), apiPortRangeList(rule.PortRanges)})
	}
	return lists
}

// A rule's ports and port ranges are kept in the order given as well and
// recorded with the ID lists (#243); a range is recorded as start-end.

// apiPortRangeList is the port ranges of a request or a policy NetBird
// holds, each as start-end, nil for none.
func apiPortRangeList(ranges *[]api.RulePortRange) []string {
	if ranges == nil {
		return nil
	}
	var out []string
	for _, r := range *ranges {
		out = append(out, fmt.Sprintf("%d-%d", r.Start, r.End))
	}
	return out
}

// statePortRanges is apiPortRangeList for the port ranges the state holds,
// nil for a null or unknown list.
func statePortRanges(ctx context.Context, l types.List) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var ranges []PolicyRulePortRangeModel
	if l.ElementsAs(ctx, &ranges, false).HasError() {
		return nil
	}
	out := make([]string, 0, len(ranges))
	for _, r := range ranges {
		out = append(out, fmt.Sprintf("%d-%d", r.Start.ValueInt32(), r.End.ValueInt32()))
	}
	return out
}

// withStoredAuthorizedGroups is the live rules with each rule's
// authorized_groups replaced by the stored rule's with the same ID, so that
// the shared guard leaves them to localUsersChangedAfterPlan.
func withStoredAuthorizedGroups(ctx context.Context, live, stored types.List) (types.List, diag.Diagnostics) {
	if live.IsNull() || live.IsUnknown() {
		return live, nil
	}
	byID := map[string]attr.Value{}
	for i := range stored.Elements() {
		rule := listElementObject(stored, i)
		if id := objectStringAttr(rule, "id"); !id.IsNull() && !id.IsUnknown() {
			byID[id.ValueString()] = rule.Attributes()["authorized_groups"]
		}
	}
	return withAuthorizedGroupsByID(ctx, live, byID)
}

// withAuthorizedGroupsByID is rules with the authorized_groups of each rule
// whose ID byID holds replaced by that value.
func withAuthorizedGroupsByID(ctx context.Context, live types.List, byID map[string]attr.Value) (types.List, diag.Diagnostics) {
	if live.IsNull() || live.IsUnknown() || len(byID) == 0 {
		return live, nil
	}
	rules := slices.Clone(live.Elements())
	var diags diag.Diagnostics
	for i := range rules {
		rule := listElementObject(live, i)
		groups, ok := byID[objectStringAttr(rule, "id").ValueString()]
		if !ok {
			continue
		}
		attrs := maps.Clone(rule.Attributes())
		attrs["authorized_groups"] = groups
		obj, d := types.ObjectValue(rule.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		rules[i] = obj
	}
	l, d := types.ListValue(live.ElementType(ctx), rules)
	diags.Append(d...)
	return l, diags
}

// missingPolicyIDs reports the group and posture check IDs a request sent that
// the policy the server answers with does not hold. The server stores a policy
// without the IDs that name no object (validatePolicy, v0.84.1 and v0.85.2), so
// the apply fails with the IDs named, after the state has taken the policy.
func missingPolicyIDs(rules []api.PolicyRuleUpdate, postureChecks *[]string, got *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	groupIDs := func(groups *[]api.GroupMinimum) []string {
		var ids []string
		if groups != nil {
			for _, g := range *groups {
				ids = append(ids, g.Id)
			}
		}
		return ids
	}
	report := func(at path.Path, summary, kind string, sent *[]string, stored []string) {
		if sent == nil {
			return
		}
		var missing []string
		for _, id := range *sent {
			if !slices.Contains(stored, id) && !slices.Contains(missing, id) {
				missing = append(missing, id)
			}
		}
		if len(missing) == 0 {
			return
		}
		detail := fmt.Sprintf("The server has no %s with the ID %s and stored the policy without it.", kind, missing[0])
		if len(missing) > 1 {
			detail = fmt.Sprintf("The server has no %ss with the IDs %s and stored the policy without them.", kind, strings.Join(missing, ", "))
		}
		diags.AddAttributeError(at, summary, detail+" Remove the IDs that name no object from the configuration or create the objects, then apply again.")
	}
	report(path.Root("source_posture_checks"), "Posture check not found", "posture check", postureChecks, got.SourcePostureChecks)
	for i, rule := range rules {
		if i >= len(got.Rules) {
			break
		}
		at := path.Root("rule").AtListIndex(i)
		report(at.AtName("sources"), "Group not found", "group", rule.Sources, groupIDs(got.Rules[i].Sources))
		report(at.AtName("destinations"), "Group not found", "group", rule.Destinations, groupIDs(got.Rules[i].Destinations))
	}
	return diags
}

// netbirdSSHRules lists the rules the update sends as netbird-ssh, the only
// protocol the server keeps authorized_groups for.
func netbirdSSHRules(rules []api.PolicyRuleUpdate) []int {
	var ssh []int
	for i, rule := range rules {
		if rule.Protocol == api.PolicyRuleUpdateProtocolNetbirdSsh {
			ssh = append(ssh, i)
		}
	}
	return ssh
}

// liveRuleByID returns the live rule with this stored ID, or nil.
func liveRuleByID(live *api.Policy, id types.String) *api.PolicyRule {
	if id.IsNull() || id.IsUnknown() {
		return nil
	}
	for j := range live.Rules {
		if l := &live.Rules[j]; l.Id != nil && *l.Id == id.ValueString() {
			return l
		}
	}
	return nil
}

// policyPlanAsSent is the plan as the update sends it, for the guard: an
// authorized_groups map the plan leaves unknown on a rule sent with another
// protocol than netbird-ssh is dropped by the request, so it is planned null;
// the server holding no map then loses nothing. On a netbird-ssh rule an
// unknown map is sent as the server has it (keepLiveAuthorizedGroups), and
// stays unknown.
func policyPlanAsSent(ctx context.Context, plan tfsdk.Plan, data PolicyModel) (tfsdk.Plan, diag.Diagnostics) {
	var diags diag.Diagnostics
	if data.Rules.IsNull() || data.Rules.IsUnknown() {
		return plan, diags
	}
	rules := slices.Clone(data.Rules.Elements())
	changed := false
	for i, r := range rules {
		rule, ok := r.(types.Object)
		if !ok || rule.IsNull() || rule.IsUnknown() {
			continue
		}
		attrs := rule.Attributes()
		groups, _ := attrs["authorized_groups"].(types.Map)
		protocol, _ := attrs["protocol"].(types.String)
		if !groups.IsUnknown() || protocol.IsUnknown() || protocol.ValueString() == string(api.PolicyRuleProtocolNetbirdSsh) {
			continue
		}
		attrs = maps.Clone(attrs)
		attrs["authorized_groups"] = types.MapNull(groups.ElementType(ctx))
		obj, d := types.ObjectValue(rule.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		rules[i], changed = obj, true
	}
	if !changed || diags.HasError() {
		return plan, diags
	}
	list, d := types.ListValue(data.Rules.ElementType(ctx), rules)
	diags.Append(d...)
	sent := data
	sent.Rules = list
	out := tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}
	diags.Append(out.Set(ctx, sent)...)
	return out, diags
}

// keepLiveAuthorizedGroups checks the listed rules against the live ones
// before the update, which replaces each rule with what the request carries.
// The live rule is the one with the stored rule ID; without it, nothing says
// which SSH restrictions the rule has, so the update stops. A map the plan
// leaves unknown is sent as the live one.
func keepLiveAuthorizedGroups(ssh []int, rules []api.PolicyRuleUpdate, plan, prior PolicyModel, live *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, i := range ssh {
		at := path.Root("rule").AtListIndex(i).AtName("authorized_groups")
		priorRule := listElementObject(prior.Rules, i)
		id := objectStringAttr(priorRule, "id")
		liveRule := liveRuleByID(live, id)
		if liveRule == nil {
			diags.AddAttributeError(at, "Policy rule changed after the plan",
				fmt.Sprintf("The server has no rule with the stored ID %s, so it is not known which SSH restrictions the rule keeps. Nothing was changed. Run plan again.", id))
			continue
		}
		var liveGroups map[string][]string
		if liveRule.AuthorizedGroups != nil && len(*liveRule.AuthorizedGroups) > 0 {
			liveGroups = *liveRule.AuthorizedGroups
		}
		// The changed-after-plan guard has stopped an update whose live map
		// the plan keeps but the server changed, so a planned map is sent as
		// planned.
		planned, _ := listElementObject(plan.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if !planned.IsUnknown() {
			continue
		}
		if len(liveGroups) == 0 {
			continue
		}
		var missing []string
		if rules[i].Sources != nil {
			for _, s := range *rules[i].Sources {
				if _, ok := liveGroups[s]; !ok {
					missing = append(missing, s)
				}
			}
		}
		if len(missing) > 0 {
			diags.AddAttributeError(at, "authorized_groups incomplete",
				fmt.Sprintf("The server needs an entry for every group in sources when authorized_groups is set; missing: %s. %s Nothing was changed.",
					strings.Join(missing, ", "), keptAuthorizedGroupsHint))
			continue
		}
		kept := maps.Clone(liveGroups)
		rules[i].AuthorizedGroups = &kept
	}
	return diags
}

func (r *Policy) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data PolicyModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.Policies.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting Policy", err)
	}
}

func (r *Policy) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}
