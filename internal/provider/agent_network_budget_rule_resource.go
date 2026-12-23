// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ resource.Resource = &AgentNetworkBudgetRule{}
var _ resource.ResourceWithImportState = &AgentNetworkBudgetRule{}
var _ resource.ResourceWithModifyPlan = &AgentNetworkBudgetRule{}

func NewAgentNetworkBudgetRule() resource.Resource {
	return &AgentNetworkBudgetRule{}
}

// AgentNetworkBudgetRule manages an account-level Agent Network budget rule
// (/api/agent-network/budget-rules, NetBird 0.84 and 0.85 alike).
type AgentNetworkBudgetRule struct {
	client *netbird.AgentNetworkAPI
}

type AgentNetworkBudgetRuleModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Enabled      types.Bool   `tfsdk:"enabled"`
	TargetGroups types.List   `tfsdk:"target_groups"`
	TargetUsers  types.List   `tfsdk:"target_users"`
	TokenLimit   types.Object `tfsdk:"token_limit"`
	BudgetLimit  types.Object `tfsdk:"budget_limit"`
}

// nonBlankString refuses a value that is empty or only white space, as
// NetBird's strings.TrimSpace sees it (unicode.IsSpace, so U+00A0 counts).
type nonBlankString struct{}

func (nonBlankString) Description(context.Context) string         { return "must not be blank" }
func (nonBlankString) MarkdownDescription(context.Context) string { return "must not be blank" }

func (nonBlankString) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if strings.TrimSpace(req.ConfigValue.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Blank value",
			fmt.Sprintf("%s must not be blank or only white space.", req.Path))
	}
}

func (r *AgentNetworkBudgetRule) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_network_budget_rule"
}

func (r *AgentNetworkBudgetRule) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	// A null element would turn the list into a null in the request, which
	// NetBird reads as no targets: a rule for everyone.
	targetIDs := []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(nonBlankString{})}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage an account-level Agent Network budget rule: token and spend caps bound to groups " +
			"and users that apply across all Agent Network policies, the lowest cap winning. With no target groups " +
			"and no target users, the rule applies to every caller. A per-user cap (`user_cap`, `user_cap_usd`) " +
			"applies to every caller the rule applies to; a group cap (`group_cap`, `group_cap_usd`) only counts " +
			"against a target group the caller is in, so a rule without target groups enforces its per-user caps " +
			"alone. See [NetBird Docs](https://docs.netbird.io/api/resources/agent-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Budget rule ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Display name of the budget rule",
				Required:            true,
				Validators:          []validator.String{nonBlankString{}},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the rule is enforced. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"target_groups": schema.ListAttribute{
				MarkdownDescription: "NetBird group IDs the rule binds. NetBird does not check that they exist. Left out of the configuration, a new object gets `[]` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.List{adoptEmptyStringList()},
				Validators:          targetIDs,
			},
			"target_users": schema.ListAttribute{
				MarkdownDescription: "NetBird user IDs the rule binds directly. NetBird does not check that they exist. Left out of the configuration, a new object gets `[]` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.List{adoptEmptyStringList()},
				Validators:          targetIDs,
			},
			"token_limit": agentNetworkTokenLimitAttribute("Token cap of the rule",
				"Tokens allowed per target group per window (0 = uncapped)"),
			"budget_limit": agentNetworkBudgetLimitAttribute("USD spend cap of the rule",
				"USD allowed per target group per window (0 = uncapped)"),
		},
	}
}

func (r *AgentNetworkBudgetRule) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T.", req.ProviderData))
		return
	}
	r.client = client.AgentNetwork
}

// ModifyPlan surfaces the server's limit rules at plan time instead of
// letting them fail mid-apply. It checks the planned values, where a value
// left out of the configuration holds what it is adopted as, and never
// refuses a destroy, which a ValidateConfig check would.
func (r *AgentNetworkBudgetRule) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	validatePlannedAgentNetworkLimits(ctx, req, resp)
	if !req.Plan.Raw.IsNull() {
		resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), budgetRuleDuplicateLists)...)
	}
}

// budgetRuleDuplicateLists are the lists of an Agent Network budget rule duplicatesIntroduced checks (#254).
var budgetRuleDuplicateLists = stringLists("target_groups", "target_users")

// agentNetworkBudgetRuleAPIToTerraform maps a rule. NetBird stores the target
// lists in the order they are given, so the resource keeps that order
// (apiOrderStringList); the data source sorts them.
func agentNetworkBudgetRuleAPIToTerraform(ctx context.Context, rule *api.AgentNetworkBudgetRule, data *AgentNetworkBudgetRuleModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(rule.Id)
	data.Name = types.StringValue(rule.Name)
	data.Enabled = types.BoolValue(rule.Enabled)
	data.TargetGroups, d = apiOrderStringList(ctx, data.TargetGroups, nonNilStrings(rule.TargetGroups))
	ret.Append(d...)
	data.TargetUsers, d = apiOrderStringList(ctx, data.TargetUsers, nonNilStrings(rule.TargetUsers))
	ret.Append(d...)
	data.TokenLimit, data.BudgetLimit, d = agentNetworkLimitsToTerraform(ctx, rule.Limits)
	ret.Append(d...)
	return ret
}

// agentNetworkBudgetRuleIDLists are the rule's lists NetBird keeps in the
// order given, at their attributes (#254).
func agentNetworkBudgetRuleIDLists(r *api.AgentNetworkBudgetRule) []idListOrder {
	return []idListOrder{{path.Root("target_groups"), r.TargetGroups}, {path.Root("target_users"), r.TargetUsers}}
}

// agentNetworkBudgetRulePriorIDLists are those lists as the state holds them.
func agentNetworkBudgetRulePriorIDLists(ctx context.Context, m *AgentNetworkBudgetRuleModel) []idListOrder {
	return []idListOrder{{path.Root("target_groups"), listIDs(ctx, m.TargetGroups)}, {path.Root("target_users"), listIDs(ctx, m.TargetUsers)}}
}

// nonNilStrings is s, or an empty list for nil: the server answers [] for
// none, and the schema's default is [].
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// agentNetworkBudgetRuleRequest builds the request. An update replaces the
// whole rule, an enabled flag or target list left out included (the server
// starts from an empty one), so every field is sent, an empty list as [].
func agentNetworkBudgetRuleRequest(ctx context.Context, data *AgentNetworkBudgetRuleModel) (api.AgentNetworkBudgetRuleRequest, diag.Diagnostics) {
	var ret diag.Diagnostics
	targets := func(l types.List, at string) *[]string {
		p, d := stringListPointer(ctx, l, path.Root(at))
		ret.Append(d...)
		if p == nil || *p == nil {
			empty := []string{}
			return &empty
		}
		return p
	}
	req := api.AgentNetworkBudgetRuleRequest{
		Name:         data.Name.ValueString(),
		Enabled:      data.Enabled.ValueBoolPointer(),
		TargetGroups: targets(data.TargetGroups, "target_groups"),
		TargetUsers:  targets(data.TargetUsers, "target_users"),
		Limits:       agentNetworkLimitsFromTerraform(data.TokenLimit, data.BudgetLimit),
	}
	return req, ret
}

func (r *AgentNetworkBudgetRule) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, nil, budgetRuleDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}
	apiReq, d := agentNetworkBudgetRuleRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.CreateBudgetRule(ctx, apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating Agent Network Budget Rule", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkBudgetRuleAPIToTerraform(ctx, rule, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkBudgetRuleIDLists(rule), agentNetworkBudgetRulePriorIDLists(ctx, &data))...)
}

func (r *AgentNetworkBudgetRule) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.GetBudgetRule(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error reading Agent Network Budget Rule", err)
		return
	}
	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, agentNetworkBudgetRuleIDLists(rule), map[string]*types.List{"target_groups": &data.TargetGroups, "target_users": &data.TargetUsers})...)
	resp.Diagnostics.Append(agentNetworkBudgetRuleAPIToTerraform(ctx, rule, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkBudgetRuleIDLists(rule), agentNetworkBudgetRulePriorIDLists(ctx, &data))...)
}

func (r *AgentNetworkBudgetRule) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, budgetRuleDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}
	if guardFromRead(ctx, "netbird_agent_network_budget_rule", "Agent Network budget rule", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *AgentNetworkBudgetRuleModel) (diag.Diagnostics, error) {
		rule, err := r.client.GetBudgetRule(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "Agent Network budget rule", agentNetworkBudgetRuleIDLists(rule), agentNetworkBudgetRulePriorIDLists(ctx, live), &d) {
			return d, nil
		}
		return agentNetworkBudgetRuleAPIToTerraform(ctx, rule, live), nil
	}) {
		return
	}
	apiReq, d := agentNetworkBudgetRuleRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.UpdateBudgetRule(ctx, data.Id.ValueString(), apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Agent Network Budget Rule", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkBudgetRuleAPIToTerraform(ctx, rule, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkBudgetRuleIDLists(rule), agentNetworkBudgetRulePriorIDLists(ctx, &data))...)
}

func (r *AgentNetworkBudgetRule) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A rule already removed is gone, which is what the destroy asks for.
	if err := r.client.DeleteBudgetRule(ctx, data.Id.ValueString()); err != nil && !netbird.IsNotFound(err) {
		addAPIError(&resp.Diagnostics, "Error deleting Agent Network Budget Rule", err)
	}
}

func (r *AgentNetworkBudgetRule) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}
