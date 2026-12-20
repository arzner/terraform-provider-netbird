// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ resource.Resource = &AgentNetworkBudgetRule{}
var _ resource.ResourceWithImportState = &AgentNetworkBudgetRule{}
var _ resource.ResourceWithValidateConfig = &AgentNetworkBudgetRule{}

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

// nonBlankText matches a value with a character other than white space; the
// server trims the name and the target IDs before it checks them.
var nonBlankText = regexp.MustCompile(`\S`)

func (r *AgentNetworkBudgetRule) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_network_budget_rule"
}

func (r *AgentNetworkBudgetRule) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	targetIDs := []validator.List{listvalidator.ValueStringsAre(stringvalidator.RegexMatches(nonBlankText, "must not be blank"))}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage an account-level Agent Network budget rule: token and spend caps bound to groups " +
			"and users that apply across all Agent Network policies, the lowest cap winning. With no target groups " +
			"and no target users, the rule applies to every caller. See [NetBird Docs](https://docs.netbird.io/api/resources/agent-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Budget rule ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Display name of the budget rule",
				Required:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(nonBlankText, "must not be blank")},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the rule is enforced",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"target_groups": schema.ListAttribute{
				MarkdownDescription: "NetBird group IDs the rule binds. NetBird does not check that they exist.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				Default:             listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators:          targetIDs,
			},
			"target_users": schema.ListAttribute{
				MarkdownDescription: "NetBird user IDs the rule binds directly. NetBird does not check that they exist.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				Default:             listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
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

// ValidateConfig surfaces the server's limit rules at plan time instead of
// letting them fail mid-apply.
func (r *AgentNetworkBudgetRule) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateAgentNetworkLimits(data.TokenLimit, data.BudgetLimit, &resp.Diagnostics)
}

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
// starts from an empty rule), so every field is sent.
func agentNetworkBudgetRuleRequest(ctx context.Context, data *AgentNetworkBudgetRuleModel) api.AgentNetworkBudgetRuleRequest {
	groups := stringListDefault(ctx, data.TargetGroups, []string{})
	users := stringListDefault(ctx, data.TargetUsers, []string{})
	return api.AgentNetworkBudgetRuleRequest{
		Name:         data.Name.ValueString(),
		Enabled:      data.Enabled.ValueBoolPointer(),
		TargetGroups: &groups,
		TargetUsers:  &users,
		Limits:       agentNetworkLimitsFromTerraform(data.TokenLimit, data.BudgetLimit),
	}
}

func (r *AgentNetworkBudgetRule) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	apiReq := agentNetworkBudgetRuleRequest(ctx, &data)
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
	resp.Diagnostics.Append(agentNetworkBudgetRuleAPIToTerraform(ctx, rule, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentNetworkBudgetRule) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	apiReq := agentNetworkBudgetRuleRequest(ctx, &data)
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
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
