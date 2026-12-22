// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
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

var _ resource.Resource = &AgentNetworkPolicy{}
var _ resource.ResourceWithImportState = &AgentNetworkPolicy{}
var _ resource.ResourceWithModifyPlan = &AgentNetworkPolicy{}

func NewAgentNetworkPolicy() resource.Resource {
	return &AgentNetworkPolicy{}
}

type AgentNetworkPolicy struct {
	client *netbird.AgentNetworkAPI
}

type AgentNetworkPolicyModel struct {
	Id                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	Description            types.String `tfsdk:"description"`
	Enabled                types.Bool   `tfsdk:"enabled"`
	SourceGroups           types.List   `tfsdk:"source_groups"`
	DestinationProviderIds types.List   `tfsdk:"destination_provider_ids"`
	GuardrailIds           types.List   `tfsdk:"guardrail_ids"`
	TokenLimit             types.Object `tfsdk:"token_limit"`
	BudgetLimit            types.Object `tfsdk:"budget_limit"`
}

type AgentNetworkTokenLimitModel struct {
	Enabled       types.Bool  `tfsdk:"enabled"`
	GroupCap      types.Int64 `tfsdk:"group_cap"`
	UserCap       types.Int64 `tfsdk:"user_cap"`
	WindowSeconds types.Int64 `tfsdk:"window_seconds"`
}

func (AgentNetworkTokenLimitModel) TFType() types.ObjectType {
	return types.ObjectType{AttrTypes: map[string]attr.Type{
		"enabled":        types.BoolType,
		"group_cap":      types.Int64Type,
		"user_cap":       types.Int64Type,
		"window_seconds": types.Int64Type,
	}}
}

type AgentNetworkBudgetLimitModel struct {
	Enabled       types.Bool    `tfsdk:"enabled"`
	GroupCapUsd   types.Float64 `tfsdk:"group_cap_usd"`
	UserCapUsd    types.Float64 `tfsdk:"user_cap_usd"`
	WindowSeconds types.Int64   `tfsdk:"window_seconds"`
}

func (AgentNetworkBudgetLimitModel) TFType() types.ObjectType {
	return types.ObjectType{AttrTypes: map[string]attr.Type{
		"enabled":        types.BoolType,
		"group_cap_usd":  types.Float64Type,
		"user_cap_usd":   types.Float64Type,
		"window_seconds": types.Int64Type,
	}}
}

func (r *AgentNetworkPolicy) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_network_policy"
}

func (r *AgentNetworkPolicy) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage Agent Network policies (access control + spend/token limits), see [NetBird Docs](https://docs.netbird.io/api/resources/agent-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Policy ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Display name for the policy",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Optional human-readable description. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the policy is enabled. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"source_groups": schema.ListAttribute{
				MarkdownDescription: "NetBird group IDs whose members may call the destination providers. Must contain at least one non-empty group ID.",
				Required:            true,
				ElementType:         types.StringType,
				Validators: []validator.List{
					listvalidator.NoNullValues(),
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
			},
			"destination_provider_ids": schema.ListAttribute{
				MarkdownDescription: "Agent Network provider IDs the source groups can reach. Must contain at least one non-empty provider ID.",
				Required:            true,
				ElementType:         types.StringType,
				Validators: []validator.List{
					listvalidator.NoNullValues(),
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
			},
			"guardrail_ids": schema.ListAttribute{
				MarkdownDescription: "Agent Network guardrail IDs attached to this policy. Left out of the configuration, a new object gets `[]` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.List{adoptEmptyStringList()},
				Validators: []validator.List{
					listvalidator.NoNullValues(),
					listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
			},
			"token_limit": agentNetworkTokenLimitAttribute("Per-policy token cap",
				"Tokens allowed per source group per window (0 = uncapped)"),
			"budget_limit": agentNetworkBudgetLimitAttribute("Per-policy USD spend cap",
				"USD allowed per source group per window (0 = uncapped)"),
		},
	}
}

func (r *AgentNetworkPolicy) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// zeroCap reports whether a cap is known to be zero. A null cap (left out of
// the configuration) is adopted, from the state or as 0 for a new limit, so
// in the configuration it is not known yet; the plan holds the adopted value.
// validateLimit skips the positive-cap check while a cap is not known.
func zeroCap[T int64 | float64](null, unknown bool, v T) bool {
	return !null && !unknown && v == 0
}

// validateLimit mirrors the server's validatePolicyLimits for one limit block.
// Every rule applies only when the limit is enabled, matching the API: a
// disabled limit may hold any values.
func validateLimit(limit types.Object, name string, capNames [2]string, diags *diag.Diagnostics) {
	if limit.IsNull() || limit.IsUnknown() {
		return
	}
	attrs := limit.Attributes()

	enabled, _ := attrs["enabled"].(types.Bool)
	if enabled.IsUnknown() || !enabled.ValueBool() {
		return
	}

	if w, ok := attrs["window_seconds"].(types.Int64); ok && !w.IsNull() && !w.IsUnknown() && w.ValueInt64() < 60 {
		diags.AddAttributeError(
			path.Root(name).AtName("window_seconds"),
			"Invalid "+name,
			fmt.Sprintf("%s.window_seconds must be at least 60 (one minute) when the limit is enabled, got %d.", name, w.ValueInt64()),
		)
	}

	// The server requires at least one positive cap and rejects negatives.
	var groupZero, userZero bool
	switch g := attrs[capNames[0]].(type) {
	case types.Int64:
		u, _ := attrs[capNames[1]].(types.Int64)
		groupZero, userZero = zeroCap(g.IsNull(), g.IsUnknown(), g.ValueInt64()), zeroCap(u.IsNull(), u.IsUnknown(), u.ValueInt64())
		checkNonNegativeInt64(g, name, capNames[0], diags)
		checkNonNegativeInt64(u, name, capNames[1], diags)
	case types.Float64:
		u, _ := attrs[capNames[1]].(types.Float64)
		groupZero, userZero = zeroCap(g.IsNull(), g.IsUnknown(), g.ValueFloat64()), zeroCap(u.IsNull(), u.IsUnknown(), u.ValueFloat64())
		checkNonNegativeFloat64(g, name, capNames[0], diags)
		checkNonNegativeFloat64(u, name, capNames[1], diags)
	}

	// A cap known only at apply may be positive: the check waits for it.
	if groupZero && userZero {
		diags.AddAttributeError(
			path.Root(name),
			"Invalid "+name,
			fmt.Sprintf("%s requires %s or %s to be greater than 0 when the limit is enabled. Caps default to 0 (uncapped), so at least one must be set explicitly.",
				name, capNames[0], capNames[1]),
		)
	}
}

func checkNonNegativeInt64(v types.Int64, block, attrName string, diags *diag.Diagnostics) {
	if !v.IsNull() && !v.IsUnknown() && v.ValueInt64() < 0 {
		diags.AddAttributeError(path.Root(block).AtName(attrName), "Invalid "+block,
			fmt.Sprintf("%s.%s must not be negative.", block, attrName))
	}
}

func checkNonNegativeFloat64(v types.Float64, block, attrName string, diags *diag.Diagnostics) {
	if !v.IsNull() && !v.IsUnknown() && v.ValueFloat64() < 0 {
		diags.AddAttributeError(path.Root(block).AtName(attrName), "Invalid "+block,
			fmt.Sprintf("%s.%s must not be negative.", block, attrName))
	}
}

// ModifyPlan surfaces the server's limit rules at plan time instead of
// letting them fail mid-apply. It checks the planned values, where a value
// left out of the configuration holds what it is adopted as, and never
// refuses a destroy, which a ValidateConfig check would.
func (r *AgentNetworkPolicy) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	validatePlannedAgentNetworkLimits(ctx, req, resp)
}

// agentNetworkPolicyDataSourceAPIToTerraform is agentNetworkPolicyAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func agentNetworkPolicyDataSourceAPIToTerraform(ctx context.Context, v *api.AgentNetworkPolicy, data *AgentNetworkPolicyModel) diag.Diagnostics {
	ret := agentNetworkPolicyAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.SourceGroups:           types.ListNull(types.StringType),
		&data.DestinationProviderIds: types.ListNull(types.StringType),
		&data.GuardrailIds:           types.ListNull(types.StringType),
	})...)
	return ret
}

func agentNetworkPolicyAPIToTerraform(ctx context.Context, p *api.AgentNetworkPolicy, data *AgentNetworkPolicyModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(p.Id)
	data.Name = types.StringValue(p.Name)
	data.Description = types.StringValue(p.Description)
	data.Enabled = types.BoolValue(p.Enabled)

	data.SourceGroups, d = apiOrderStringList(ctx, data.SourceGroups, p.SourceGroups)
	ret.Append(d...)
	data.DestinationProviderIds, d = apiOrderStringList(ctx, data.DestinationProviderIds, p.DestinationProviderIds)
	ret.Append(d...)
	data.GuardrailIds, d = apiOrderStringList(ctx, data.GuardrailIds, p.GuardrailIds)
	ret.Append(d...)

	data.TokenLimit, data.BudgetLimit, d = agentNetworkLimitsToTerraform(ctx, p.Limits)
	ret.Append(d...)
	return ret
}

func agentNetworkPolicyTerraformToRequest(ctx context.Context, data *AgentNetworkPolicyModel) (api.AgentNetworkPolicyRequest, diag.Diagnostics) {
	var ret diag.Diagnostics
	req := api.AgentNetworkPolicyRequest{
		Name:    data.Name.ValueString(),
		Enabled: data.Enabled.ValueBoolPointer(),
	}
	if !data.Description.IsNull() && !data.Description.IsUnknown() {
		req.Description = data.Description.ValueStringPointer()
	}

	var srcGroups []string
	ret.Append(data.SourceGroups.ElementsAs(ctx, &srcGroups, false)...)
	req.SourceGroups = srcGroups

	var destProviders []string
	ret.Append(data.DestinationProviderIds.ElementsAs(ctx, &destProviders, false)...)
	req.DestinationProviderIds = destProviders

	if !data.GuardrailIds.IsNull() && !data.GuardrailIds.IsUnknown() {
		var gids []string
		ret.Append(data.GuardrailIds.ElementsAs(ctx, &gids, false)...)
		req.GuardrailIds = &gids
	}

	limits := agentNetworkLimitsFromTerraform(data.TokenLimit, data.BudgetLimit)
	req.Limits = &limits
	return req, ret
}

func (r *AgentNetworkPolicy) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AgentNetworkPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	apiReq, d := agentNetworkPolicyTerraformToRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.CreatePolicy(ctx, apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating Agent Network Policy", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkPolicyAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkPolicyIDLists(p), agentNetworkPolicyPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *AgentNetworkPolicy) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AgentNetworkPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.GetPolicy(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error reading Agent Network Policy", err)
		return
	}
	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, agentNetworkPolicyIDLists(p), map[string]*types.List{"source_groups": &data.SourceGroups, "destination_provider_ids": &data.DestinationProviderIds, "guardrail_ids": &data.GuardrailIds}, req.State)...)
	resp.Diagnostics.Append(agentNetworkPolicyAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkPolicyIDLists(p), agentNetworkPolicyPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *AgentNetworkPolicy) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AgentNetworkPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if guardFromRead(ctx, "netbird_agent_network_policy", "Agent Network policy", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *AgentNetworkPolicyModel) (diag.Diagnostics, error) {
		p, err := r.client.GetPolicy(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "Agent Network policy", agentNetworkPolicyIDLists(p), agentNetworkPolicyPriorIDLists(ctx, live), req.State, &d) {
			return d, nil
		}
		return agentNetworkPolicyAPIToTerraform(ctx, p, live), nil
	}) {
		return
	}
	apiReq, d := agentNetworkPolicyTerraformToRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.UpdatePolicy(ctx, data.Id.ValueString(), apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Agent Network Policy", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkPolicyAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, agentNetworkPolicyIDLists(p), agentNetworkPolicyPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *AgentNetworkPolicy) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AgentNetworkPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A policy already removed out-of-band is not an error: the desired end
	// state (gone) is satisfied, so let the destroy succeed.
	if err := r.client.DeletePolicy(ctx, data.Id.ValueString()); err != nil && !netbird.IsNotFound(err) {
		addAPIError(&resp.Diagnostics, "Error deleting Agent Network Policy", err)
	}
}

func (r *AgentNetworkPolicy) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}

// agentNetworkPolicyIDLists are the policy's ID lists NetBird keeps in the
// order given, at their attributes.
func agentNetworkPolicyIDLists(p *api.AgentNetworkPolicy) []idListOrder {
	return []idListOrder{
		{path.Root("source_groups"), p.SourceGroups}, {path.Root("destination_provider_ids"), p.DestinationProviderIds},
		{path.Root("guardrail_ids"), p.GuardrailIds},
	}
}

// agentNetworkPolicyPriorIDLists are those lists as the state holds them.
func agentNetworkPolicyPriorIDLists(ctx context.Context, m *AgentNetworkPolicyModel) []idListOrder {
	return []idListOrder{
		{path.Root("source_groups"), listIDs(ctx, m.SourceGroups)}, {path.Root("destination_provider_ids"), listIDs(ctx, m.DestinationProviderIds)},
		{path.Root("guardrail_ids"), listIDs(ctx, m.GuardrailIds)},
	}
}
