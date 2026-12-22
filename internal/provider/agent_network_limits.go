// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"

	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The token and budget caps of an Agent Network policy and of a budget rule
// share one shape (AgentNetworkPolicyLimits) and the server's validation
// (validatePolicyLimits), so their schema, plan-time checks and mapping are
// shared too.

// agentNetworkTokenLimitAttribute is the token_limit attribute of a resource.
func agentNetworkTokenLimitAttribute(description, groupCap string) schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		MarkdownDescription: description + ". Left out of the configuration, a new object gets a disabled cap and " +
			"an existing one keeps the cap from the state the plan was made with; a change made in NetBird between " +
			"the plan and the apply stops the apply before it writes anything (run plan again). Set `enabled = false` " +
			"to turn it off.",
		Optional:      true,
		Computed:      true,
		PlanModifiers: []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
		Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the token limit is enforced. Left out of the configuration, a new object gets `false` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
			"group_cap": schema.Int64Attribute{
				MarkdownDescription: groupCap + ". Left out of the configuration, a new object gets `0` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{adoptInt64(0)},
			},
			"user_cap": schema.Int64Attribute{
				MarkdownDescription: "Tokens allowed per individual user per window (0 = uncapped). Left out of the configuration, a new object gets `0` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{adoptInt64(0)},
			},
			"window_seconds": schema.Int64Attribute{
				MarkdownDescription: "Reset frequency in seconds (minimum 60 when enabled). Left out of the configuration, a new object gets `2592000` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{adoptInt64(2592000)},
			},
		},
	}
}

// agentNetworkBudgetLimitAttribute is the budget_limit attribute of a
// resource.
func agentNetworkBudgetLimitAttribute(description, groupCap string) schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		MarkdownDescription: description + ". Left out of the configuration, a new object gets a disabled cap and " +
			"an existing one keeps the cap from the state the plan was made with; a change made in NetBird between " +
			"the plan and the apply stops the apply before it writes anything (run plan again). Set `enabled = false` " +
			"to turn it off.",
		Optional:      true,
		Computed:      true,
		PlanModifiers: []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
		Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the budget limit is enforced. Left out of the configuration, a new object gets `false` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
			"group_cap_usd": schema.Float64Attribute{
				MarkdownDescription: groupCap + ". Left out of the configuration, a new object gets `0` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Float64{adoptFloat64(0)},
			},
			"user_cap_usd": schema.Float64Attribute{
				MarkdownDescription: "USD allowed per user per window (0 = uncapped). Left out of the configuration, a new object gets `0` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Float64{adoptFloat64(0)},
			},
			"window_seconds": schema.Int64Attribute{
				MarkdownDescription: "Reset frequency in seconds (minimum 60 when enabled). Left out of the configuration, a new object gets `2592000` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{adoptInt64(2592000)},
			},
		},
	}
}

// agentNetworkTokenLimitDataSourceAttribute and
// agentNetworkBudgetLimitDataSourceAttribute are the data source forms.
func agentNetworkTokenLimitDataSourceAttribute(description string) dsschema.SingleNestedAttribute {
	return dsschema.SingleNestedAttribute{
		MarkdownDescription: description,
		Computed:            true,
		Attributes: map[string]dsschema.Attribute{
			"enabled":        dsschema.BoolAttribute{Computed: true},
			"group_cap":      dsschema.Int64Attribute{Computed: true},
			"user_cap":       dsschema.Int64Attribute{Computed: true},
			"window_seconds": dsschema.Int64Attribute{Computed: true},
		},
	}
}

func agentNetworkBudgetLimitDataSourceAttribute(description string) dsschema.SingleNestedAttribute {
	return dsschema.SingleNestedAttribute{
		MarkdownDescription: description,
		Computed:            true,
		Attributes: map[string]dsschema.Attribute{
			"enabled":        dsschema.BoolAttribute{Computed: true},
			"group_cap_usd":  dsschema.Float64Attribute{Computed: true},
			"user_cap_usd":   dsschema.Float64Attribute{Computed: true},
			"window_seconds": dsschema.Int64Attribute{Computed: true},
		},
	}
}

// validateAgentNetworkLimits surfaces the server's limit rules at plan time.
func validateAgentNetworkLimits(tokenLimit, budgetLimit types.Object, diags *diag.Diagnostics) {
	validateLimit(tokenLimit, "token_limit", [2]string{"group_cap", "user_cap"}, diags)
	validateLimit(budgetLimit, "budget_limit", [2]string{"group_cap_usd", "user_cap_usd"}, diags)
}

// validatePlannedAgentNetworkLimits runs validateAgentNetworkLimits on the
// planned token_limit and budget_limit. Destroy is never refused.
func validatePlannedAgentNetworkLimits(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var tokenLimit, budgetLimit types.Object
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("token_limit"), &tokenLimit)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("budget_limit"), &budgetLimit)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateAgentNetworkLimits(tokenLimit, budgetLimit, &resp.Diagnostics)
}

// agentNetworkLimitsToTerraform maps the server's limits to the token_limit
// and budget_limit objects.
func agentNetworkLimitsToTerraform(ctx context.Context, limits api.AgentNetworkPolicyLimits) (types.Object, types.Object, diag.Diagnostics) {
	var ret diag.Diagnostics
	tl := limits.TokenLimit
	token, d := types.ObjectValueFrom(ctx, AgentNetworkTokenLimitModel{}.TFType().AttrTypes, AgentNetworkTokenLimitModel{
		Enabled:       types.BoolValue(tl.Enabled),
		GroupCap:      types.Int64Value(tl.GroupCap),
		UserCap:       types.Int64Value(tl.UserCap),
		WindowSeconds: types.Int64Value(tl.WindowSeconds),
	})
	ret.Append(d...)
	bl := limits.BudgetLimit
	budget, d := types.ObjectValueFrom(ctx, AgentNetworkBudgetLimitModel{}.TFType().AttrTypes, AgentNetworkBudgetLimitModel{
		Enabled:       types.BoolValue(bl.Enabled),
		GroupCapUsd:   types.Float64Value(bl.GroupCapUsd),
		UserCapUsd:    types.Float64Value(bl.UserCapUsd),
		WindowSeconds: types.Int64Value(bl.WindowSeconds),
	})
	ret.Append(d...)
	return token, budget, ret
}

// agentNetworkLimitsFromTerraform maps token_limit and budget_limit to the
// request's limits; a null or unknown block sends the zero (disabled) limit.
func agentNetworkLimitsFromTerraform(tokenLimit, budgetLimit types.Object) api.AgentNetworkPolicyLimits {
	limits := api.AgentNetworkPolicyLimits{}
	if !tokenLimit.IsNull() && !tokenLimit.IsUnknown() {
		attrs := tokenLimit.Attributes()
		enabled, _ := attrs["enabled"].(types.Bool)
		groupCap, _ := attrs["group_cap"].(types.Int64)
		userCap, _ := attrs["user_cap"].(types.Int64)
		windowSeconds, _ := attrs["window_seconds"].(types.Int64)
		limits.TokenLimit = api.AgentNetworkPolicyTokenLimit{
			Enabled:       enabled.ValueBool(),
			GroupCap:      groupCap.ValueInt64(),
			UserCap:       userCap.ValueInt64(),
			WindowSeconds: windowSeconds.ValueInt64(),
		}
	}
	if !budgetLimit.IsNull() && !budgetLimit.IsUnknown() {
		attrs := budgetLimit.Attributes()
		enabled, _ := attrs["enabled"].(types.Bool)
		groupCapUsd, _ := attrs["group_cap_usd"].(types.Float64)
		userCapUsd, _ := attrs["user_cap_usd"].(types.Float64)
		windowSeconds, _ := attrs["window_seconds"].(types.Int64)
		limits.BudgetLimit = api.AgentNetworkPolicyBudgetLimit{
			Enabled:       enabled.ValueBool(),
			GroupCapUsd:   groupCapUsd.ValueFloat64(),
			UserCapUsd:    userCapUsd.ValueFloat64(),
			WindowSeconds: windowSeconds.ValueInt64(),
		}
	}
	return limits
}
