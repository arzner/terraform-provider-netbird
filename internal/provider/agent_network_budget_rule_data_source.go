// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSource = &AgentNetworkBudgetRuleDataSource{}

func NewAgentNetworkBudgetRuleDataSource() datasource.DataSource {
	return &AgentNetworkBudgetRuleDataSource{}
}

type AgentNetworkBudgetRuleDataSource struct {
	client *netbird.AgentNetworkAPI
}

func (d *AgentNetworkBudgetRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_network_budget_rule"
}

func (d *AgentNetworkBudgetRuleDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Read an account-level Agent Network budget rule by ID or name.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Budget rule ID",
				Optional:            true,
				Computed:            true,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Display name of the budget rule",
				Optional:            true,
				Computed:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the rule is enforced",
				Computed:            true,
			},
			"target_groups": schema.ListAttribute{
				MarkdownDescription: "NetBird group IDs the rule binds, sorted",
				Computed:            true,
				ElementType:         types.StringType,
			},
			"target_users": schema.ListAttribute{
				MarkdownDescription: "NetBird user IDs the rule binds directly, sorted",
				Computed:            true,
				ElementType:         types.StringType,
			},
			"token_limit":  agentNetworkTokenLimitDataSourceAttribute("Token cap of the rule"),
			"budget_limit": agentNetworkBudgetLimitDataSourceAttribute("USD spend cap of the rule"),
		},
	}
}

func (d *AgentNetworkBudgetRuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T.", req.ProviderData))
		return
	}
	d.client = client.AgentNetwork
}

func (d *AgentNetworkBudgetRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data AgentNetworkBudgetRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Id, data.Name) == 0 {
		resp.Diagnostics.AddError("No selector", "Must set at least one of (id, name)")
		return
	}

	var found *api.AgentNetworkBudgetRule
	// A known id identifies the rule, so it is fetched directly; a name given
	// alongside must agree.
	if !data.Id.IsNull() && !data.Id.IsUnknown() {
		rule, err := d.client.GetBudgetRule(ctx, data.Id.ValueString())
		if err != nil {
			if netbird.IsNotFound(err) {
				resp.Diagnostics.AddError("No Match", "No Agent Network Budget Rule matched the given filters")
				return
			}
			addAPIError(&resp.Diagnostics, "Error reading Agent Network Budget Rule", err)
			return
		}
		if matchString(rule.Name, data.Name) < 0 {
			resp.Diagnostics.AddError("No Match", "No Agent Network Budget Rule matched the given filters")
			return
		}
		found = rule
	} else {
		rules, err := d.client.ListBudgetRules(ctx)
		if err != nil {
			addAPIError(&resp.Diagnostics, "Error listing Agent Network Budget Rules", err)
			return
		}
		for i := range rules {
			if matchString(rules[i].Name, data.Name) <= 0 {
				continue
			}
			if found != nil {
				resp.Diagnostics.AddError("Multiple Matches", "Data source matched more than one Agent Network Budget Rule")
				return
			}
			found = &rules[i]
		}
		if found == nil {
			resp.Diagnostics.AddError("No Match", "No Agent Network Budget Rule matched the given filters")
			return
		}
	}

	resp.Diagnostics.Append(agentNetworkBudgetRuleAPIToTerraform(ctx, found, &data)...)
	// No prior order to keep, and an index into a list keeps its meaning.
	resp.Diagnostics.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.TargetGroups: types.ListNull(types.StringType), &data.TargetUsers: types.ListNull(types.StringType),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
