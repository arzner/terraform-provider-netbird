// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSourceWithConfigValidators = &PoliciesDataSource{}

// NewPoliciesDataSource returns the netbird_policies data source.
func NewPoliciesDataSource() datasource.DataSource {
	return &PoliciesDataSource{}
}

// PoliciesDataSource lists the policies matching its filters.
type PoliciesDataSource struct {
	client *netbird.Client
}

// PoliciesModel describes the netbird_policies data model.
type PoliciesModel struct {
	Name     types.String  `tfsdk:"name"`
	Enabled  types.Bool    `tfsdk:"enabled"`
	Ids      types.List    `tfsdk:"ids"`
	Policies []PolicyModel `tfsdk:"policies"`
}

func (d *PoliciesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policies"
}

func (d *PoliciesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the policies matching all the given filters (at least one). Unlike `netbird_policy`, " +
			"matching nothing is not an error. Each policy has the attributes of `netbird_policy`. " +
			"See [NetBird Docs](https://docs.netbird.io/how-to/manage-network-access#policies) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return policies with this name",
				Optional:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Only return enabled (`true`) or disabled (`false`) policies",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching policies, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"policies": schema.ListNestedAttribute{
				MarkdownDescription: "Matching policies, sorted by ID, each as `netbird_policy` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewPolicyDataSource())},
			},
		},
	}
}

func (d *PoliciesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData))
		return
	}
	d.client = client
}

// ConfigValidators refuses a block without any filter at plan time: it would
// return every policy of the account.
func (d *PoliciesDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("enabled"))}
}

func (d *PoliciesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data PoliciesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name, data.Enabled) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, enabled)")
		return
	}
	policies, err := d.client.Policies.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Policies", err)
		return
	}
	var d2 diag.Diagnostics
	data.Policies, data.Ids, d2 = pluralItems(ctx, policies,
		func(p *api.Policy) bool {
			return matchName(p.Name, data.Name) >= 0 && matchBool(p.Enabled, data.Enabled) >= 0
		},
		func(p *api.Policy) string { return stringOrEmpty(p.Id) },
		func(ctx context.Context, p *api.Policy, m *PolicyModel) diag.Diagnostics {
			return policyDataSourceAPIToTerraform(ctx, p, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
