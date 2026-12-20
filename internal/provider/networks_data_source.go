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

var _ datasource.DataSourceWithConfigValidators = &NetworksDataSource{}

// NewNetworksDataSource returns the netbird_networks data source.
func NewNetworksDataSource() datasource.DataSource {
	return &NetworksDataSource{}
}

// NetworksDataSource lists the networks matching its filters.
type NetworksDataSource struct {
	client *netbird.Client
}

// NetworksModel describes the netbird_networks data model.
type NetworksModel struct {
	Name     types.String   `tfsdk:"name"`
	Ids      types.List     `tfsdk:"ids"`
	Networks []NetworkModel `tfsdk:"networks"`
}

func (d *NetworksDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_networks"
}

func (d *NetworksDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the networks matching the given filter. Unlike `netbird_network`, matching nothing is " +
			"not an error, and several networks with one name are all returned. Each network has the attributes of " +
			"`netbird_network`. See [NetBird Docs](https://docs.netbird.io/how-to/networks) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return networks with this name",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching networks, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"networks": schema.ListNestedAttribute{
				MarkdownDescription: "Matching networks, sorted by ID, each as `netbird_network` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewNetworkDataSource())},
			},
		},
	}
}

func (d *NetworksDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

// ConfigValidators refuses a block without a filter at plan time: it would
// return every network of the account.
func (d *NetworksDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"))}
}

func (d *NetworksDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data NetworksModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name)")
		return
	}
	networks, err := d.client.Networks.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Networks", err)
		return
	}
	var d2 diag.Diagnostics
	data.Networks, data.Ids, d2 = pluralItems(ctx, networks,
		func(n *api.Network) bool { return matchName(n.Name, data.Name) >= 0 },
		func(n *api.Network) string { return n.Id },
		func(ctx context.Context, n *api.Network, m *NetworkModel) diag.Diagnostics {
			return networkAPIToTerraform(ctx, n, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
