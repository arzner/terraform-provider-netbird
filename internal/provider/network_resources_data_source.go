// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSource = &NetworkResourcesDataSource{}

// NewNetworkResourcesDataSource returns the netbird_network_resources data source.
func NewNetworkResourcesDataSource() datasource.DataSource {
	return &NetworkResourcesDataSource{}
}

// NetworkResourcesDataSource lists the resources of a network matching its
// filters.
type NetworkResourcesDataSource struct {
	client *netbird.Client
}

// NetworkResourcesModel describes the netbird_network_resources data model.
type NetworkResourcesModel struct {
	NetworkId types.String           `tfsdk:"network_id"`
	Name      types.String           `tfsdk:"name"`
	Type      types.String           `tfsdk:"type"`
	Enabled   types.Bool             `tfsdk:"enabled"`
	Ids       types.List             `tfsdk:"ids"`
	Resources []NetworkResourceModel `tfsdk:"resources"`
}

func (d *NetworkResourcesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_network_resources"
}

func (d *NetworkResourcesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the resources of a network matching all the given filters; without a filter, every " +
			"resource of the network. Matching nothing is not an error. Each resource has the attributes of " +
			"`netbird_network_resource`. See [NetBird Docs](https://docs.netbird.io/how-to/networks) for more information.",
		Attributes: map[string]schema.Attribute{
			"network_id": schema.StringAttribute{
				MarkdownDescription: "ID of the network whose resources are listed",
				Required:            true,
				Validators:          []validator.String{nonBlankString{}},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return resources with this name",
				Optional:            true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Only return resources of this type (`host`, `subnet` or `domain`)",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("host", "subnet", "domain")},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Only return enabled (`true`) or disabled (`false`) resources",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching resources, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"resources": schema.ListNestedAttribute{
				MarkdownDescription: "Matching resources, sorted by ID, each as `netbird_network_resource` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewNetworkResourceDataSource())},
			},
		},
	}
}

func (d *NetworkResourcesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *NetworkResourcesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data NetworkResourcesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The API lists resources per network; its account-wide listing does not
	// say which network a resource is in.
	resources, err := d.client.Networks.Resources(data.NetworkId.ValueString()).List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Network Resources", err)
		return
	}
	var d2 diag.Diagnostics
	data.Resources, data.Ids, d2 = pluralItems(ctx, resources,
		func(r *api.NetworkResource) bool {
			return matchName(r.Name, data.Name) >= 0 && matchString(string(r.Type), data.Type) >= 0 &&
				matchBool(r.Enabled, data.Enabled) >= 0
		},
		func(r *api.NetworkResource) string { return r.Id },
		func(ctx context.Context, r *api.NetworkResource, m *NetworkResourceModel) diag.Diagnostics {
			m.NetworkId = data.NetworkId
			return networkResourceAPIToTerraform(ctx, r, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
