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

var _ datasource.DataSourceWithConfigValidators = &RoutesDataSource{}

// NewRoutesDataSource returns the netbird_routes data source.
func NewRoutesDataSource() datasource.DataSource {
	return &RoutesDataSource{}
}

// RoutesDataSource lists the routes matching its filters.
type RoutesDataSource struct {
	client *netbird.Client
}

// RoutesModel describes the netbird_routes data model.
type RoutesModel struct {
	NetworkId types.String `tfsdk:"network_id"`
	Enabled   types.Bool   `tfsdk:"enabled"`
	Ids       types.List   `tfsdk:"ids"`
	Routes    []RouteModel `tfsdk:"routes"`
}

func (d *RoutesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_routes"
}

func (d *RoutesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the routes matching all the given filters (at least one). Unlike `netbird_route`, " +
			"matching nothing is not an error, and several routes with one network identifier (a high-availability " +
			"route) are all returned. Each route has the attributes of `netbird_route`, its lists sorted. " +
			"See [NetBird Docs](https://docs.netbird.io/how-to/routing-traffic-to-private-networks) for more information.",
		Attributes: map[string]schema.Attribute{
			"network_id": schema.StringAttribute{
				MarkdownDescription: "Only return routes with this network identifier",
				Optional:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Only return enabled (`true`) or disabled (`false`) routes",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching routes, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"routes": schema.ListNestedAttribute{
				MarkdownDescription: "Matching routes, sorted by ID, each as `netbird_route` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewRouteDataSource())},
			},
		},
	}
}

func (d *RoutesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
// return every route of the account.
func (d *RoutesDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("network_id"), path.MatchRoot("enabled"))}
}

func (d *RoutesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data RoutesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.NetworkId, data.Enabled) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (network_id, enabled)")
		return
	}
	routes, err := d.client.Routes.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Routes", err)
		return
	}
	var d2 diag.Diagnostics
	data.Routes, data.Ids, d2 = pluralItems(ctx, routes,
		func(r *api.Route) bool {
			return matchName(r.NetworkId, data.NetworkId) >= 0 && matchBool(r.Enabled, data.Enabled) >= 0
		},
		func(r *api.Route) string { return r.Id },
		func(ctx context.Context, r *api.Route, m *RouteModel) diag.Diagnostics {
			d := routeAPIToTerraform(ctx, r, m)
			// As netbird_route: no prior order to keep (#76).
			d.Append(keepSorted(ctx, map[*types.List]types.List{
				&m.Groups: types.ListNull(types.StringType), &m.PeerGroups: types.ListNull(types.StringType),
				&m.AccessControlGroups: types.ListNull(types.StringType), &m.Domains: types.ListNull(types.StringType),
			})...)
			return d
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
