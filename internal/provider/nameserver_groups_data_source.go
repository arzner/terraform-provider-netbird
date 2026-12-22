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

var _ datasource.DataSourceWithConfigValidators = &NameserverGroupsDataSource{}

// NewNameserverGroupsDataSource returns the netbird_nameserver_groups data source.
func NewNameserverGroupsDataSource() datasource.DataSource {
	return &NameserverGroupsDataSource{}
}

// NameserverGroupsDataSource lists the nameserver groups matching its filters.
type NameserverGroupsDataSource struct {
	client *netbird.Client
}

// NameserverGroupsModel describes the netbird_nameserver_groups data model.
type NameserverGroupsModel struct {
	Name             types.String           `tfsdk:"name"`
	Enabled          types.Bool             `tfsdk:"enabled"`
	Ids              types.List             `tfsdk:"ids"`
	NameserverGroups []NameserverGroupModel `tfsdk:"nameserver_groups"`
}

func (d *NameserverGroupsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_nameserver_groups"
}

func (d *NameserverGroupsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *NameserverGroupsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the nameserver groups matching all the given filters (at least one). Unlike `netbird_nameserver_group`, matching nothing is not an error. Each group has the attributes of `netbird_nameserver_group`. See [NetBird Docs](https://docs.netbird.io/how-to/manage-dns-in-your-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return nameserver groups with this name",
				Optional:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Only return enabled (`true`) or disabled (`false`) nameserver groups",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching nameserver groups, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"nameserver_groups": schema.ListNestedAttribute{
				MarkdownDescription: "Matching nameserver groups, sorted by ID, each as `netbird_nameserver_group` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewNameserverGroupDataSource())},
			},
		},
	}
}

// ConfigValidators refuses a block without any filter at plan time: it would
// return every nameserver group of the account.
func (d *NameserverGroupsDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("enabled"))}
}

func (d *NameserverGroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data NameserverGroupsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name, data.Enabled) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, enabled)")
		return
	}
	objects, err := d.client.DNS.ListNameserverGroups(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing NameserverGroups", err)
		return
	}
	var d2 diag.Diagnostics
	data.NameserverGroups, data.Ids, d2 = pluralItems(ctx, objects,
		func(o *api.NameserverGroup) bool {
			return matchName(o.Name, data.Name) >= 0 && matchBool(o.Enabled, data.Enabled) >= 0
		},
		func(o *api.NameserverGroup) string { return o.Id },
		func(ctx context.Context, o *api.NameserverGroup, m *NameserverGroupModel) diag.Diagnostics {
			return nameserverGroupDataSourceAPIToTerraform(ctx, o, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
