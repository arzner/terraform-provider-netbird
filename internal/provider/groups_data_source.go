// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ datasource.DataSource = &GroupsDataSource{}

// NewGroupsDataSource returns the netbird_groups data source.
func NewGroupsDataSource() datasource.DataSource {
	return &GroupsDataSource{}
}

// GroupsModel describes the data source data model.
type GroupsModel struct {
	Name   types.String `tfsdk:"name"`
	Issued types.String `tfsdk:"issued"`
	Ids    types.List   `tfsdk:"ids"`
	Groups []GroupModel `tfsdk:"groups"`
}

// GroupsDataSource defines the data source implementation.
type GroupsDataSource struct {
	client *netbird.Client
}

// Metadata sets the data source type name.
func (d *GroupsDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_groups"
}

// Schema defines the netbird_groups filters and computed attributes.
func (d *GroupsDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "List Groups matching all the given filters",
		MarkdownDescription: "List Groups matching all the given filters (at least one). Unlike `netbird_group`, matching " +
			"nothing is not an error: an OIDC group that no member has logged in with yet simply is not returned. " +
			"See [NetBird Docs](https://docs.netbird.io/how-to/manage-network-access#groups) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return groups with this name. `\"\"` matches a group without a name, which JWT group sync creates from a group claim such as `[\"\"]`.",
				Optional:            true,
			},
			"issued": schema.StringAttribute{
				MarkdownDescription: "Only return groups issued by this source (`api`, `integration` or `jwt`)",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("api", "integration", "jwt")},
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching groups",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"groups": schema.ListNestedAttribute{
				MarkdownDescription: "Matching groups",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "Group ID",
							Computed:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "Group name identifier",
							Computed:            true,
						},
						"issued": schema.StringAttribute{
							MarkdownDescription: "Group issued by",
							Computed:            true,
						},
						"peers": schema.ListAttribute{
							MarkdownDescription: "List of peers ids",
							ElementType:         types.StringType,
							Computed:            true,
						},
						"resources": schema.ListAttribute{
							MarkdownDescription: "IDs of the group's resources: network resources, and peers NetBird holds as resources of type `peer`",
							ElementType:         types.StringType,
							Computed:            true,
						},
					},
				},
			},
		},
	}
}

// Configure stores the NetBird API client provided by the provider.
func (d *GroupsDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	d.client = client
}

// filterGroups keeps the groups matching every configured filter.
func filterGroups(groups []api.Group, data GroupsModel) []api.Group {
	filtered := make([]api.Group, 0, len(groups))
	for _, g := range groups {
		issued := ""
		if g.Issued != nil {
			issued = string(*g.Issued)
		}
		if matchName(g.Name, data.Name) < 0 || matchString(issued, data.Issued) < 0 {
			continue
		}
		filtered = append(filtered, g)
	}
	return filtered
}

// Read lists all groups, applies the configured filters, and sets the state.
func (d *GroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data GroupsModel

	// Read Terraform configuration data into the model
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if knownCount(data.Name, data.Issued) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, issued)")
		return
	}

	groups, err := d.client.Groups.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Groups", err)
		return
	}

	resp.Diagnostics.Append(groupsAPIToTerraform(ctx, filterGroups(groups, data), &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// groupsAPIToTerraform converts API groups into the Terraform groups list.
//
// The API returns groups in no defined order, so they are sorted by ID: an
// unchanged account gives the same list, and the same index, on every read.
func groupsAPIToTerraform(ctx context.Context, groups []api.Group, data *GroupsModel) diag.Diagnostics {
	var ret diag.Diagnostics
	groups = slices.Clone(groups)
	slices.SortFunc(groups, func(a, b api.Group) int { return compareIDs(a.Id, b.Id) })
	ids := make([]string, len(groups))
	data.Groups = make([]GroupModel, len(groups))
	for i := range groups {
		ids[i] = groups[i].Id
		ret.Append(groupDataSourceAPIToTerraform(ctx, &groups[i], &data.Groups[i])...)
	}
	l, diag := types.ListValueFrom(ctx, types.StringType, ids)
	ret.Append(diag...)
	data.Ids = l
	return ret
}

// ConfigValidators refuses a block without any selector at plan time, also
// when the read is deferred to apply.
func (d *GroupsDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("issued"))}
}

var _ datasource.DataSourceWithConfigValidators = &GroupsDataSource{}
