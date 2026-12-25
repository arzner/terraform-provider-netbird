// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ datasource.DataSource = &ExitNodeDataSource{}

func NewExitNodeDataSource() datasource.DataSource {
	return &ExitNodeDataSource{}
}

// ExitNodeDataSource defines the data source implementation.
type ExitNodeDataSource struct {
	exitNodes exitNodesAPI
}

func (d *ExitNodeDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_exit_node"
}

func (d *ExitNodeDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Read exit node settings and metadata",
		MarkdownDescription: "Read an exit node, selected by `id`, `name` or both. Requires NetBird 0.86 or newer.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Exit node ID",
				Optional:            true,
				Computed:            true,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Exit node name, in the letter case NetBird has",
				Optional:            true,
				Computed:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Exit node description",
				Computed:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Exit node status. A disabled exit node is not distributed to any peer",
				Computed:            true,
			},
			"auto_apply": schema.BoolAttribute{
				MarkdownDescription: "Whether the exit node is selected automatically on the peers its policies allow. When `false`, users select it in the client",
				Computed:            true,
			},
			"peers": schema.SetNestedAttribute{
				MarkdownDescription: "Peers that route internet traffic for this exit node. NetBird can still list a peer here that was deleted together with its user",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"peer_id": schema.StringAttribute{
							MarkdownDescription: "ID of the peer",
							Computed:            true,
						},
						"metric": schema.Int32Attribute{
							MarkdownDescription: "Priority of the peer within the exit node. The enabled peer with the lowest metric is the primary",
							Computed:            true,
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Whether this peer routes traffic for the exit node",
							Computed:            true,
						},
					},
				},
			},
		},
	}
}

func (d *ExitNodeDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

	d.exitNodes = exitNodesAPI{client}
}

func (d *ExitNodeDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data ExitNodeModel

	// Read Terraform configuration data into the model
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if knownCount(data.Id, data.Name) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (id, name)")
		return
	}

	node := d.find(ctx, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(exitNodeAPIToTerraform(ctx, node, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// find fetches the exit node by its ID, when one is given, and by its name
// from the list otherwise; a name given beside the ID has to agree.
func (d *ExitNodeDataSource) find(ctx context.Context, data ExitNodeModel, diags *diag.Diagnostics) *api.ExitNode {
	const noMatch = "Exit node matching parameters not found"
	if !data.Id.IsNull() {
		node, err := d.exitNodes.Get(ctx, data.Id.ValueString())
		switch {
		case netbird.IsNotFound(err), err == nil && matchName(node.Name, data.Name) < 0:
			diags.AddError("No match", noMatch)
		case err != nil:
			addAPIError(diags, "Error getting exit node", err)
		}
		return node
	}

	nodes, err := d.exitNodes.List(ctx)
	if err != nil {
		addAPIError(diags, "Error listing exit nodes", err)
		return nil
	}
	var node *api.ExitNode
	for i := range nodes {
		if matchName(nodes[i].Name, data.Name) <= 0 {
			continue
		}
		if node != nil {
			diags.AddError("Multiple Matches", "data source cannot match multiple exit nodes")
			return nil
		}
		node = &nodes[i]
	}
	if node == nil {
		diags.AddError("No match", noMatch)
	}
	return node
}
