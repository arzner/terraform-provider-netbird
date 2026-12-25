// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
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

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &ExitNode{}
var _ resource.ResourceWithImportState = &ExitNode{}

func NewExitNode() resource.Resource {
	return &ExitNode{}
}

// ExitNode defines the resource implementation.
type ExitNode struct {
	exitNodes exitNodesAPI
}

// ExitNodeModel describes the resource data model.
type ExitNodeModel struct {
	Id          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	AutoApply   types.Bool   `tfsdk:"auto_apply"`
	Peers       types.Set    `tfsdk:"peers"`
}

// ExitNodePeerModel is a routing peer of an exit node. NetBird sorts the
// peers by metric and refuses one listed twice (ExitNode.Validate, v0.86.0),
// so they are a set.
type ExitNodePeerModel struct {
	PeerId  types.String `tfsdk:"peer_id"`
	Metric  types.Int32  `tfsdk:"metric"`
	Enabled types.Bool   `tfsdk:"enabled"`
}

func (p ExitNodePeerModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"peer_id": types.StringType,
			"metric":  types.Int32Type,
			"enabled": types.BoolType,
		},
	}
}

func (r *ExitNode) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_exit_node"
}

func (r *ExitNode) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Create and manage exit nodes",
		MarkdownDescription: "Create and manage exit nodes: named sets of peers that route internet traffic for other peers. " +
			"A `netbird_policy` whose `destination_resource` has the exit node's ID and the type `exit_node` decides which peers " +
			"may use it. An exit node is not a `0.0.0.0/0` route: `netbird_route` still manages those. Requires NetBird 0.86 or newer.\n\n" +
			"**Destroying or replacing an exit node deletes every policy that targets it**, policies Terraform does not manage " +
			"included: NetBird does this itself. No attribute forces a replacement, so it takes `-replace`, a tainted exit node or " +
			"`replace_triggered_by`. One of two settings covers it in one apply:\n\n" +
			"- `lifecycle { replace_triggered_by = [netbird_exit_node.example.id] }` on each policy that targets the exit node: " +
			"Terraform deletes the policy first and creates it last, under a new ID. Refer to the `id`: it changes only when the exit " +
			"node is replaced, while a reference to the whole resource also replaces the policy when the exit node is updated.\n" +
			"- `lifecycle { create_before_destroy = true }` on the exit node, when the new one has another name and other peers: the " +
			"policy moves over in place and keeps its ID. With the same name or a shared peer NetBird refuses the new exit node, and " +
			"nothing is deleted.\n\n" +
			"Both need every setting of the policy in the configuration, both sides of the rule included, and a destination that " +
			"refers to `netbird_exit_node.example.id` without `ignore_changes` on it. Terraform creates the policy from the " +
			"configuration alone, with the defaults for whatever it leaves out, and refuses a rule without a source or a destination; " +
			"a policy that keeps the old ID is deleted with the old exit node.\n\n" +
			"Without either, the apply can stop with \"Policy deleted with its exit node\", also when it destroys the exit node and " +
			"points the policy to something else, or succeed while the policy is gone, when the policy's destination does not change " +
			"in the plan. The next apply then creates the policy, under the same rule.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Exit node ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Exit node name, shown to users in the NetBird client: 1 to 40 characters, without white space around it. NetBird refuses a name another exit node has, also in other letter case.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.UTF8LengthBetween(1, 40), noOuterSpace{}},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Exit node description. Left out of the configuration, a new object gets `\"\"` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{adoptString("")},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Exit node status. A disabled exit node is not distributed to any peer. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"auto_apply": schema.BoolAttribute{
				MarkdownDescription: "Select this exit node automatically on the peers its policies allow. When `false`, users select it in the client. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has (NetBird would reset it to `true`).",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"peers": schema.SetNestedAttribute{
				MarkdownDescription: "Peers that route internet traffic for this exit node, at least one, each listed once. More than one enabled peer gives high availability. " +
					"A peer belongs to one exit node only, so moving it to another one takes two applies: remove it here first. " +
					"NetBird refuses to delete a peer an exit node has, so remove it here before the apply that destroys its `netbird_peer`. " +
					"It still deletes such a peer together with its user (`netbird_user`), and an ephemeral peer that stays offline; the exit node then keeps the ID of " +
					"the deleted peer, which routes nothing. Such an exit node can be read and updated as before: remove the entry from `peers` to clean it up. " +
					"An exit node cannot be created with a deleted peer, nor can one be added to it (`peer ... not found`).",
				Required:   true,
				Validators: []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.NoNullValues(), exitNodePeers{}},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"peer_id": schema.StringAttribute{
							MarkdownDescription: "ID of a peer that routes internet traffic for this exit node",
							Required:            true,
						},
						"metric": schema.Int32Attribute{
							MarkdownDescription: "Priority of the peer within the exit node, 1 to 9999. The enabled peer with the lowest metric is the primary; the others take over when it is unavailable.",
							Required:            true,
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Whether this peer routes traffic for the exit node",
							Required:            true,
						},
					},
				},
			},
		},
	}
}

// noOuterSpace refuses a name with white space around it: NetBird trims it
// (ExitNode.FromAPIRequest, v0.86.0), so it would not read back as planned.
type noOuterSpace struct{}

func (noOuterSpace) Description(context.Context) string {
	return "must not start or end with white space"
}

func (v noOuterSpace) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (noOuterSpace) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if v := req.ConfigValue.ValueString(); strings.TrimSpace(v) != v {
		resp.Diagnostics.AddAttributeError(req.Path, "White space around the value",
			fmt.Sprintf("%s must not start or end with white space: NetBird removes it.", req.Path))
	}
}

// exitNodePeers checks the entries as NetBird does (ExitNode.Validate,
// v0.86.0): each peer once, also with another metric or status, which the set
// does not merge, a peer ID, and a metric from 1 to 9999. It checks them on the
// set rather than on their attributes: the path of an attribute in a set names
// the element by its whole value, so a message there would print the peer ID,
// which can come from a sensitive value.
type exitNodePeers struct{}

func (exitNodePeers) Description(context.Context) string {
	return "must list each peer once, with an ID and a metric between 1 and 9999"
}

func (v exitNodePeers) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (exitNodePeers) ValidateSet(_ context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	seen := map[string]bool{}
	var twice, blank, outside bool
	for _, e := range req.ConfigValue.Elements() {
		peer, ok := e.(types.Object)
		if !ok {
			continue
		}
		if id := objectStringAttr(peer, "peer_id"); !id.IsNull() && !id.IsUnknown() {
			twice = twice || seen[id.ValueString()]
			blank = blank || id.ValueString() == ""
			seen[id.ValueString()] = true
		}
		if metric, ok := peer.Attributes()["metric"].(types.Int32); ok && !metric.IsNull() && !metric.IsUnknown() {
			outside = outside || metric.ValueInt32() < 1 || metric.ValueInt32() > 9999
		}
	}
	if twice {
		resp.Diagnostics.AddAttributeError(req.Path, "Peer listed twice",
			"Two entries have the same peer_id: NetBird takes each peer of an exit node once.")
	}
	if blank {
		resp.Diagnostics.AddAttributeError(req.Path, "Peer ID required", "An entry has an empty peer_id.")
	}
	if outside {
		resp.Diagnostics.AddAttributeError(req.Path, "Metric out of range", "An entry has a metric that is not between 1 and 9999.")
	}
}

func (r *ExitNode) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.exitNodes = exitNodesAPI{client}
}

func exitNodeAPIToTerraform(ctx context.Context, node *api.ExitNode, data *ExitNodeModel) diag.Diagnostics {
	peers := make([]ExitNodePeerModel, 0, len(node.Peers))
	for _, p := range node.Peers {
		peers = append(peers, ExitNodePeerModel{
			PeerId:  types.StringValue(p.PeerId),
			Metric:  types.Int32Value(int32(p.Metric)),
			Enabled: types.BoolValue(p.Enabled),
		})
	}
	data.Id = types.StringValue(node.Id)
	data.Name = types.StringValue(node.Name)
	data.Description = types.StringValue("")
	if node.Description != nil {
		data.Description = types.StringValue(*node.Description)
	}
	data.Enabled = types.BoolValue(node.Enabled)
	data.AutoApply = types.BoolValue(node.AutoApply)
	var ret diag.Diagnostics
	data.Peers, ret = types.SetValueFrom(ctx, ExitNodePeerModel{}.TFType(), peers)
	return ret
}

// exitNodeTerraformToAPI builds the request. An update replaces the whole
// exit node, and NetBird resets a description or auto_apply left out, so
// every field is sent.
func exitNodeTerraformToAPI(ctx context.Context, data *ExitNodeModel) (api.ExitNodeRequest, diag.Diagnostics) {
	var peers []ExitNodePeerModel
	ret := data.Peers.ElementsAs(ctx, &peers, false)
	req := api.ExitNodeRequest{
		Name:        data.Name.ValueString(),
		Description: data.Description.ValueStringPointer(),
		Enabled:     data.Enabled.ValueBool(),
		AutoApply:   data.AutoApply.ValueBoolPointer(),
		Peers:       make([]api.ExitNodePeer, 0, len(peers)),
	}
	for _, p := range peers {
		req.Peers = append(req.Peers, api.ExitNodePeer{
			PeerId:  p.PeerId.ValueString(),
			Metric:  int(p.Metric.ValueInt32()),
			Enabled: p.Enabled.ValueBool(),
		})
	}
	return req, ret
}

func (r *ExitNode) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ExitNodeModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	nodeReq, d := exitNodeTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	node, err := r.exitNodes.Create(ctx, nodeReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating exit node", err)
		return
	}

	resp.Diagnostics.Append(exitNodeAPIToTerraform(ctx, node, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ExitNode) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data ExitNodeModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	node, err := r.exitNodes.Get(ctx, data.Id.ValueString())
	if err != nil {
		if errors.Is(err, errExitNodeGone) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error getting exit node", err)
		return
	}

	resp.Diagnostics.Append(exitNodeAPIToTerraform(ctx, node, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ExitNode) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data ExitNodeModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if guardFromRead(ctx, "netbird_exit_node", "exit node", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *ExitNodeModel) (diag.Diagnostics, error) {
		node, err := r.exitNodes.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		return exitNodeAPIToTerraform(ctx, node, live), nil
	}) {
		return
	}

	nodeReq, d := exitNodeTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	node, err := r.exitNodes.Update(ctx, data.Id.ValueString(), nodeReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating exit node", err)
		return
	}

	resp.Diagnostics.Append(exitNodeAPIToTerraform(ctx, node, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ExitNode) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var id types.String

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.exitNodes.Delete(ctx, id.ValueString()); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting exit node", err)
	}
}

func (r *ExitNode) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}
