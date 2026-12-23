// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int32planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &NetworkRouter{}
var _ resource.ResourceWithImportState = &NetworkRouter{}
var _ resource.ResourceWithModifyPlan = &NetworkRouter{}

func NewNetworkRouter() resource.Resource {
	return &NetworkRouter{}
}

// NetworkRouter defines the resource implementation.
type NetworkRouter struct {
	client *netbird.Client
}

// NetworkRouterModel describes the resource data model.
type NetworkRouterModel struct {
	Id         types.String `tfsdk:"id"`
	NetworkId  types.String `tfsdk:"network_id"`
	Enabled    types.Bool   `tfsdk:"enabled"`
	PeerGroups types.List   `tfsdk:"peer_groups"`
	Peer       types.String `tfsdk:"peer"`
	Metric     types.Int32  `tfsdk:"metric"`
	Masquerade types.Bool   `tfsdk:"masquerade"`
}

func (r *NetworkRouter) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_network_router"
}

func (r *NetworkRouter) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage Network Routers",
		MarkdownDescription: "Create and manage Network Routers, see [NetBird Docs](https://docs.netbird.io/how-to/networks#routing-peers) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of a router",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network_id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of a network",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Network router status. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"masquerade": schema.BoolAttribute{
				MarkdownDescription: "Indicate if peer should masquerade traffic to this route's prefix. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"peer": schema.StringAttribute{
				MarkdownDescription: "Peer Identifier associated with route. This property can not be set together with peer_groups. Left out of the configuration, the router uses `peer_groups`; the two are exclusive.",
				Optional:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("peer_groups"))},
			},
			"metric": schema.Int32Attribute{
				MarkdownDescription: "Route metric number. Lowest number has higher priority. Left out of the configuration, a new object gets `9999` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{adoptInt32(9999), int32planmodifier.UseStateForUnknown()},
				Validators:          []validator.Int32{int32validator.Between(1, 9999)},
			},
			"peer_groups": schema.ListAttribute{
				MarkdownDescription: "Peers Group Identifier associated with route. This property can not be set together with peer. " +
					"NetBird keeps the groups in the order they are given, which an import reads, but does not store a change " +
					"of their order alone. The apply warns when that happens: the state holds the new order until the next " +
					"refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in " +
					"the same apply stores the new order, and configuring NetBird's order clears the difference. " +
					"`ignore_changes` on an index keeps the element NetBird holds there." +
					" A value the final plan lists twice, as `ignore_changes` on an index can plan when the configuration lists NetBird's element there at another index too, is refused before the write (the plan warns), unless the state already holds it as often. " +
					"Left out of the configuration, the router uses `peer`; the two are exclusive.",
				Optional:    true,
				ElementType: types.StringType,
				Validators:  []validator.List{listvalidator.NoNullValues(), listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("peer"))},
			},
		},
	}
}

func (r *NetworkRouter) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

	r.client = client
}

func networkRouterAPIToTerraform(ctx context.Context, networkRouter *api.NetworkRouter, data *NetworkRouterModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(networkRouter.Id)
	if networkRouter.Peer != nil && *networkRouter.Peer == "" {
		data.Peer = types.StringNull()
	} else {
		data.Peer = types.StringPointerValue(networkRouter.Peer)
	}
	data.Enabled = types.BoolValue(networkRouter.Enabled)
	data.Masquerade = types.BoolValue(networkRouter.Masquerade)
	data.Metric = types.Int32Value(int32(networkRouter.Metric))
	data.PeerGroups, d = apiOrderStringListPointer(ctx, data.PeerGroups, networkRouter.PeerGroups)
	ret.Append(d...)
	return ret
}

// ModifyPlan warns about a value the final plan lists twice, which Create
// and Update refuse before any API call (duplicatesIntroduced).
func (r *NetworkRouter) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), networkRouterDuplicateLists)...)
}

// networkRouterDuplicateLists are the lists of a network router duplicatesIntroduced checks (#254).
var networkRouterDuplicateLists = stringLists("peer_groups")

func (r *NetworkRouter) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data NetworkRouterModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, nil, networkRouterDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	networkRouterReq := api.NetworkRouterRequest{
		Enabled:    data.Enabled.ValueBool(),
		Masquerade: data.Masquerade.ValueBool(),
		Metric:     int(data.Metric.ValueInt32()),
		Peer:       data.Peer.ValueStringPointer(),
		PeerGroups: stringListDefaultPointer(ctx, data.PeerGroups, nil),
	}

	networkRouter, err := r.client.Networks.Routers(data.NetworkId.ValueString()).Create(ctx, networkRouterReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating networkRouter", err)
		return
	}

	resp.Diagnostics.Append(networkRouterAPIToTerraform(ctx, networkRouter, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, networkRouterIDLists(networkRouter), networkRouterPriorIDLists(ctx, &data))...)
}

func (r *NetworkRouter) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data NetworkRouterModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	networkRouter, err := r.client.Networks.Routers(data.NetworkId.ValueString()).Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting NetworkRouter", err)
		}
		return
	}

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, networkRouterIDLists(networkRouter), map[string]*types.List{"peer_groups": &data.PeerGroups})...)
	resp.Diagnostics.Append(networkRouterAPIToTerraform(ctx, networkRouter, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, networkRouterIDLists(networkRouter), networkRouterPriorIDLists(ctx, &data))...)
}

func (r *NetworkRouter) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data NetworkRouterModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, networkRouterDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	// previous is NetBird's order of the lists before the write, as the guard
	// reads it, for the record after a reorder NetBird does not store.
	var previous []idListOrder
	if guardFromRead(ctx, "netbird_network_router", "network router", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *NetworkRouterModel) (diag.Diagnostics, error) {
		router, err := r.client.Networks.Routers(live.NetworkId.ValueString()).Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		previous = networkRouterIDLists(router)
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "network router", networkRouterIDLists(router), networkRouterPriorIDLists(ctx, live), &d) {
			return d, nil
		}
		return networkRouterAPIToTerraform(ctx, router, live), nil
	}) {
		return
	}

	networkRouterReq := api.NetworkRouterRequest{
		Enabled:    data.Enabled.ValueBool(),
		Masquerade: data.Masquerade.ValueBool(),
		Metric:     int(data.Metric.ValueInt32()),
		Peer:       data.Peer.ValueStringPointer(),
		PeerGroups: stringListDefaultPointer(ctx, data.PeerGroups, nil),
	}

	// A reorder of what NetBird holds, not of the state: after an earlier
	// reorder NetBird did not store, the state's order differs from
	// NetBird's, and an update that keeps the state's order reorders
	// NetBird's list (reorderedIDLists, as for a policy or a group).
	sent := networkRouterIDLists(&api.NetworkRouter{PeerGroups: networkRouterReq.PeerGroups})
	reordered := len(reorderedIDLists(sent, previous)) > 0

	routers := r.client.Networks.Routers(data.NetworkId.ValueString())
	networkRouter, err := routers.Update(ctx, data.Id.ValueString(), networkRouterReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating NetworkRouter", err)
		return
	}

	resp.Diagnostics.Append(networkRouterAPIToTerraform(ctx, networkRouter, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	written := networkRouterIDLists(networkRouter)
	if reordered {
		var d diag.Diagnostics
		written, d = peerGroupOrderNotStored(ctx, routers, data, sent, previous)
		resp.Diagnostics.Append(d...)
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, written, networkRouterPriorIDLists(ctx, &data))...)
}

// networkRouterIDLists are the router's lists NetBird keeps in the order
// given, at their attributes (#254).
func networkRouterIDLists(r *api.NetworkRouter) []idListOrder {
	return []idListOrder{{path.Root("peer_groups"), idsOf(r.PeerGroups)}}
}

// networkRouterPriorIDLists are those lists as the state holds them.
func networkRouterPriorIDLists(ctx context.Context, m *NetworkRouterModel) []idListOrder {
	return []idListOrder{{path.Root("peer_groups"), listIDs(ctx, m.PeerGroups)}}
}

// peerGroupOrderNotStored warns when NetBird did not store a new order of
// the peer groups, for the resource rather than peer_groups, whose
// configuration line Terraform would print with its IDs. NetBird compares
// them ignoring their order and skips a write that changes nothing else, answering with the request (NetworkRouter.Equal,
// UpdateNetworkRouter; v0.85.2 and v0.84.1), so only a read shows it. The
// state keeps the planned order, which the plan promised; the warning says
// why the next plan shows the reorder again: the order NetBird kept is
// recorded as one the state does not hold, which no refresh trusts (#254).
// A failed read adds nothing: the update itself succeeded. It returns the lists to record (writtenIDLists): what
// the read shows when that is the sent order or the previous one, which
// NetBird keeps, and nil otherwise, as after a failed read.
func peerGroupOrderNotStored(ctx context.Context, routers *netbird.NetworkRoutersAPI, data NetworkRouterModel, sent, previous []idListOrder) ([]idListOrder, diag.Diagnostics) {
	var diags diag.Diagnostics
	stored, err := routers.Get(ctx, data.Id.ValueString())
	if err != nil {
		return nil, diags
	}
	written := writtenIDLists(sent, previous, networkRouterIDLists(stored))
	if stored.PeerGroups == nil {
		return written, diags
	}
	var planned []string
	diags.Append(data.PeerGroups.ElementsAs(ctx, &planned, false)...)
	if diags.HasError() || slices.Equal(planned, *stored.PeerGroups) {
		return written, diags
	}
	// Only a reorder: other members, or other counts of one, are a change
	// made meanwhile, which the next refresh shows.
	storedList, d := types.ListValueFrom(ctx, types.StringType, *stored.PeerGroups)
	diags.Append(d...)
	if diags.HasError() || !sameElements(data.PeerGroups, storedList) {
		return written, diags
	}
	diags.AddWarning("Order of peer_groups not stored",
		"NetBird ignores a change of only the order of a router's peer groups, so it keeps the previous "+
			"order. The state holds the configured order for now, but the next refresh reads NetBird's, so "+
			"the next plan shows the reorder again. To store the new order, change it together with another "+
			"attribute of the router, or replace the router; to clear the difference, configure NetBird's order.")
	return written, diags
}

func (r *NetworkRouter) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data NetworkRouterModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.Networks.Routers(data.NetworkId.ValueString()).Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting NetworkRouter", err)
	}
}

func (r *NetworkRouter) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importComposite(ctx, req, resp, "network_id", "networkID/networkRouterID")
}
