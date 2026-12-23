// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &Route{}
var _ resource.ResourceWithImportState = &Route{}
var _ resource.ResourceWithModifyPlan = &Route{}

func NewRoute() resource.Resource {
	return &Route{}
}

// Route defines the resource implementation.
type Route struct {
	client *netbird.Client
}

// RouteModel describes the resource data model.
type RouteModel struct {
	Id                  types.String `tfsdk:"id"`
	NetworkType         types.String `tfsdk:"network_type"`
	Description         types.String `tfsdk:"description"`
	NetworkId           types.String `tfsdk:"network_id"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	Peer                types.String `tfsdk:"peer"`
	PeerGroups          types.List   `tfsdk:"peer_groups"`
	Network             types.String `tfsdk:"network"`
	Domains             types.List   `tfsdk:"domains"`
	Metric              types.Int32  `tfsdk:"metric"`
	Masquerade          types.Bool   `tfsdk:"masquerade"`
	Groups              types.List   `tfsdk:"groups"`
	KeepRoute           types.Bool   `tfsdk:"keep_route"`
	AccessControlGroups types.List   `tfsdk:"access_control_groups"`
	SkipAutoApply       types.Bool   `tfsdk:"skip_auto_apply"`
}

func (r *Route) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_route"
}

func (r *Route) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage Routes",
		MarkdownDescription: "Create and manage Routes, see [NetBird Docs](https://docs.netbird.io/how-to/routing-traffic-to-private-networks#network-routes) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Route ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network_type": schema.StringAttribute{
				MarkdownDescription: "Domain or IPv4",
				Computed:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Route description. Left out of the configuration, a new object gets `\"\"` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{adoptString("")},
			},
			"network_id": schema.StringAttribute{
				MarkdownDescription: "Route network identifier, to group HA routes",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 40)},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Route status. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"peer": schema.StringAttribute{
				MarkdownDescription: "Peer Identifier associated with route. This property can not be set together with peer_groups. Left out of the configuration, the route uses `peer_groups`; the two are exclusive.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("peer_groups"))},
			},
			"peer_groups": schema.ListAttribute{
				MarkdownDescription: "Peers Group Identifier associated with route. This property can not be set together with peer. Left out of the configuration, the route uses `peer`; the two are exclusive.",
				ElementType:         types.StringType,
				Optional:            true,
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("peer"))},
			},
			"network": schema.StringAttribute{
				MarkdownDescription: "Network range in CIDR format, Conflicts with domains. Left out of the configuration, the route uses `domains`; the two are exclusive.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("domains"))},
			},
			"domains": schema.ListAttribute{
				MarkdownDescription: "Domain list to be dynamically resolved. Max of 32 domains can be added per route configuration. Conflicts with network. Left out of the configuration, the route uses `network`; the two are exclusive.",
				ElementType:         types.StringType,
				Optional:            true,
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("network")), listvalidator.SizeAtMost(32)},
			},
			"metric": schema.Int32Attribute{
				MarkdownDescription: "Route metric number. Lowest number has higher priority. Left out of the configuration, a new object gets `9999` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{adoptInt32(9999)},
				Validators:          []validator.Int32{int32validator.Between(1, 9999)},
			},
			"masquerade": schema.BoolAttribute{
				MarkdownDescription: "Indicate if peer should masquerade traffic to this route's prefix. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"groups": schema.ListAttribute{
				MarkdownDescription: "Group IDs containing routing peers",
				ElementType:         types.StringType,
				Required:            true,
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtLeast(1)},
			},
			"keep_route": schema.BoolAttribute{
				MarkdownDescription: "Indicate if the route should be kept after a domain doesn't resolve that IP anymore. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"access_control_groups": schema.ListAttribute{
				MarkdownDescription: "Access control group identifier associated with route. Left out of the configuration, a new route gets none and an existing one keeps the groups it has (an update rebuilds the route, so the provider sends them). `[]` removes them; NetBird reports none as absent, so after an import a configured `[]` takes one apply that leaves the membership unchanged.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{adoptNull(types.ListType{ElemType: types.StringType})},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"skip_auto_apply": schema.BoolAttribute{
				MarkdownDescription: "Indicate if this exit node route (0.0.0.0/0) should skip auto-application for client routing. Left out of the configuration, a new route gets `false` and an existing one keeps the value it has (NetBird would reset it to `false`).",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
		},
	}
}

func (r *Route) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func routeAPIToTerraform(ctx context.Context, route *api.Route, data *RouteModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(route.Id)
	data.NetworkType = types.StringValue(route.NetworkType)
	data.Description = types.StringValue(route.Description)
	data.NetworkId = types.StringValue(route.NetworkId)
	data.Enabled = types.BoolValue(route.Enabled)
	if route.Peer != nil && *route.Peer != "" {
		data.Peer = types.StringPointerValue(route.Peer)
	} else {
		data.Peer = types.StringNull()
	}
	if route.Domains != nil && len(*route.Domains) > 0 {
		data.Network = types.StringNull()
	} else {
		data.Network = types.StringPointerValue(route.Network)
	}
	data.Metric = types.Int32Value(int32(route.Metric))
	data.Masquerade = types.BoolValue(route.Masquerade)
	data.KeepRoute = types.BoolValue(route.KeepRoute)
	if route.PeerGroups == nil {
		data.PeerGroups = types.ListNull(types.StringType)
	} else {
		data.PeerGroups, d = apiOrderStringListPointer(ctx, data.PeerGroups, route.PeerGroups)
		ret.Append(d...)
	}
	if route.Domains == nil {
		data.Domains = types.ListNull(types.StringType)
	} else {
		data.Domains, d = apiOrderStringListPointer(ctx, data.Domains, route.Domains)
		ret.Append(d...)
	}
	data.Groups, d = apiOrderStringList(ctx, data.Groups, route.Groups)
	ret.Append(d...)
	if route.AccessControlGroups == nil {
		// NetBird reports no groups as none at all: a configured [] stays [].
		if data.AccessControlGroups.IsNull() || data.AccessControlGroups.IsUnknown() || len(data.AccessControlGroups.Elements()) != 0 {
			data.AccessControlGroups = types.ListNull(types.StringType)
		}
	} else {
		data.AccessControlGroups, d = apiOrderStringListPointer(ctx, data.AccessControlGroups, route.AccessControlGroups)
		ret.Append(d...)
	}
	data.SkipAutoApply = types.BoolPointerValue(route.SkipAutoApply)
	return ret
}

// ModifyPlan warns about a value the final plan lists twice, which Create
// and Update refuse before any API call (duplicatesIntroduced).
func (r *Route) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), routeDuplicateLists)...)
}

// routeDuplicateLists are the lists of a route duplicatesIntroduced checks (#254).
var routeDuplicateLists = stringLists("groups", "peer_groups", "access_control_groups", "domains")

func (r *Route) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data RouteModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, nil, routeDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	routeReq := api.RouteRequest{
		AccessControlGroups: stringListDefaultPointer(ctx, data.AccessControlGroups, nil),
		Description:         data.Description.ValueString(),
		Domains:             stringListDefaultPointer(ctx, data.Domains, nil),
		Enabled:             data.Enabled.ValueBool(),
		Groups:              stringListDefault(ctx, data.Groups, []string{}),
		KeepRoute:           data.KeepRoute.ValueBool(),
		Masquerade:          data.Masquerade.ValueBool(),
		Metric:              int(data.Metric.ValueInt32()),
		Network:             data.Network.ValueStringPointer(),
		NetworkId:           data.NetworkId.ValueString(),
		Peer:                data.Peer.ValueStringPointer(),
		PeerGroups:          stringListDefaultPointer(ctx, data.PeerGroups, nil),
		SkipAutoApply:       boolDefaultPointer(data.SkipAutoApply, nil),
	}

	route, err := r.client.Routes.Create(ctx, routeReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating route", err)
		return
	}

	resp.Diagnostics.Append(routeAPIToTerraform(ctx, route, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, routeIDLists(route), routePriorIDLists(ctx, &data))...)
}

func (r *Route) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data RouteModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	route, err := r.client.Routes.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting Route", err)
		}
		return
	}

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, routeIDLists(route), map[string]*types.List{
		"groups": &data.Groups, "peer_groups": &data.PeerGroups, "access_control_groups": &data.AccessControlGroups, "domains": &data.Domains,
	})...)
	resp.Diagnostics.Append(routeAPIToTerraform(ctx, route, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, routeIDLists(route), routePriorIDLists(ctx, &data))...)
}

func (r *Route) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data RouteModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, routeDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	if guardFromRead(ctx, "netbird_route", "route", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *RouteModel) (diag.Diagnostics, error) {
		route, err := r.client.Routes.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "route", routeIDLists(route), routePriorIDLists(ctx, live), &d) {
			return d, nil
		}
		return routeAPIToTerraform(ctx, route, live), nil
	}) {
		return
	}

	routeReq := api.RouteRequest{
		AccessControlGroups: stringListDefaultPointer(ctx, data.AccessControlGroups, nil),
		Description:         data.Description.ValueString(),
		Domains:             stringListDefaultPointer(ctx, data.Domains, nil),
		Enabled:             data.Enabled.ValueBool(),
		Groups:              stringListDefault(ctx, data.Groups, []string{}),
		KeepRoute:           data.KeepRoute.ValueBool(),
		Masquerade:          data.Masquerade.ValueBool(),
		Metric:              int(data.Metric.ValueInt32()),
		Network:             data.Network.ValueStringPointer(),
		NetworkId:           data.NetworkId.ValueString(),
		Peer:                data.Peer.ValueStringPointer(),
		PeerGroups:          stringListDefaultPointer(ctx, data.PeerGroups, nil),
		SkipAutoApply:       boolDefaultPointer(data.SkipAutoApply, nil),
	}

	route, err := r.client.Routes.Update(ctx, data.Id.ValueString(), routeReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Route", err)
		return
	}

	resp.Diagnostics.Append(routeAPIToTerraform(ctx, route, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	// NetBird stores a reorder of a route's lists (Route.Equal compares them
	// by position), so the answer is what it holds.
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, routeIDLists(route), routePriorIDLists(ctx, &data))...)
}

// routeIDLists are the route's lists NetBird keeps in the order given, at
// their attributes (#254).
func routeIDLists(r *api.Route) []idListOrder {
	return []idListOrder{
		{path.Root("groups"), r.Groups}, {path.Root("peer_groups"), idsOf(r.PeerGroups)},
		{path.Root("access_control_groups"), idsOf(r.AccessControlGroups)}, {path.Root("domains"), idsOf(r.Domains)},
	}
}

// routePriorIDLists are those lists as the state holds them.
func routePriorIDLists(ctx context.Context, m *RouteModel) []idListOrder {
	return []idListOrder{
		{path.Root("groups"), listIDs(ctx, m.Groups)}, {path.Root("peer_groups"), listIDs(ctx, m.PeerGroups)},
		{path.Root("access_control_groups"), listIDs(ctx, m.AccessControlGroups)}, {path.Root("domains"), listIDs(ctx, m.Domains)},
	}
}

func (r *Route) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data RouteModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.Routes.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting Route", err)
	}
}

func (r *Route) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}
