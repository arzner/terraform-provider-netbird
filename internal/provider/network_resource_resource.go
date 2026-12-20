// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &NetworkResource{}
var _ resource.ResourceWithImportState = &NetworkResource{}

func NewNetworkResource() resource.Resource {
	return &NetworkResource{}
}

// NetworkResource defines the resource implementation.
type NetworkResource struct {
	client *netbird.Client
}

// NetworkResourceModel describes the resource data model.
type NetworkResourceModel struct {
	Id          types.String `tfsdk:"id"`
	NetworkId   types.String `tfsdk:"network_id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Address     types.String `tfsdk:"address"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Groups      types.Set    `tfsdk:"groups"`
}

func (r *NetworkResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_network_resource"
}

func (r *NetworkResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage Network Resources",
		MarkdownDescription: "Create and manage Network Resources, see [NetBird Docs](https://docs.netbird.io/how-to/networks#resources) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of a resource",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network_id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of a network",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "NetworkResource Name",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "NetworkResource Description",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Default:             stringdefault.StaticString(""),
			},
			"address": schema.StringAttribute{
				MarkdownDescription: "Network resource address (either a direct host like 1.1.1.1 or 1.1.1.1/32, or a subnet like 192.168.178.0/24, or domains like example.com and *.example.com)",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "NetworkResource status",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "Group IDs containing the resource. Left out, the resource's groups are not managed here: a new resource starts without groups, and an update keeps the groups the resource has when it reads them just before writing (a group removed in NetBird between that read and the write comes back), including ones a `netbird_group`'s `resources` adds. `[]` removes it from every group. Groups the plan carries unchanged, as under `ignore_changes`, are checked against the resource's groups just before writing, and an update stops with nothing changed if they differ; plan again then. Removing the resource from a group that lists it more than once removes one entry per apply, and the apply reports the group still listing it (#113); an update that keeps that group, or leaves `groups` out, keeps every entry without a notice; a destroy is refused while a group lists it twice when it reads the resource just before deleting it, since the delete would leave that group pointing at a deleted resource. Both checks see the groups at one moment: a group attached in NetBird between that read and the write is detached by an update, and one listing the resource twice from then on is not caught by the destroy. A resource without groups is reached through policies that name it as `destination_resource`. The server refuses to delete a group that still holds resources, so to destroy a group that adds this resource through `resources`, apply `resources = []` on the group first. NetBird records the resource type (host, subnet or domain) in a group only when the resource joins it, so after `address` changes type, a group the resource stays in reports the old type until the resource leaves and rejoins it.",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				Validators:          []validator.Set{setvalidator.NoNullValues(), setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
		},
	}
}

func (r *NetworkResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func networkResourceAPIToTerraform(ctx context.Context, networkResource *api.NetworkResource, data *NetworkResourceModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(networkResource.Id)
	data.Name = types.StringValue(networkResource.Name)
	data.Description = types.StringPointerValue(networkResource.Description)
	data.Address = types.StringValue(networkResource.Address)
	data.Enabled = types.BoolValue(networkResource.Enabled)
	data.Groups, d = types.SetValueFrom(ctx, types.StringType, resourceGroupIDs(networkResource.Groups))
	ret.Append(d...)
	return ret
}

func (r *NetworkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data NetworkResourceModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	networkResourceReq := api.NetworkResourceRequest{
		Name:        data.Name.ValueString(),
		Description: data.Description.ValueStringPointer(),
		Address:     data.Address.ValueString(),
		Enabled:     data.Enabled.ValueBool(),
		Groups:      stringSetDefault(ctx, data.Groups, []string{}),
	}

	networkResource, err := r.client.Networks.Resources(data.NetworkId.ValueString()).Create(ctx, networkResourceReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating networkResource", err)
		return
	}

	resp.Diagnostics.Append(networkResourceAPIToTerraform(ctx, networkResource, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *NetworkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data NetworkResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	networkResource, err := r.client.Networks.Resources(data.NetworkId.ValueString()).Get(ctx, data.Id.ValueString())
	if err != nil {
		// Only the resource's own not-found answer: a revoked token is a 404
		// too, and must not drop a live resource from state.
		if networkResourceGone(err, data.Id.ValueString()) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting NetworkResource", err)
		}
		return
	}

	resp.Diagnostics.Append(networkResourceAPIToTerraform(ctx, networkResource, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *NetworkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data NetworkResourceModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	// The server sets the resource's groups to exactly the ones sent.
	// Left out of the configuration and not known in the plan, they are not
	// managed here, so the update sends the groups the resource has now
	// (netbird_group may add some). A known planned set that the plan does
	// not change (a configuration that matches, or one ignore_changes keeps)
	// must still be what the resource has: sending it would silently detach
	// a group added since the plan.
	var configured types.Set
	var prior NetworkResourceModel
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("groups"), &configured)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	groups := stringSetDefault(ctx, data.Groups, []string{})
	unmanaged := configured.IsNull() && data.Groups.IsUnknown()
	unchanged := !data.Groups.IsUnknown() && data.Groups.Equal(prior.Groups)
	live, err := r.client.Networks.Resources(data.NetworkId.ValueString()).Get(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error reading NetworkResource", err)
		return
	}
	current := resourceGroupIDs(live.Groups)
	priorGroups := stringSetDefault(ctx, prior.Groups, []string{})
	// Managed groups that the server holds neither as planned nor as they
	// were when the plan was made would be overwritten, also when the plan
	// changes them.
	if !unmanaged && !data.Groups.IsUnknown() && !sameStrings(priorGroups, current) && !sameStrings(groups, current) {
		resp.Diagnostics.AddAttributeError(path.Root("groups"), "Network resource groups changed after the plan",
			"The resource's groups changed outside this resource since the plan. Nothing was changed. Run plan again.")
		return
	}
	if unmanaged || unchanged {
		if unchanged && !sameStrings(groups, current) {
			resp.Diagnostics.AddAttributeError(path.Root("groups"), "Network resource groups changed after the plan",
				"The resource's groups changed outside this resource since the plan. Nothing was changed. Run plan again.")
			return
		}
		groups = current
	}
	// An attribute the plan keeps as it was (ignore_changes keeps it whatever
	// the configuration says) but that changed since must not be written
	// back, such as re-enabling a resource disabled in NetBird. The values
	// stay out of the message: they can come from sensitive variables.
	var now NetworkResourceModel
	resp.Diagnostics.Append(networkResourceAPIToTerraform(ctx, live, &now)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, f := range []struct {
		name               string
		planned, was, live attr.Value
	}{
		{"name", data.Name, prior.Name, now.Name},
		{"description", data.Description, prior.Description, now.Description},
		{"address", data.Address, prior.Address, now.Address},
		{"enabled", data.Enabled, prior.Enabled, now.Enabled},
	} {
		changed := !f.live.Equal(f.was)
		asPlanned := f.live.Equal(f.planned)
		if f.name == "description" {
			changed = networkResourceDescription(f.live) != networkResourceDescription(f.was)
			asPlanned = networkResourceDescription(f.live) == networkResourceDescription(f.planned)
		}
		// Also for a value the plan changes: the server holding a third one
		// would lose it to the write.
		if !f.planned.IsUnknown() && changed && !asPlanned {
			resp.Diagnostics.AddAttributeError(path.Root(f.name), "Network resource changed after the plan",
				"The resource's "+f.name+" changed outside Terraform since the plan. Nothing was changed. Run plan again.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	networkResourceReq := api.NetworkResourceRequest{
		Name:        data.Name.ValueString(),
		Description: data.Description.ValueStringPointer(),
		Address:     data.Address.ValueString(),
		Enabled:     data.Enabled.ValueBool(),
		Groups:      groups,
	}

	networkResource, err := r.client.Networks.Resources(data.NetworkId.ValueString()).Update(ctx, data.Id.ValueString(), networkResourceReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating NetworkResource", err)
		return
	}

	resp.Diagnostics.Append(networkResourceAPIToTerraform(ctx, networkResource, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	// The server can answer with other groups than sent: a group that lists
	// the resource more than once keeps it after one update (#113), or
	// another writer changed them meanwhile. The state holds the answer;
	// planned groups that differ from it are reported, not retried, since a
	// second request would undo whatever changed meanwhile.
	if got := resourceGroupIDs(networkResource.Groups); !unmanaged && !sameStrings(groups, got) {
		resp.Diagnostics.AddError("Network resource groups differ after the update",
			"NetBird answered the update with other groups than it sent; the state holds the answer. Review a fresh plan: another writer may have changed the groups meanwhile, or a group that lists the resource more than once keeps it after an update (#113), and each apply removes one entry, so apply again or remove the extra entries in NetBird.")
	}
}

func (r *NetworkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data NetworkResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The delete removes one entry per group (#113): a group that lists the
	// resource twice would keep pointing at a deleted resource, and NetBird
	// then refuses to delete that group. Such a group is reported while the
	// resource still exists. A resource already gone needs no delete; any
	// other failed read leaves the resource and the state as they are.
	live, err := r.client.Networks.Resources(data.NetworkId.ValueString()).Get(ctx, data.Id.ValueString())
	if err != nil {
		if networkResourceGone(err, data.Id.ValueString()) {
			return
		}
		resp.Diagnostics.AddError("Error reading NetworkResource before deleting it", apiErrorDetail(err)+" Nothing was deleted.")
		return
	}
	if dup := duplicateGroupIDs(live.Groups); len(dup) > 0 {
		resp.Diagnostics.AddError("Network resource listed twice in a group",
			fmt.Sprintf("The groups %v list this resource more than once, and deleting it would leave them pointing at a deleted resource (#113). Nothing was deleted; remove the extra entries in NetBird, or apply groups = [] once per extra entry, then destroy again.", dup))
		return
	}

	err = r.client.Networks.Resources(data.NetworkId.ValueString()).Delete(ctx, data.Id.ValueString())
	if err != nil && !networkResourceGone(err, data.Id.ValueString()) {
		addAPIError(&resp.Diagnostics, "Error deleting NetworkResource", err)
	}
}

// networkResourceGone reports whether err is NetBird's 404 for this network
// resource. It goes by the status alone, never by the message, which the API
// client may replace (see apiClient.errorBody); only an answer in NetBird's
// own error form keeps its 404, so a gateway's 404 page is not taken for a
// deleted resource. A token NetBird no longer knows also answers 404, which
// the startup check catches before any resource is read or deleted.
func networkResourceGone(err error, _ string) bool {
	return netbird.IsNotFound(err)
}

// networkResourceDescription reads a description as the server stores it:
// a null one is empty.
func networkResourceDescription(v attr.Value) string {
	if s, ok := v.(types.String); ok {
		return s.ValueString()
	}
	return ""
}

// duplicateGroupIDs returns, sorted, the IDs of groups the server reports
// more than once for a resource: each is a group that lists it twice.
func duplicateGroupIDs(groups []api.GroupMinimum) []string {
	seen := map[string]int{}
	for _, g := range groups {
		seen[g.Id]++
	}
	var dup []string
	for id, n := range seen {
		if n > 1 {
			dup = append(dup, id)
		}
	}
	slices.Sort(dup)
	return dup
}

func (r *NetworkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	splitID := strings.Split(req.ID, "/")
	if len(splitID) != 2 {
		resp.Diagnostics.AddError("Error importing NetworkResource", "Invalid import ID, must be in format `networkID/networkResourceID`")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("network_id"), splitID[0])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), splitID[1])...)
}

// resourceGroupIDs returns the IDs of a resource's groups, each once: a group
// that lists the resource twice is returned twice by the server.
func resourceGroupIDs(groups []api.GroupMinimum) []string {
	ids := make([]string, 0, len(groups))
	for _, g := range groups {
		if !slices.Contains(ids, g.Id) {
			ids = append(ids, g.Id)
		}
	}
	return ids
}
