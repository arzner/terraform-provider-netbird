// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &Group{}
var _ resource.ResourceWithImportState = &Group{}
var _ resource.ResourceWithModifyPlan = &Group{}

func NewGroup() resource.Resource {
	return &Group{}
}

// Group defines the resource implementation.
type Group struct {
	client *netbird.Client
}

// GroupModel describes the resource data model.
type GroupModel struct {
	Id        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	Peers     types.List   `tfsdk:"peers"`
	Resources types.List   `tfsdk:"resources"`
	Issued    types.String `tfsdk:"issued"`
}

func (r *Group) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (r *Group) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and assign Groups",
		MarkdownDescription: "Create and assign Groups, see [NetBird Docs](https://docs.netbird.io/how-to/manage-network-access#groups) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Group ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Group name identifier",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"issued": schema.StringAttribute{
				MarkdownDescription: "Group issued by",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"peers": schema.ListAttribute{
				MarkdownDescription: "List of peers ids. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has. NetBird keeps a group's peers as memberships and returns them in an order of its own, so the read keeps each peer at its index in the state while that index exists, and puts the other peers, sorted, at the indexes left: `ignore_changes` on one index then keeps the peer the group holds there, also after a peer is added or removed outside Terraform. An import reads the peers sorted: a configuration that lists them in another order plans one update, which changes nothing in NetBird. A peer listed twice is the provider's own rule, as NetBird keeps one membership per peer, and it checks the final plan, after `ignore_changes`. A create, also that of a replacement (`-replace`, a taint, `replace_triggered_by`), stores each peer once and keeps the configured list in the state, and its plan may warn (for a replacement, the warning may show only at apply): the next refresh reads one membership per peer, so the plan shows a difference until the configuration lists each peer once. An in-place update whose final plan lists a peer twice, as `ignore_changes` on one index can plan when the configuration lists the peer the group holds there at another index too, stops before writing the group, and its plan may warn; a destroy is not checked. With `ignore_changes` on an index, correcting a repeat may also need the configuration in the order of the refreshed state: the final plan keeps the peer the group holds at the ignored index, so `[A, B, C]` configured over a refreshed `[A, C, B]` with `peers[1]` ignored plans `[A, C, C]`, and `[A, C, B]` plans nothing.",
				ElementType:         types.StringType,
				Computed:            true,
				Optional:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
			"resources": schema.ListAttribute{
				MarkdownDescription: "List of network resource ids. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has. NetBird can hold one ID more than once with different types (such as `host` and `domain`): listed as many times as NetBird holds it, such an ID keeps the types NetBird holds, and left out it is removed; another count is refused, as the provider would have to choose a type. NetBird keeps the IDs in the order they are given, which an import reads, but does not store a change of their order alone. The apply warns when that happens: the state holds the new order until the next refresh, which reads NetBird's, so the next plan shows the reorder again. Changing another attribute in the same apply stores the new order, and configuring NetBird's order clears the difference. `ignore_changes` on an index keeps the element NetBird holds there. A value the final plan of an update lists twice, as `ignore_changes` on an index can plan when the configuration lists NetBird's element there at another index too, is refused before the write (the plan warns), unless the state already holds it as often. A create, also that of a replacement, stores a value the configuration lists twice as given; the plan warns.",
				ElementType:         types.StringType,
				Computed:            true,
				Optional:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
		},
	}
}

func (r *Group) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// groupDataSourceAPIToTerraform is groupAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func groupDataSourceAPIToTerraform(ctx context.Context, v *api.Group, data *GroupModel) diag.Diagnostics {
	ret := groupAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.Resources: types.ListNull(types.StringType),
	})...)
	return ret
}

func groupAPIToTerraform(ctx context.Context, group *api.Group, data *GroupModel) diag.Diagnostics {
	var ret diag.Diagnostics
	data.Id = types.StringValue(group.Id)
	data.Name = types.StringValue(group.Name)
	data.Issued = types.StringPointerValue((*string)(group.Issued))
	peers := make([]string, len(group.Peers))
	for i, v := range group.Peers {
		peers[i] = v.Id
	}
	// NetBird stores a group's peers in a join table and returns them in an
	// order of its own (v0.84.1, v0.85.2), so each keeps its index in the
	// prior list (atPriorIndex); its resources it keeps in the order given.
	l, diag := atPriorIndex(ctx, data.Peers, peers)
	ret.Append(diag...)
	data.Peers = l
	resources := make([]string, len(group.Resources))
	for i, j := range group.Resources {
		resources[i] = j.Id
	}
	l, diag = apiOrderStringList(ctx, data.Resources, resources)
	ret.Append(diag...)
	data.Resources = l
	return ret
}

// groupRequestResources turns the planned resource IDs into the id and type pairs the
// API wants. The server detaches every resource when the field is omitted, so a plan
// without a value resends the current list instead of leaving it out.
//
// NetBird accepts a group that holds one network resource ID more than once with
// different types (#239), which the planned IDs cannot tell apart. Such an ID keeps
// the typed entries NetBird holds when the plan lists it as many times as NetBird
// holds it, in NetBird's order; a plan that leaves it out removes it. Any other
// count would make the provider choose a type for it, and is refused before
// anything is written.
func (r *Group) groupRequestResources(ctx context.Context, planned types.List, current []api.Resource) (*[]api.Resource, diag.Diagnostics) {
	var ret diag.Diagnostics

	if planned.IsNull() || planned.IsUnknown() {
		if current == nil {
			return nil, ret
		}
		return &current, ret
	}

	var ids []string
	ret.Append(planned.ElementsAs(ctx, &ids, false)...)
	if ret.HasError() {
		return nil, ret
	}

	resourceTypes := make(map[string]api.ResourceType, len(current))
	held := make(map[string][]api.Resource, len(current))
	for _, res := range current {
		resourceTypes[res.Id] = res.Type
		held[res.Id] = append(held[res.Id], res)
	}
	ambiguous := make(map[string][]api.Resource)
	for id, entries := range held {
		for _, e := range entries[1:] {
			if e.Type != entries[0].Type {
				ambiguous[id] = entries
				break
			}
		}
	}
	for id, entries := range ambiguous {
		if n := countOf(ids, id); n != 0 && n != len(entries) {
			// Not on the attribute: Terraform would print its configuration
			// line, the IDs with it.
			ret.AddError("Ambiguous network resource type",
				fmt.Sprintf("NetBird holds a network resource ID of this group %d times with different types (such as host and "+
					"domain), and resources lists it %d times, so the provider would have to choose a type for it. The provider "+
					"omits the ID from this diagnostic. List it as many times as NetBird holds it, which keeps the types NetBird holds, or leave it out "+
					"to remove it; or correct the group in NetBird. Nothing was written.", len(entries), n))
			return nil, ret
		}
	}

	if !allResourceTypesKnown(ids, resourceTypes) {
		if err := r.addNetworkResourceTypes(ctx, ids, resourceTypes); err != nil {
			addAPIError(&ret, "Error listing network resources", err)
			return nil, ret
		}
	}

	resources := make([]api.Resource, 0, len(ids))
	next := make(map[string]int, len(ambiguous))
	for _, id := range ids {
		if entries, ok := ambiguous[id]; ok {
			resources = append(resources, entries[next[id]])
			next[id]++
			continue
		}
		resourceType, ok := resourceTypes[id]
		if !ok {
			ret.AddError("Unknown network resource", fmt.Sprintf("Network resource %q was not found.", id))
			return nil, ret
		}
		resources = append(resources, api.Resource{Id: id, Type: resourceType})
	}
	return &resources, ret
}

// countOf is how many times a list holds a value.
func countOf(values []string, value string) int {
	n := 0
	for _, v := range values {
		if v == value {
			n++
		}
	}
	return n
}

// addNetworkResourceTypes scans networks until every ID has a type, so an error on a
// network listed after that point can't fail the request. It adds types only: an ID
// the group holds keeps the type it is held with.
func (r *Group) addNetworkResourceTypes(ctx context.Context, ids []string, resourceTypes map[string]api.ResourceType) error {
	networks, err := r.client.Networks.List(ctx)
	if err != nil {
		return withPrefix("list networks", err)
	}
	for _, network := range networks {
		networkResources, err := r.client.Networks.Resources(network.Id).List(ctx)
		if err != nil {
			return withPrefix("list network resources", err)
		}
		for _, res := range networkResources {
			// A type the group holds already is NetBird's for that entry.
			if _, ok := resourceTypes[res.Id]; !ok {
				resourceTypes[res.Id] = api.ResourceType(res.Type)
			}
		}
		if allResourceTypesKnown(ids, resourceTypes) {
			return nil
		}
	}
	return nil
}

func allResourceTypesKnown(ids []string, resourceTypes map[string]api.ResourceType) bool {
	for _, id := range ids {
		if _, ok := resourceTypes[id]; !ok {
			return false
		}
	}
	return true
}

func (r *Group) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data GroupModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resources, diags := r.groupRequestResources(ctx, data.Resources, nil)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	groupReq := api.GroupRequest{
		Name:      data.Name.ValueString(),
		Peers:     eachOnce(stringListDefaultPointer(ctx, data.Peers, nil)),
		Resources: resources,
	}

	group, err := r.client.Groups.Create(ctx, groupReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating group", err)
		return
	}

	planned := data.Peers
	resp.Diagnostics.Append(groupAPIToTerraform(ctx, group, &data)...)
	// A create never refuses a peer listed twice (#264): its plan may be the
	// create half of a replacement, which an error would leave without a
	// group, or deposed. NetBird got each peer once; the state keeps the
	// planned list, which holds the same peers, so the apply is consistent,
	// and the next refresh reads one membership per peer.
	if samePeerSet(ctx, planned, data.Peers) {
		data.Peers = planned
	}

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, groupResourceIDLists(&group.Resources), groupPriorIDLists(ctx, &data))...)
}

func (r *Group) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data GroupModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	group, err := r.client.Groups.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting Group", err)
		}
		return
	}

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, groupResourceIDLists(&group.Resources), map[string]*types.List{"resources": &data.Resources})...)
	resp.Diagnostics.Append(groupAPIToTerraform(ctx, group, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, groupResourceIDLists(&group.Resources), groupPriorIDLists(ctx, &data))...)
}

func (r *Group) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data GroupModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	// The plan only warned about these (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(groupPlanProblems(data)...); resp.Diagnostics.HasError() {
		return
	}
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, groupDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	// The live group already knows the types of its resources, which spares a scan of
	// every network on the common update that leaves them unchanged.
	currentGroup, err := r.client.Groups.Get(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting Group", err)
		return
	}
	var live GroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &live)...)
	priorResources := groupPriorIDLists(ctx, &live)
	resp.Diagnostics.Append(groupAPIToTerraform(ctx, currentGroup, &live)...)
	if resp.Diagnostics.HasError() || guardChangedAfterPlan(ctx, "netbird_group", "group", req, &live, &resp.Diagnostics, changedAfterPlanOptions{}) ||
		idListsChangedAfterPlan(ctx, req.Private, "group", groupResourceIDLists(&currentGroup.Resources), priorResources, &resp.Diagnostics) {
		return
	}

	resources, diags := r.groupRequestResources(ctx, data.Resources, currentGroup.Resources)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	groupReq := api.GroupRequest{
		Name:      data.Name.ValueString(),
		Peers:     stringListDefaultPointer(ctx, data.Peers, nil),
		Resources: resources,
	}

	reordered := reorderedIDLists(groupResourceIDLists(groupReq.Resources), groupResourceIDLists(&currentGroup.Resources))
	group, err := r.client.Groups.Update(ctx, data.Id.ValueString(), groupReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Group", err)
		return
	}

	resp.Diagnostics.Append(groupAPIToTerraform(ctx, group, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	// The answer is the request; only a read shows a new order NetBird did
	// not store. A failed read warns about nothing, as the update itself
	// succeeded, and removes the record of the order.
	if len(reordered) == 0 {
		resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, groupResourceIDLists(&group.Resources), groupPriorIDLists(ctx, &data))...)
		return
	}
	stored, getErr := r.client.Groups.Get(ctx, data.Id.ValueString())
	var storedLists []idListOrder
	if getErr == nil {
		storedLists = groupResourceIDLists(&stored.Resources)
		orderNotStored(&resp.Diagnostics, keptPreviousOrder(reordered, storedLists), "netbird_group", "group",
			"To store the new order, change another attribute of the group, such as its name, in the same apply.")
	}
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, writtenIDLists(groupResourceIDLists(groupReq.Resources), reordered, storedLists), groupPriorIDLists(ctx, &data))...)
}

// ModifyPlan warns about a peer the planned group lists more than once; it
// checks the final plan, after ignore_changes, which is what the request
// sends. NetBird keeps one membership per peer and answers with each peer
// once. A create never refuses it (#264): its plan may be the create half of
// a replacement, and the CLI plans that again during the apply, with
// create_before_destroy after deposing the current group, so an error there
// left the group deposed, and it failed a destroy of a tainted group. Create
// sends each peer once and keeps the planned list in the state; the next
// refresh reads one membership per peer, so the plan shows a difference
// until the configuration lists each peer once. An in-place update refuses
// the repeat before any API call: ignore_changes on one index can plan it,
// when the peer the state holds there is also configured at another index.
// Its plan only warns, as Terraform plans a -replace or replace_triggered_by
// first as an update, and the replacement goes through.
func (r *Group) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var data GroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Not tied to the attribute: Terraform would print the configuration
	// line, which holds the peer IDs, also inside sensitive().
	for _, d := range groupPlanProblems(data) {
		if req.State.Raw.IsNull() {
			resp.Diagnostics.AddWarning(d.Summary(), d.Detail()+" The provider creates the group with each peer once, so the next plan shows a difference until the configuration lists each peer once.")
			continue
		}
		resp.Diagnostics.AddWarning(d.Summary(), d.Detail()+" An in-place update stops before writing this group.")
	}
	resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), groupDuplicateLists)...)
}

// groupDuplicateLists are the lists of a group duplicatesIntroduced checks.
// An ID NetBird holds more than once with different types is in the state
// as often, so listing it as often again passes.
var groupDuplicateLists = stringLists("resources")

// groupPlanProblems lists what a planned group cannot hold: a peer listed
// more than once, reported at its later index. The diagnostics are
// resource-level, and the message names indexes, never the peer.
func groupPlanProblems(data GroupModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if data.Peers.IsNull() || data.Peers.IsUnknown() {
		return diags
	}
	first := map[string]int{}
	for i, e := range data.Peers.Elements() {
		s, ok := e.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() {
			continue
		}
		if j, seen := first[s.ValueString()]; seen {
			diags.AddError(duplicatePeer,
				fmt.Sprintf("peers[%d] is the peer at peers[%d]: list each peer once. NetBird keeps one membership per peer, so the group would not read back as planned. With ignore_changes on an index, the peer the state holds there counts too.", i, j))
			continue
		}
		first[s.ValueString()] = i
	}
	return diags
}

// eachOnce is ids with each ID once, at its first index.
func eachOnce(ids *[]string) *[]string {
	if ids == nil {
		return nil
	}
	out := make([]string, 0, len(*ids))
	seen := map[string]bool{}
	for _, id := range *ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return &out
}

// samePeerSet reports whether two known peer lists hold the same peers,
// regardless of order and of how often each is listed.
func samePeerSet(ctx context.Context, a, b types.List) bool {
	if a.IsNull() || a.IsUnknown() || b.IsNull() || b.IsUnknown() {
		return false
	}
	var x, y []string
	if a.ElementsAs(ctx, &x, false).HasError() || b.ElementsAs(ctx, &y, false).HasError() {
		return false
	}
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// duplicatePeer is the summary of the provider's rule for a peer listed twice.
const duplicatePeer = "Peer listed twice"

// groupResourceIDLists are the IDs of a group's resources, at resources. The
// peers are left out: NetBird keeps no order of them, so there is none to
// record, and the check for changes after the plan compares them as a
// multiset, in any order but each as often as listed (guardChangedAfterPlan):
// a state that still holds a repeat from a create, as an update applied with
// -refresh=false sees it, stops that update.
func groupResourceIDLists(resources *[]api.Resource) []idListOrder {
	if resources == nil {
		return nil
	}
	ids := make([]string, len(*resources))
	for i, res := range *resources {
		ids[i] = res.Id
	}
	return []idListOrder{{path.Root("resources"), ids}}
}

// groupPriorIDLists are groupResourceIDLists as the state holds them.
func groupPriorIDLists(ctx context.Context, m *GroupModel) []idListOrder {
	return []idListOrder{{path.Root("resources"), listIDs(ctx, m.Resources)}}
}

func (r *Group) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data GroupModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.Groups.Delete(ctx, data.Id.ValueString())
	if err = groupDeleteError(ctx, r.client, data.Id.ValueString(), err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting Group", err)
	}
}

func (r *Group) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}
