// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &Peer{}
var _ resource.ResourceWithImportState = &Peer{}

func NewPeer() resource.Resource {
	return &Peer{}
}

// Peer defines the resource implementation.
type Peer struct {
	client *netbird.Client
	// redactor checks the reason the server gives for withholding approval.
	redactor redactor
}

// PeerModel describes the resource data model.
type PeerModel struct {
	Id                          types.String `tfsdk:"id"`
	Name                        types.String `tfsdk:"name"`
	Ip                          types.String `tfsdk:"ip"`
	Ipv6                        types.String `tfsdk:"ipv6"`
	ConnectionIp                types.String `tfsdk:"connection_ip"`
	Connected                   types.Bool   `tfsdk:"connected"`
	LastSeen                    types.String `tfsdk:"last_seen"`
	CreatedAt                   types.String `tfsdk:"created_at"`
	Ephemeral                   types.Bool   `tfsdk:"ephemeral"`
	Os                          types.String `tfsdk:"os"`
	KernelVersion               types.String `tfsdk:"kernel_version"`
	GeonameId                   types.Int32  `tfsdk:"geoname_id"`
	Version                     types.String `tfsdk:"version"`
	Groups                      types.List   `tfsdk:"groups"`
	SshEnabled                  types.Bool   `tfsdk:"ssh_enabled"`
	InactivityExpirationEnabled types.Bool   `tfsdk:"inactivity_expiration_enabled"`
	ApprovalRequired            types.Bool   `tfsdk:"approval_required"`
	DnsLabel                    types.String `tfsdk:"dns_label"`
	UserId                      types.String `tfsdk:"user_id"`
	Hostname                    types.String `tfsdk:"hostname"`
	UiVersion                   types.String `tfsdk:"ui_version"`
	LoginExpirationEnabled      types.Bool   `tfsdk:"login_expiration_enabled"`
	LoginExpired                types.Bool   `tfsdk:"login_expired"`
	LastLogin                   types.String `tfsdk:"last_login"`
	CountryCode                 types.String `tfsdk:"country_code"`
	CityName                    types.String `tfsdk:"city_name"`
	SerialNumber                types.String `tfsdk:"serial_number"`
	ExtraDnsLabels              types.List   `tfsdk:"extra_dns_labels"`
	DisapprovalReason           types.String `tfsdk:"disapproval_reason"`
	LocalFlags                  types.Object `tfsdk:"local_flags"`
	NetworkAddresses            types.List   `tfsdk:"network_addresses"`
}

func (r *Peer) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_peer"
}

func (r *Peer) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Manage NetBird Peers",
		MarkdownDescription: "NetBird peer is a machine that runs the NetBird agent and is connected to the network. This resource doesn't create the Peer itself but manages it: creating the resource adopts the existing peer with the given `id` and applies the configured settings. A new `id` adopts another peer in place (the previous one stays registered, with the settings it has): the attributes set in the configuration are applied to the new peer, and those left out take its values, which the plan shows as known after apply. An attribute in `ignore_changes` keeps the previous peer's value in the plan; when that value differs from the configured one or, if the attribute is left out, from the new peer's, the apply refuses before it changes anything (remove the attribute from `ignore_changes` for that apply, or set it in the configuration). The read-only `created_at`, `ephemeral`, `disapproval_reason`, `local_flags` and `network_addresses` are the server's; an apply refuses before it changes anything when `ignore_changes` keeps a value of them that the peer no longer has. Destroying the resource deletes the peer from NetBird, which removes the device from the network until it registers again (and, where peer approval is enabled and enforced, as on NetBird Cloud and self-hosted Enterprise, until the new peer is approved; the Community server does not enforce it), takes it out of every group, and deletes every policy with a rule that names the peer itself as a source or destination resource. The device can register again only with a setup key that is still usable (a one-off key is spent by its first use) or through its user's login, and then joins as a new peer with a new ID: the groups of that key or user take it back in (a temporary browser-access peer gets none of its user's groups), but groups it was added to by hand and the deleted policies are not restored, and a `netbird_route` whose `peer` named it keeps the old ID. NetBird refuses the delete while a network router or a reverse proxy service names the peer directly; detach it from those first. To stop managing a peer without deleting it, replace the resource block with a `removed` block (`from = netbird_peer.example` and `lifecycle { destroy = false }`), or remove the block and run `terraform state rm` with the resource address (for example `terraform state rm netbird_peer.example`), then check that the plan deletes nothing. Both release every instance of the resource. To release one `for_each` instance, remove its key from the configuration and run `terraform state rm` with its instance address (for example `terraform state rm 'netbird_peer.example[\"east\"]'`) before applying; with `count`, removing a middle element shifts the later ones to lower indices, so release it in the state first: for index 1 of 4, run `terraform state rm 'netbird_peer.example[1]'`, then `terraform state mv 'netbird_peer.example[2]' 'netbird_peer.example[1]'` and `terraform state mv 'netbird_peer.example[3]' 'netbird_peer.example[2]'` (a `moved` block cannot do this, as the old address is still in the configuration), and only then remove the element from the configuration. Check that the plan destroys no peer before applying.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Peer ID",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Peer Name",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{samePeerUseState{}},
			},
			"ip": schema.StringAttribute{
				MarkdownDescription: "Peer IPv4 overlay address, inside the account's `network_range`. Left out, the server-assigned address is kept; set, the peer is moved to this address, which NetBird refuses outside the range, for a reserved address or one another peer has. The move is sent on its own, before the other changes of the same apply. The peer's DNS records and the NetBird network maps of the other peers update to the new address; anything that uses the old address literally, such as a firewall rule, a script or a configuration outside NetBird, does not follow the change. Dotted IPv4 only (such as `100.64.0.10`), in canonical form as the server returns it; an IPv4-mapped IPv6 form such as `::ffff:100.64.0.10` is refused. A change of the account's network range moves the peer to a new address; a plan that sets an address in the same apply stops with \"Peer changed after the plan\" once the range is applied, and the next plan and apply set the address.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{samePeerUseState{}},
				// Dotted IPv4 only, as the API documents ip: NetBird would
				// store an IPv4-mapped IPv6 form as written, which no peer
				// could use.
				Validators: []validator.String{canonicalAddress{}},
			},
			"ipv6": schema.StringAttribute{
				MarkdownDescription: "Peer IPv6 overlay address, inside the account's `network_range_v6`. Null when the server has not assigned the peer an IPv6 address (an assigned address does not mean the agent uses IPv6; it can disable it locally). Left out, the server-assigned address is kept; set, it is moved to this address. Canonical form only (lower case, shortest form), the way the server returns it. A change of the account's network range moves the peer to a new address; a plan that sets an address in the same apply stops with \"Peer changed after the plan\" once the range is applied, and the next plan and apply set the address.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{samePeerUseState{}},
				Validators:          []validator.String{canonicalAddress{ipv6: true}},
			},
			"connection_ip": schema.StringAttribute{
				MarkdownDescription: "Peer Public IP",
				Computed:            true,
			},
			"connected": schema.BoolAttribute{
				MarkdownDescription: "Peer Connection Status",
				Computed:            true,
			},
			"last_seen": schema.StringAttribute{
				MarkdownDescription: "Peer Last Seen timedate",
				Computed:            true,
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "When the peer was created (RFC 3339 in UTC, with fractional seconds when the server has them)",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{samePeerUseState{nonNull: true}},
			},
			"ephemeral": schema.BoolAttribute{
				MarkdownDescription: "Whether the peer is ephemeral: NetBird removes it after it has been offline for a while",
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{samePeerUseState{nonNull: true}},
			},
			"os": schema.StringAttribute{
				MarkdownDescription: "Peer OS",
				Computed:            true,
			},
			"kernel_version": schema.StringAttribute{
				MarkdownDescription: "Peer Kernel Version",
				Computed:            true,
			},
			"geoname_id": schema.Int32Attribute{
				MarkdownDescription: "Peer Location ID",
				Computed:            true,
			},
			"version": schema.StringAttribute{
				MarkdownDescription: "Peer  Version",
				Computed:            true,
			},
			"groups": schema.ListAttribute{
				MarkdownDescription: "Peer groups",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"ssh_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enable SSH to Peer",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{samePeerUseState{}},
			},
			"inactivity_expiration_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enable inactivity expiration for peer",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{samePeerUseState{}},
			},
			"approval_required": schema.BoolAttribute{
				MarkdownDescription: "Whether the peer waits for an administrator's approval before it gets network access, as the server reports it. Peer approval is available on NetBird Cloud and licensed self-hosted Enterprise; the self-hosted Community server treats every peer as approved and always reports `false`. Set to `false` to approve a pending peer; NetBird refuses that for a peer an EDR integration covers. `true` does not revoke a peer's approval: an apply that sets it on a peer the server reports as approved fails before it changes anything. Only the server marks a peer as requiring approval, for example a new peer while peer approval is enabled, and it evaluates approval again whenever it reports the peer: an apply whose result differs from the planned value fails, and on an update the state keeps what the server reported.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{samePeerUseState{}},
			},
			"dns_label": schema.StringAttribute{
				MarkdownDescription: "Peer DNS Label",
				Computed:            true,
			},
			"user_id": schema.StringAttribute{
				MarkdownDescription: "User ID of peer",
				Computed:            true,
			},
			"hostname": schema.StringAttribute{
				MarkdownDescription: "Peer's HOSTNAME",
				Computed:            true,
			},
			"ui_version": schema.StringAttribute{
				MarkdownDescription: "Peer  UI Version",
				Computed:            true,
			},
			"login_expiration_enabled": schema.BoolAttribute{
				MarkdownDescription: "Indicates whether login expiration is enabled for peer",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{samePeerUseState{}},
			},
			"login_expired": schema.BoolAttribute{
				MarkdownDescription: "Indicates whether peer login is expired",
				Computed:            true,
			},
			"last_login": schema.StringAttribute{
				MarkdownDescription: "Time of peer last login",
				Computed:            true,
			},
			"country_code": schema.StringAttribute{
				MarkdownDescription: "Peer country code",
				Computed:            true,
			},
			"city_name": schema.StringAttribute{
				MarkdownDescription: "Peer city name",
				Computed:            true,
			},
			"serial_number": schema.StringAttribute{
				MarkdownDescription: "Peer device serial number",
				Computed:            true,
			},
			"extra_dns_labels": schema.ListAttribute{
				MarkdownDescription: "Peer extra DNS Labels",
				Computed:            true,
				ElementType:         types.StringType,
			},
		},
	}
	for name, a := range peerReportedResourceAttributes() {
		resp.Schema.Attributes[name] = a
	}
}

func (r *Peer) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	data, ok := req.ProviderData.(*providerData)

	if !ok || data == nil {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = data.client
	r.redactor = data.redactor
}

func peerAPIToTerraform(ctx context.Context, peer *api.Peer, data *PeerModel) diag.Diagnostics {
	var ret diag.Diagnostics
	data.Id = types.StringValue(peer.Id)
	data.Name = types.StringValue(peer.Name)
	data.Ip = types.StringValue(peer.Ip)
	data.Ipv6 = types.StringPointerValue(peer.Ipv6)
	data.ConnectionIp = types.StringValue(peer.ConnectionIp)
	data.Connected = types.BoolValue(peer.Connected)
	data.LastSeen = types.StringValue(peer.LastSeen.Format(time.RFC3339))
	data.CreatedAt = types.StringValue(peer.CreatedAt.UTC().Format(time.RFC3339Nano))
	data.Ephemeral = types.BoolValue(peer.Ephemeral)
	data.Os = types.StringValue(peer.Os)
	data.KernelVersion = types.StringValue(peer.KernelVersion)
	data.GeonameId = types.Int32Value(int32(peer.GeonameId))
	data.Version = types.StringValue(peer.Version)
	data.SshEnabled = types.BoolValue(peer.SshEnabled)
	data.InactivityExpirationEnabled = types.BoolValue(peer.InactivityExpirationEnabled)
	data.ApprovalRequired = types.BoolValue(peer.ApprovalRequired)
	data.DnsLabel = types.StringValue(peer.DnsLabel)
	data.UserId = types.StringValue(peer.UserId)
	data.Hostname = types.StringValue(peer.Hostname)
	data.UiVersion = types.StringValue(peer.UiVersion)
	data.LoginExpirationEnabled = types.BoolValue(peer.LoginExpirationEnabled)
	data.LoginExpired = types.BoolValue(peer.LoginExpired)
	data.LastLogin = types.StringValue(peer.LastLogin.Format(time.RFC3339))
	data.CountryCode = types.StringValue(peer.CountryCode)
	data.CityName = types.StringValue(peer.CityName)
	data.SerialNumber = types.StringValue(peer.SerialNumber)
	groupIDs := make([]string, len(peer.Groups))
	for i, g := range peer.Groups {
		groupIDs[i] = g.Id
	}
	l, diag := sortedStringList(ctx, data.Groups, groupIDs)
	ret.Append(diag...)
	data.Groups = l
	l, diag = sortedStringList(ctx, data.ExtraDnsLabels, peer.ExtraDnsLabels)
	ret.Append(diag...)
	data.ExtraDnsLabels = l
	ret.Append(peerReportedAPIToTerraform(peer, data)...)
	return ret
}

func (r *Peer) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data PeerModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	peer, err := r.client.Peers.Get(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting Peer", err)
		return
	}

	var config PeerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	peer, observed, err := r.applyPeer(ctx, peer, data, config)
	if err != nil {
		// Not saved: a resource that failed to create is tainted, and replacing
		// it would deregister the device. The next apply adopts it again.
		detail := apiErrorDetail(err)
		if observed {
			detail += "\n\nThe update may have partly taken effect on the peer; the next apply compares it again."
		}
		resp.Diagnostics.AddError("Error updating Peer", detail)
		return
	}

	resp.Diagnostics.Append(peerAPIToTerraform(ctx, peer, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *Peer) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data PeerModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	peer, err := r.client.Peers.Get(ctx, data.Id.ValueString())

	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting Peer", err)
		}
		return
	}

	resp.Diagnostics.Append(peerAPIToTerraform(ctx, peer, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *Peer) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data PeerModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	var config PeerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var prior PeerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	live, err := r.client.Peers.Get(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting Peer", err)
		return
	}
	// A new id adopts another peer: the prior state describes a different
	// device and is no baseline for it.
	if held := peerServerDecidedHeld(data, live); len(held) > 0 {
		resp.Diagnostics.AddError("Plan holds values the server decides", peerServerDecidedDetail(held)+" Nothing was changed.")
		return
	}
	retarget := !prior.Id.Equal(data.Id)
	if !retarget {
		if changed := peerChangedSincePlan(prior, data, live); len(changed) > 0 {
			resp.Diagnostics.AddError(changedAfterPlanSummary("peer"), peerChangedAfterPlanText(changed))
			return
		}
	} else if kept := peerRetargetKeepsPrior(data, config, live); len(kept) > 0 {
		resp.Diagnostics.AddError("Adopting the peer would carry over the previous peer's values",
			fmt.Sprintf("The plan adopts peer %s with values that ignore_changes kept from the state of peer %s, and each "+
				"differs from the expected value: the configured one or, where the configuration leaves the attribute "+
				"out, the one peer %s has.\n\n%s\n\n"+
				"Nothing was changed. For this apply, remove these attributes from ignore_changes, or set them in the configuration.",
				data.Id.ValueString(), prior.Id.ValueString(), data.Id.ValueString(), strings.Join(kept, "\n")))
		return
	}
	peer, observed, err := r.applyPeer(ctx, live, data, config)
	if err != nil {
		if observed && !retarget {
			// Record what took effect, so the next plan starts from it. Not
			// when adopting another peer failed: the state keeps the peer it
			// manages, as a failed create saves nothing.
			mapped := peerAPIToTerraform(ctx, peer, &data)
			resp.Diagnostics.Append(mapped...)
			if !mapped.HasError() {
				resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
				resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
			}
			resp.Diagnostics.AddError("Error updating Peer", apiErrorDetail(err)+"\n\nThe peer as the server last reported it is saved to state.")
			return
		}
		detail := apiErrorDetail(err)
		if observed && retarget {
			detail += fmt.Sprintf("\n\nAdopting peer %s failed and may have partly taken effect on it; the state still manages peer %s.",
				data.Id.ValueString(), prior.Id.ValueString())
		}
		resp.Diagnostics.AddError("Error updating Peer", detail)
		return
	}

	resp.Diagnostics.Append(peerAPIToTerraform(ctx, peer, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// If applicable, this is a great opportunity to initialize any necessary
	// provider client data and make a call using it.
	// httpResp, err := r.client.Do(httpReq)
	// if err != nil {
	//     resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Unable to update peer, got error: %s", err))
	//     return
	// }

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *Peer) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data PeerModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if err := deleteError(r.client.Peers.Delete(ctx, data.Id.ValueString())); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting Peer", err)
	}
}

func (r *Peer) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}

// peerChangedSincePlan lists the attributes the plan shows unchanged whose
// live value differs from the state the plan was made from: they changed after
// the plan, outside Terraform or on the server because of another change in
// this apply, and applying the plan would either revert that change without
// having shown it (the attribute is configured) or record a value the plan did
// not promise (it is left out). An attribute the plan changes is not listed:
// the plan shows its new value, and that is what the apply writes. The NetBird
// API has no conditional updates, so this check before the write is the guard
// against a stale plan.
func peerChangedSincePlan(prior, plan PeerModel, live *api.Peer) []string {
	var changed []string
	ctx := context.Background()
	check := func(name string, prior, plan, live attr.Value) {
		// The configured value is the planned one: the plan of a peer
		// keeps no value through ignore_changes that differs from it.
		if isStale(ctx, prior, plan, plan, live) {
			changed = append(changed, "- "+name)
		}
	}
	check("name", prior.Name, plan.Name, types.StringValue(live.Name))
	check("ip", prior.Ip, plan.Ip, types.StringValue(live.Ip))
	check("ipv6", prior.Ipv6, plan.Ipv6, types.StringPointerValue(live.Ipv6))
	check("ssh_enabled", prior.SshEnabled, plan.SshEnabled, types.BoolValue(live.SshEnabled))
	check("login_expiration_enabled", prior.LoginExpirationEnabled, plan.LoginExpirationEnabled, types.BoolValue(live.LoginExpirationEnabled))
	check("inactivity_expiration_enabled", prior.InactivityExpirationEnabled, plan.InactivityExpirationEnabled, types.BoolValue(live.InactivityExpirationEnabled))
	check("approval_required", prior.ApprovalRequired, plan.ApprovalRequired, types.BoolValue(live.ApprovalRequired))
	return changed
}

// peerRetargetKeepsPrior lists the attributes whose planned value, after a new
// id, is neither the configured value nor, when the configuration leaves the
// attribute out, the new peer's own. The plan of a new id leaves those
// attributes unknown (samePeerUseState), so a known value there comes from
// ignore_changes, which plans the state's value of the previous peer;
// writing or recording it would carry that peer's settings over. At apply the
// configuration holds what is written, without ignore_changes.
func peerRetargetKeepsPrior(plan, config PeerModel, live *api.Peer) []string {
	var kept []string
	check := func(name string, planned, configured, own attr.Value) {
		expected := own
		if !configured.IsNull() {
			expected = configured
		}
		if !planned.IsUnknown() && !expected.IsUnknown() && !planned.Equal(expected) {
			kept = append(kept, "- "+name)
		}
	}
	check("name", plan.Name, config.Name, types.StringValue(live.Name))
	check("ip", plan.Ip, config.Ip, types.StringValue(live.Ip))
	check("ipv6", plan.Ipv6, config.Ipv6, types.StringPointerValue(live.Ipv6))
	check("ssh_enabled", plan.SshEnabled, config.SshEnabled, types.BoolValue(live.SshEnabled))
	check("login_expiration_enabled", plan.LoginExpirationEnabled, config.LoginExpirationEnabled, types.BoolValue(live.LoginExpirationEnabled))
	check("inactivity_expiration_enabled", plan.InactivityExpirationEnabled, config.InactivityExpirationEnabled, types.BoolValue(live.InactivityExpirationEnabled))
	check("approval_required", plan.ApprovalRequired, config.ApprovalRequired, types.BoolValue(live.ApprovalRequired))
	return kept
}

// peerChangedAfterPlanText explains a stale peer; when its address moved,
// NetBird moved it, as a change of the account's network range does, in the
// same apply or elsewhere.
func peerChangedAfterPlanText(changed []string) string {
	text := changedAfterPlanText("peer", changed)
	if slices.Contains(changed, "- ip") || slices.Contains(changed, "- ipv6") {
		text += "\n\nNetBird moved the peer's address, for example after a change of the account's network_range or " +
			"network_range_v6 in this apply or elsewhere. Run plan and apply again to set the configured address."
	}
	return text
}

// peerIPv4Request returns the IPv4 address to send when the plan sets one that
// differs from the current address, and nil otherwise: the server keeps the
// address when the field is omitted.
func peerIPv4Request(planned types.String, current string) *string {
	if planned.IsNull() || planned.IsUnknown() || planned.ValueString() == current {
		return nil
	}
	return planned.ValueStringPointer()
}

// peerIPv6Request returns the IPv6 address to send when the plan sets one that
// differs from the current address, and nil otherwise: the server keeps the
// address when the field is omitted, and moving a peer to its own address is
// not a change.
func peerIPv6Request(planned types.String, current *string) *string {
	if planned.IsNull() || planned.IsUnknown() {
		return nil
	}
	if current != nil && *current == planned.ValueString() {
		return nil
	}
	return planned.ValueStringPointer()
}

// peerRequest builds a full peer update from the live peer, with the planned
// value of every attribute the configuration sets: an attribute left out keeps
// the server's current value even if it changed after the plan. It reports
// whether the request differs from the live peer.
func peerRequest(live *api.Peer, plan, config PeerModel) (api.PeerRequest, bool) {
	approval := live.ApprovalRequired
	req := api.PeerRequest{
		ApprovalRequired:            &approval,
		InactivityExpirationEnabled: live.InactivityExpirationEnabled,
		LoginExpirationEnabled:      live.LoginExpirationEnabled,
		Name:                        live.Name,
		SshEnabled:                  live.SshEnabled,
	}
	changed := false
	setBool := func(cfg, planned types.Bool, target *bool) {
		if !cfg.IsNull() && !planned.IsUnknown() && planned.ValueBool() != *target {
			*target = planned.ValueBool()
			changed = true
		}
	}
	setBool(config.ApprovalRequired, plan.ApprovalRequired, req.ApprovalRequired)
	setBool(config.InactivityExpirationEnabled, plan.InactivityExpirationEnabled, &req.InactivityExpirationEnabled)
	setBool(config.LoginExpirationEnabled, plan.LoginExpirationEnabled, &req.LoginExpirationEnabled)
	setBool(config.SshEnabled, plan.SshEnabled, &req.SshEnabled)
	if !config.Name.IsNull() && !plan.Name.IsUnknown() && !sameText(plan.Name.ValueString(), live.Name) {
		req.Name = plan.Name.ValueString()
		changed = true
	}
	return req, changed
}

// applyPeer applies the plan to a live peer: the attributes the configuration
// sets, a new IPv4 or IPv6 address if one is configured, and every other field
// as the server has it. A new IPv4 address goes in a request of its own,
// before the rest: the server applies the fields of one request in turn and
// stops at a refusal (peers_handler.go), so in one request a refused IPv6
// address or name would leave the IPv4 move applied and the rest not. The
// IPv6 address and the other settings share the second request, where the
// server moves the address first and stops on a refused one before the rest.
// Refusals the provider can predict are reported before any request
// (peerRequestRefused).
//
// A failed request may still have taken effect: the server commits a peer
// update before it notifies the network map, and that notification can fail.
// So after a failed request the peer is read back; observed is true when the
// returned peer is a server response the caller can record, which after a
// failed second request includes the IPv4 move. If the read-back fails too,
// both errors are reported and the outcome is unconfirmed.
// approval_required = true for an approved peer is refused before anything is
// sent, and a peer whose approval_required is not the planned value, after the
// requests or without one, is an error (peerApprovalNotHeld).
func (r *Peer) applyPeer(ctx context.Context, live *api.Peer, plan, config PeerModel) (peer *api.Peer, observed bool, err error) {
	if !config.ApprovalRequired.IsNull() && plan.ApprovalRequired.ValueBool() && !live.ApprovalRequired {
		return nil, false, providerError(peerApprovalTrueRefused)
	}
	req, changed := peerRequest(live, plan, config)
	move := peerIPv4Request(configuredOnly(plan.Ip, config.Ip), live.Ip)
	ipv6 := peerIPv6Request(configuredOnly(plan.Ipv6, config.Ipv6), live.Ipv6)
	if !changed && move == nil && ipv6 == nil {
		// Nothing to write, but the plan may promise an approval value the
		// peer does not have: left out, it keeps the state's value, which
		// describes another peer after a new id.
		if !peerApprovalHeld(plan, live) {
			return nil, false, peerApprovalNotHeld(plan.ApprovalRequired.ValueBool(), !config.ApprovalRequired.IsNull(), live, false, r.redactor)
		}
		return live, false, nil
	}
	if err := peerRequestRefused(live, req); err != nil {
		return nil, false, err
	}
	current := live
	if move != nil {
		moveReq, _ := peerRequest(live, PeerModel{}, PeerModel{})
		moveReq.Ip = move
		if current, err = r.client.Peers.Update(ctx, live.Id, moveReq); err != nil {
			return r.readBackAfter(ctx, live.Id, err)
		}
	}
	req, changed = peerRequest(current, plan, config)
	if ipv6 = peerIPv6Request(configuredOnly(plan.Ipv6, config.Ipv6), current.Ipv6); ipv6 != nil {
		req.Ipv6, changed = ipv6, true
	}
	updated := current
	if changed {
		if updated, err = r.client.Peers.Update(ctx, live.Id, req); err != nil {
			return r.readBackAfter(ctx, live.Id, err)
		}
	}
	if !peerApprovalHeld(plan, updated) {
		return updated, true, peerApprovalNotHeld(plan.ApprovalRequired.ValueBool(), !config.ApprovalRequired.IsNull(), updated, true, r.redactor)
	}
	if held := peerServerDecidedHeld(plan, updated); len(held) > 0 {
		return updated, true, providerError(peerServerDecidedDetail(held))
	}
	return updated, false, nil
}

// readBackAfter reads the peer after a failed request, which may have taken
// effect in part: the peer as read back is observed, and the request's error
// is returned with it.
func (r *Peer) readBackAfter(ctx context.Context, id string, err error) (*api.Peer, bool, error) {
	current, getErr := r.client.Peers.Get(ctx, id)
	if getErr == nil {
		return current, true, err
	}
	return nil, false, providerError(apiErrorDetail(err) + "\n\nReading the peer back failed too, so whether the update took effect is unconfirmed: " + apiErrorDetail(getErr))
}

// peerApprovalHeld reports whether the peer has the planned approval_required,
// when the plan knows it.
func peerApprovalHeld(plan PeerModel, peer *api.Peer) bool {
	planned := plan.ApprovalRequired
	return planned.IsNull() || planned.IsUnknown() || planned.ValueBool() == peer.ApprovalRequired
}

// peerApprovalNotHeld explains a peer whose approval_required is not the
// planned value. The server reports it from its peer validator, not from the
// request, and evaluates it again for every response: false is refused for a
// peer an EDR integration covers (mcpapi/catalog.go, NetBird 0.84 and 0.85),
// and the self-hosted Community validator treats every peer as approved.
//
// The reason the server gives is shown, since it says why (an EDR check, for
// one), but goes through the check of NetBird's error messages first
// (serverText), with the secrets of the provider configuration (redactor).
func peerApprovalNotHeld(planned, configured bool, peer *api.Peer, written bool, redact redactor) error {
	reason := ""
	if peer.DisapprovalReason != nil && *peer.DisapprovalReason != "" {
		if text, ok := redact.text(*peer.DisapprovalReason); ok {
			reason = ": " + text
		} else {
			reason = " (the reason the server gave is not shown: it repeats a configured secret or is overlong)"
		}
	}
	switch {
	case !configured && written:
		return providerErrorf("the server reports approval_required = %t after the update, where the plan kept %t: "+
			"it evaluated the peer's approval again%s", peer.ApprovalRequired, planned, reason)
	case !configured:
		return providerErrorf("the server reports approval_required = %t for this peer, where the plan has %t%s. "+
			"Nothing was changed. "+
			"Set approval_required = %t to match this peer, or adopt the peer from scratch (remove the "+
			"resource from the state, then apply)", peer.ApprovalRequired, planned, reason, peer.ApprovalRequired)
	case planned:
		return providerError("approval_required = true did not take effect: the server reports the peer as approved. " +
			"NetBird does not revoke a peer's approval through this setting. Remove approval_required from the " +
			"configuration or set it to false")
	default:
		return providerErrorf("approval_required = false did not take effect: the server still reports the peer as requiring approval%s", reason)
	}
}

// peerApprovalTrueRefused explains why approval_required = true is not sent
// for a peer the server reports as approved: true does not revoke approval
// (mcpapi/catalog.go, NetBird 0.84 and 0.85).
const peerApprovalTrueRefused = "approval_required = true cannot be applied: the server reports the peer as approved, " +
	"and NetBird does not revoke a peer's approval through this setting. Only the server marks a peer as requiring " +
	"approval, for example a new peer while peer approval is enabled on NetBird Cloud or self-hosted Enterprise; " +
	"the self-hosted Community server treats every peer as approved. Nothing was changed. Remove approval_required " +
	"from the configuration or set it to false"

// peerRequestRefused reports an update the server is known to refuse, before
// anything is sent: login and inactivity expiration can only be changed on
// peers added with SSO login (AddedWithSSOLogin: a user ID), in NetBird 0.82
// and 0.83 alike (management/server/peer.go, UpdatePeer).
func peerRequestRefused(live *api.Peer, req api.PeerRequest) error {
	if live.UserId != "" {
		return nil
	}
	var names []string
	if req.LoginExpirationEnabled != live.LoginExpirationEnabled {
		names = append(names, "login_expiration_enabled")
	}
	if req.InactivityExpirationEnabled != live.InactivityExpirationEnabled {
		names = append(names, "inactivity_expiration_enabled")
	}
	if len(names) == 0 {
		return nil
	}
	return providerErrorf("%s can only be changed on peers added with SSO login; this peer was added with a setup key. Nothing was changed", strings.Join(names, " and "))
}

// samePeerUseState plans an attribute left out of the configuration with its
// value in the state, like UseStateForUnknown, but only while the id stays the
// same: a new id adopts another peer, whose values the state does not hold,
// so they stay unknown and the apply records the new peer's. With nonNull, a
// null in the state is not kept either.
type samePeerUseState struct {
	nonNull bool
}

var (
	_ planmodifier.String = samePeerUseState{}
	_ planmodifier.Bool   = samePeerUseState{}
)

func (samePeerUseState) Description(context.Context) string {
	return "Keeps the value in the state while the id stays the same."
}

func (m samePeerUseState) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// keep reports whether the planned value should be the state's.
func (m samePeerUseState) keep(ctx context.Context, plan tfsdk.Plan, state tfsdk.State, stateValue, planValue, configValue attr.Value) (bool, diag.Diagnostics) {
	// A null value in an existing state is kept like any other (a peer
	// without an IPv6 address); only a resource not in the state yet has none,
	// unless the attribute is never null for a peer and a null only means a
	// state written before the attribute existed.
	if state.Raw.IsNull() || !planValue.IsUnknown() || configValue.IsUnknown() || m.nonNull && stateValue.IsNull() {
		return false, nil
	}
	var planID, stateID types.String
	diags := plan.GetAttribute(ctx, path.Root("id"), &planID)
	diags.Append(state.GetAttribute(ctx, path.Root("id"), &stateID)...)
	return !diags.HasError() && !planID.IsUnknown() && planID.Equal(stateID), diags
}

func (m samePeerUseState) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	keep, diags := m.keep(ctx, req.Plan, req.State, req.StateValue, req.PlanValue, req.ConfigValue)
	resp.Diagnostics.Append(diags...)
	if keep {
		resp.PlanValue = req.StateValue
	}
}

func (m samePeerUseState) PlanModifyBool(ctx context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	keep, diags := m.keep(ctx, req.Plan, req.State, req.StateValue, req.PlanValue, req.ConfigValue)
	resp.Diagnostics.Append(diags...)
	if keep {
		resp.PlanValue = req.StateValue
	}
}

// IdentitySchema names the object by its ID (#209).
func (r *Peer) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = idIdentity("the peer")
}
