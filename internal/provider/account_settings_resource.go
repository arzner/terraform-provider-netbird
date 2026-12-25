// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int32planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &AccountSettings{}
var _ resource.ResourceWithImportState = &AccountSettings{}
var _ resource.ResourceWithModifyPlan = &AccountSettings{}
var _ resource.ResourceWithValidateConfig = &AccountSettings{}

// dashboardFeaturesTypes are the attributes of dashboard_features.
var dashboardFeaturesTypes = map[string]attr.Type{"agent_network": types.BoolType}

func NewAccountSettings() resource.Resource {
	return &AccountSettings{}
}

// userEmailMappingDescription is shared with the data source. Self-hosted
// management keeps the setting with a cloud integration it does not have, so it
// reads false there whatever was sent, and servers before v0.84 leave it out.
const userEmailMappingDescription = "(Cloud only) Enables resolving user IDs to email addresses in streamed activity and network traffic events. A self-hosted management server does not store it and reports `false`; one older than v0.84, or an account without extra settings, does not report it at all."

// pqMlkemModes are the modes NetBird v0.85 knows (PQMLKEMMode.IsValid in
// management/server/types/settings.go). Test_pqMlkemModes checks the list
// against the enum in the pinned OpenAPI spec.
var pqMlkemModes = []string{"off", "permissive", "strict"}

// pqMlkemModeDescription is shared with the data source.
const pqMlkemModeDescription = "Minimum ML-KEM post-quantum mode for peers that support it: `off`, `permissive` or `strict`. A peer runs the stricter of this mode and its local setting, so `off` leaves the local setting in charge and never turns ML-KEM off on a peer. `strict` blocks traffic to a peer until the ML-KEM key is established; embedded proxy peers run at most `permissive`. Experimental in NetBird."

// pqMlkemModeSince ends the attribute's description; an older management
// server neither stores nor reports the mode.
const pqMlkemModeSince = " Requires NetBird 0.85 or newer."

// peerLoginSelectAccountDescription is shared with the data source. NetBird
// looks the setting up by the peer's key and only for the PKCE flow
// (applyAccountLoginSettings in management/internals/shared/grpc/server.go,
// v0.86.0).
const peerLoginSelectAccountDescription = "Shows the identity provider's account picker (`prompt=select_account`) instead of sending a login hint when an already registered peer logs in again with SSO through the PKCE flow. For identity providers that reject the two together, such as Microsoft Entra ID. The first login of a new device is not covered: NetBird does not know its account yet, so it keeps the default login. The device authorization flow is not covered either and still sends a login hint. Clients that do not support the setting keep the default login."

// peerLoginSelectAccountSince ends the attribute's description; an older
// management server neither stores nor reports the setting.
const peerLoginSelectAccountSince = " Requires NetBird 0.86 or newer."

// AccountSettings defines the resource implementation.
type AccountSettings struct {
	client *netbird.Client
}

// AccountSettingsModel describes the resource data model.
type AccountSettingsModel struct {
	Id                                 types.String `tfsdk:"id"`
	JwtAllowGroups                     types.List   `tfsdk:"jwt_allow_groups"`
	JwtGroupsClaimName                 types.String `tfsdk:"jwt_groups_claim_name"`
	PeerLoginExpiration                types.Int32  `tfsdk:"peer_login_expiration"`
	PeerInactivityExpiration           types.Int32  `tfsdk:"peer_inactivity_expiration"`
	PeerLoginExpirationEnabled         types.Bool   `tfsdk:"peer_login_expiration_enabled"`
	PeerInactivityExpirationEnabled    types.Bool   `tfsdk:"peer_inactivity_expiration_enabled"`
	RegularUsersViewBlocked            types.Bool   `tfsdk:"regular_users_view_blocked"`
	GroupsPropagationEnabled           types.Bool   `tfsdk:"groups_propagation_enabled"`
	JwtGroupsEnabled                   types.Bool   `tfsdk:"jwt_groups_enabled"`
	RoutingPeerDnsResolutionEnabled    types.Bool   `tfsdk:"routing_peer_dns_resolution_enabled"`
	PeerApprovalEnabled                types.Bool   `tfsdk:"peer_approval_enabled"`
	NetworkTrafficLogsEnabled          types.Bool   `tfsdk:"network_traffic_logs_enabled"`
	NetworkTrafficPacketCounterEnabled types.Bool   `tfsdk:"network_traffic_packet_counter_enabled"`
	UserEmailMappingEnabled            types.Bool   `tfsdk:"user_email_mapping_enabled"`
	AutoUpdateVersion                  types.String `tfsdk:"auto_update_version"`
	DnsDomain                          types.String `tfsdk:"dns_domain"`
	NetworkRange                       types.String `tfsdk:"network_range"`
	NetworkRangeV6                     types.String `tfsdk:"network_range_v6"`
	Ipv6EnabledGroups                  types.List   `tfsdk:"ipv6_enabled_groups"`
	LazyConnectionEnabled              types.Bool   `tfsdk:"lazy_connection_enabled"`
	LocalMfaEnabled                    types.Bool   `tfsdk:"local_mfa_enabled"`
	MetricsPushEnabled                 types.Bool   `tfsdk:"metrics_push_enabled"`
	AutoUpdateAlways                   types.Bool   `tfsdk:"auto_update_always"`
	PeerHostnameCollisionRejected      types.Bool   `tfsdk:"peer_hostname_collision_rejected"`
	PeerLoginSelectAccountEnabled      types.Bool   `tfsdk:"peer_login_select_account_enabled"`
	PqMlkemMode                        types.String `tfsdk:"pq_mlkem_mode"`
	AgentNetworkOnly                   types.Bool   `tfsdk:"agent_network_only"`
	DashboardFeatures                  types.Object `tfsdk:"dashboard_features"`
	UserApprovalRequired               types.Bool   `tfsdk:"user_approval_required"`
	NetworkTrafficLogsGroups           types.List   `tfsdk:"network_traffic_logs_groups"`
	PeerExposeEnabled                  types.Bool   `tfsdk:"peer_expose_enabled"`
	PeerExposeGroups                   types.List   `tfsdk:"peer_expose_groups"`
}

func (r *AccountSettings) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_account_settings"
}

func (r *AccountSettings) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage Account-wide Settings. The settings are a singleton that every account has: destroying the resource only removes it from the state, and the settings on the server stay as they are. A create, also that of a replacement (`-replace`, a taint, `replace_triggered_by`), writes the planned settings over what NetBird holds at that moment, including a change made after the plan, whereas an update refuses in that case (\"Account settings changed after the plan\"). To take over existing settings, prefer an import followed by an update to a create or a `-replace`.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of an account",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"jwt_allow_groups": schema.ListAttribute{
				MarkdownDescription: "List of groups to which users are allowed access. Left out of the configuration, the account keeps the value it has. NetBird matches these names against a user's JWT group claim by their bytes, and Terraform shows every string in Unicode normal form C (NFC), so a name NetBird holds in another form shows in another spelling. A write never rewrites a name: a group name NetBird holds in another spelling keeps that spelling, and switching between two spellings of one name has to be done in NetBird. Names are matched by class, not by index: the names whose NFC is one string form a class, and NetBird's names of a class are sent for the planned ones when that is unambiguous, and refused otherwise: in one spelling when the plan lists no more names of the class than NetBird holds, or lists them in that spelling's bytes (so NetBird's `K` written as U+212A KELVIN SIGN with a plan of `[\"K\", \"K\"]` is refused), in several spellings when the plan lists as many as NetBird holds. Names with a character assigned after Unicode 15.0, such as `dev\\U000105D2\\u0307`, with an unassigned character, or with a long run of combining characters, have an NFC that depends on the CLI's Unicode tables; they form one class, which is written only when the plan lists NetBird's names of it byte for byte, or, after a refresh by this provider version, the names of the state, as when OpenTofu keeps such a name in its own spelling while other names change, and is refused otherwise. After a refusal, rename or remove one of the names in NetBird, then plan again. Without a record of the list from a refresh by this provider version that still stands for the state, as after an apply by another provider version, a refresh reads NetBird's names and order, and an update without a refresh writes only when NetBird holds exactly the prior or the planned list, also with the list left out, and stops otherwise. A provider build whose Unicode tables differ from the CLI's on a name may refuse every update while NetBird holds that name. After another provider version wrote the state, a plan without a refresh can take a name NetBird holds again in its original bytes for the one the state holds. A replacement writes the settings as planned, also over a change made after the plan.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"jwt_groups_claim_name": schema.StringAttribute{
				MarkdownDescription: "Name of the claim from which we extract groups names to add it to account groups. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"peer_login_expiration": schema.Int32Attribute{
				MarkdownDescription: "Period of time after which peer login expires (seconds). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{int32planmodifier.UseStateForUnknown()},
				// https://github.com/netbirdio/netbird/blob/main/management/server/account.go#L281
				Validators: []validator.Int32{int32validator.Between(3600, 180*24*3600)},
			},
			"peer_inactivity_expiration": schema.Int32Attribute{
				MarkdownDescription: "Period of time of inactivity after which peer session expires (seconds). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{int32planmodifier.UseStateForUnknown()},
			},
			"peer_login_expiration_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables peer login expiration globally. After peer's login has expired the user has to log in (authenticate). Applies only to peers that were added by a user (interactive SSO login). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"peer_inactivity_expiration_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables peer inactivity expiration globally. After peer's session has expired the user has to log in (authenticate). Applies only to peers that were added by a user (interactive SSO login). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"regular_users_view_blocked": schema.BoolAttribute{
				MarkdownDescription: "Allows blocking regular users from viewing parts of the system. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"groups_propagation_enabled": schema.BoolAttribute{
				MarkdownDescription: "Allows propagate the new user auto groups to peers that belongs to the user. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"jwt_groups_enabled": schema.BoolAttribute{
				MarkdownDescription: "Allows extract groups from JWT claim and add it to account groups. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"routing_peer_dns_resolution_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables DNS resolution on the routing peers. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"peer_approval_enabled": schema.BoolAttribute{
				MarkdownDescription: "(Cloud only) Enables or disables peer approval globally. If enabled, all peers added will be in pending state until approved by an admin. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"network_traffic_logs_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables network traffic logging. If enabled, all network traffic events from peers will be stored. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"network_traffic_packet_counter_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables network traffic packet counter. If enabled, network packets and their size will be counted and reported. (This can have an slight impact on performance). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"user_email_mapping_enabled": schema.BoolAttribute{
				MarkdownDescription: userEmailMappingDescription + " Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				// Null while the account has no extra settings; NetBird reports
				// false once an update creates them, so a null stays unknown.
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
			},
			"auto_update_version": schema.StringAttribute{
				MarkdownDescription: "Set Clients auto-update version. \"latest\", \"disabled\", or a specific version (e.g \"0.64.5\"). Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"dns_domain": schema.StringAttribute{
				MarkdownDescription: "Allows to define a custom DNS domain for the account. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network_range": schema.StringAttribute{
				MarkdownDescription: "Allows to define a custom network range for the account in CIDR format. A change moves the account's peers to new addresses; a `netbird_peer` that sets an address in the same apply stops (\"Peer changed after the plan\") once the range is applied, and the next plan and apply set it. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{canonicalPrefix{ipv6: false}},
			},
			"network_range_v6": schema.StringAttribute{
				MarkdownDescription: "Allows to define a custom IPv6 overlay network range for the account in CIDR format. A change moves the account's peers to new addresses; a `netbird_peer` that sets an address in the same apply stops (\"Peer changed after the plan\") once the range is applied, and the next plan and apply set it. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{canonicalPrefix{ipv6: true}},
			},
			"ipv6_enabled_groups": schema.ListAttribute{
				MarkdownDescription: "List of group IDs whose peers receive IPv6 overlay addresses. Peers not in any of these groups are not allocated an IPv6 address. Left out of the configuration, the account keeps the value it has.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"lazy_connection_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables experimental lazy connection. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"local_mfa_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables TOTP multi-factor authentication for local users. Only applicable when the embedded identity provider is enabled. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"metrics_push_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables client metrics push for all peers in the account. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"auto_update_always": schema.BoolAttribute{
				MarkdownDescription: "When true, client updates are installed automatically in the background; when false, they require user interaction in the client UI. Applies when `auto_update_version` is not `disabled`. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"peer_hostname_collision_rejected": schema.BoolAttribute{
				MarkdownDescription: "When true, registering or renaming a peer to a hostname another peer of the account already uses fails, instead of the peer receiving an IP-based suffix. Applies to ephemeral peers as well. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"peer_login_select_account_enabled": schema.BoolAttribute{
				MarkdownDescription: peerLoginSelectAccountDescription + " Left out of the configuration, the account keeps the value it has. An older management server ignores the setting: the attribute is null there, and an apply that sets it stops before it writes anything." + peerLoginSelectAccountSince,
				Optional:            true,
				Computed:            true,
				// A null in the state stays unknown, as for pq_mlkem_mode below.
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
			},
			"pq_mlkem_mode": schema.StringAttribute{
				MarkdownDescription: pqMlkemModeDescription + " Left out, the account's mode is kept. An older management server ignores the mode: the attribute is null there, and an apply that sets it stops before it writes anything." + pqMlkemModeSince,
				Optional:            true,
				Computed:            true,
				// Only a mode the state holds is kept in the plan. Without one
				// (a state from before the attribute existed, a server that
				// did not report the mode) a known null would contradict the
				// mode a v0.85 server reports after the update.
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseNonNullStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(pqMlkemModes...)},
			},
			"agent_network_only": schema.BoolAttribute{
				MarkdownDescription: "Limits the dashboard to the Agent Network surface. Requires the Agent Network menu (`dashboard_features.agent_network`) to be shown on the account; setting it false together with this is rejected at plan time. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"dashboard_features": schema.SingleNestedAttribute{
				MarkdownDescription: "Per-account dashboard section visibility overrides. Left out, the account's current overrides are kept.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
				Attributes: map[string]schema.Attribute{
					"agent_network": schema.BoolAttribute{
						MarkdownDescription: "Shows (true) or hides (false) the Agent Network menu regardless of the deployment feature flag. Left out, the current value is kept; it cannot be reset to the server default from Terraform.",
						Optional:            true,
						Computed:            true,
						PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
					},
				},
			},
			"user_approval_required": schema.BoolAttribute{
				MarkdownDescription: "Enables manual approval for new users joining via domain matching. When enabled, users are blocked with pending approval status until explicitly approved by an admin. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"network_traffic_logs_groups": schema.ListAttribute{
				MarkdownDescription: "Limits traffic logging to these groups. If unset all peers are enabled. Left out of the configuration, the account keeps the value it has.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"peer_expose_enabled": schema.BoolAttribute{
				MarkdownDescription: "Enables or disables peer expose. If enabled, peers can expose local services through the reverse proxy using the CLI. Left out of the configuration, the account keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"peer_expose_groups": schema.ListAttribute{
				MarkdownDescription: "Limits which peer groups are allowed to expose services. If empty, all peers are allowed when peer expose is enabled. Left out of the configuration, the account keeps the value it has.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
		},
	}
}

func (r *AccountSettings) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// accountAPIToTerraform copies an API account's settings into the Terraform
// model. A response without extra settings reads as all of them off.
func accountAPIToTerraform(ctx context.Context, account *api.Account, data *AccountSettingsModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var extra api.AccountExtraSettings
	if account.Settings.Extra != nil {
		extra = *account.Settings.Extra
	}
	data.Id = types.StringValue(account.Id)
	data.JwtAllowGroups, ret = apiOrderStringListPointer(ctx, data.JwtAllowGroups, account.Settings.JwtAllowGroups)
	data.JwtGroupsClaimName = types.StringPointerValue(account.Settings.JwtGroupsClaimName)
	data.PeerLoginExpiration = types.Int32Value(int32(account.Settings.PeerLoginExpiration))
	data.PeerInactivityExpiration = types.Int32Value(int32(account.Settings.PeerInactivityExpiration))
	data.PeerLoginExpirationEnabled = types.BoolValue(account.Settings.PeerLoginExpirationEnabled)
	data.PeerInactivityExpirationEnabled = types.BoolValue(account.Settings.PeerInactivityExpirationEnabled)
	data.RegularUsersViewBlocked = types.BoolValue(account.Settings.RegularUsersViewBlocked)
	data.GroupsPropagationEnabled = types.BoolPointerValue(account.Settings.GroupsPropagationEnabled)
	data.JwtGroupsEnabled = types.BoolPointerValue(account.Settings.JwtGroupsEnabled)
	data.RoutingPeerDnsResolutionEnabled = types.BoolPointerValue(account.Settings.RoutingPeerDnsResolutionEnabled)
	data.PeerApprovalEnabled = types.BoolValue(extra.PeerApprovalEnabled)
	data.NetworkTrafficLogsEnabled = types.BoolValue(extra.NetworkTrafficLogsEnabled)
	data.NetworkTrafficPacketCounterEnabled = types.BoolValue(extra.NetworkTrafficPacketCounterEnabled)
	data.UserEmailMappingEnabled = types.BoolPointerValue(extra.UserEmailMappingEnabled)
	data.AutoUpdateVersion = types.StringPointerValue(account.Settings.AutoUpdateVersion)
	data.DnsDomain = types.StringPointerValue(account.Settings.DnsDomain)
	data.NetworkRange = types.StringPointerValue(account.Settings.NetworkRange)
	data.NetworkRangeV6 = types.StringPointerValue(account.Settings.NetworkRangeV6)
	ipv6Groups, d6 := apiOrderStringListPointer(ctx, data.Ipv6EnabledGroups, account.Settings.Ipv6EnabledGroups)
	ret.Append(d6...)
	data.Ipv6EnabledGroups = ipv6Groups
	data.LazyConnectionEnabled = types.BoolPointerValue(account.Settings.LazyConnectionEnabled)
	data.LocalMfaEnabled = types.BoolPointerValue(account.Settings.LocalMfaEnabled)
	data.MetricsPushEnabled = types.BoolPointerValue(account.Settings.MetricsPushEnabled)
	data.AutoUpdateAlways = types.BoolPointerValue(account.Settings.AutoUpdateAlways)
	data.PeerHostnameCollisionRejected = types.BoolPointerValue(account.Settings.PeerHostnameCollisionRejected)
	data.PeerLoginSelectAccountEnabled = types.BoolPointerValue(account.Settings.PeerLoginSelectAccountEnabled)
	data.PqMlkemMode = pqMlkemModeValue(account.Settings.PqMlkemMode)
	data.AgentNetworkOnly = types.BoolPointerValue(account.Settings.AgentNetworkOnly)
	features, df := dashboardFeaturesValue(account.Settings.DashboardFeatures)
	ret.Append(df...)
	data.DashboardFeatures = features
	data.UserApprovalRequired = types.BoolValue(extra.UserApprovalRequired)
	// Sorted, unlike the account's other group lists: a self-hosted server
	// does not store it (Settings.Extra.FlowGroups is gorm:"-"), so whether
	// NetBird Cloud keeps its order is not known.
	logsGroups, d := sortedStringList(ctx, data.NetworkTrafficLogsGroups, extra.NetworkTrafficLogsGroups)
	ret.Append(d...)
	data.NetworkTrafficLogsGroups = logsGroups
	data.PeerExposeEnabled = types.BoolValue(account.Settings.PeerExposeEnabled)
	data.PeerExposeGroups, d = apiOrderStringList(ctx, data.PeerExposeGroups, account.Settings.PeerExposeGroups)
	ret.Append(d...)
	return ret
}

// accountTerraformToAPI builds the update request for the account's settings.
// The management server builds the stored settings from the request alone and
// saves every column, so a field missing from the request is reset. The
// request therefore starts from the account's current settings, and fields
// this resource does not model keep their values.
func accountTerraformToAPI(ctx context.Context, account *api.Account, data AccountSettingsModel) api.AccountRequest {
	settings := account.Settings
	// Read-only in the API schema: the server computes them and does not read
	// them from a request.
	settings.EmbeddedIdpEnabled = nil
	settings.LocalAuthDisabled = nil

	settings.Extra = extraSettingsRequest(ctx, account.Settings.Extra, data)

	settings.GroupsPropagationEnabled = boolDefaultPointer(data.GroupsPropagationEnabled, account.Settings.GroupsPropagationEnabled)
	settings.JwtAllowGroups = stringListDefaultPointer(ctx, data.JwtAllowGroups, account.Settings.JwtAllowGroups)
	settings.JwtGroupsClaimName = stringDefaultPointer(data.JwtGroupsClaimName, account.Settings.JwtGroupsClaimName)
	settings.JwtGroupsEnabled = boolDefaultPointer(data.JwtGroupsEnabled, account.Settings.JwtGroupsEnabled)
	settings.PeerInactivityExpiration = int(int32Default(data.PeerInactivityExpiration, int32(account.Settings.PeerInactivityExpiration)))
	settings.PeerInactivityExpirationEnabled = boolDefault(data.PeerInactivityExpirationEnabled, account.Settings.PeerInactivityExpirationEnabled)
	settings.PeerLoginExpiration = int(int32Default(data.PeerLoginExpiration, int32(account.Settings.PeerLoginExpiration)))
	settings.PeerLoginExpirationEnabled = boolDefault(data.PeerLoginExpirationEnabled, account.Settings.PeerLoginExpirationEnabled)
	settings.RegularUsersViewBlocked = boolDefault(data.RegularUsersViewBlocked, account.Settings.RegularUsersViewBlocked)
	settings.RoutingPeerDnsResolutionEnabled = boolDefaultPointer(data.RoutingPeerDnsResolutionEnabled, account.Settings.RoutingPeerDnsResolutionEnabled)
	settings.AutoUpdateVersion = stringDefaultPointer(data.AutoUpdateVersion, account.Settings.AutoUpdateVersion)
	settings.DnsDomain = stringDefaultPointer(data.DnsDomain, account.Settings.DnsDomain)
	settings.NetworkRange = stringDefaultPointer(data.NetworkRange, account.Settings.NetworkRange)
	settings.NetworkRangeV6 = stringDefaultPointer(data.NetworkRangeV6, account.Settings.NetworkRangeV6)
	settings.Ipv6EnabledGroups = stringListDefaultPointer(ctx, data.Ipv6EnabledGroups, account.Settings.Ipv6EnabledGroups)
	settings.LazyConnectionEnabled = boolDefaultPointer(data.LazyConnectionEnabled, account.Settings.LazyConnectionEnabled)
	settings.LocalMfaEnabled = boolDefaultPointer(data.LocalMfaEnabled, account.Settings.LocalMfaEnabled)
	settings.MetricsPushEnabled = boolDefaultPointer(data.MetricsPushEnabled, account.Settings.MetricsPushEnabled)
	settings.AutoUpdateAlways = boolDefaultPointer(data.AutoUpdateAlways, account.Settings.AutoUpdateAlways)
	settings.PeerHostnameCollisionRejected = boolDefaultPointer(data.PeerHostnameCollisionRejected, account.Settings.PeerHostnameCollisionRejected)
	settings.PeerLoginSelectAccountEnabled = boolDefaultPointer(data.PeerLoginSelectAccountEnabled, account.Settings.PeerLoginSelectAccountEnabled)
	settings.PqMlkemMode = pqMlkemModeRequest(data.PqMlkemMode)
	settings.AgentNetworkOnly = boolDefaultPointer(data.AgentNetworkOnly, account.Settings.AgentNetworkOnly)
	settings.DashboardFeatures = dashboardFeaturesRequest(data.DashboardFeatures, account.Settings.DashboardFeatures)
	settings.PeerExposeEnabled = boolDefault(data.PeerExposeEnabled, account.Settings.PeerExposeEnabled)
	settings.PeerExposeGroups = stringListDefault(ctx, data.PeerExposeGroups, account.Settings.PeerExposeGroups)

	return api.AccountRequest{Settings: settings}
}

// extraSettingsRequest builds the extra settings of the update request. An
// account without extra settings gets none unless the plan sets one of them:
// NetBird (v0.85.0, UpdateAccountSettings) keeps the stored extra settings
// when a request leaves the object out, but treats an object it carries as an
// update of all of them, the integration-owned ones included.
func extraSettingsRequest(ctx context.Context, current *api.AccountExtraSettings, data AccountSettingsModel) *api.AccountExtraSettings {
	if current == nil && !anySet(data.NetworkTrafficLogsEnabled, data.NetworkTrafficPacketCounterEnabled,
		data.PeerApprovalEnabled, data.UserApprovalRequired, data.NetworkTrafficLogsGroups, data.UserEmailMappingEnabled) {
		return nil
	}
	var extra api.AccountExtraSettings
	if current != nil {
		extra = *current
	}
	extra.NetworkTrafficLogsEnabled = boolDefault(data.NetworkTrafficLogsEnabled, extra.NetworkTrafficLogsEnabled)
	extra.NetworkTrafficPacketCounterEnabled = boolDefault(data.NetworkTrafficPacketCounterEnabled, extra.NetworkTrafficPacketCounterEnabled)
	extra.PeerApprovalEnabled = boolDefault(data.PeerApprovalEnabled, extra.PeerApprovalEnabled)
	extra.UserApprovalRequired = boolDefault(data.UserApprovalRequired, extra.UserApprovalRequired)
	extra.NetworkTrafficLogsGroups = stringListDefault(ctx, data.NetworkTrafficLogsGroups, extra.NetworkTrafficLogsGroups)
	extra.UserEmailMappingEnabled = boolDefaultPointer(data.UserEmailMappingEnabled, extra.UserEmailMappingEnabled)
	return &extra
}

// anySet reports whether one of the values is known and not null.
func anySet(values ...attr.Value) bool {
	for _, v := range values {
		if !v.IsNull() && !v.IsUnknown() {
			return true
		}
	}
	return false
}

// ModifyPlan warns about a value the final plan lists twice: one the
// update introduces, which Update refuses before any API call, or one the
// configuration of a create lists (duplicatesIntroduced).
func (r *AccountSettings) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), accountSettingsDuplicateLists)...)
}

// accountSettingsDuplicateLists are the lists of the account settings duplicatesIntroduced checks (#254).
var accountSettingsDuplicateLists = stringLists("jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups")

func (r *AccountSettings) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AccountSettingsModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var config AccountSettingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planned := data.JwtAllowGroups
	base := &settingsBaseline{create: true}
	account, err := updateAccountSettings(ctx, r.client, "", nullUnconfigured(data, config), base)
	var refused *jwtGroupsRefusal
	if errors.As(err, &refused) {
		resp.Diagnostics.AddError(refused.summary, refused.detail)
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating AccountSettings", err)
		return
	}

	resp.Diagnostics.Append(accountAPIToTerraform(ctx, account, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(writtenJWTGroups(ctx, resp.Private, planned, base.sentJWT, account, &data)...)

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, accountSettingsIDLists(account), accountSettingsPriorIDLists(ctx, &data))...)
}

func (r *AccountSettings) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AccountSettingsModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	accounts, err := r.client.Accounts.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting AccountSettings", err)
		return
	}
	account := stateAccount(accounts, data.Id.ValueString())
	if account == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	prior := data.JwtAllowGroups
	record, d := jwtGroupsReadOf(ctx, req.Private)
	resp.Diagnostics.Append(d...)
	// jwt_allow_groups are read by readJWTGroups below, not in the
	// recorded order.
	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, accountSettingsIDLists(account), map[string]*types.List{
		"ipv6_enabled_groups": &data.Ipv6EnabledGroups, "peer_expose_groups": &data.PeerExposeGroups,
	})...)
	resp.Diagnostics.Append(accountAPIToTerraform(ctx, account, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(readJWTGroups(ctx, resp.Private, prior, record, account, &data)...)

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, accountSettingsIDLists(account), accountSettingsPriorIDLists(ctx, &data))...)
}

func (r *AccountSettings) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AccountSettingsModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, accountSettingsDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	var config AccountSettingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var prior AccountSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	record, d := jwtGroupsReadOf(ctx, req.Private)
	resp.Diagnostics.Append(d...)
	base := &settingsBaseline{prior: prior, planned: data, config: config, jwtRecord: record, private: req.Private}
	account, err := updateAccountSettings(ctx, r.client, data.Id.ValueString(), nullUnconfigured(data, config), base)
	var refused *jwtGroupsRefusal
	if errors.As(err, &refused) {
		resp.Diagnostics.AddError(refused.summary, refused.detail)
		return
	}
	var listsChanged *settingsListsChangedError
	if errors.As(err, &listsChanged) {
		resp.Diagnostics.Append(listsChanged.diags...)
		return
	}
	var changed *settingsChangedError
	if errors.As(err, &changed) {
		// Resource-level: Terraform would print the configuration's line,
		// which may hold group names.
		for _, name := range changed.names {
			resp.Diagnostics.AddError("Account settings changed after the plan",
				"The account's "+name+" changed on the server after the plan was made. Nothing was changed. Run plan again.")
		}
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating AccountSettings", err)
		return
	}

	planned := data.JwtAllowGroups
	resp.Diagnostics.Append(accountAPIToTerraform(ctx, account, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	switch {
	case base.sentJWT != nil:
		resp.Diagnostics.Append(writtenJWTGroups(ctx, resp.Private, planned, base.sentJWT, account, &data)...)
	case planned.Equal(prior.JwtAllowGroups):
		// The request kept NetBird's list: as a refresh reads it.
		resp.Diagnostics.Append(readJWTGroups(ctx, resp.Private, planned, record, account, &data)...)
	default:
		resp.Diagnostics.Append(readJWTGroups(ctx, resp.Private, types.ListNull(types.StringType), nil, account, &data)...)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, accountSettingsIDLists(account), accountSettingsPriorIDLists(ctx, &data))...)
}

// accountSettingsIDLists are the account's group lists NetBird keeps in the
// order given, at their attributes (#254). Not network_traffic_logs_groups,
// which stays sorted, and not jwt_allow_groups: they hold names NetBird
// matches by their bytes, whose order and bytes the record of
// jwtGroupsRecord alone decides (#257).
func accountSettingsIDLists(a *api.Account) []idListOrder {
	return []idListOrder{
		{path.Root("ipv6_enabled_groups"), idsOf(a.Settings.Ipv6EnabledGroups)},
		{path.Root("peer_expose_groups"), a.Settings.PeerExposeGroups},
	}
}

// accountSettingsPriorIDLists are those lists as the state holds them.
func accountSettingsPriorIDLists(ctx context.Context, m *AccountSettingsModel) []idListOrder {
	return []idListOrder{
		{path.Root("ipv6_enabled_groups"), listIDs(ctx, m.Ipv6EnabledGroups)},
		{path.Root("peer_expose_groups"), listIDs(ctx, m.PeerExposeGroups)},
	}
}

func (r *AccountSettings) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// Do nothing
}

// currentAccountID is the import ID that stands for the account of the token.
const currentAccountID = "current"

// ImportState takes an account ID, or "current" for the token's account: the
// dashboard does not show account IDs. "current" needs the token to see
// exactly one account, so it never guesses between several.
func (r *AccountSettings) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if id == "" && req.Identity != nil {
		var v types.String
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("id"), &v)...)
		id = v.ValueString()
	}
	if id != currentAccountID {
		importPassthrough(ctx, req, resp)
		return
	}
	accounts, err := r.client.Accounts.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing accounts", err)
		return
	}
	if len(accounts) != 1 {
		resp.Diagnostics.AddError("Account ID required",
			fmt.Sprintf(`The token sees %d accounts, so "current" is ambiguous; import with the account ID instead.`, len(accounts)))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), accounts[0].Id)...)
}

// pqMlkemModeValue maps the account's ML-KEM mode; a server before v0.85
// leaves it out, which reads as null.
func pqMlkemModeValue(mode *api.AccountSettingsPqMlkemMode) types.String {
	if mode == nil {
		return types.StringNull()
	}
	return types.StringValue(string(*mode))
}

// pqMlkemModeRequest is the mode the plan sets, or nil: the server keeps the
// account's mode when a request leaves it out, so the mode read before the
// update is not sent back (see dropUnsetPqMlkemMode).
func pqMlkemModeRequest(planned types.String) *api.AccountSettingsPqMlkemMode {
	if planned.IsNull() || planned.IsUnknown() {
		return nil
	}
	mode := api.AccountSettingsPqMlkemMode(planned.ValueString())
	return &mode
}

// dashboardFeaturesValue maps the API's dashboard overrides; a missing object
// is null.
func dashboardFeaturesValue(f *api.AccountDashboardFeatures) (types.Object, diag.Diagnostics) {
	if f == nil {
		return types.ObjectNull(dashboardFeaturesTypes), nil
	}
	return types.ObjectValue(dashboardFeaturesTypes, map[string]attr.Value{"agent_network": types.BoolPointerValue(f.AgentNetwork)})
}

// dashboardFeaturesRequest keeps the current overrides unless the plan sets
// them; within the object a null or unknown member keeps its current value too.
func dashboardFeaturesRequest(planned types.Object, current *api.AccountDashboardFeatures) *api.AccountDashboardFeatures {
	if planned.IsNull() || planned.IsUnknown() {
		return current
	}
	out := api.AccountDashboardFeatures{}
	if current != nil {
		out = *current
	}
	if v, ok := planned.Attributes()["agent_network"].(types.Bool); ok {
		out.AgentNetwork = boolDefaultPointer(v, out.AgentNetwork)
	}
	return &out
}

// ValidateConfig rejects agent_network_only together with an explicitly hidden
// Agent Network menu, which the server refuses. A menu the configuration does
// not set may already be shown on the account; the server checks that case.
func (r *AccountSettings) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data AccountSettingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() || data.AgentNetworkOnly.IsNull() || data.AgentNetworkOnly.IsUnknown() || !data.AgentNetworkOnly.ValueBool() {
		return
	}
	if data.DashboardFeatures.IsNull() || data.DashboardFeatures.IsUnknown() {
		return
	}
	v, ok := data.DashboardFeatures.Attributes()["agent_network"].(types.Bool)
	if ok && !v.IsNull() && !v.IsUnknown() && !v.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("agent_network_only"), "Agent Network menu required",
			"agent_network_only = true cannot be combined with dashboard_features.agent_network = false.")
	}
}
