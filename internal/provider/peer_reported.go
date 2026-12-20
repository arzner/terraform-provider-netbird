// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/attr"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The peer attributes below are what the agent reports or the server decides
// for every response, so the resource plans them as known after apply on
// every update instead of keeping the state's value.

const (
	peerDisapprovalReasonDescription = "Why the server reports the peer as requiring approval (`approval_required`); null " +
		"while the peer is approved. Peer approval is available on NetBird Cloud and licensed self-hosted Enterprise."
	peerLocalFlagsDescription = "The peer's local settings as its agent last reported them. Null when the server reports " +
		"none; a flag is null when the server does not report it (`pq_mlkem_enabled` and `pq_mlkem_strict` " +
		"come with NetBird 0.85)."
	peerNetworkAddressesDescription = "The network interfaces the peer's agent last reported, in the server's order; " +
		"empty when it reported none."
)

// peerLocalFlags lists the members of the API's PeerLocalFlags with their
// descriptions.
var peerLocalFlags = []struct {
	name, description string
	value             func(*api.PeerLocalFlags) *bool
}{
	{"block_inbound", "Whether inbound traffic is blocked on this peer", func(f *api.PeerLocalFlags) *bool { return f.BlockInbound }},
	{"block_lan_access", "Whether LAN access is blocked on this peer when used as a routing peer", func(f *api.PeerLocalFlags) *bool { return f.BlockLanAccess }},
	{"disable_client_routes", "Whether client routes are disabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.DisableClientRoutes }},
	{"disable_dns", "Whether DNS management is disabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.DisableDns }},
	{"disable_firewall", "Whether firewall management is disabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.DisableFirewall }},
	{"disable_server_routes", "Whether server routes are disabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.DisableServerRoutes }},
	{"lazy_connection_enabled", "Whether lazy connection is enabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.LazyConnectionEnabled }},
	{"pq_mlkem_enabled", "Whether ML-KEM post-quantum key exchange is enabled in this peer's local settings, before the account's minimum mode is applied", func(f *api.PeerLocalFlags) *bool { return f.PqMlkemEnabled }},
	{"pq_mlkem_strict", "Whether ML-KEM post-quantum key exchange is in strict mode in this peer's local settings, before the account's minimum mode is applied", func(f *api.PeerLocalFlags) *bool { return f.PqMlkemStrict }},
	{"remote_jobs_allowed", "Whether the peer has opted into management-requested remote jobs (such as debug bundles)", func(f *api.PeerLocalFlags) *bool { return f.RemoteJobsAllowed }},
	{"rosenpass_enabled", "Whether Rosenpass is enabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.RosenpassEnabled }},
	{"rosenpass_permissive", "Whether Rosenpass is in permissive mode on this peer", func(f *api.PeerLocalFlags) *bool { return f.RosenpassPermissive }},
	{"server_ssh_allowed", "Whether the peer allows SSH access to its embedded SSH server", func(f *api.PeerLocalFlags) *bool { return f.ServerSshAllowed }},
	{"server_vnc_allowed", "Whether the embedded VNC server is enabled on this peer", func(f *api.PeerLocalFlags) *bool { return f.ServerVncAllowed }},
}

func peerLocalFlagsAttrTypes() map[string]attr.Type {
	attrTypes := make(map[string]attr.Type, len(peerLocalFlags))
	for _, f := range peerLocalFlags {
		attrTypes[f.name] = types.BoolType
	}
	return attrTypes
}

var peerNetworkAddressAttrTypes = map[string]attr.Type{"net_ip": types.StringType, "mac": types.StringType}

func peerReportedResourceAttributes() map[string]rschema.Attribute {
	flags := make(map[string]rschema.Attribute, len(peerLocalFlags))
	for _, f := range peerLocalFlags {
		flags[f.name] = rschema.BoolAttribute{MarkdownDescription: f.description, Computed: true}
	}
	return map[string]rschema.Attribute{
		"disapproval_reason": rschema.StringAttribute{MarkdownDescription: peerDisapprovalReasonDescription, Computed: true},
		"local_flags":        rschema.SingleNestedAttribute{MarkdownDescription: peerLocalFlagsDescription, Computed: true, Attributes: flags},
		"network_addresses": rschema.ListNestedAttribute{
			MarkdownDescription: peerNetworkAddressesDescription,
			Computed:            true,
			NestedObject: rschema.NestedAttributeObject{Attributes: map[string]rschema.Attribute{
				"net_ip": rschema.StringAttribute{MarkdownDescription: "IP address with prefix length of the interface", Computed: true},
				"mac":    rschema.StringAttribute{MarkdownDescription: "MAC address of the interface", Computed: true},
			}},
		},
	}
}

func peerReportedDataSourceAttributes() map[string]dschema.Attribute {
	flags := make(map[string]dschema.Attribute, len(peerLocalFlags))
	for _, f := range peerLocalFlags {
		flags[f.name] = dschema.BoolAttribute{MarkdownDescription: f.description, Computed: true}
	}
	return map[string]dschema.Attribute{
		"disapproval_reason": dschema.StringAttribute{MarkdownDescription: peerDisapprovalReasonDescription, Computed: true},
		"local_flags":        dschema.SingleNestedAttribute{MarkdownDescription: peerLocalFlagsDescription, Computed: true, Attributes: flags},
		"network_addresses": dschema.ListNestedAttribute{
			MarkdownDescription: peerNetworkAddressesDescription,
			Computed:            true,
			NestedObject: dschema.NestedAttributeObject{Attributes: map[string]dschema.Attribute{
				"net_ip": dschema.StringAttribute{MarkdownDescription: "IP address with prefix length of the interface", Computed: true},
				"mac":    dschema.StringAttribute{MarkdownDescription: "MAC address of the interface", Computed: true},
			}},
		},
	}
}

// peerReportedAPIToTerraform maps the reported attributes of a peer.
func peerReportedAPIToTerraform(peer *api.Peer, data *PeerModel) diag.Diagnostics {
	var diags diag.Diagnostics
	data.DisapprovalReason = types.StringPointerValue(peer.DisapprovalReason)

	data.LocalFlags = types.ObjectNull(peerLocalFlagsAttrTypes())
	if peer.LocalFlags != nil {
		values := make(map[string]attr.Value, len(peerLocalFlags))
		for _, f := range peerLocalFlags {
			values[f.name] = types.BoolPointerValue(f.value(peer.LocalFlags))
		}
		obj, d := types.ObjectValue(peerLocalFlagsAttrTypes(), values)
		diags.Append(d...)
		data.LocalFlags = obj
	}

	elemType := types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}
	addrs := []attr.Value{}
	if peer.NetworkAddresses != nil {
		for _, a := range *peer.NetworkAddresses {
			obj, d := types.ObjectValue(peerNetworkAddressAttrTypes, map[string]attr.Value{
				"net_ip": types.StringValue(a.NetIp), "mac": types.StringValue(a.Mac),
			})
			diags.Append(d...)
			addrs = append(addrs, obj)
		}
	}
	list, d := types.ListValue(elemType, addrs)
	diags.Append(d...)
	data.NetworkAddresses = list
	return diags
}
