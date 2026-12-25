// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// Resource identity (#209): every importable resource names the object it
// manages by an identity that import blocks can take instead of an import
// ID (Terraform and OpenTofu 1.12 and later). Each part of an object's ID is
// an attribute of its own, named as the state attribute that holds it: id,
// and for an object NetBird names within another one, the parent's ID first
// (network_id, user_id, zone_id). The string import ID joins the parts with
// "/" in that order.
//
// The identity is derived from the state, in one place: the provider's
// protocol server (identityServer methods of nfcIDServer). It sets the
// identity of every state a resource hands to Terraform, seeds it from the
// prior state when a read drops the object, translates an import by
// identity, and upgrades a stored identity. The framework is not told about
// identities, so its own checks (an identity that must not change, or must
// be set after every read) do not apply: a peer's ID changes when the
// resource is retargeted to another peer, and its identity with it.

// identityPart is one attribute of an identity: its name, the same as the
// state attribute that holds it, and what it identifies.
type identityPart struct {
	name, what string
}

// resourceIdentities declares the identity of every importable resource, its
// parts in the order the import ID joins them.
var resourceIdentities = map[string][]identityPart{
	"netbird_account_settings":          {{"id", "the account"}},
	"netbird_agent_network_budget_rule": {{"id", "the Agent Network budget rule"}},
	"netbird_agent_network_guardrail":   {{"id", "the Agent Network guardrail"}},
	"netbird_agent_network_policy":      {{"id", "the Agent Network policy"}},
	"netbird_agent_network_provider":    {{"id", "the Agent Network provider"}},
	"netbird_dns_record":                {{"zone_id", "the DNS zone that holds the record"}, {"id", "the DNS record"}},
	"netbird_dns_zone":                  {{"id", "the DNS zone"}},
	"netbird_exit_node":                 {{"id", "the exit node"}},
	"netbird_group":                     {{"id", "the group"}},
	"netbird_identity_provider":         {{"id", "the identity provider"}},
	"netbird_nameserver_group":          {{"id", "the nameserver group"}},
	"netbird_network":                   {{"id", "the network"}},
	"netbird_network_resource":          {{"network_id", "the network that holds the resource"}, {"id", "the network resource"}},
	"netbird_network_router":            {{"network_id", "the network that holds the router"}, {"id", "the network router"}},
	"netbird_peer":                      {{"id", "the peer"}},
	"netbird_policy":                    {{"id", "the policy"}},
	"netbird_posture_check":             {{"id", "the posture check"}},
	"netbird_reverse_proxy_domain":      {{"id", "the reverse proxy domain"}},
	"netbird_reverse_proxy_service":     {{"id", "the reverse proxy service"}},
	"netbird_reverse_proxy_token":       {{"id", "the reverse proxy token"}},
	"netbird_route":                     {{"id", "the route"}},
	"netbird_scim":                      {{"id", "the SCIM integration"}},
	"netbird_setup_key":                 {{"id", "the setup key"}},
	"netbird_token":                     {{"user_id", "the user who owns the token"}, {"id", "the personal access token"}},
	"netbird_user_invite":               {{"id", "the user invite"}},
	"netbird_user":                      {{"id", "the user"}},
}

// importPassthrough imports an object NetBird names by its ID alone.
func importPassthrough(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// importComposite imports an object NetBird names within a parent (a record
// within its zone, say) from an import ID that joins the parent's ID and the
// object's with "/". deprecated names further separators an older version
// took, which still work with a warning. An import by identity comes here
// too: the protocol server translates it into this import ID.
func importComposite(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse, parent, format string, deprecated ...string) {
	parts := strings.Split(req.ID, "/")
	for _, sep := range deprecated {
		if len(parts) == 2 {
			break
		}
		if alt := strings.Split(req.ID, sep); len(alt) == 2 {
			parts = alt
			resp.Diagnostics.AddWarning("Deprecated import ID separator",
				fmt.Sprintf("The import ID separates its parts with %q, which a later version will no longer accept. Use %s.", sep, format))
		}
	}
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("Expected import ID format: %s, got: %q", format, req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(parent), parts[0])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), parts[1])...)
}
