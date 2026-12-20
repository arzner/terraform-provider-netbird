// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Resource identity (#209): every importable resource names the object it
// manages by an identity that import blocks can take instead of an import
// ID (Terraform and OpenTofu 1.12 and later). Each part of an object's ID is
// an attribute of its own, named as the state attribute that holds it: id,
// and for an object NetBird names within another one, the parent's ID first
// (network_id, user_id, zone_id). The string import ID joins the parts with
// "/" in that order.

// identityPart is one attribute of an identity: its name, the same as the
// state attribute that holds it, and what it identifies.
type identityPart struct {
	name, what string
}

// identitySchema is the identity schema of a resource whose object is named
// by the given parts, in the order the import ID joins them.
func identitySchema(parts ...identityPart) identityschema.Schema {
	attrs := map[string]identityschema.Attribute{}
	for _, p := range parts {
		attrs[p.name] = identityschema.StringAttribute{
			Description:       "The ID of " + p.what + ".",
			RequiredForImport: true,
		}
	}
	return identityschema.Schema{Attributes: attrs}
}

// idIdentity is the identity of an object NetBird names by its ID alone.
func idIdentity(what string) identityschema.Schema {
	return identitySchema(identityPart{"id", what})
}

// syncIdentity sets the identity from the state just set: each identity
// attribute takes the state attribute of the same name. A removed or empty
// state leaves the identity as it is.
func syncIdentity(ctx context.Context, state tfsdk.State, identity *tfsdk.ResourceIdentity) diag.Diagnostics {
	var diags diag.Diagnostics
	if identity == nil || state.Raw.IsNull() {
		return diags
	}
	for name := range identity.Schema.GetAttributes() {
		var v types.String
		diags.Append(state.GetAttribute(ctx, path.Root(name), &v)...)
		if diags.HasError() {
			return diags
		}
		diags.Append(identity.SetAttribute(ctx, path.Root(name), v)...)
	}
	return diags
}

// importComposite imports an object NetBird names within a parent (a record
// within its zone, say): from the identity, or from an import ID that joins
// the parent's ID and the object's with "/". deprecated names further
// separators an older version took, which still work with a warning.
func importComposite(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse, parent, format string, deprecated ...string) {
	var parentID, id string
	if req.ID == "" && req.Identity != nil {
		var p, i types.String
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root(parent), &p)...)
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("id"), &i)...)
		if resp.Diagnostics.HasError() {
			return
		}
		parentID, id = p.ValueString(), i.ValueString()
		if parentID == "" || id == "" {
			resp.Diagnostics.AddError("Invalid import identity", "The import identity needs both "+parent+" and id.")
			return
		}
	} else {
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
		parentID, id = parts[0], parts[1]
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(parent), parentID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

// importPassthrough imports an object NetBird names by its ID alone, from
// the import ID or the identity, and sets the identity from it either way:
// the read that follows an import starts from it, also when it finds no
// object and drops it.
func importPassthrough(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
	}
}
