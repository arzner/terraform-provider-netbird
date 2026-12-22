// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/list"
	listschema "github.com/hashicorp/terraform-plugin-framework/list/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	resourceschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// List resources (#210): `list` blocks and `terraform query` find the objects
// of a resource type, and `terraform query -generate-config-out` writes
// resource blocks and import blocks for them. They exist in Terraform 1.14
// and later only; OpenTofu has none, and the plural data sources (#69) with
// import blocks do the same there.
//
// A listed object is mapped as an import maps it: a state that holds only
// its ID, read through the resource's own mapping from what the API lists.
// So the configuration generated from a listed object is the one an import
// of it plans without changes against.
//
// Each result names its object by the resource's identity (#209). The
// framework requires one and looks its schema up on the resource, which
// declares none (the protocol server derives identities, see identity.go),
// so a list resource hands the framework the identity schema itself
// (RawV6Schemas), and the protocol server checks what each result holds
// (nfcIDServer.ListResource).

// listed is one object a list resource found: its ID, the name to show for
// it, and its resource model, mapped as an import maps it.
type listed struct {
	id, display string
	model       any
}

// listResource lists the objects of one resource type.
type listResource struct {
	// typeName is the resource type, without the provider's prefix;
	// plural is the plural data source that finds the same objects.
	typeName, plural string
	// description says what the list finds; filters are its arguments.
	description string
	filters     map[string]listschema.Attribute
	newResource func() resource.Resource
	// find lists the objects matching the configured filters. imported
	// returns a model of the resource as an import starts it, to map an
	// object into.
	find func(ctx context.Context, client *netbird.Client, config tfsdk.Config, imported func(id string, model any) diag.Diagnostics) ([]listed, diag.Diagnostics)

	client *netbird.Client
}

var (
	_ list.ListResource                 = &listResource{}
	_ list.ListResourceWithConfigure    = &listResource{}
	_ list.ListResourceWithRawV6Schemas = &listResource{}
)

// Metadata names the list resource as the resource it lists.
func (l *listResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + l.typeName
}

// ListResourceConfigSchema is the schema of a list block's config: the
// filters.
func (l *listResource) ListResourceConfigSchema(_ context.Context, _ list.ListResourceSchemaRequest, resp *list.ListResourceSchemaResponse) {
	resp.Schema = listschema.Schema{
		MarkdownDescription: l.description + " Available in Terraform 1.14 and later: `terraform query " +
			"-generate-config-out` writes a `netbird_" + l.typeName + "` resource and an import block by identity for each " +
			"object found, which an import plans no changes against. OpenTofu has no list resources: find the objects " +
			"with the [`netbird_" + l.plural + "`](../data-sources/" + l.plural + ".md) data source and import them with import blocks.",
		Attributes: l.filters,
	}
}

// RawV6Schemas hands the framework the identity schema of the resource,
// which the resource does not declare (see above). The resource schema is
// the framework's own, so it is left out.
func (l *listResource) RawV6Schemas(_ context.Context, _ list.RawV6SchemaRequest, resp *list.RawV6SchemaResponse) {
	resp.ProtoV6IdentitySchema = identitySchema("netbird_" + l.typeName)
}

// Configure stores the NetBird API client provided by the provider.
func (l *listResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected List Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	l.client = client
}

// List finds the matching objects, sorted by ID, and streams them, each with
// its identity and, when asked for, its resource object.
func (l *listResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	typeName := "netbird_" + l.typeName
	var sch resource.SchemaResponse
	l.newResource().Schema(ctx, resource.SchemaRequest{}, &sch)
	if sch.Diagnostics.HasError() {
		stream.Results = list.ListResultsStreamDiagnostics(sch.Diagnostics)
		return
	}
	if l.client == nil {
		var diags diag.Diagnostics
		diags.AddError("Provider not configured", "The provider has no NetBird client to list "+typeName+" objects with.")
		stream.Results = list.ListResultsStreamDiagnostics(diags)
		return
	}
	stateType := sch.Schema.Type().TerraformType(ctx)
	imported := func(id string, model any) diag.Diagnostics {
		return importedModel(ctx, sch.Schema, stateType, id, model)
	}
	found, diags := l.find(ctx, l.client, req.Config, imported)
	if diags.HasError() || len(found) == 0 && len(diags) > 0 {
		stream.Results = list.ListResultsStreamDiagnostics(diags)
		return
	}
	slices.SortFunc(found, func(a, b listed) int { return compareIDs(a.id, b.id) })
	if req.Limit > 0 && int64(len(found)) > req.Limit {
		found = found[:req.Limit]
	}
	idType := identityType(typeName)
	stream.Results = func(push func(list.ListResult) bool) {
		for i, f := range found {
			result := list.ListResult{DisplayName: f.display}
			if i == 0 {
				result.Diagnostics.Append(diags...) // warnings of the listing
			}
			result.Identity = &tfsdk.ResourceIdentity{
				Schema: req.ResourceIdentitySchema,
				Raw:    tftypes.NewValue(idType, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, f.id)}),
			}
			if req.IncludeResource {
				result.Resource = &tfsdk.Resource{Schema: sch.Schema, Raw: tftypes.NewValue(stateType, nil)}
				result.Diagnostics.Append(result.Resource.Set(ctx, f.model)...)
			}
			if !push(result) {
				return
			}
		}
	}
}

// importedModel reads into model the state an import by ID starts the
// resource with: the ID, and every other attribute null.
func importedModel(ctx context.Context, sch resourceschema.Schema, stateType tftypes.Type, id string, model any) diag.Diagnostics {
	obj, ok := stateType.(tftypes.Object)
	if !ok {
		var diags diag.Diagnostics
		diags.AddError("Unexpected resource schema", "The resource schema is not an object. Please report this issue to the provider developers.")
		return diags
	}
	values := make(map[string]tftypes.Value, len(obj.AttributeTypes))
	for name, typ := range obj.AttributeTypes {
		values[name] = tftypes.NewValue(typ, nil)
	}
	values["id"] = tftypes.NewValue(tftypes.String, id)
	state := tfsdk.State{Schema: sch, Raw: tftypes.NewValue(obj, values)}
	return state.Get(ctx, model)
}

// identitySchema is the protocol schema of a resource's identity.
func identitySchema(typeName string) *tfprotov6.ResourceIdentitySchema {
	sch := &tfprotov6.ResourceIdentitySchema{}
	for _, p := range resourceIdentities[typeName] {
		sch.IdentityAttributes = append(sch.IdentityAttributes, &tfprotov6.ResourceIdentitySchemaAttribute{
			Name:              p.name,
			Type:              tftypes.String,
			RequiredForImport: true,
			Description:       "The ID of " + p.what + ".",
		})
	}
	return sch
}

// listConfig reads a list block's config into model; a list block without
// a config block filters nothing.
func listConfig(ctx context.Context, config tfsdk.Config, model any) diag.Diagnostics {
	if config.Raw.IsNull() {
		return nil
	}
	return config.Get(ctx, model)
}

// NewGroupListResource lists groups.
func NewGroupListResource() list.ListResource {
	return &listResource{
		typeName:    "group",
		plural:      "groups",
		description: "Find groups, as netbird_group resources.",
		newResource: NewGroup,
		filters: map[string]listschema.Attribute{
			"name": listschema.StringAttribute{
				MarkdownDescription: "Only list groups with this name. `\"\"` matches a group without a name, which JWT group sync creates from a group claim such as `[\"\"]`.",
				Optional:            true,
			},
			"issued": listschema.StringAttribute{
				MarkdownDescription: "Only list groups issued by this source (`api`, `integration` or `jwt`). Groups issued by an integration or JWT group sync are kept by that source, so `api` lists the groups to manage with Terraform.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("api", "integration", "jwt")},
			},
		},
		find: func(ctx context.Context, client *netbird.Client, config tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var filter struct {
				Name   types.String `tfsdk:"name"`
				Issued types.String `tfsdk:"issued"`
			}
			diags := listConfig(ctx, config, &filter)
			if diags.HasError() {
				return nil, diags
			}
			// The API filters by name too, but answers with one group of a
			// name that several have, so the name is matched here.
			groups, err := client.Groups.List(ctx)
			if err != nil {
				addAPIError(&diags, "Error listing Groups", err)
				return nil, diags
			}
			var out []listed
			for _, g := range filterGroups(groups, GroupsModel{Name: filter.Name, Issued: filter.Issued}) {
				var data GroupModel
				diags.Append(imported(g.Id, &data)...)
				diags.Append(groupAPIToTerraform(ctx, &g, &data)...)
				out = append(out, listed{id: g.Id, display: g.Name, model: &data})
			}
			return out, diags
		},
	}
}

// peerMACFilter is the API's filter of peers by MAC address, which the
// client does not offer.
func peerMACFilter(mac string) netbird.PeersListOption {
	return func() (string, string) { return "mac", mac }
}

// NewPeerListResource lists peers.
func NewPeerListResource() list.ListResource {
	return &listResource{
		typeName:    "peer",
		plural:      "peers",
		description: "Find peers, as netbird_peer resources. The filters are NetBird's: each matches the peers whose value contains the given text.",
		newResource: NewPeer,
		filters: map[string]listschema.Attribute{
			"name": listschema.StringAttribute{
				MarkdownDescription: "Only list peers whose name contains this text",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"ip": listschema.StringAttribute{
				MarkdownDescription: "Only list peers whose NetBird IPv4 or IPv6 address contains this text",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"mac": listschema.StringAttribute{
				MarkdownDescription: "Only list peers with a network interface whose MAC address contains this text",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
		},
		find: func(ctx context.Context, client *netbird.Client, config tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var filter struct {
				Name types.String `tfsdk:"name"`
				IP   types.String `tfsdk:"ip"`
				MAC  types.String `tfsdk:"mac"`
			}
			diags := listConfig(ctx, config, &filter)
			if diags.HasError() {
				return nil, diags
			}
			var opts []netbird.PeersListOption
			if v := filter.Name.ValueString(); v != "" {
				opts = append(opts, netbird.PeerNameFilter(v))
			}
			if v := filter.IP.ValueString(); v != "" {
				opts = append(opts, netbird.PeerIPFilter(v))
			}
			if v := filter.MAC.ValueString(); v != "" {
				opts = append(opts, peerMACFilter(v))
			}
			peers, err := client.Peers.List(ctx, opts...)
			if err != nil {
				addAPIError(&diags, "Error listing Peers", err)
				return nil, diags
			}
			var out []listed
			for _, p := range peers {
				var data PeerModel
				diags.Append(imported(p.Id, &data)...)
				diags.Append(peerAPIToTerraform(ctx, &p, &data)...)
				out = append(out, listed{id: p.Id, display: p.Name, model: &data})
			}
			return out, diags
		},
	}
}

// NewUserListResource lists users.
func NewUserListResource() list.ListResource {
	return &listResource{
		typeName:    "user",
		plural:      "users",
		description: "Find users and service users, as netbird_user resources.",
		newResource: NewUser,
		filters: map[string]listschema.Attribute{
			"is_service_user": listschema.BoolAttribute{
				MarkdownDescription: "Only list service users (`true`) or regular users (`false`)",
				Optional:            true,
			},
		},
		find: func(ctx context.Context, client *netbird.Client, config tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var filter struct {
				IsServiceUser types.Bool `tfsdk:"is_service_user"`
			}
			diags := listConfig(ctx, config, &filter)
			if diags.HasError() {
				return nil, diags
			}
			// The API's service_user filter, matched here: the client
			// does not offer it, and it compares the same flag.
			users, err := client.Users.List(ctx)
			if err != nil {
				addAPIError(&diags, "Error listing users", err)
				return nil, diags
			}
			var out []listed
			for _, u := range users {
				if !filter.IsServiceUser.IsNull() && (u.IsServiceUser == nil || *u.IsServiceUser != filter.IsServiceUser.ValueBool()) {
					continue
				}
				withCallerPermissions(ctx, client, &u)
				var data UserModel
				diags.Append(imported(u.Id, &data)...)
				diags.Append(userResourceAPIToTerraform(ctx, &u, &data)...)
				out = append(out, listed{id: u.Id, display: userDisplayName(&u), model: &data})
			}
			return out, diags
		},
	}
}

// userDisplayName is a user's name, or its email for one without a name.
func userDisplayName(u *api.User) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

// NewPolicyListResource lists policies.
func NewPolicyListResource() list.ListResource {
	return &listResource{
		typeName:    "policy",
		plural:      "policies",
		description: "Find all policies, as netbird_policy resources. The NetBird API filters policies by nothing.",
		newResource: NewPolicy,
		filters:     map[string]listschema.Attribute{},
		find: func(ctx context.Context, client *netbird.Client, _ tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var diags diag.Diagnostics
			policies, err := client.Policies.List(ctx)
			if err != nil {
				addAPIError(&diags, "Error listing Policies", err)
				return nil, diags
			}
			var out []listed
			for _, p := range policies {
				if p.Id == nil {
					continue // never so: NetBird names every policy
				}
				id := *p.Id
				var data PolicyModel
				diags.Append(imported(id, &data)...)
				diags.Append(policyAPIToTerraform(ctx, &p, &data)...)
				out = append(out, listed{id: id, display: p.Name, model: &data})
			}
			return out, diags
		},
	}
}

// NewSetupKeyListResource lists setup keys.
func NewSetupKeyListResource() list.ListResource {
	return &listResource{
		typeName:    "setup_key",
		plural:      "setup_keys",
		description: "Find all setup keys, as netbird_setup_key resources. The NetBird API filters setup keys by nothing. A listed key has no `key` value, which NetBird shows only when it creates a key.",
		newResource: NewSetupKey,
		filters:     map[string]listschema.Attribute{},
		find: func(ctx context.Context, client *netbird.Client, _ tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var diags diag.Diagnostics
			keys, err := client.SetupKeys.List(ctx)
			if err != nil {
				addAPIError(&diags, "Error listing SetupKeys", err)
				return nil, diags
			}
			var out []listed
			for _, k := range keys {
				var data SetupKeyModel
				diags.Append(imported(k.Id, &data)...)
				diags.Append(setupKeyAPIToTerraform(ctx, &k, &data)...)
				out = append(out, listed{id: k.Id, display: k.Name, model: &data})
			}
			return out, diags
		},
	}
}
