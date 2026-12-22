// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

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
	"golang.org/x/text/unicode/norm"
)

// List resources (#210): `list` blocks and `terraform query` find the objects
// of a resource type, and `terraform query -generate-config-out` writes
// resource blocks and import blocks for them. They exist in Terraform 1.14
// and later only; OpenTofu has none, and the plural data sources (#69) with
// import blocks do the same there.
//
// A listed object is mapped as an import maps it: a state that holds only
// its ID, read through the resource's own mapping from what the API lists.
// So the configuration generated from a listed object is what an import of
// it reads, except where Terraform's generator does not write a value back
// as it is, or the resource's validation refuses what NetBird holds: the
// protocol server warns of those (see list_server.go).
//
// The objects are matched and sorted first, then mapped one at a time as
// Terraform reads the results, and only when it asks for the resource
// objects. An object that cannot be mapped is left out with a warning, and
// the others are listed.
//
// Each result names its object by the resource's identity (#209). The
// framework requires one and looks its schema up on the resource, which
// declares none (the protocol server derives identities, see identity.go),
// so a list resource hands the framework the identity schema itself
// (RawV6Schemas), and the protocol server checks what each result holds
// (nfcIDServer.ListResource).

// listed is one object a list resource found: its ID, the name to show for
// it, the object as the API returned it, and the mapping of its resource
// model, as an import maps it.
type listed struct {
	id, display string
	raw         any
	model       func() (any, diag.Diagnostics)
	// resolve, when set, fetches the object as a read of it does, into
	// what raw points at, before it is checked and mapped: the list
	// response can differ from it. It returns the name to show for the
	// object as fetched, and false when the object is gone or no longer
	// matches the filters: it is then not listed, and does not count
	// toward the limit.
	resolve func() (display string, keep bool, d diag.Diagnostics)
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
			"object found, as an import of it reads it. Review the generated configuration and the plan before applying. " +
			"When Terraform asks for resource bodies (`include_resource`, `-generate-config-out`), the provider checks " +
			"each object; where it cannot tell that the generated configuration is safe to apply, it leaves the object " +
			"out with a warning that names it, so generation can list fewer objects than a plain query. The warning " +
			"says to import the object by hand (a JSON string Terraform would re-encode in an attribute that forces " +
			"replacement, a value that would not read back), or to correct it in NetBird first (a value the " +
			"resource's validation refuses, an ID outside Unicode normal form C). An object holding another string " +
			"outside NFC is left out too: Terraform holds strings in NFC, and the provider cannot guarantee the exact " +
			"spelling. Another JSON string Terraform " +
			"would re-encode is listed with a warning that gives the assignment to write. Two list blocks that find " +
			"the same object import it under two addresses, so " +
			"write list blocks whose filters do not overlap. A list block returns 100 objects unless its `limit` says otherwise, the " +
			"first by ID. OpenTofu has no list resources: find the objects with the [`netbird_" + l.plural + "`](../data-sources/" +
			l.plural + ".md) data source, which needs at least one filter, and import them with import blocks.",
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
// its identity and, when asked for, its resource object. Terraform's limit
// is applied by the protocol server, which may leave results out (see
// nfcIDServer.ListResource); a limit of 0 lists nothing.
func (l *listResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	typeName := "netbird_" + l.typeName
	if req.Limit == 0 {
		stream.Results = list.NoListResults
		return
	}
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
	if diags.HasError() {
		stream.Results = list.ListResultsStreamDiagnostics(diags)
		return
	}
	slices.SortFunc(found, func(a, b listed) int { return compareIDs(a.id, b.id) })
	idType := identityType(typeName)
	stream.Results = func(push func(list.ListResult) bool) {
		if len(diags) > 0 && !push(list.ListResult{Diagnostics: diags}) { // warnings of the listing
			return
		}
		for _, f := range found {
			if req.IncludeResource && f.resolve != nil {
				display, keep, d := f.resolve()
				if d.HasError() {
					if !push(list.ListResult{Diagnostics: fetchFailed(typeName, f.id, f.display, d)}) {
						return
					}
					continue
				}
				if !keep {
					continue
				}
				f.display = display
			}
			result := list.ListResult{DisplayName: f.display}
			result.Identity = &tfsdk.ResourceIdentity{
				Schema: req.ResourceIdentitySchema,
				Raw:    tftypes.NewValue(idType, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, f.id)}),
			}
			if req.IncludeResource {
				result = l.resource(ctx, typeName, sch.Schema, stateType, f, result)
			}
			if !push(result) {
				return
			}
		}
	}
}

// resource adds to a result the listed object's resource, as an import by
// its identity reads it. An object holding strings not in NFC is mapped
// too, and handed on with them as pending warnings: the protocol server
// tells whether the resource can read it, and leaves it out (see
// nfcIDServer.checkListResult).
func (l *listResource) resource(ctx context.Context, typeName string, sch resourceschema.Schema, stateType tftypes.Type, f listed, result list.ListResult) list.ListResult {
	paths := nonNFCStrings(f.raw)
	model, mapped := f.model()
	res := &tfsdk.Resource{Schema: sch, Raw: tftypes.NewValue(stateType, nil)}
	if !mapped.HasError() {
		mapped.Append(res.Set(ctx, model)...)
	}
	if mapped.HasError() {
		var out diag.Diagnostics
		label := objectLabel(typeName, f.id, f.display)
		for _, p := range paths {
			out.AddWarning(nonNFCWarning(label, p, false))
		}
		out.Append(skippedResult(typeName, f.id, f.display, mapped)...)
		return list.ListResult{Diagnostics: out}
	}
	result.Resource = res
	if len(paths) > 0 {
		for _, p := range paths {
			result.Diagnostics.AddWarning(pendingNonNFC, p)
		}
		return result
	}
	result.Diagnostics.Append(mapped...)
	return result
}

// fetchFailed leaves out an object the provider could not fetch, with the
// API's error as a warning that names the object. Nothing is known to be
// wrong with the object: a timeout, a network error or a busy server
// (5xx, 429) is to be retried; another refusal is NetBird's, as its error
// says.
func fetchFailed(typeName, id, display string, diags diag.Diagnostics) diag.Diagnostics {
	var out diag.Diagnostics
	label := objectLabel(typeName, id, display)
	for _, d := range diags {
		if d.Severity() != diag.SeverityError {
			out.Append(d)
			continue
		}
		out.AddWarning("Listed "+label+" left out: "+d.Summary(),
			d.Detail()+" The object is left out of the results. Nothing is known to be wrong with it: if the error is "+
				"a timeout, a network error or a busy server, run the query again; otherwise the error says what NetBird "+
				"refused.")
	}
	return out
}

// pendingNonNFC is the summary of a warning that hands the path of a
// string not in NFC to the protocol server, which words the warning.
const pendingNonNFC = "netbird provider: string not in NFC, pending"

// skippedResult turns the errors of an object that cannot be listed into
// warnings that name it: Terraform stops a query at the first error, and the
// other objects are still listed. A result of warnings only is skipped. The
// resource cannot read such an object either, so it is to be corrected in
// NetBird before it is imported.
func skippedResult(typeName, id, display string, diags diag.Diagnostics) diag.Diagnostics {
	var out diag.Diagnostics
	label := objectLabel(typeName, id, display)
	for _, d := range diags {
		if d.Severity() != diag.SeverityError {
			out.Append(d)
			continue
		}
		summary := "Listed " + label + " left out: " + d.Summary()
		if p, ok := d.(diag.DiagnosticWithPath); ok && len(p.Path().Steps()) > 0 {
			summary += " in " + p.Path().String()
		}
		out.AddWarning(summary, d.Detail()+" The object is left out of the results. "+correctInNetBird)
	}
	return out
}

// correctInNetBird is the advice for an object left out that the resource
// cannot read as NetBird holds it: an import by hand fails too.
const correctInNetBird = "The resource cannot read the object as NetBird holds it, so an import fails as well: " +
	"correct the object in NetBird, then list or import it."

// nonNFCWarning is the warning of a string not in NFC in a listed object,
// which names the object and the API field but not the string. Terraform
// holds every string in NFC, so the provider cannot guarantee that the
// generated configuration keeps NetBird's spelling. readable tells whether
// the resource can read the object at all: an ID not in NFC, or two keys
// that differ only in normalization, fail the read of an import too.
func nonNFCWarning(label, path string, readable bool) (string, string) {
	detail := fmt.Sprintf("NetBird holds a string in %s of the %s that is not in Unicode normal form C (for example a "+
		"decomposed accent, or a Kelvin sign for K). Terraform holds every string in NFC, so the provider cannot "+
		"guarantee that the generated configuration keeps the exact spelling, and leaves the object out of the "+
		"results. ", path, label)
	if readable {
		detail += "To have it listed, correct the spelling in NetBird; a field that names a related object (a group's " +
			"or peer's name) is corrected in that object. Or import the object by hand, and review the plan of each " +
			"change: where the resource writes the field, Terraform can write it in another spelling."
	} else {
		detail += "The resource cannot read the object as NetBird holds it either (an ID not in normal form C, or two " +
			"keys that differ only in normalization), so an import by hand fails too: correct the object in NetBird " +
			"first, then list or import it."
	}
	return "Listed " + label + " left out: string not in Unicode normal form C in " + path, detail
}

// nonNFCStrings are the paths, in the API's field names, of the strings and
// map keys not in NFC in an API object, as the API returned them: the
// resource's mapping turns some of them into NFC (map keys), and so does
// every conversion to Terraform's values. A key in NFC is named in a path;
// a key not in NFC is not printed, but named by its place among the map's
// keys in byte order ("key 2"), and the values under it are checked too.
func nonNFCStrings(raw any) []string {
	data, err := json.Marshal(raw)
	if err != nil {
		return []string{"the object (it could not be read)"}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return []string{"the object (it could not be read)"}
	}
	var out []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case string:
			if !norm.NFC.IsNormalString(v) {
				out = append(out, path)
			}
		case []any:
			for i, e := range v {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for i, k := range keys {
				next := k
				if path != "" {
					next = path + "." + k
				}
				if !norm.NFC.IsNormalString(k) {
					next = fmt.Sprintf("%s[key %d]", path, i+1)
					out = append(out, next+" (the key)")
				}
				walk(next, v[k])
			}
		}
	}
	walk("", v)
	return out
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

// groupAllName is the name of the group of all peers, which NetBird creates
// and names so (types.GroupAllName) and refuses to update.
const groupAllName = "All"

// NewGroupListResource lists groups.
func NewGroupListResource() list.ListResource {
	return &listResource{
		typeName:    "group",
		plural:      "groups",
		description: "Find groups, as netbird_group resources. The group `All`, which holds every peer and which NetBird refuses to change, is never listed. The `netbird_groups` data source, OpenTofu's way to find groups, does find it: leave it out of an import `for_each` yourself (`if g.name != \"All\"`).",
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
				if g.Name == groupAllName {
					continue // NetBird refuses every change of it
				}
				out = append(out, listed{id: g.Id, raw: &g, display: g.Name, model: func() (any, diag.Diagnostics) {
					var data GroupModel
					d := imported(g.Id, &data)
					d.Append(groupAPIToTerraform(ctx, &g, &data)...)
					return &data, d
				}})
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

// peerFilter is the config of netbird_peer's list block.
type peerFilter struct {
	Name types.String `tfsdk:"name"`
	IP   types.String `tfsdk:"ip"`
	MAC  types.String `tfsdk:"mac"`
}

// canonicalIP is an address as NetBird writes it, or the text as given.
func canonicalIP(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

// canonicalMAC is a MAC address as NetBird writes it (lower case, colons),
// or the text as given.
func canonicalMAC(s string) string {
	if hw, err := net.ParseMAC(s); err == nil {
		return hw.String()
	}
	return strings.ToLower(s)
}

// apiOptions are the API filters for the peers that can match: a superset,
// as NetBird matches each with SQL LIKE in what it stores, so "_" and "%"
// match any text and an interface's address can match a MAC. A name is not
// sent: NetBird compares the name as stored, which can be in another
// Unicode form than the configured one.
func (f peerFilter) apiOptions() []netbird.PeersListOption {
	var opts []netbird.PeersListOption
	if v := f.IP.ValueString(); v != "" {
		opts = append(opts, netbird.PeerIPFilter(canonicalIP(v)))
	}
	if v := f.MAC.ValueString(); v != "" {
		opts = append(opts, peerMACFilter(canonicalMAC(v)))
	}
	return opts
}

// matches reports whether a peer matches every filter exactly: the name
// holds the text (both in NFC, as Terraform keeps strings), the IPv4 or IPv6
// address is the one given, and so is an interface's MAC address.
func (f peerFilter) matches(p *api.Peer) bool {
	if v := f.Name.ValueString(); v != "" && !strings.Contains(norm.NFC.String(p.Name), v) {
		return false
	}
	if v := f.IP.ValueString(); v != "" {
		ip := canonicalIP(v)
		if canonicalIP(p.Ip) != ip && (p.Ipv6 == nil || canonicalIP(*p.Ipv6) != ip) {
			return false
		}
	}
	if v := f.MAC.ValueString(); v != "" {
		found := false
		if p.NetworkAddresses != nil {
			for _, a := range *p.NetworkAddresses {
				if canonicalMAC(a.Mac) == canonicalMAC(v) {
					found = true
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// NewPeerListResource lists peers.
func NewPeerListResource() list.ListResource {
	return &listResource{
		typeName:    "peer",
		plural:      "peers",
		description: "Find peers, as netbird_peer resources.",
		newResource: NewPeer,
		filters: map[string]listschema.Attribute{
			"name": listschema.StringAttribute{
				MarkdownDescription: "Only list peers whose name holds this text, as it is (no wildcards) and with case",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"ip": listschema.StringAttribute{
				MarkdownDescription: "Only list the peer with this NetBird IPv4 or IPv6 address, such as `100.64.0.1`",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"mac": listschema.StringAttribute{
				MarkdownDescription: "Only list peers with a network interface of this MAC address, such as `5a:ff:ef:37:42:e9` (any case)",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
		},
		find: func(ctx context.Context, client *netbird.Client, config tfsdk.Config, imported func(string, any) diag.Diagnostics) ([]listed, diag.Diagnostics) {
			var filter peerFilter
			diags := listConfig(ctx, config, &filter)
			if diags.HasError() {
				return nil, diags
			}
			peers, err := client.Peers.List(ctx, filter.apiOptions()...)
			if err != nil {
				addAPIError(&diags, "Error listing Peers", err)
				return nil, diags
			}
			var out []listed
			for _, p := range peers {
				if !filter.matches(&p) {
					continue
				}
				out = append(out, listed{id: p.Id, raw: &p, display: p.Name, model: func() (any, diag.Diagnostics) {
					var data PeerModel
					d := imported(p.Id, &data)
					d.Append(peerAPIToTerraform(ctx, &p, &data)...)
					return &data, d
				}, resolve: func() (string, bool, diag.Diagnostics) {
					// The list response holds a group in groups that refers
					// to the peer as a resource only; a read of the peer
					// does not (#210). The peer can also have changed
					// since it was listed, and is matched again.
					var d diag.Diagnostics
					got, err := client.Peers.Get(ctx, p.Id)
					if netbird.IsNotFound(err) {
						return "", false, d // gone since it was listed
					}
					if err != nil {
						addAPIError(&d, "Error reading the listed peer", err)
						return "", false, d
					}
					if got.Id != p.Id || !filter.matches(got) {
						return "", false, d
					}
					p = *got
					return p.Name, true, d
				}})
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
				out = append(out, listed{id: u.Id, raw: &u, display: userDisplayName(&u), model: func() (any, diag.Diagnostics) {
					withCallerPermissions(ctx, client, &u)
					var data UserModel
					d := imported(u.Id, &data)
					d.Append(userResourceAPIToTerraform(ctx, &u, &data)...)
					return &data, d
				}})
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
		description: "Find policies, as netbird_policy resources. The NetBird API filters policies by nothing, so there are no filters.",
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
				out = append(out, listed{id: id, raw: &p, display: p.Name, model: func() (any, diag.Diagnostics) {
					var data PolicyModel
					d := imported(id, &data)
					d.Append(policyAPIToTerraform(ctx, &p, &data)...)
					return &data, d
				}})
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
		description: "Find setup keys, as netbird_setup_key resources. The NetBird API filters setup keys by nothing, so there are no filters. A listed key has no `key` value, which NetBird shows only when it creates a key.",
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
				out = append(out, listed{id: k.Id, raw: &k, display: k.Name, model: func() (any, diag.Diagnostics) {
					var data SetupKeyModel
					d := imported(k.Id, &data)
					d.Append(setupKeyAPIToTerraform(ctx, &k, &data)...)
					return &data, d
				}})
			}
			return out, diags
		},
	}
}
