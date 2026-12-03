// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"go.yaml.in/yaml/v3"
)

// Test_SpecConformance compares every resource's request schemas in the NetBird
// OpenAPI spec, at the netbird version go.mod pins, with the resource's
// Terraform schema. Each request property must be modelled by an attribute or
// block, or be listed in specUnmodelled with the reason it is not. A property a
// NetBird release adds therefore fails this test until someone decides what the
// provider does with it, instead of being reset silently on a user's account.
//
// Top-level request properties are checked, the nested objects whose members
// the provider flattens into top-level attributes or blocks (account extra
// settings, posture checks, guardrail checks, policy limits), and, recursively,
// every nested object or array of objects that a nested attribute or block
// models (policy rules, reverse-proxy targets and auth, and so on). Read-only
// properties need no attribute; if one has a configurable attribute, that is
// an error.
func Test_SpecConformance(t *testing.T) {
	spec := loadSpec(t)

	seenAllowlist := map[string]bool{}
	checked := map[string]bool{}
	specRenamedApplied = map[string]bool{}
	walk := &specWalk{t: t, spec: spec, seen: seenAllowlist, checked: checked, expanded: map[string]bool{}, projected: map[string]bool{}}
	// A flattened child schema of a read-only parent is read-only throughout;
	// the child is checked as its own entry, so the flag is carried over.
	readOnlyChild := map[string]bool{} // resource type + "/" + child schema
	for _, rm := range specResources {
		for _, sm := range rm.schemas {
			props, _ := spec.properties(sm.schema)
			for name, child := range sm.flatten {
				if props[name].readOnly {
					readOnlyChild[rm.typeName+"/"+child] = true
				}
			}
		}
	}
	for _, rm := range specResources {
		attrs := resourceAttributes(t, rm.resource())
		// A request and the schemas flattened into it share one attribute
		// namespace, so they share the claims; separate requests (create and
		// update) do not.
		parent := map[string]string{}
		for _, sm := range rm.schemas {
			for _, name := range sortedKeys(sm.flatten) {
				child := sm.flatten[name]
				if p, dup := parent[child]; dup {
					// The child is checked once, so the second property's
					// members would claim the same attributes unseen.
					t.Errorf("%s: %s is flattened twice (from %s and %s.%s); model one of them as a nested attribute", rm.typeName, child, p, sm.schema, name)
				}
				parent[child] = sm.schema
			}
		}
		claimsOf := map[string]map[string]string{}
		for _, sm := range rm.schemas {
			root := sm.schema
			for seen := 0; parent[root] != "" && seen < len(rm.schemas); seen++ {
				root = parent[root]
			}
			if claimsOf[root] == nil {
				claimsOf[root] = map[string]string{}
			}
			claimsOf[sm.schema] = claimsOf[root]
		}
		for _, sm := range rm.schemas {
			props, ok := spec.properties(sm.schema)
			if !ok {
				t.Errorf("%s: schema %s does not resolve: it is not in the spec, or uses a shape the check does not compare (several oneOf branches, two item schemas, a map with named members, nested collections of objects)", rm.typeName, sm.schema)
				continue
			}
			if readOnlyChild[rm.typeName+"/"+sm.schema] {
				for name, prop := range props {
					prop.readOnly = true
					props[name] = prop
				}
			}
			for _, name := range sortedKeys(sm.flatten) {
				if _, ok := props[name]; !ok {
					t.Errorf("%s: flattened property %s.%s is not in the spec any more; update specResources", rm.typeName, sm.schema, name)
				}
			}
			claims := claimsOf[sm.schema]
			for _, name := range sortedKeys(props) {
				prop := props[name]
				key := sm.schema + "." + name
				checked[key] = true
				if _, listed := specUnmodelled[key]; listed {
					seenAllowlist[key] = true
					if a, modelled := lookupAttr(attrs, key, name); modelled {
						t.Errorf("%s: %s is listed in specUnmodelled but modelled by %q; remove it from the list", rm.typeName, key, a.name)
					}
					continue
				}
				if child, flattened := sm.flatten[name]; flattened {
					// The provider spreads this object's members over the
					// resource; they are checked as the child schema, which must
					// be what the property refers to and must itself be checked.
					if prop.ref != child {
						t.Errorf("%s: %s refers to schema %q, not the flattened %q; update specResources", rm.typeName, key, prop.ref, child)
					}
					if prop.inline != nil {
						// Members beside the reference would be checked nowhere.
						t.Errorf("%s: flattened %s has members beside its reference to %q; model them or update specResources", rm.typeName, key, child)
					}
					if !rm.checks(child) {
						t.Errorf("%s: flattened schema %s is not checked; add it to specResources", rm.typeName, child)
					}
					if prop.readOnly {
						// Its members are checked as the child schema, which
						// does not know the parent is read-only.
						childProps, _ := spec.properties(child)
						for _, cn := range sortedKeys(childProps) {
							if c, modelled := lookupAttr(attrs, child+"."+cn, cn); modelled && c.configurable {
								t.Errorf("%s: %s is read-only in the spec, but its member %q is configurable", rm.typeName, key, c.name)
							}
						}
					}
					continue
				}
				a, modelled := lookupAttr(attrs, key, name)
				if !modelled && prop.readOnly {
					// Computed by the server and never sent; nothing to model.
					continue
				}
				if !modelled {
					t.Errorf("%s: %s (NetBird %s) is neither modelled nor listed in specUnmodelled", rm.typeName, key, spec.version)
					continue
				}
				claimAttr(t, rm.typeName, claims, key, a.name)
				if prop.readOnly && a.configurable {
					t.Errorf("%s: %s is read-only in the spec but %q is configurable", rm.typeName, key, a.name)
				}
				walk.checkNested(rm.typeName, key, prop, a, 1)
			}
		}
	}

	for key, reason := range specUnmodelled {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("specUnmodelled lists %s without a reason", key)
		}
		if !seenAllowlist[key] {
			t.Errorf("specUnmodelled lists %s, which no checked schema has any more; remove it", key)
		}
	}
	for key := range specNestedFlattened {
		if !walk.expanded[key] {
			t.Errorf("specNestedFlattened lists %s, which no nested check applied; remove it or fix it", key)
		}
	}
	for key := range specRenamed {
		if !specRenamedApplied[key] {
			t.Errorf("specRenamed lists %s, which no attribute lookup used; remove it or fix it", key)
		}
	}
	for key := range specProjected {
		if !walk.projected[key] {
			t.Errorf("specProjected lists %s, which no check applied; remove it or fix it", key)
		}
	}
}

// specResource maps a Terraform resource to the request schemas it sends.
type specResource struct {
	typeName string
	resource func() resource.Resource
	schemas  []specSchema
}

type specSchema struct {
	schema string
	// flatten maps a property whose members the provider spreads over the
	// resource to the schema it refers to; that schema is checked as its own
	// specSchema entry.
	flatten map[string]string
}

// checks reports whether the resource's schema list includes name.
func (r specResource) checks(name string) bool {
	for _, s := range r.schemas {
		if s.schema == name {
			return true
		}
	}
	return false
}

var specResources = []specResource{
	{"netbird_account_settings", NewAccountSettings, []specSchema{{schema: "AccountSettings", flatten: map[string]string{"extra": "AccountExtraSettings"}}, {schema: "AccountExtraSettings"}}},
	{"netbird_agent_network_guardrail", NewAgentNetworkGuardrail, []specSchema{{schema: "AgentNetworkGuardrailRequest", flatten: map[string]string{"checks": "AgentNetworkGuardrailChecks"}}, {schema: "AgentNetworkGuardrailChecks"}}},
	{"netbird_agent_network_policy", NewAgentNetworkPolicy, []specSchema{{schema: "AgentNetworkPolicyRequest", flatten: map[string]string{"limits": "AgentNetworkPolicyLimits"}}, {schema: "AgentNetworkPolicyLimits"}}},
	{"netbird_agent_network_provider", NewAgentNetworkProvider, []specSchema{{schema: "AgentNetworkProviderRequest"}}},
	{"netbird_agent_network_settings", NewAgentNetworkSettings, []specSchema{{schema: "AgentNetworkSettingsRequest"}, {schema: "AgentNetworkSettingsCreateRequest"}}},
	{"netbird_dns_record", NewDNSRecord, []specSchema{{schema: "DNSRecordRequest"}}},
	{"netbird_dns_settings", NewDNSSettings, []specSchema{{schema: "DNSSettings"}}},
	{"netbird_dns_zone", NewDNSZone, []specSchema{{schema: "ZoneRequest"}}},
	{"netbird_group", NewGroup, []specSchema{{schema: "GroupRequest"}}},
	{"netbird_identity_provider", NewIdentityProvider, []specSchema{{schema: "IdentityProviderRequest"}}},
	{"netbird_nameserver_group", NewNameserverGroup, []specSchema{{schema: "NameserverGroupRequest"}}},
	{"netbird_network", NewNetwork, []specSchema{{schema: "NetworkRequest"}}},
	{"netbird_network_resource", NewNetworkResource, []specSchema{{schema: "NetworkResourceRequest"}}},
	{"netbird_network_router", NewNetworkRouter, []specSchema{{schema: "NetworkRouterRequest"}}},
	{"netbird_peer", NewPeer, []specSchema{{schema: "PeerRequest"}}},
	{"netbird_policy", NewPolicy, []specSchema{{schema: "PolicyUpdate"}}},
	{"netbird_posture_check", NewPostureCheck, []specSchema{{schema: "PostureCheckUpdate", flatten: map[string]string{"checks": "Checks"}}, {schema: "Checks"}}},
	{"netbird_reverse_proxy_domain", NewReverseProxyDomain, []specSchema{{schema: "ReverseProxyDomainRequest"}}},
	{"netbird_reverse_proxy_service", NewReverseProxyService, []specSchema{{schema: "ServiceRequest"}}},
	{"netbird_route", NewRoute, []specSchema{{schema: "RouteRequest"}}},
	{"netbird_scim", NewScim, []specSchema{{schema: "CreateScimIntegrationRequest"}, {schema: "UpdateScimIntegrationRequest"}}},
	{"netbird_setup_key", NewSetupKey, []specSchema{{schema: "CreateSetupKeyRequest"}, {schema: "SetupKeyRequest"}}},
	{"netbird_token", NewToken, []specSchema{{schema: "PersonalAccessTokenRequest"}}},
	{"netbird_user", NewUser, []specSchema{{schema: "UserCreateRequest"}, {schema: "UserRequest"}}},
}

type attrInfo struct {
	name         string
	configurable bool
	// children are the attributes and blocks of a nested attribute or block;
	// nil for a plain attribute.
	children map[string]attrInfo
}

// resourceAttributes returns the resource's attributes and blocks, with the
// members of nested ones.
func resourceAttributes(t *testing.T, r resource.Resource) map[string]attrInfo {
	t.Helper()
	var resp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema: %v", resp.Diagnostics)
	}
	return schemaMembers(resp.Schema.Attributes, resp.Schema.Blocks)
}

// objectMembers returns the members of an object attribute's type; they are
// configurable when the object is.
func objectMembers(types map[string]attr.Type, configurable bool) map[string]attrInfo {
	out := map[string]attrInfo{}
	for name, typ := range types {
		info := attrInfo{name: name, configurable: configurable}
		if o, ok := objectElem(typ); ok {
			info.children = objectMembers(o.AttrTypes, configurable)
		}
		out[name] = info
	}
	return out
}

// objectElem returns the object type of an object, or of a list, set or map
// of objects.
func objectElem(typ attr.Type) (basetypes.ObjectType, bool) {
	switch v := typ.(type) {
	case basetypes.ObjectType:
		return v, true
	case basetypes.ListType:
		return objectElem(v.ElemType)
	case basetypes.SetType:
		return objectElem(v.ElemType)
	case basetypes.MapType:
		return objectElem(v.ElemType)
	}
	return basetypes.ObjectType{}, false
}

func schemaMembers(attributes map[string]rschema.Attribute, blocks map[string]rschema.Block) map[string]attrInfo {
	out := map[string]attrInfo{}
	for name, a := range attributes {
		info := attrInfo{name: name, configurable: a.IsRequired() || a.IsOptional()}
		switch n := a.(type) {
		case rschema.SingleNestedAttribute:
			info.children = schemaMembers(n.Attributes, nil)
		case rschema.ListNestedAttribute:
			info.children = schemaMembers(n.NestedObject.Attributes, nil)
		case rschema.SetNestedAttribute:
			info.children = schemaMembers(n.NestedObject.Attributes, nil)
		case rschema.MapNestedAttribute:
			info.children = schemaMembers(n.NestedObject.Attributes, nil)
		case rschema.ObjectAttribute:
			info.children = objectMembers(n.AttributeTypes, info.configurable)
		case rschema.ListAttribute:
			if o, ok := objectElem(n.ElementType); ok {
				info.children = objectMembers(o.AttrTypes, info.configurable)
			}
		case rschema.MapAttribute:
			if o, ok := objectElem(n.ElementType); ok {
				info.children = objectMembers(o.AttrTypes, info.configurable)
			}
		case rschema.SetAttribute:
			if o, ok := objectElem(n.ElementType); ok {
				info.children = objectMembers(o.AttrTypes, info.configurable)
			}
		}
		out[name] = info
	}
	for name, b := range blocks {
		info := attrInfo{name: name, configurable: true}
		switch n := b.(type) {
		case rschema.SingleNestedBlock:
			info.children = schemaMembers(n.Attributes, n.Blocks)
		case rschema.ListNestedBlock:
			info.children = schemaMembers(n.NestedObject.Attributes, n.NestedObject.Blocks)
		case rschema.SetNestedBlock:
			info.children = schemaMembers(n.NestedObject.Attributes, n.NestedObject.Blocks)
		}
		out[name] = info
	}
	return out
}

// attrName is the attribute a spec property maps to: its own name unless
// specRenamed says otherwise.
func attrName(key, property string) string {
	if a, ok := specRenamed[key]; ok {
		return a
	}
	return property
}

// lookupAttr finds the attribute a spec property maps to and records a
// rename that found its attribute, so a rename nothing uses, or one whose
// attribute is gone, is reported stale.
func lookupAttr(attrs map[string]attrInfo, key, property string) (attrInfo, bool) {
	a, ok := attrs[attrName(key, property)]
	if _, renamed := specRenamed[key]; ok && renamed {
		specRenamedApplied[key] = true
	}
	return a, ok
}

// specRenamedApplied records the specRenamed entries a successful lookup
// used.
var specRenamedApplied = map[string]bool{}

// claimAttr records which spec property an attribute models and reports a
// second property mapped to the same attribute: each one would then be
// compared with the same members and one of them checked nowhere.
func claimAttr(t specReporter, typeName string, claims map[string]string, key, attr string) {
	t.Helper()
	if prev, dup := claims[attr]; dup && prev != key {
		t.Errorf("%s: %s and %s both map to %q; fix specRenamed", typeName, prev, key, attr)
		return
	}
	claims[attr] = key
}

// specProperty is a resolved request property: whether it is read-only and,
// when it refers to a component schema, which one.
type specProperty struct {
	readOnly bool
	ref      string
	// items is the component an array property's items refer to, directly or
	// through a single allOf part.
	items string
	// inline is the schema of an inline object, or of an array's inline item
	// object, with no component name of its own; for a composition of several
	// parts it holds all of them.
	inline *schemaDoc
	// array is set when the property is an array or a map (directly or
	// through a reference or composition): items and inline then describe its
	// items or values.
	array bool
	// itemReadOnly is set when an array's item schema is read-only.
	itemReadOnly bool
	// isMap is set when the collection is a map rather than an array.
	isMap bool
	// object is set when the property is an object, also one without
	// declared members.
	object bool
	// owner is the outermost component the property was found in when a
	// schema without a name of its own was resolved, so nested keys and
	// renames follow the component; empty for members defined inline.
	owner string
}

type openAPISpec struct {
	version string
	schemas map[string]schemaDoc
}

// loadSpec reads openapi.yml from the netbird module go.mod pins, or from
// the release NB_SPEC_VERSION names (the job against the previous NetBird
// minor sets it, so that line's spec is compared too).
func loadSpec(t *testing.T) openAPISpec {
	t.Helper()
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}} {{.Version}}", "github.com/netbirdio/netbird")
	if v := os.Getenv("NB_SPEC_VERSION"); v != "" {
		cmd = exec.Command("go", "mod", "download", "-json", "github.com/netbirdio/netbird@"+v)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("locate the netbird module (run `go mod download`): %v", err)
	}
	if os.Getenv("NB_SPEC_VERSION") != "" {
		var mod struct{ Dir, Version string }
		if err := json.Unmarshal(out, &mod); err != nil {
			t.Fatalf("locate the netbird module: %v", err)
		}
		out = []byte(mod.Dir + " " + mod.Version)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 || fields[0] == "" {
		t.Fatalf("locate the netbird module: unexpected output %q (run `go mod download`)", out)
	}
	raw, err := os.ReadFile(filepath.Join(fields[0], "shared", "management", "http", "api", "openapi.yml"))
	if err != nil {
		t.Fatalf("read the OpenAPI spec: %v", err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]schemaDoc `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the OpenAPI spec: %v", err)
	}
	if len(doc.Components.Schemas) == 0 {
		t.Fatal("the OpenAPI spec has no component schemas")
	}
	t.Logf("comparing with the OpenAPI spec of NetBird %s", fields[1])
	return openAPISpec{version: fields[1], schemas: doc.Components.Schemas}
}

type schemaDoc struct {
	Ref        string               `yaml:"$ref"`
	AllOf      []schemaDoc          `yaml:"allOf"`
	OneOf      []schemaDoc          `yaml:"oneOf"`
	AnyOf      []schemaDoc          `yaml:"anyOf"`
	ReadOnly   bool                 `yaml:"readOnly"`
	Properties map[string]schemaDoc `yaml:"properties"`
	Items      *schemaDoc           `yaml:"items"`
	Type       string               `yaml:"type"`
	// AdditionalProperties is the value schema of a map; nil for a plain
	// object or when the spec only says true or false.
	AdditionalProperties *schemaDoc `yaml:"-"`
	// OpenMap is set by additionalProperties: true.
	OpenMap bool `yaml:"-"`
	// Unmodeled holds keywords that add or restrict members in ways the
	// comparison does not follow; a schema with any of them is refused.
	If                    any `yaml:"if"`
	Then                  any `yaml:"then"`
	Else                  any `yaml:"else"`
	Not                   any `yaml:"not"`
	PatternProperties     any `yaml:"patternProperties"`
	DependentSchemas      any `yaml:"dependentSchemas"`
	UnevaluatedProperties any `yaml:"unevaluatedProperties"`
}

// unmodeled reports whether the schema uses a keyword the comparison does
// not follow.
func (d schemaDoc) unmodeled() bool {
	return d.If != nil || d.Then != nil || d.Else != nil || d.Not != nil ||
		d.PatternProperties != nil || d.DependentSchemas != nil || d.UnevaluatedProperties != nil
}

// UnmarshalYAML decodes a schema, keeping additionalProperties only when it
// is a schema rather than a boolean.
func (d *schemaDoc) UnmarshalYAML(n *yaml.Node) error {
	type plain schemaDoc
	var out struct {
		plain                `yaml:",inline"`
		AdditionalProperties yaml.Node `yaml:"additionalProperties"`
	}
	if err := n.Decode(&out); err != nil {
		return err
	}
	*d = schemaDoc(out.plain)
	ap := &out.AdditionalProperties
	// A YAML alias stands for the node it names.
	for ap.Kind == yaml.AliasNode && ap.Alias != nil {
		ap = ap.Alias
	}
	if ap.Kind == yaml.ScalarNode && ap.Value == "true" {
		d.OpenMap = true
	}
	if ap.Kind == yaml.MappingNode {
		var v schemaDoc
		if err := ap.Decode(&v); err != nil {
			return err
		}
		d.AdditionalProperties = &v
	}
	return nil
}

// alternativesAsParts folds a single-branch oneOf or anyOf into allOf, where
// it means the same. Several branches are a choice the comparison cannot
// make, so the schema does not resolve and the test says so.
func alternativesAsParts(d schemaDoc) (schemaDoc, bool) {
	for _, alts := range [][]schemaDoc{d.OneOf, d.AnyOf} {
		switch len(alts) {
		case 0:
		case 1:
			d.AllOf = append(slices.Clone(d.AllOf), alts[0])
		default:
			return d, false
		}
	}
	d.OneOf, d.AnyOf = nil, nil
	return d, true
}

func refName(ref string) string {
	return strings.TrimPrefix(ref, "#/components/schemas/")
}

// property resolves a property's read-only flag through its own $ref and
// allOf parts: it is read-only when any part says so. ref is the component it
// refers to, directly or as its only allOf part.
func (s openAPISpec) property(d schemaDoc, depth int) (specProperty, bool) {
	if depth > 16 {
		return specProperty{}, false
	}
	d, ok := alternativesAsParts(d)
	if !ok || d.unmodeled() {
		return specProperty{}, false
	}
	out := specProperty{readOnly: d.ReadOnly, object: d.Type == "object" || d.OpenMap || len(d.Properties) > 0}
	if d.AdditionalProperties != nil || d.OpenMap {
		if len(d.Properties) > 0 || d.Items != nil {
			// Named members or items beside the map's values: one Terraform
			// attribute cannot model both, and the comparison would see one.
			return specProperty{}, false
		}
	}
	if d.AdditionalProperties != nil {
		// A map: its values are what a nested attribute models.
		d.Items = d.AdditionalProperties
		out.isMap = true
	}
	if d.Items != nil {
		item, ok := s.property(*d.Items, depth+1)
		if !ok {
			return specProperty{}, false
		}
		if item.array && (item.items != "" || item.inline != nil) {
			// A collection of collections of objects: the comparison follows
			// one level of items only.
			return specProperty{}, false
		}
		out.items, out.inline, out.array = item.ref, item.inline, true
		// Read-only items of items are read-only items too.
		out.itemReadOnly = item.readOnly || item.itemReadOnly
	}
	if len(d.Properties) > 0 || (len(d.AllOf) > 1 && objectParts(d.AllOf)) ||
		(d.Ref != "" && len(d.AllOf) > 0 && objectParts(d.AllOf)) {
		// An inline object, or a composition of objects: its members are the
		// union of every part, which propertiesOf walks.
		inline := d
		inline.Items, inline.ReadOnly = nil, false
		if !out.array {
			out.inline = &inline
		}
	}
	if d.Ref != "" {
		inner, ok := s.schemas[refName(d.Ref)]
		if !ok {
			return specProperty{}, false
		}
		out.ref = refName(d.Ref)
		// The referenced schema may itself be a reference or a composition.
		resolved, ok := s.property(inner, depth+1)
		if !ok {
			return specProperty{}, false
		}
		out.readOnly = out.readOnly || resolved.readOnly
		out.object = out.object || resolved.object
		switch {
		case resolved.array && out.array:
			// Items beside a named collection: two item schemas.
			return specProperty{}, false
		case resolved.array:
			// A named array: its items are what a nested attribute models.
			out.items, out.inline, out.array = resolved.items, resolved.inline, true
			out.itemReadOnly, out.isMap = resolved.itemReadOnly, resolved.isMap
		}
	}
	// A map and named members in different parts (or a referenced map with
	// members beside the reference): one attribute cannot model both.
	hasMap, hasNamed := out.isMap, len(d.Properties) > 0
	if out.ref != "" && !out.array {
		if props, ok := s.properties(out.ref); ok && len(props) > 0 {
			hasNamed = true
		}
	}
	if out.ref != "" && out.isMap {
		hasMap = true
	}
	for _, part := range d.AllOf {
		p, ok := s.property(part, depth+1)
		if !ok {
			return specProperty{}, false
		}
		if p.isMap {
			hasMap = true
		} else if m := p.members(); m != nil && !p.array {
			if props, ok := s.propertiesOf(*m); ok && len(props) > 0 {
				hasNamed = true
			}
		}
		if hasMap && hasNamed {
			return specProperty{}, false
		}
		out.readOnly = out.readOnly || p.readOnly
		out.object = out.object || p.object
		if len(d.AllOf) == 1 && out.ref == "" {
			out.ref = p.ref
		}
		switch {
		case p.array && out.array:
			// Two parts with items: the comparison would see one of them.
			return specProperty{}, false
		case p.array:
			// An array in one part makes the property one; the composition's
			// other parts only annotate it.
			out.items, out.inline, out.array = p.items, p.inline, true
			out.itemReadOnly, out.isMap = p.itemReadOnly, p.isMap
		case len(d.AllOf) == 1 && out.inline == nil:
			out.inline = p.inline
		}
	}
	if hasMap && hasNamed {
		return specProperty{}, false
	}
	return out, true
}

// members returns a schema whose members are the property's own: its inline
// schema, or a reference to its component; nil when it has neither.
func (p specProperty) members() *schemaDoc {
	switch {
	case p.inline != nil:
		return p.inline
	case p.array && p.items != "":
		return &schemaDoc{Ref: "#/components/schemas/" + p.items}
	case !p.array && p.ref != "":
		return &schemaDoc{Ref: "#/components/schemas/" + p.ref}
	}
	return nil
}

// objectParts reports whether a composition has a part with members: a
// reference to a component or an inline object.
func objectParts(parts []schemaDoc) bool {
	for _, part := range parts {
		part, _ = alternativesAsParts(part)
		if part.Ref != "" || len(part.Properties) > 0 || objectParts(part.AllOf) {
			return true
		}
	}
	return false
}

// properties resolves a component schema's properties through $ref and allOf.
func (s openAPISpec) properties(name string) (map[string]specProperty, bool) {
	name = s.canonical(name)
	doc, ok := s.schemas[name]
	if !ok {
		return nil, false
	}
	return s.propertiesOwned(doc, name)
}

// canonical follows a component that is only a reference to another to the
// component it names, so an alias keeps that component's keys and renames.
func (s openAPISpec) canonical(name string) string {
	for range 16 {
		d, ok := s.schemas[name]
		if !ok || d.Ref == "" || len(d.Properties) > 0 || len(d.AllOf) > 0 || len(d.OneOf) > 0 || len(d.AnyOf) > 0 || d.Items != nil || d.AdditionalProperties != nil {
			return name
		}
		name = refName(d.Ref)
	}
	return name
}

// propertiesOf resolves the properties of a schema, named or inline.
func (s openAPISpec) propertiesOf(doc schemaDoc) (map[string]specProperty, bool) {
	return s.propertiesOwned(doc, "")
}

// propertiesOwned resolves the properties of a schema; owner is the
// component it is, empty for an inline schema, whose members then take the
// owner of the first component they are reached through.
func (s openAPISpec) propertiesOwned(doc schemaDoc, owner string) (map[string]specProperty, bool) {
	out := map[string]specProperty{}
	// ro is set inside a read-only schema: every member of it is read-only.
	var walk func(d schemaDoc, owner string, depth int, ro bool) bool
	walk = func(d schemaDoc, owner string, depth int, ro bool) bool {
		if depth > 16 {
			return false
		}
		d, ok := alternativesAsParts(d)
		if !ok || d.unmodeled() || d.AdditionalProperties != nil || d.OpenMap {
			// A schema whose members are a map's values, or that adds or
			// restricts members in ways not followed here, is not compared.
			return false
		}
		ro = ro || d.ReadOnly
		if d.Ref != "" {
			inner, ok := s.schemas[refName(d.Ref)]
			o := owner
			if o == "" {
				o = s.canonical(refName(d.Ref))
			}
			if !ok || !walk(inner, o, depth+1, ro) {
				return false
			}
			// Members beside the reference count too.
		}
		for _, part := range d.AllOf {
			if !walk(part, owner, depth+1, ro) {
				return false
			}
		}
		for p, v := range d.Properties {
			prop, ok := s.property(v, depth+1)
			if !ok {
				return false
			}
			prop.readOnly = prop.readOnly || ro
			prop.owner = owner
			// A property repeated across allOf parts keeps every restriction.
			if prev, seen := out[p]; seen {
				prop.readOnly = prop.readOnly || prev.readOnly
				if prop.ref == "" {
					prop.ref = prev.ref
				}
				if prop.items == "" {
					prop.items = prev.items
				}
				// Both parts may define members (inline or by reference): keep
				// the union of the two.
				if a, b := prev.members(), prop.members(); a != nil && b != nil && !reflect.DeepEqual(a, b) {
					prop.inline = &schemaDoc{AllOf: []schemaDoc{*a, *b}}
				} else if prop.inline == nil {
					prop.inline = prev.inline
				}
				prop.array = prop.array || prev.array
				prop.itemReadOnly = prop.itemReadOnly || prev.itemReadOnly
				prop.isMap = prop.isMap || prev.isMap
				prop.object = prop.object || prev.object
				if prev.owner != "" {
					prop.owner = prev.owner
				}
			}
			out[p] = prop
		}
		return true
	}
	if !walk(doc, owner, 0, false) {
		return nil, false
	}
	return out, true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Test_specResolver pins the resolver's handling of references and
// composition on small fixtures, independent of the real spec.
func Test_specResolver(t *testing.T) {
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	const fixture = `
schemas:
  Child:
    type: object
    properties:
      a: {type: string}
  ReadOnlyThing:
    readOnly: true
    type: string
  Alias:
    allOf:
      - $ref: '#/components/schemas/ReadOnlyThing'
  AliasOfAlias:
    $ref: '#/components/schemas/Alias'
  Base:
    type: object
    properties:
      shared: {type: string}
      merged:
        type: object
        properties:
          y: {type: string}
      twoRefs: {$ref: '#/components/schemas/Other'}
  Request:
    allOf:
      - $ref: '#/components/schemas/Base'
      - type: object
        properties:
          shared: {type: string, readOnly: true}
          merged:
            type: object
            properties:
              x: {type: string}
          refWithMembers:
            allOf:
              - $ref: '#/components/schemas/Child'
            properties:
              f: {type: string}
          child: {$ref: '#/components/schemas/Child'}
          wrapped:
            allOf:
              - $ref: '#/components/schemas/Child'
          computed: {$ref: '#/components/schemas/ReadOnlyThing'}
          composed:
            allOf:
              - {type: string}
              - {readOnly: true}
          plain: {type: string}
          chained: {$ref: '#/components/schemas/Alias'}
          chainedTwice:
            allOf:
              - $ref: '#/components/schemas/AliasOfAlias'
          children:
            type: array
            items:
              $ref: '#/components/schemas/Child'
          composedChildren:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Child'
          inlineObject:
            type: object
            properties:
              b: {type: string}
          inlineItems:
            type: array
            items:
              type: object
              properties:
                c: {type: string}
          mixedItems:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Child'
                - type: object
                  properties:
                    d: {type: string}
          mixedObject:
            allOf:
              - $ref: '#/components/schemas/Child'
              - type: object
                properties:
                  e: {type: string}
          namedArray: {$ref: '#/components/schemas/ChildList'}
          frozenItems:
            type: array
            items: {$ref: '#/components/schemas/ReadOnlyThing'}
          frozenNamed: {$ref: '#/components/schemas/FrozenList'}
          refAndSiblings:
            $ref: '#/components/schemas/Child'
            properties:
              g: {type: string}
          itemsRefAndSiblings:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Child'
              properties:
                h: {type: string}
          twoRefs: {$ref: '#/components/schemas/Child'}
          refAndAllOf:
            $ref: '#/components/schemas/Child'
            allOf:
              - $ref: '#/components/schemas/Other'
          refAndNestedAllOf:
            $ref: '#/components/schemas/Child'
            allOf:
              - allOf:
                  - $ref: '#/components/schemas/Other'
  Other:
    type: object
    properties:
      o: {type: string}
  ChildList:
    type: array
    items:
      $ref: '#/components/schemas/Child'
  FrozenList:
    type: array
    items:
      $ref: '#/components/schemas/ReadOnlyThing'
`
	if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
		t.Fatal(err)
	}
	s := openAPISpec{schemas: doc.Schemas}
	props, ok := s.properties("Request")
	if !ok {
		t.Fatal("Request did not resolve")
	}
	want := map[string]specProperty{
		"shared":           {readOnly: true},
		"child":            {ref: "Child"},
		"wrapped":          {ref: "Child"},
		"computed":         {readOnly: true, ref: "ReadOnlyThing"},
		"composed":         {readOnly: true},
		"plain":            {},
		"chained":          {readOnly: true, ref: "Alias"},
		"chainedTwice":     {readOnly: true, ref: "AliasOfAlias"},
		"children":         {items: "Child", array: true},
		"composedChildren": {items: "Child", array: true},
		"namedArray":       {ref: "ChildList", items: "Child", array: true},
		"frozenItems":      {items: "ReadOnlyThing", array: true, itemReadOnly: true},
		"frozenNamed":      {ref: "FrozenList", items: "ReadOnlyThing", array: true, itemReadOnly: true},
	}
	// Inline schemas and compositions: their members, including every part.
	inline := map[string]struct {
		members []string
		array   bool
	}{
		"inlineObject": {[]string{"b"}, false},
		"inlineItems":  {[]string{"c"}, true},
		"mixedItems":   {[]string{"a", "d"}, true},
		"mixedObject":  {[]string{"a", "e"}, false},
		// Defined in two allOf parts of Request: the members of both.
		"merged": {[]string{"x", "y"}, false},
		// A single reference with members beside it.
		"refWithMembers": {[]string{"a", "f"}, false},
		// A direct reference with members beside it.
		"refAndSiblings": {[]string{"a", "g"}, false},
		// Items composed of a reference and members beside it.
		"itemsRefAndSiblings": {[]string{"a", "h"}, true},
		// Two allOf parts referring to different components.
		"twoRefs": {[]string{"a", "o"}, false},
		// A direct reference beside a single allOf part.
		"refAndAllOf": {[]string{"a", "o"}, false},
		// The same, one composition deeper.
		"refAndNestedAllOf": {[]string{"a", "o"}, false},
	}
	for name, w := range inline {
		got := props[name]
		if got.inline == nil {
			t.Errorf("%s: expected an inline schema, found %+v", name, got)
			continue
		}
		members, ok := s.propertiesOf(*got.inline)
		if !ok || !slices.Equal(sortedKeys(members), w.members) {
			t.Errorf("%s: expected the members %v, found %v", name, w.members, members)
		}
		want[name] = specProperty{inline: got.inline, array: w.array, ref: got.ref, items: got.items}
	}
	// Every member of a named schema is owned by it, whichever part defines it.
	for name, got := range props {
		if got.owner != "Request" {
			t.Errorf("%s: expected the owner Request, found %q", name, got.owner)
		}
	}
	// An inline composition's members keep the component they come from.
	if members, ok := s.propertiesOf(*props["mixedItems"].inline); !ok || members["a"].owner != "Child" || members["d"].owner != "" {
		t.Errorf("mixedItems: expected a owned by Child and d inline, found %+v", members)
	}
	// Objects are known as such, with or without members of their own.
	for name, object := range map[string]bool{"child": true, "inlineObject": true, "merged": true, "plain": false, "children": false} {
		if props[name].object != object {
			t.Errorf("%s: expected object %t, found %+v", name, object, props[name])
		}
	}
	for name, w := range want {
		got := props[name]
		got.owner, got.object = "", false
		if got != w {
			t.Errorf("%s: expected %+v, found %+v", name, w, got)
		}
	}
	if len(props) != len(want) {
		t.Errorf("expected %d properties, found %d: %v", len(want), len(props), props)
	}
	if _, ok := s.properties("Missing"); ok {
		t.Error("an unknown schema must not resolve")
	}
}

// specReporter is what the walk reports to: *testing.T, or a recorder in the
// walker's own tests.
type specReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// specWalk carries the bookkeeping of one Test_SpecConformance run.
type specWalk struct {
	t         specReporter
	spec      openAPISpec
	seen      map[string]bool // specUnmodelled entries that matched
	checked   map[string]bool // every property key compared
	expanded  map[string]bool // specNestedFlattened entries that were applied
	projected map[string]bool // specProjected entries that were applied
}

// checkScalar checks a single-value attribute against its spec property. An
// object property may only map to one value through specProjected, which
// names the member the value holds; the other members must be read-only or
// listed in specUnmodelled.
func (w *specWalk) checkScalar(typeName, key string, prop specProperty, a attrInfo) {
	w.t.Helper()
	leaf, projected := specProjected[key]
	members := prop.members()
	var props map[string]specProperty
	if members != nil {
		var ok bool
		if props, ok = w.spec.propertiesOf(*members); !ok {
			w.t.Errorf("%s: the members of %s do not resolve in the spec", typeName, key)
			return
		}
	}
	if len(props) == 0 {
		if projected {
			w.t.Errorf("%s: %s is listed in specProjected but has no members in the spec", typeName, key)
		}
		if prop.array && prop.itemReadOnly && a.configurable {
			w.t.Errorf("%s: the items of %s are read-only in the spec but %q is configurable", typeName, key, a.name)
		}
		return
	}
	if !projected {
		w.t.Errorf("%s: %s is an object in the spec but %q holds a single value; name the member it holds in specProjected", typeName, key, a.name)
		return
	}
	w.projected[key] = true
	if lp, ok := props[leaf]; !ok {
		w.t.Errorf("%s: specProjected maps %s to its member %q, which the spec does not have", typeName, key, leaf)
	} else if (lp.readOnly || prop.readOnly || (prop.array && prop.itemReadOnly)) && a.configurable {
		w.t.Errorf("%s: %s.%s is read-only in the spec but %q, which holds it, is configurable", typeName, key, leaf, a.name)
	} else if !w.singleValue(lp) {
		w.t.Errorf("%s: specProjected maps %s to %q, which is not a single value in the spec", typeName, key, leaf)
	}
	for _, name := range sortedKeys(props) {
		if name == leaf {
			continue
		}
		member := key + "." + name
		w.checked[member] = true
		if _, listed := specUnmodelled[member]; listed {
			w.seen[member] = true
			continue
		}
		readOnly := props[name].readOnly || prop.readOnly || (prop.array && prop.itemReadOnly)
		if !readOnly {
			w.t.Errorf("%s: %s is not represented by %q, which holds only %s; model it or list it in specUnmodelled", typeName, member, a.name, leaf)
		}
	}
}

// specMaxDepth bounds the nested walk; the provider's own schemas are far
// shallower, so reaching it means a cycle and fails the test.
const specMaxDepth = 12

// checkNested compares the members of the schema a nested attribute or block
// models (a component, an array's item component, or an inline object) with
// the attribute's own members, with the same rules as the top level. A
// read-only parent makes every member read-only.
func (w *specWalk) checkNested(typeName, key string, prop specProperty, a attrInfo, depth int) {
	w.t.Helper()
	w.checkNestedVia(typeName, key, key, prop, a, depth, nil)
}

// checkNestedVia is checkNested; via is the path of flattened properties
// that led here, which the claims record. claims are the attribute claims of
// the Terraform object a describes: nil when descending into a new object,
// the caller's when flattening into the same one.
func (w *specWalk) checkNestedVia(typeName, key, via string, prop specProperty, a attrInfo, depth int, claims map[string]string) {
	w.t.Helper()
	if a.children == nil {
		w.checkScalar(typeName, key, prop, a)
		return
	}
	parentKey, label := key, key
	var props map[string]specProperty
	var ok bool
	switch {
	case prop.array && prop.inline != nil:
		// Inline items, or items composed of a reference and more members.
		props, ok = w.spec.propertiesOf(*prop.inline)
	case prop.array && prop.items != "":
		label = w.spec.canonical(prop.items)
		props, ok = w.spec.properties(prop.items)
	case prop.array:
		// An array of scalars: only its items' read-only flag to check.
		if prop.itemReadOnly && a.configurable {
			w.t.Errorf("%s: the items of %s are read-only in the spec but %q is configurable", typeName, key, a.name)
		}
		return
	case prop.inline != nil && (len(prop.inline.AllOf) > 0 || prop.inline.Ref != ""):
		// A composition, or a reference with members of its own beside it:
		// the union of every part, keyed by the parent.
		props, ok = w.spec.propertiesOf(*prop.inline)
	case prop.ref != "":
		label = w.spec.canonical(prop.ref)
		props, ok = w.spec.properties(prop.ref)
	case prop.inline != nil:
		props, ok = w.spec.propertiesOf(*prop.inline)
	default:
		return
	}
	if !ok {
		w.t.Errorf("%s: nested schema %s of %q does not resolve in the spec", typeName, label, a.name)
		return
	}
	if depth > specMaxDepth {
		w.t.Errorf("%s: nested walk reached depth %d at %s; a cycle in the spec or in specNestedFlattened?", typeName, depth, label)
		return
	}
	if claims == nil {
		claims = map[string]string{}
	}
	for _, name := range sortedKeys(props) {
		p := props[name]
		p.readOnly = p.readOnly || prop.readOnly || (prop.array && prop.itemReadOnly)
		// Keys name the component, so every use of a shared component maps
		// the same way; a member of a composed schema keeps the key of the
		// component it comes from.
		key := label + "." + name
		if p.owner != "" && label == parentKey {
			key = p.owner + "." + name
		}
		w.checked[key] = true
		if specNestedFlattened[key] {
			// The provider spreads this array's item members over the parent.
			if !p.array || p.isMap || !w.objectItems(p) {
				w.t.Errorf("%s: %s is listed in specNestedFlattened but is not an array of objects", typeName, key)
				continue
			}
			w.expanded[key] = true
			w.checkNestedVia(typeName, key, via+" > "+key, specProperty{readOnly: p.readOnly, items: p.items, inline: p.inline, array: true, itemReadOnly: p.itemReadOnly}, a, depth+1, claims)
			continue
		}
		if _, listed := specUnmodelled[key]; listed {
			w.seen[key] = true
			if c, modelled := lookupAttr(a.children, key, name); modelled {
				w.t.Errorf("%s: %s is listed in specUnmodelled but modelled by %q; remove it from the list", typeName, key, c.name)
			}
			continue
		}
		c, modelled := lookupAttr(a.children, key, name)
		if !modelled && p.readOnly {
			continue
		}
		if !modelled {
			w.t.Errorf("%s: %s (NetBird %s, inside %q) is neither modelled nor listed in specUnmodelled", typeName, key, w.spec.version, a.name)
			continue
		}
		if p.readOnly && c.configurable {
			w.t.Errorf("%s: %s is read-only in the spec but %q is configurable", typeName, key, c.name)
		}
		// The claim names the path it came by: two flattened arrays of one
		// component reach the same key.
		claimAttr(w.t, typeName, claims, via+" > "+key, c.name)
		w.checkNested(typeName, key, p, c, depth+1)
	}
}

// singleValue reports whether a property holds one value: not an array or
// map, and with no members, whether it is written inline or refers to a
// component.
func (w *specWalk) singleValue(p specProperty) bool {
	if p.array || p.object {
		return false
	}
	m := p.members()
	if m == nil {
		return true
	}
	props, ok := w.spec.propertiesOf(*m)
	return ok && len(props) == 0
}

// objectItems reports whether an array property's items have members.
func (w *specWalk) objectItems(p specProperty) bool {
	var props map[string]specProperty
	ok := false
	if p.inline != nil {
		props, ok = w.spec.propertiesOf(*p.inline)
	} else {
		props, ok = w.spec.properties(p.items)
	}
	return ok && len(props) > 0
}

// specRecorder collects what the walk reports, for the walker's own tests.
type specRecorder struct{ errs []string }

func (r *specRecorder) Helper() {}
func (r *specRecorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// Test_specWalk checks that the comparison itself fails: a nested member the
// Terraform schema lacks, read-only scalar items that are configurable, and
// a flattened member claiming an attribute its parent already claims.
func Test_specWalk(t *testing.T) {
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	fixture := `
schemas:
  Rule:
    type: object
    properties:
      port_ranges:
        type: array
        items: {$ref: '#/components/schemas/RulePortRange'}
      frozen:
        type: array
        items: {$ref: '#/components/schemas/Frozen'}
  RulePortRange:
    type: object
    properties:
      start: {type: integer}
      end: {type: integer}
  Frozen:
    readOnly: true
    type: string
  Check:
    type: object
    properties:
      path: {type: string}
      processes:
        type: array
        items: {$ref: '#/components/schemas/Proc'}
  Proc:
    type: object
    properties:
      path: {type: string}
  Wrapped:
    type: object
    properties:
      # The array inside a composition of several parts.
      ranges:
        allOf:
          - type: array
            items: {$ref: '#/components/schemas/RulePortRange'}
          - description: port ranges
      # Read-only items inside a single-part composition.
      frozen:
        allOf:
          - type: array
            items: {$ref: '#/components/schemas/Frozen'}
      # Items given as a single-branch oneOf.
      alternatives:
        type: array
        items:
          oneOf:
            - $ref: '#/components/schemas/RulePortRange'
      # Items composed of a component and a constraint on one of its members.
      rules:
        type: array
        items:
          allOf:
            - $ref: '#/components/schemas/Item'
            - properties:
                name: {maxLength: 3}
      # A map whose values are objects.
      headers:
        type: object
        additionalProperties:
          $ref: '#/components/schemas/RulePortRange'
  Item:
    type: object
    properties:
      name: {type: string}
      sourceResource: {type: string}
  Versions:
    type: object
    properties:
      named: {$ref: '#/components/schemas/MinVersion'}
      listed: {type: object, properties: {min_version: {type: array, items: {type: string}}}}
  MinVersion:
    type: object
    properties:
      min_version: {$ref: '#/components/schemas/VersionString'}
  VersionString:
    type: string
  TwoLists:
    type: object
    properties:
      processes:
        type: array
        items: {$ref: '#/components/schemas/Proc'}
      more:
        type: array
        items: {$ref: '#/components/schemas/Proc'}
  # Shapes the checker does not compare and must refuse.
  TwoArrayParts:
    type: object
    properties:
      ranges:
        allOf:
          - type: array
            items: {$ref: '#/components/schemas/RulePortRange'}
          - type: array
            items:
              properties:
                inclusive: {type: boolean}
  NamedArrayWithItems:
    type: object
    properties:
      ranges:
        $ref: '#/components/schemas/RangeList'
        items:
          properties:
            inclusive: {type: boolean}
  MapOfObjectLists:
    type: object
    properties:
      groups:
        type: object
        additionalProperties:
          type: array
          items: {$ref: '#/components/schemas/RulePortRange'}
  MapWithNamed:
    type: object
    properties:
      headers:
        type: object
        properties:
          reserved: {$ref: '#/components/schemas/RulePortRange'}
        additionalProperties: {type: string}
  RangeList:
    type: array
    items: {$ref: '#/components/schemas/RulePortRange'}
  ProcMap:
    type: object
    properties:
      processes:
        type: object
        additionalProperties: {$ref: '#/components/schemas/Proc'}
  OpenVersions:
    type: object
    properties:
      open:
        type: object
        properties:
          min_version: {type: object, additionalProperties: true}
  BaseRule:
    type: object
    properties:
      ports:
        type: array
        items: {type: string, readOnly: true}
  DerivedRule:
    allOf:
      - $ref: '#/components/schemas/BaseRule'
      - type: object
        properties:
          ports: {description: redeclared}
  AliasItem:
    $ref: '#/components/schemas/Item'
  AliasUser:
    type: object
    properties:
      rules:
        type: array
        items: {$ref: '#/components/schemas/AliasItem'}
  NestedGroups:
    type: object
    properties:
      a:
        type: array
        items: {$ref: '#/components/schemas/ProcGroup'}
      b:
        type: array
        items: {$ref: '#/components/schemas/ProcGroup'}
  ProcGroup:
    type: object
    properties:
      members:
        type: array
        items: {$ref: '#/components/schemas/Proc'}
`
	if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
		t.Fatal(err)
	}
	spec := openAPISpec{schemas: doc.Schemas}
	leaf := func(name string) attrInfo { return attrInfo{name: name, configurable: true} }
	run := func(schema, key string, a attrInfo) []string {
		rec := &specRecorder{}
		walk := &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
		props, ok := spec.properties(schema)
		if !ok {
			t.Fatalf("%s did not resolve", schema)
		}
		walk.checkNested("test", schema+"."+key, props[key], a, 1)
		return rec.errs
	}
	expect := func(errs []string, want string) {
		t.Helper()
		for _, e := range errs {
			if strings.Contains(e, want) {
				return
			}
		}
		t.Errorf("expected a finding containing %q, found %v", want, errs)
	}
	// port_ranges models end but not start.
	expect(run("Rule", "port_ranges", attrInfo{name: "port_range", configurable: true, children: map[string]attrInfo{"end": leaf("end")}}), "RulePortRange.start")
	// A configurable list of read-only items.
	rec := &specRecorder{}
	walk := &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	props, _ := spec.properties("Rule")
	walk.checkScalar("test", "Rule.frozen", props["frozen"], leaf("frozen"))
	expect(rec.errs, "items of Rule.frozen are read-only")
	// Flattening Check.processes into the block that also models Check.path:
	// Proc.path claims the same attribute.
	specNestedFlattened["Check.processes"] = true
	defer delete(specNestedFlattened, "Check.processes")
	block := attrInfo{name: "check", configurable: true, children: map[string]attrInfo{"path": leaf("path")}}
	rec = &specRecorder{}
	walk = &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	walk.checkNested("test", "Top.check", specProperty{ref: "Check"}, block, 1)
	expect(rec.errs, "both map to \"path\"")

	// Compositions and alternatives must not hide the members they wrap.
	endOnly := attrInfo{name: "port_range", configurable: true, children: map[string]attrInfo{"end": leaf("end")}}
	expect(run("Wrapped", "ranges", endOnly), "RulePortRange.start")
	expect(run("Wrapped", "alternatives", endOnly), "RulePortRange.start")
	expect(run("Wrapped", "headers", endOnly), "RulePortRange.start")
	expect(run("Wrapped", "frozen", leaf("frozen")), "items of Wrapped.frozen are read-only")
	// Members of a composed item keep their component's key, so its renames
	// apply.
	specRenamed["Item.sourceResource"] = "source_resource"
	defer delete(specRenamed, "Item.sourceResource")
	rules := attrInfo{name: "rule", configurable: true, children: map[string]attrInfo{"name": leaf("name"), "source_resource": leaf("source_resource")}}
	if errs := run("Wrapped", "rules", rules); len(errs) != 0 {
		t.Errorf("expected the composed item to map through its component's renames, found %v", errs)
	}

	// A projection must name a single value, whatever its spelling.
	specProjected["Versions.named"] = "min_version"
	specProjected["Versions.listed"] = "min_version"
	defer delete(specProjected, "Versions.named")
	defer delete(specProjected, "Versions.listed")
	if errs := run("Versions", "named", leaf("named")); len(errs) != 0 {
		t.Errorf("expected a named scalar to be a single value, found %v", errs)
	}
	expect(run("Versions", "listed", leaf("listed")), "not a single value")

	// Two flattened arrays of one component claim the same attributes.
	specNestedFlattened["TwoLists.processes"] = true
	specNestedFlattened["TwoLists.more"] = true
	defer delete(specNestedFlattened, "TwoLists.processes")
	defer delete(specNestedFlattened, "TwoLists.more")
	rec = &specRecorder{}
	walk = &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	walk.checkNested("test", "Top.lists", specProperty{ref: "TwoLists"}, attrInfo{name: "lists", configurable: true, children: map[string]attrInfo{"path": leaf("path")}}, 1)
	expect(rec.errs, "both map to \"path\"")

	// The same through two levels of flattening.
	for _, k := range []string{"NestedGroups.a", "NestedGroups.b", "ProcGroup.members"} {
		specNestedFlattened[k] = true
		defer delete(specNestedFlattened, k)
	}
	rec = &specRecorder{}
	walk = &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	walk.checkNested("test", "Top.groups", specProperty{ref: "NestedGroups"}, attrInfo{name: "groups", configurable: true, children: map[string]attrInfo{"path": leaf("path")}}, 1)
	expect(rec.errs, "both map to \"path\"")

	// Shapes the comparison cannot follow do not resolve, so the test fails
	// instead of checking less than it seems to.
	for _, name := range []string{"TwoArrayParts", "NamedArrayWithItems", "MapOfObjectLists", "MapWithNamed"} {
		if _, ok := spec.properties(name); ok {
			t.Errorf("%s: expected an unsupported shape to fail to resolve", name)
		}
	}

	// A map of objects cannot be flattened like an array.
	specNestedFlattened["ProcMap.processes"] = true
	defer delete(specNestedFlattened, "ProcMap.processes")
	rec = &specRecorder{}
	walk = &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	walk.checkNested("test", "Top.procs", specProperty{ref: "ProcMap"}, attrInfo{name: "procs", configurable: true, children: map[string]attrInfo{"path": leaf("path")}}, 1)
	expect(rec.errs, "is not an array of objects")

	// An open object is not a single value.
	specProjected["OpenVersions.open"] = "min_version"
	defer delete(specProjected, "OpenVersions.open")
	expect(run("OpenVersions", "open", leaf("open")), "not a single value")

	// Read-only items survive a redeclaration in a composing schema.
	expect(run("DerivedRule", "ports", leaf("ports")), "items of DerivedRule.ports are read-only")

	// An alias of a component keeps the component's keys.
	if errs := run("AliasUser", "rules", rules); len(errs) != 0 {
		t.Errorf("expected the alias to map through its component's renames, found %v", errs)
	}
}

// Test_schemaMembers_mapOfObjects: a map attribute of objects has members.
func Test_schemaMembers_mapOfObjects(t *testing.T) {
	members := schemaMembers(map[string]rschema.Attribute{
		"headers": rschema.MapAttribute{Optional: true, ElementType: types.ObjectType{AttrTypes: map[string]attr.Type{"value": types.StringType}}},
	}, nil)
	if _, ok := members["headers"].children["value"]; !ok {
		t.Errorf("expected the map's object members, found %+v", members["headers"])
	}
}

// Shapes the comparison cannot follow are refused rather than passed: a
// conditional schema, a map composed with named members, a read-only or
// map-valued root, and read-only items of items reach the result; a YAML
// alias stands for the schema it names.
func Test_specResolver_refusesUnfollowed(t *testing.T) {
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	const fixture = `
schemas:
  Header: &header
    type: object
    properties:
      v: {type: string}
  StringMap:
    type: object
    additionalProperties: {type: string}
  Conditional:
    type: object
    properties:
      start: {type: integer}
    if: {properties: {start: {const: 443}}}
    then: {properties: {inclusive: {type: boolean}}}
  ComposedMap:
    allOf:
      - $ref: '#/components/schemas/StringMap'
      - type: object
        properties:
          reserved: {type: string, readOnly: true}
  MapRoot:
    type: object
    additionalProperties: {type: object, properties: {x: {type: string}}}
  ReadOnlyPart:
    readOnly: true
    type: object
    properties:
      name: {type: string}
  Update:
    allOf:
      - $ref: '#/components/schemas/ReadOnlyPart'
  Holder:
    type: object
    properties:
      conditional: {$ref: '#/components/schemas/Conditional'}
      composedMap: {$ref: '#/components/schemas/ComposedMap'}
      refMapWithMember:
        allOf:
          - $ref: '#/components/schemas/StringMap'
        properties:
          reserved: {type: string}
      aliased:
        type: object
        additionalProperties: *header
      groups:
        type: object
        additionalProperties:
          type: array
          items: {type: string, readOnly: true}
`
	if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
		t.Fatal(err)
	}
	s := openAPISpec{schemas: doc.Schemas}
	for _, name := range []string{"Conditional", "MapRoot"} {
		if _, ok := s.properties(name); ok {
			t.Errorf("%s: expected the schema refused", name)
		}
	}
	if props, ok := s.properties("Update"); !ok || !props["name"].readOnly {
		t.Errorf("Update: expected name read-only through its read-only part, found %+v (%v)", props["name"], ok)
	}
	holder := s.schemas["Holder"]
	for _, name := range []string{"conditional", "composedMap", "refMapWithMember"} {
		if _, ok := s.property(holder.Properties[name], 0); ok {
			t.Errorf("%s: expected the property refused", name)
		}
	}
	if p, ok := s.property(holder.Properties["aliased"], 0); !ok || !p.isMap || p.inline == nil {
		t.Errorf("aliased: expected a map of the aliased object, found %+v (%v)", p, ok)
	}
	if p, ok := s.property(holder.Properties["groups"], 0); !ok || !p.itemReadOnly {
		t.Errorf("groups: expected read-only items of items, found %+v (%v)", p, ok)
	}
}
