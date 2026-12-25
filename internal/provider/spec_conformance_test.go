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
	walk := &specWalk{t: t, spec: spec, seen: seenAllowlist, checked: checked, expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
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
			walk.checkRequest(rm, sm, attrs, claimsOf[sm.schema], readOnlyChild[rm.typeName+"/"+sm.schema])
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
	walk.staleEnumEntries()
	checkNetworkResourceTypes(t, spec)
}

// checkRequest compares one request schema of a resource with the resource's
// attributes. claims are the attribute claims of the request the schema
// belongs to; readOnly is set when the schema is flattened from a read-only
// property, which makes every member read-only.
func (w *specWalk) checkRequest(rm specResource, sm specSchema, attrs map[string]attrInfo, claims map[string]string, readOnly bool) {
	w.t.Helper()
	props, err := w.spec.request(sm.schema, readOnly)
	if err != nil {
		w.t.Errorf("%s: schema %s does not resolve: %v", rm.typeName, sm.schema, err)
		return
	}
	for _, name := range sortedKeys(sm.flatten) {
		if _, ok := props[name]; !ok {
			w.t.Errorf("%s: flattened property %s.%s is not in the spec any more; update specResources", rm.typeName, sm.schema, name)
		}
	}
	for _, name := range sortedKeys(props) {
		prop := props[name]
		key := sm.schema + "." + name
		w.checked[key] = true
		if _, listed := specUnmodelled[key]; listed {
			w.seen[key] = true
			if a, modelled := lookupAttr(attrs, key, name); modelled {
				w.t.Errorf("%s: %s is listed in specUnmodelled but modelled by %q; remove it from the list", rm.typeName, key, a.name)
			}
			continue
		}
		if child, flattened := sm.flatten[name]; flattened {
			// The provider spreads this object's members over the
			// resource; they are checked as the child schema, which must
			// be what the property refers to and must itself be checked.
			if shape, err := w.spec.shapeOf(prop); err != nil || shape.kind != shapeObject {
				// The child schema is checked, and nothing of the items, the
				// values or the members under any name beside it.
				w.t.Errorf("%s: cannot follow %s: %s on the flattening path; only an object's named members are checked there", rm.typeName, key, shape)
				continue
			}
			if prop.ref != child {
				w.t.Errorf("%s: %s refers to schema %q, not the flattened %q; update specResources", rm.typeName, key, prop.ref, child)
			}
			if prop.inline != nil {
				// Members beside the reference would be checked nowhere.
				w.t.Errorf("%s: flattened %s has members beside its reference to %q; model them or update specResources", rm.typeName, key, child)
			}
			if !rm.checks(child) {
				w.t.Errorf("%s: flattened schema %s is not checked; add it to specResources", rm.typeName, child)
			}
			if prop.readOnly {
				// Its members are checked as the child schema, which
				// does not know the parent is read-only.
				childProps, _ := w.spec.properties(child)
				for _, cn := range sortedKeys(childProps) {
					if c, modelled := lookupAttr(attrs, child+"."+cn, cn); modelled && c.configurable {
						w.t.Errorf("%s: %s is read-only in the spec, but its member %q is configurable", rm.typeName, key, c.name)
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
			w.t.Errorf("%s: %s (NetBird %s) is neither modelled nor listed in specUnmodelled", rm.typeName, key, w.spec.version)
			continue
		}
		claimAttr(w.t, rm.typeName, claims, key, a.name)
		if prop.readOnly && a.configurable {
			w.t.Errorf("%s: %s is read-only in the spec but %q is configurable", rm.typeName, key, a.name)
		}
		w.checkNested(rm.typeName, key, prop, a, 1)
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
	{"netbird_agent_network_budget_rule", NewAgentNetworkBudgetRule, []specSchema{{schema: "AgentNetworkBudgetRuleRequest", flatten: map[string]string{"limits": "AgentNetworkPolicyLimits"}}, {schema: "AgentNetworkPolicyLimits"}}},
	{"netbird_agent_network_guardrail", NewAgentNetworkGuardrail, []specSchema{{schema: "AgentNetworkGuardrailRequest", flatten: map[string]string{"checks": "AgentNetworkGuardrailChecks"}}, {schema: "AgentNetworkGuardrailChecks"}}},
	{"netbird_agent_network_policy", NewAgentNetworkPolicy, []specSchema{{schema: "AgentNetworkPolicyRequest", flatten: map[string]string{"limits": "AgentNetworkPolicyLimits"}}, {schema: "AgentNetworkPolicyLimits"}}},
	{"netbird_agent_network_provider", NewAgentNetworkProvider, []specSchema{{schema: "AgentNetworkProviderRequest"}}},
	{"netbird_agent_network_settings", NewAgentNetworkSettings, []specSchema{{schema: "AgentNetworkSettingsRequest"}, {schema: "AgentNetworkSettingsCreateRequest"}}},
	{"netbird_dns_record", NewDNSRecord, []specSchema{{schema: "DNSRecordRequest"}}},
	{"netbird_dns_settings", NewDNSSettings, []specSchema{{schema: "DNSSettings"}}},
	{"netbird_dns_zone", NewDNSZone, []specSchema{{schema: "ZoneRequest"}}},
	{"netbird_exit_node", NewExitNode, []specSchema{{schema: "ExitNodeRequest"}}},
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
	{"netbird_reverse_proxy_token", NewReverseProxyToken, []specSchema{{schema: "ProxyTokenRequest"}}},
	{"netbird_route", NewRoute, []specSchema{{schema: "RouteRequest"}}},
	{"netbird_scim", NewScim, []specSchema{{schema: "CreateScimIntegrationRequest"}, {schema: "UpdateScimIntegrationRequest"}}},
	{"netbird_setup_key", NewSetupKey, []specSchema{{schema: "CreateSetupKeyRequest"}, {schema: "SetupKeyRequest"}}},
	{"netbird_token", NewToken, []specSchema{{schema: "PersonalAccessTokenRequest"}}},
	{"netbird_user", NewUser, []specSchema{{schema: "UserCreateRequest"}, {schema: "UserRequest"}}},
	{"netbird_user_invite", NewUserInvite, []specSchema{{schema: "UserInviteCreateRequest"}, {schema: "UserInviteRegenerateRequest"}}},
}

type attrInfo struct {
	name         string
	configurable bool
	// shape is what the attribute holds, from its type; the zero shape (a
	// fixture attribute written by hand) is not compared.
	shape valueShape
	// children are the attributes and blocks of a nested attribute or block;
	// nil for a plain attribute.
	children map[string]attrInfo
	// accepted is what the attribute's value validators accept, or for a
	// list or set what its element validators accept (attributeAccepts).
	accepted acceptedValues
}

// shapeKind is the structure of a value, in the spec or in Terraform.
type shapeKind int

const (
	shapeUnknown shapeKind = iota // not compared
	shapeScalar
	shapeObject // named members
	shapeOpen   // an object with members under any name
	shapeArray  // a list or set in Terraform
	shapeMap
	shapeAny // a schema that says nothing about its shape: any value
)

// valueShape is the structure of a value, with the structure of the items
// of an array or the values of a map; members are compared by the walk.
type valueShape struct {
	kind shapeKind
	elem *valueShape
}

func (v valueShape) String() string {
	switch v.kind {
	case shapeScalar:
		return "a single value"
	case shapeObject:
		return "an object"
	case shapeOpen:
		return "an object with members under any name"
	case shapeArray, shapeMap:
		out := map[shapeKind]string{shapeArray: "an array", shapeMap: "a map"}[v.kind]
		if v.elem != nil {
			out += " of (" + v.elem.String() + ")"
		}
		return out
	}
	if v.kind == shapeAny {
		return "any value"
	}
	return "anything"
}

// typeShape is the shape of a Terraform type, read from the type alone, so
// a custom type that embeds a basetypes type, and the type of any schema
// struct or pointer to one, classify like the type they stand for. A list
// and a set are arrays.
func typeShape(typ attr.Type) valueShape {
	var kind shapeKind
	switch typ.(type) {
	case basetypes.ObjectTypable:
		return valueShape{kind: shapeObject}
	case basetypes.ListTypable, basetypes.SetTypable:
		kind = shapeArray
	case basetypes.MapTypable:
		kind = shapeMap
	default:
		return valueShape{kind: shapeScalar}
	}
	out := valueShape{kind: kind}
	if e, ok := typ.(attr.TypeWithElementType); ok && e.ElementType() != nil {
		elem := typeShape(e.ElementType())
		out.elem = &elem
	}
	return out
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
		info := attrInfo{name: name, configurable: configurable, shape: typeShape(typ)}
		if o, ok := objectElem(typ); ok {
			info.children = objectMembers(o.AttributeTypes(), configurable)
		}
		out[name] = info
	}
	return out
}

// objectElem returns the object type of an object, or of a list, set or map
// of objects, custom types included.
func objectElem(typ attr.Type) (attr.TypeWithAttributeTypes, bool) {
	for range 16 {
		if o, ok := typ.(attr.TypeWithAttributeTypes); ok {
			return o, true
		}
		e, ok := typ.(attr.TypeWithElementType)
		if !ok {
			break
		}
		typ = e.ElementType()
	}
	return nil, false
}

// schemaMembers returns the attributes and blocks of a schema or nested
// object. Nested ones are read through the framework's interfaces, never
// the schema structs, so a pointer to a block or attribute is read alike.
func schemaMembers(attributes map[string]rschema.Attribute, blocks map[string]rschema.Block) map[string]attrInfo {
	out := map[string]attrInfo{}
	for name, a := range attributes {
		info := attrInfo{name: name, configurable: a.IsRequired() || a.IsOptional(), shape: typeShape(a.GetType()), accepted: attributeAccepts(a)}
		if n, ok := a.(rschema.NestedAttribute); ok {
			info.children = schemaMembers(nestedAttributes(n.GetNestedObject().GetAttributes()), nil)
		} else if o, ok := objectElem(a.GetType()); ok {
			info.children = objectMembers(o.AttributeTypes(), info.configurable)
		}
		out[name] = info
	}
	for name, b := range blocks {
		object := b.GetNestedObject()
		inner := map[string]rschema.Block{}
		for n, nb := range object.GetBlocks() {
			if rb, ok := nb.(rschema.Block); ok {
				inner[n] = rb
			}
		}
		out[name] = attrInfo{name: name, configurable: true, shape: typeShape(b.Type()),
			children: schemaMembers(nestedAttributes(object.GetAttributes()), inner)}
	}
	return out
}

// nestedAttributes returns the attributes of a nested object as resource
// schema attributes.
func nestedAttributes[M ~map[string]A, A any](attributes M) map[string]rschema.Attribute {
	out := map[string]rschema.Attribute{}
	for n, na := range attributes {
		if ra, ok := any(na).(rschema.Attribute); ok {
			out[n] = ra
		}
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
	// itemSchema is the schema of an array's items or a map's values as the
	// spec writes it, by which two declarations of one property are told apart.
	itemSchema *schemaDoc
	// isMap is set when the collection is a map rather than an array.
	isMap bool
	// object is set when the property is an object, also one without
	// declared members.
	object bool
	// shaped is set when the schema says anything about its shape (see
	// shapeSource); a declaration that only annotates says nothing.
	shaped bool
	// openMap is set when the property is an object whose members are not
	// named (additionalProperties: true), here or in a part or reference.
	openMap bool
	// enum is what the spec's enum keywords allow for the value, and
	// itemEnum for an array's items or a map's values.
	enum, itemEnum specEnum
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
// minor sets it, so that line's spec is compared too). It limits the lists to
// the entries for that release until the test ends (scopeSpecLists).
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
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse the OpenAPI spec: %v", err)
	}
	if err := specYAMLAliases(&root); err != nil {
		t.Fatalf("the OpenAPI spec of NetBird %s: %v", fields[1], err)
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
	scopeSpecLists(t, fields[1])
	return openAPISpec{version: fields[1], schemas: doc.Components.Schemas}
}

// pinnedNetBird is the NetBird version the repository pins, also while
// NB_SPEC_VERSION names another spec. A run against a newer release moves go.mod
// in its checkout (.github/scripts/e2e-netbird-version.sh), and passes the
// version it moved from as NB_PINNED_VERSION. A replace leaves it as it is.
func pinnedNetBird(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("NB_PINNED_VERSION"); v != "" {
		return v
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Version}}", "github.com/netbirdio/netbird").Output()
	if err != nil {
		t.Fatalf("read the pinned netbird version: %v", err)
	}
	return strings.TrimSpace(string(out))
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
	// OpenMap is set by additionalProperties: true, or by a value schema
	// that says nothing ({}, or annotations alone).
	OpenMap bool `yaml:"-"`
	// written is the schema as the spec writes it, every key of it (see
	// writtenOf): the fields above leave out what the comparison does not
	// model, so which keywords a node has, and whether two schemas are the
	// same, is decided here.
	written any
}

// specScalar is a scalar as the spec writes it: its tag and its text, so
// that two values compare as written, not as decoded (a decoded number
// loses digits beyond float precision).
type specScalar struct{ Tag, Value string }

// writtenOf is a YAML node as plain maps and lists, with every scalar as
// written; a YAML alias stands for the node it names.
func writtenOf(n *yaml.Node) any {
	for range 16 {
		if n.Kind != yaml.AliasNode || n.Alias == nil {
			break
		}
		n = n.Alias
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 1 {
			return writtenOf(n.Content[0])
		}
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			out[n.Content[i].Value] = writtenOf(n.Content[i+1])
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, len(n.Content))
		for i, c := range n.Content {
			out[i] = writtenOf(c)
		}
		return out
	case yaml.ScalarNode:
		return specScalar{Tag: n.ShortTag(), Value: n.Value}
	}
	return nil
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
	d.written = writtenOf(n)
	ap := &out.AdditionalProperties
	// A YAML alias stands for the node it names.
	for ap.Kind == yaml.AliasNode && ap.Alias != nil {
		ap = ap.Alias
	}
	var open bool
	if ap.Kind == yaml.ScalarNode && ap.Decode(&open) == nil && open {
		// true in any spelling YAML reads as a boolean (True, TRUE).
		d.OpenMap = true
	}
	if ap.Kind == yaml.MappingNode {
		var v schemaDoc
		if err := ap.Decode(&v); err != nil {
			return err
		}
		if onlyAnnotates(v.written) {
			// {} (or annotations alone) allows any value, as true does.
			d.OpenMap = true
		} else {
			d.AdditionalProperties = &v
		}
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

// refName returns the component a reference names. It is the one place
// that decides which references the comparison follows: only
// #/components/schemas/<name>. Any other form (a bare name, another
// document, a pointer into a schema, an escaped name) gives "", which
// checkKeywords refuses.
func refName(ref string) string {
	name, ok := strings.CutPrefix(ref, "#/components/schemas/")
	if !ok || name == "" || strings.ContainsAny(name, "/~%#") {
		return ""
	}
	return name
}

// keywordClass is what the comparison does with a keyword.
type keywordClass int

const (
	keywordRefused    keywordClass = iota // not followed: refused wherever the walk meets it
	keywordFollowed                       // resolved by the walk
	keywordAnnotation                     // says nothing about members or values: ignored when schemas are compared
	keywordConstraint                     // restricts values, adds or hides no member: kept when schemas are compared
)

// specKeywords classifies every keyword a schema node the walk visits may
// carry, each once. It is closed: a keyword it does not list is refused, so
// the test fails when NetBird starts using one, instead of the check
// comparing less than it seems to. The supported specs (v0.86.0, v0.85.2)
// use the followed, annotation and constraint keywords below and
// nothing else. Add a keyword only with a reason: an assertion taken for an
// annotation hides what it asserts, and one that adds members taken for a
// constraint hides the members.
var specKeywords = map[string]keywordClass{
	"$ref":                 keywordFollowed,
	"allOf":                keywordFollowed,
	"oneOf":                keywordFollowed, // one branch; several are refused
	"anyOf":                keywordFollowed, // one branch; several are refused
	"properties":           keywordFollowed,
	"items":                keywordFollowed,
	"additionalProperties": keywordFollowed,
	"type":                 keywordFollowed,
	"readOnly":             keywordFollowed,

	"description":         keywordAnnotation,
	"title":               keywordAnnotation,
	"example":             keywordAnnotation,
	"examples":            keywordAnnotation,
	"deprecated":          keywordAnnotation,
	"externalDocs":        keywordAnnotation,
	"x-experimental":      keywordAnnotation, // marks an experimental feature
	"x-omit-from-example": keywordAnnotation, // for the example generator

	"required":      keywordConstraint,
	"enum":          keywordConstraint,
	"default":       keywordConstraint,
	"format":        keywordConstraint,
	"pattern":       keywordConstraint,
	"minimum":       keywordConstraint,
	"maximum":       keywordConstraint,
	"minLength":     keywordConstraint,
	"maxLength":     keywordConstraint,
	"minItems":      keywordConstraint,
	"nullable":      keywordConstraint,
	"propertyNames": keywordConstraint, // restricts a map's keys, not its values
	"discriminator": keywordConstraint, // picks a oneOf branch by a member's value; the specs use it with one branch, in schemas the walk does not visit

	// Named so the reason is on record; any keyword not listed is refused
	// the same way.
	"if":                    keywordRefused,
	"then":                  keywordRefused,
	"else":                  keywordRefused,
	"not":                   keywordRefused,
	"patternProperties":     keywordRefused,
	"dependentSchemas":      keywordRefused,
	"unevaluatedProperties": keywordRefused,
	"$id":                   keywordRefused, // a new base for references
	"const":                 keywordRefused,
}

// checkKeywords refuses a node the walk visits that carries a keyword the
// comparison does not follow, a reference in another form than a
// component's (an empty one included), or a composition without parts. It
// reads what the spec writes, so only the nodes the walk visits are checked,
// not every schema the spec decodes. The walk visits the members, items,
// values and parts of a node itself; the schema of a map's names
// (propertyNames), which it does not visit, is checked here, all of it.
func (s openAPISpec) checkKeywords(d schemaDoc) error {
	m, _ := d.written.(map[string]any)
	if err := s.checkNode(m); err != nil {
		return err
	}
	if names, ok := m["propertyNames"]; ok {
		return s.checkWritten(names, map[string]bool{}, 0)
	}
	return nil
}

// checkNode checks the keywords of one schema node as written, without
// what it nests.
func (s openAPISpec) checkNode(m map[string]any) error {
	for _, key := range sortedKeys(m) {
		if specKeywords[key] == keywordRefused {
			return cannotFollow("the keyword %q", key)
		}
	}
	if ref, present := m["$ref"]; present {
		text, ok := ref.(specScalar)
		if !ok || text.Tag != "!!str" || refName(text.Value) == "" {
			return cannotFollow("the reference %q", fmt.Sprint(text.Value))
		}
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		if value, present := m[key]; present {
			if parts, ok := value.([]any); !ok || len(parts) == 0 {
				return cannotFollow("an empty %q", key)
			}
		}
	}
	return nil
}

// checkWritten checks a schema as written and everything it nests, through
// references too: the keywords of every node, the form of every reference,
// and that the component it names exists.
func (s openAPISpec) checkWritten(written any, seen map[string]bool, depth int) error {
	if depth > 16 {
		return errTooDeep
	}
	m, ok := written.(map[string]any)
	if !ok {
		return cannotFollow("a schema written as %v", written)
	}
	if err := s.checkNode(m); err != nil {
		return err
	}
	if _, ok := m["enum"]; ok {
		// The enum check compares values, not the names a map gives them.
		return cannotFollow("an enum on a map's names")
	}
	if ref, ok := m["$ref"].(specScalar); ok {
		name := refName(ref.Value)
		target, exists := s.schemas[name]
		if !exists {
			return undefinedRef(ref.Value)
		}
		if !seen[name] {
			seen[name] = true
			if err := s.checkWritten(target.written, seen, depth+1); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	var nested []any
	for _, key := range []string{"items", "propertyNames"} {
		if v, ok := m[key]; ok {
			nested = append(nested, v)
		}
	}
	if v, ok := m["additionalProperties"].(map[string]any); ok {
		nested = append(nested, v)
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		parts, _ := m[key].([]any)
		nested = append(nested, parts...)
	}
	members, _ := m["properties"].(map[string]any)
	for _, name := range sortedKeys(members) {
		nested = append(nested, members[name])
	}
	for _, n := range nested {
		if err := s.checkWritten(n, seen, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// specYAMLAliases refuses a spec that uses a YAML anchor, alias or merge
// key. The supported specs use none, and with one the decoder and what the
// spec writes (see writtenOf) could read a node in two ways: a member name
// or a keyword behind an alias, a merge key's members.
func specYAMLAliases(n *yaml.Node) error {
	switch {
	case n.Anchor != "":
		return cannotFollow("a YAML anchor (&%s) in the spec", n.Anchor)
	case n.Kind == yaml.AliasNode:
		return cannotFollow("a YAML alias (*%s) in the spec", n.Value)
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!merge":
		return cannotFollow("a YAML merge key (<<) in the spec")
	}
	for _, c := range n.Content {
		if err := specYAMLAliases(c); err != nil {
			return err
		}
	}
	return nil
}

// onlyAnnotates reports whether a schema as written has annotations and
// nothing else: it says nothing about members, values or shape.
func onlyAnnotates(written any) bool {
	m, ok := written.(map[string]any)
	if !ok {
		return false
	}
	for key := range m {
		if specKeywords[key] != keywordAnnotation {
			return false
		}
	}
	return true
}

// cannotFollow refuses a spec shape the comparison does not follow, so the
// test fails instead of comparing less than it seems to. The caller that
// knows them adds the schema and the member.
func cannotFollow(format string, args ...any) error {
	return fmt.Errorf("cannot follow "+format, args...)
}

var (
	errTooDeep      = cannotFollow("references and compositions more than 16 deep")
	errAlternatives = cannotFollow("a choice between several oneOf or anyOf branches")
	errTwoItems     = cannotFollow("two item schemas for one property")
)

// undefinedRef is the failure of a reference to a component the spec lacks.
func undefinedRef(ref string) error {
	return fmt.Errorf("refers to %s, which is not in the spec", refName(ref))
}

// property resolves a property's read-only flag through its own $ref and
// allOf parts: it is read-only when any part says so. ref is the component it
// refers to, directly or as its only allOf part.
func (s openAPISpec) property(d schemaDoc, depth int) (specProperty, error) {
	if depth > 16 {
		return specProperty{}, errTooDeep
	}
	d, ok := alternativesAsParts(d)
	if !ok {
		return specProperty{}, errAlternatives
	}
	if err := s.checkKeywords(d); err != nil {
		return specProperty{}, err
	}
	shaped, err := s.shapeSource(d, depth)
	if err != nil {
		return specProperty{}, err
	}
	out := specProperty{readOnly: d.ReadOnly, object: d.Type == "object" || d.OpenMap || len(d.Properties) > 0, openMap: d.OpenMap, shaped: shaped}
	out.enum = ownEnum(d)
	if d.AdditionalProperties != nil || d.OpenMap {
		if len(d.Properties) > 0 || d.Items != nil {
			// Named members or items beside the map's values: one Terraform
			// attribute cannot model both, and the comparison would see one.
			return specProperty{}, cannotFollow("a map with named members or items beside its values")
		}
	}
	// listed is set once the property has items of its own, in any part: a
	// map's values stand in for items below, and are not an array's.
	listed := d.Items != nil
	if d.AdditionalProperties != nil {
		// A map: its values are what a nested attribute models.
		d.Items = d.AdditionalProperties
		out.isMap = true
	}
	if d.Items != nil {
		item, err := s.property(*d.Items, depth+1)
		if err != nil {
			return specProperty{}, fmt.Errorf("items: %w", err)
		}
		if item.array {
			// A collection of collections of objects: the comparison follows
			// one level of items only. Whether the inner items are objects is
			// read from what they resolve to, never from a $ref alone.
			inner, err := s.shapeOf(item)
			if err != nil {
				return specProperty{}, fmt.Errorf("items: %w", err)
			}
			if inner.elem != nil && inner.elem.kind == shapeObject {
				return specProperty{}, cannotFollow("a collection of collections of objects")
			}
		}
		if item.array && item.itemEnum.set {
			// One level of items is compared with an attribute's elements.
			return specProperty{}, fmt.Errorf("items: %w", cannotFollow("an enum on the items of a collection's items"))
		}
		out.inline, out.array = item.inline, true
		out.itemEnum = item.enum
		if !item.array {
			// Items that are collections have no members of their own.
			out.items = item.ref
		}
		out.itemSchema = d.Items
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
	// A map, an array or members under any name beside named members (in
	// another part, or beside a reference) is refused by shapeSource.
	if d.Ref != "" {
		inner, ok := s.schemas[refName(d.Ref)]
		if !ok {
			return specProperty{}, undefinedRef(d.Ref)
		}
		out.ref = refName(d.Ref)
		// The referenced schema may itself be a reference or a composition.
		resolved, err := s.property(inner, depth+1)
		if err != nil {
			return specProperty{}, fmt.Errorf("%s: %w", out.ref, err)
		}
		out.readOnly = out.readOnly || resolved.readOnly
		out.object = out.object || resolved.object
		out.openMap = out.openMap || resolved.openMap
		out.enum = out.enum.and(resolved.enum)
		switch {
		case resolved.array && out.array:
			// Items beside a named collection: two item schemas.
			return specProperty{}, errTwoItems
		case resolved.array:
			// A named array: its items are what a nested attribute models.
			out.items, out.inline, out.array = resolved.items, resolved.inline, true
			out.itemReadOnly, out.isMap = resolved.itemReadOnly, resolved.isMap
			out.itemSchema = resolved.itemSchema
			out.itemEnum = resolved.itemEnum
			listed = listed || !resolved.isMap
		}
	}
	// An allOf of plain enums alone keeps its parts, for specEnumAllOfUnion.
	plainParts := !out.enum.set && d.Ref == "" && len(d.AllOf) > 1
	var parts [][]string
	for _, part := range d.AllOf {
		p, err := s.property(part, depth+1)
		if err != nil {
			return specProperty{}, err
		}
		plainParts = plainParts && p.enum.set && !p.enum.nonString
		parts = append(parts, p.enum.values)
		out.readOnly = out.readOnly || p.readOnly
		out.object = out.object || p.object
		out.openMap = out.openMap || p.openMap
		out.enum = out.enum.and(p.enum)
		if len(d.AllOf) == 1 && out.ref == "" {
			out.ref = p.ref
		}
		switch {
		case p.array && out.array:
			// Two parts with items: the comparison would see one of them.
			return specProperty{}, errTwoItems
		case p.array:
			// An array in one part makes the property one; the composition's
			// other parts only annotate it.
			out.items, out.inline, out.array = p.items, p.inline, true
			out.itemReadOnly, out.isMap = p.itemReadOnly, p.isMap
			out.itemSchema = p.itemSchema
			out.itemEnum = p.itemEnum
			listed = listed || !p.isMap
		case len(d.AllOf) == 1 && out.inline == nil:
			out.inline = p.inline
		}
	}
	if plainParts {
		out.enum.parts = parts
	}
	if d.Type == "array" && !listed {
		// Nothing says what the array holds, so it would pass for one value,
		// or for a map when only additionalProperties describes it.
		return specProperty{}, cannotFollow("an array without items")
	}
	if out.enum.set {
		// Only single values are compared with what an attribute accepts.
		if shape, err := s.shapeOf(out); err != nil || (shape.kind != shapeScalar && shape.kind != shapeAny) {
			return specProperty{}, cannotFollow("an enum on an array, a map or an object")
		}
	}
	return out, nil
}

// ownConflict reports whether a node's own keywords give it two shapes: an
// array (items or type array) and an object (members, values, or type
// object), or a single-value type beside either. The other pairs are
// refused where they are read.
func (d schemaDoc) ownConflict() bool {
	array := d.Items != nil || d.Type == "array"
	object := len(d.Properties) > 0 || d.AdditionalProperties != nil || d.OpenMap || d.Type == "object"
	scalar := d.Type != "" && d.Type != "array" && d.Type != "object"
	return array && object || scalar && (array || object)
}

// ownShape is what a schema node's own keywords say about its shape,
// without its reference or its parts; shapeUnknown when they say nothing.
func (d schemaDoc) ownShape() shapeKind {
	switch {
	case d.Items != nil || d.Type == "array":
		return shapeArray
	case d.AdditionalProperties != nil:
		return shapeMap
	case d.OpenMap:
		return shapeOpen
	case len(d.Properties) > 0 || d.Type == "object":
		return shapeObject
	case d.Type != "":
		return shapeScalar
	}
	return shapeUnknown
}

// shapeSource refuses a node whose shape comes from more than one source of
// different kinds: its own keywords, its reference, and each allOf part that
// says anything about the shape. The merge would keep one of them. Sources
// of one kind agree: objects are the union of their members, which the walk
// compares; the items of two arrays are refused elsewhere (two item
// schemas). It reports whether the node says anything about its shape.
func (s openAPISpec) shapeSource(d schemaDoc, depth int) (bool, error) {
	if d.ownConflict() {
		return false, cannotFollow("a shape from more than one source (an array and an object, in one schema)")
	}
	var kinds []shapeKind
	if k := d.ownShape(); k != shapeUnknown {
		kinds = append(kinds, k)
	}
	part := func(p schemaDoc) error {
		prop, err := s.property(p, depth+1)
		if err != nil || !prop.shaped {
			return err
		}
		shape, err := s.shapeOf(prop)
		if err != nil {
			return err
		}
		kinds = append(kinds, shape.kind)
		return nil
	}
	if d.Ref != "" {
		inner, ok := s.schemas[refName(d.Ref)]
		if !ok {
			return false, undefinedRef(d.Ref)
		}
		if err := part(inner); err != nil {
			return false, fmt.Errorf("%s: %w", refName(d.Ref), err)
		}
	}
	for _, p := range d.AllOf {
		if err := part(p); err != nil {
			return false, err
		}
	}
	for _, k := range kinds[min(1, len(kinds)):] {
		if k != kinds[0] {
			return false, cannotFollow("a shape from more than one source (%s and %s, beside a reference or in allOf parts)",
				valueShape{kind: kinds[0]}, valueShape{kind: k})
		}
	}
	return len(kinds) > 0, nil
}

// declares reports whether a schema has named members, its own or through
// references and composition, whether or not the comparison can follow them.
func (s openAPISpec) declares(d schemaDoc, depth int) bool {
	if depth > 16 || len(d.Properties) > 0 {
		return true
	}
	for _, parts := range [][]schemaDoc{d.AllOf, d.OneOf, d.AnyOf} {
		for _, part := range parts {
			if s.declares(part, depth+1) {
				return true
			}
		}
	}
	inner, ok := s.schemas[refName(d.Ref)]
	return ok && s.declares(inner, depth+1)
}

// normalised returns a schema in the form two schemas are compared in, which
// decides what the parts declare rather than how they are spelled:
//   - as the spec writes it, scalars included (see specScalar), without its
//     annotations;
//   - a reference names the component it leads to through aliases;
//   - a oneOf or anyOf of one branch is the allOf part the resolver reads it
//     as (see alternativesAsParts); several branches are a choice and stay;
//   - an allOf part that says nothing is dropped, an allOf of one part with
//     nothing beside it is that part, and the parts of an allOf compare in
//     any order: two declarations of one member merge only when they are
//     alike, so the order of the parts changes nothing the walk reads.
//
// It holds wherever the comparison follows a schema: at the node itself, in
// items, in the values of a map, in the parts of a composition and in the
// members under properties. The names under properties are members and stay,
// also one spelled like an annotation; so does everything under any other
// key, an enum value or a default with a description in it included.
func (s openAPISpec) normalised(written any) any {
	m, ok := written.(map[string]any)
	if !ok {
		return written
	}
	out := make(map[string]any, len(m))
	for key, value := range m {
		switch key {
		case "$ref":
			if ref, ok := value.(specScalar); ok && refName(ref.Value) != "" {
				value = "component " + s.pureAlias(refName(ref.Value))
			}
			out[key] = value
		case "items":
			out[key] = s.normalised(value)
		case "additionalProperties":
			// true in any spelling, and a schema that says nothing ({}), are
			// one open value (see UnmarshalYAML).
			if b, ok := value.(specScalar); ok && b.Tag == "!!bool" && strings.EqualFold(b.Value, "true") || onlyAnnotates(value) {
				value = "any value"
			}
			out[key] = s.normalised(value)
		case "allOf", "oneOf", "anyOf":
			if parts, ok := value.([]any); ok {
				bare := make([]any, 0, len(parts))
				for _, part := range parts {
					n := s.normalised(part)
					if empty, ok := n.(map[string]any); ok && len(empty) == 0 && key == "allOf" {
						continue
					}
					bare = append(bare, n)
				}
				value = bare
			}
			out[key] = value
		case "properties":
			if members, ok := value.(map[string]any); ok {
				bare := make(map[string]any, len(members))
				for name, member := range members {
					bare[name] = s.normalised(member)
				}
				value = bare
			}
			out[key] = value
		default:
			if specKeywords[key] != keywordAnnotation {
				out[key] = value
			}
		}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		branch, _ := out[key].([]any)
		parts, isList := out["allOf"].([]any)
		if _, composed := out["allOf"]; len(branch) != 1 || composed && !isList {
			continue
		}
		out["allOf"] = append(parts, branch[0])
		delete(out, key)
	}
	if parts, ok := out["allOf"].([]any); ok {
		// Also the branch of a oneOf or anyOf folded in above: a part that
		// says nothing is dropped.
		parts = slices.DeleteFunc(slices.Clone(parts), func(p any) bool {
			empty, ok := p.(map[string]any)
			return ok && len(empty) == 0
		})
		out["allOf"] = parts
		switch {
		case len(parts) == 0:
			delete(out, "allOf")
		case len(parts) == 1 && len(out) == 1:
			return parts[0]
		default:
			slices.SortFunc(parts, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		}
	}
	return out
}

// pureAlias follows a component that is a reference and annotations, and
// nothing else, to the component it names. Unlike canonical, it stops at a
// reference with anything beside it (readOnly, a constraint): that is a
// schema of its own.
func (s openAPISpec) pureAlias(name string) string {
	for range 16 {
		m, ok := s.schemas[name].written.(map[string]any)
		ref, isRef := m["$ref"].(specScalar)
		if !ok || !isRef || refName(ref.Value) == "" {
			return name
		}
		for key := range m {
			if key != "$ref" && specKeywords[key] != keywordAnnotation {
				return name
			}
		}
		name = refName(ref.Value)
	}
	return name
}

// sameSchema reports whether two schemas are one: alike once normalised.
// Schemas that mean the same and are written otherwise (a component against
// the same schema written in place, say) count as different, on purpose: a
// difference that is none stops the check where it can be seen, and an
// equivalence that is none hides a member.
func (s openAPISpec) sameSchema(a, b schemaDoc) bool {
	if a.written == nil || b.written == nil {
		return false
	}
	return reflect.DeepEqual(s.normalised(a.written), s.normalised(b.written))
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
func (s openAPISpec) properties(name string) (map[string]specProperty, error) {
	name = s.canonical(name)
	doc, ok := s.schemas[name]
	if !ok {
		return nil, fmt.Errorf("%s is not in the spec", name)
	}
	return s.propertiesOwned(doc, name)
}

// request resolves the properties of a request schema, which the test
// compares as a whole. The property a nested schema hangs on says whether it
// is an array and carries its read-only flag to every member; a request schema
// has no such property, so two shapes are refused here. An array: only named
// members are walked, and the members of its items would be compared with
// nothing. A read-only flag the walk does not put on every member: readOnly
// beside the reference of a schema that only names another, which canonical
// skips, or in an allOf branch other than the one that holds the member.
// readOnly is set when the schema is flattened from a read-only property,
// which makes every member read-only.
func (s openAPISpec) request(name string, readOnly bool) (map[string]specProperty, error) {
	doc, ok := s.schemas[name]
	if !ok {
		return nil, fmt.Errorf("%s is not in the spec", name)
	}
	// The aliases that lead to the schema have a limit of their own, the one
	// of canonical: the depth starts below zero by their number, so the schema
	// they lead to is followed as deep as one reached directly, and what an
	// alias has beside its reference is still read on the way.
	aliases := 0
	for d := doc; d.alias(); aliases++ {
		if aliases == 16 {
			return nil, fmt.Errorf("%s: %w", name, errTooDeep)
		}
		next, ok := s.schemas[refName(d.Ref)]
		if !ok {
			break
		}
		d = next
	}
	root, err := s.property(doc, -aliases)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if root.array {
		return nil, fmt.Errorf("%s: %w", name, cannotFollow("a request schema that is an array or a map: the members of its items are not compared"))
	}
	if root.enum.set || root.itemEnum.set {
		// Only the members are compared, never the request as a whole.
		return nil, fmt.Errorf("%s: %w", name, cannotFollow("an enum on a request schema"))
	}
	props, err := s.properties(name)
	if err != nil {
		return nil, err
	}
	for _, member := range sortedKeys(props) {
		prop := props[member]
		prop.readOnly = prop.readOnly || readOnly
		props[member] = prop
		if root.readOnly && !prop.readOnly {
			return nil, fmt.Errorf("%s.%s: %w", name, member, cannotFollow("readOnly beside a reference or in another allOf branch: it does not reach this member"))
		}
	}
	return props, nil
}

// canonical follows a component that is only a reference to another to the
// component it names, so an alias keeps that component's keys and renames.
func (s openAPISpec) canonical(name string) string {
	for range 16 {
		d, ok := s.schemas[name]
		if !ok || !d.alias() {
			return name
		}
		name = refName(d.Ref)
	}
	return name
}

// alias reports whether a schema is a reference without members, parts,
// items or map values of its own.
func (d schemaDoc) alias() bool {
	return d.Ref != "" && len(d.Properties) == 0 && len(d.AllOf) == 0 && len(d.OneOf) == 0 && len(d.AnyOf) == 0 && d.Items == nil && d.AdditionalProperties == nil && !d.OpenMap
}

// propertiesOf resolves the properties of a schema, named or inline.
func (s openAPISpec) propertiesOf(doc schemaDoc) (map[string]specProperty, error) {
	return s.propertiesOwned(doc, "")
}

// propertiesOwned resolves the properties of a schema; owner is the
// component it is, empty for an inline schema, whose members then take the
// owner of the first component they are reached through.
func (s openAPISpec) propertiesOwned(doc schemaDoc, owner string) (map[string]specProperty, error) {
	out := map[string]specProperty{}
	// declared is the declaration each member was merged from, as written.
	declared := map[string]schemaDoc{}
	// in is the component being walked, which a failure names; empty inside an
	// inline schema. ro is set inside a read-only schema: every member of it
	// is read-only.
	var walk func(d schemaDoc, owner, in string, depth int, ro bool) error
	walk = func(d schemaDoc, owner, in string, depth int, ro bool) error {
		// A schema whose members are a map's values, or that adds or restricts
		// members in ways not followed here, is not compared.
		var err error
		d, ok := alternativesAsParts(d)
		switch {
		case depth > 16:
			err = errTooDeep
		case !ok:
			err = errAlternatives
		case s.checkKeywords(d) != nil:
			err = s.checkKeywords(d)
		case d.AdditionalProperties != nil || d.OpenMap:
			err = cannotFollow("a map where named members are compared")
		}
		if err != nil && in != "" {
			return fmt.Errorf("%s: %w", in, err)
		}
		if err != nil {
			return err
		}
		ro = ro || d.ReadOnly
		if d.Ref != "" {
			inner, ok := s.schemas[refName(d.Ref)]
			if !ok {
				return undefinedRef(d.Ref)
			}
			o := owner
			if o == "" {
				o = s.canonical(refName(d.Ref))
			}
			if err := walk(inner, o, refName(d.Ref), depth+1, ro); err != nil {
				return err
			}
			// Members beside the reference count too.
		}
		for _, part := range d.AllOf {
			if err := walk(part, owner, in, depth+1, ro); err != nil {
				return err
			}
		}
		// In order, so that of several failures the same one is reported.
		for _, p := range sortedKeys(d.Properties) {
			member := p
			if owner != "" {
				member = owner + "." + p
			}
			prop, err := s.property(d.Properties[p], depth+1)
			if err != nil {
				return fmt.Errorf("%s: %w", member, err)
			}
			prop.readOnly = prop.readOnly || ro
			prop.owner = owner
			// A property declared again (in another allOf part, or beside a
			// reference) merges only when the two are alike, or one of them
			// only annotates: the merge of two that differ would keep one of
			// them, or a union that neither says.
			if prev, seen := out[p]; seen {
				first, again := declared[p], d.Properties[p]
				switch {
				case onlyAnnotates(again.written):
					prop.inline, prop.ref, prop.items, prop.itemSchema = prev.inline, prev.ref, prev.items, prev.itemSchema
					prop.array, prop.isMap, prop.object, prop.openMap, prop.shaped = prev.array, prev.isMap, prev.object, prev.openMap, prev.shaped
					prop.itemReadOnly = prev.itemReadOnly
					prop.enum, prop.itemEnum = prev.enum, prev.itemEnum
				case onlyAnnotates(first.written) || s.sameSchema(first, again):
					declared[p] = again
				default:
					return fmt.Errorf("%s: %w", member, cannotFollow("a property declared twice and not alike"))
				}
				// A read-only part makes the member read-only, whichever part it is.
				prop.readOnly = prop.readOnly || prev.readOnly
				if prev.owner != "" {
					prop.owner = prev.owner
				}
			} else {
				declared[p] = d.Properties[p]
			}
			out[p] = prop
		}
		return nil
	}
	if err := walk(doc, owner, owner, 0, false); err != nil {
		return nil, err
	}
	return out, nil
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
      shared: {type: string, description: once}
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
          shared: {type: string, description: again}
          merged: {description: declared again}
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
          twoRefs: {$ref: '#/components/schemas/Other', description: again}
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
	props, err := s.properties("Request")
	if err != nil {
		t.Fatalf("Request did not resolve: %v", err)
	}
	want := map[string]specProperty{
		// Declared twice alike, and once more with a description: one.
		"shared":           {},
		"twoRefs":          {ref: "Other"},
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
		// Declared again with a description only: the first declaration, whole.
		"merged": {[]string{"y"}, false},
		// A single reference with members beside it.
		"refWithMembers": {[]string{"a", "f"}, false},
		// A direct reference with members beside it.
		"refAndSiblings": {[]string{"a", "g"}, false},
		// Items composed of a reference and members beside it.
		"itemsRefAndSiblings": {[]string{"a", "h"}, true},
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
		members, err := s.propertiesOf(*got.inline)
		if err != nil || !slices.Equal(sortedKeys(members), w.members) {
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
	if members, err := s.propertiesOf(*props["mixedItems"].inline); err != nil || members["a"].owner != "Child" || members["d"].owner != "" {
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
		got.owner, got.object, got.itemSchema, got.shaped, got.openMap = "", false, nil, false, false
		got.enum, got.itemEnum = specEnum{}, specEnum{}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("%s: expected %+v, found %+v", name, w, got)
		}
	}
	// Two declarations that differ are not merged (#195).
	for name, again := range map[string]string{
		"shared":  "{type: string, readOnly: true}",
		"merged":  "{type: object, properties: {x: {type: string}}}",
		"twoRefs": "{$ref: '#/components/schemas/Child'}",
	} {
		var differ struct {
			Schemas map[string]schemaDoc `yaml:"schemas"`
		}
		f := strings.Replace(fixture, "  Request:\n    allOf:\n      - $ref: '#/components/schemas/Base'\n      - type: object\n        properties:\n",
			"  Request:\n    allOf:\n      - $ref: '#/components/schemas/Base'\n      - type: object\n        properties:\n          "+name+": "+again+"\n      - type: object\n        properties:\n", 1)
		if err := yaml.Unmarshal([]byte(f), &differ); err != nil {
			t.Fatal(err)
		}
		if _, err := (openAPISpec{schemas: differ.Schemas}).properties("Request"); err == nil || !strings.Contains(err.Error(), "Request."+name+": cannot follow a property declared twice and not alike") {
			t.Errorf("%s declared again as %s: expected a refusal, found %v", name, again, err)
		}
	}
	if len(props) != len(want) {
		t.Errorf("expected %d properties, found %d: %v", len(want), len(props), props)
	}
	if _, err := s.properties("Missing"); err == nil {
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
	enums     map[string]bool // specEnum* entries that were applied
}

// checkScalar checks a single-value attribute against its spec property. An
// object property may only map to one value through specProjected, which
// names the member the value holds; the other members must be read-only or
// listed in specUnmodelled.
func (w *specWalk) checkScalar(typeName, key string, prop specProperty, a attrInfo) {
	w.t.Helper()
	w.checkEnum(typeName, key, prop, a)
	leaf, projected := specProjected[key]
	members := prop.members()
	if members != nil && w.spec.openOnly(prop) {
		// An object, or items or values that are objects, with members under
		// any name and no named ones: nothing to compare, by reference as
		// inline (checkNested compared the shape).
		members = nil
	}
	var props map[string]specProperty
	if members != nil {
		var err error
		if props, err = w.spec.propertiesOf(*members); err != nil {
			w.t.Errorf("%s: the members of %s do not resolve in the spec: %v", typeName, key, err)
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
	if prop.isMap {
		// A projection says which member of each object the attribute holds,
		// and nothing about the names the map gives its objects.
		w.t.Errorf("%s: cannot follow the projection of %s: it is a map of objects in the spec, and specProjected names only the member %q holds", typeName, key, a.name)
		return
	}
	if lp, ok := props[leaf]; !ok {
		w.t.Errorf("%s: specProjected maps %s to its member %q, which the spec does not have", typeName, key, leaf)
	} else if (lp.readOnly || prop.readOnly || (prop.array && prop.itemReadOnly)) && a.configurable {
		w.t.Errorf("%s: %s.%s is read-only in the spec but %q, which holds it, is configurable", typeName, key, leaf, a.name)
	} else if !w.singleValue(lp) {
		w.t.Errorf("%s: specProjected maps %s to %q, which is not a single value in the spec", typeName, key, leaf)
	} else {
		// The attribute holds this member's value, of each object of an
		// array.
		w.compareEnum(typeName, key+"."+leaf, lp.enum, a)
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
	if !w.enumComparable(typeName, key, prop, a) {
		return
	}
	spec, err := w.spec.shapeOf(prop)
	if err != nil {
		w.t.Errorf("%s: the shape of %s does not resolve in the spec: %v", typeName, key, err)
		return
	}
	if _, projected := specProjected[key]; projected {
		// The attribute holds the projected member of each object.
		spec = projectedShape(spec)
	}
	if spec.kind == shapeObject && a.shape.kind == shapeArray && a.shape.elem != nil && a.shape.elem.kind == shapeObject {
		// A list of objects for one object is how the provider models an
		// object one of whose arrays it spreads over the list
		// (specNestedFlattened): the list holds that array's items. Without
		// such an array the shapes differ.
		if !w.checkNestedVia(typeName, key, key, prop, a, depth, nil) {
			w.shapeMismatch(typeName, key, spec, a)
		}
		return
	}
	if !shapesMatch(spec, a.shape) {
		w.shapeMismatch(typeName, key, spec, a)
		return
	}
	w.checkNestedVia(typeName, key, key, prop, a, depth, nil)
}

// shapeMismatch reports an attribute that holds another structure than its
// property.
func (w *specWalk) shapeMismatch(typeName, key string, spec valueShape, a attrInfo) {
	w.t.Helper()
	hint := ""
	if spec.kind == shapeObject && a.shape.kind == shapeScalar {
		hint = "; name the member it holds in specProjected"
	}
	w.t.Errorf("%s: %s is %s in the spec but %q holds %s%s", typeName, key, spec, a.name, a.shape, hint)
}

// shapesMatch compares the structure of a property with that of an
// attribute, through the items of arrays and the values of maps, before any
// member is compared: a list of one kind of member compared with the members
// of another passes the member comparison. An object with members under any
// name is a map. The zero shape, of a fixture attribute written by hand, is
// not compared.
func shapesMatch(spec, tf valueShape) bool {
	if spec.kind == shapeUnknown || tf.kind == shapeUnknown || spec.kind == shapeAny {
		return true
	}
	kind := spec.kind
	if kind == shapeOpen {
		kind = shapeMap
	}
	if kind != tf.kind {
		return false
	}
	if spec.elem != nil && tf.elem != nil {
		return shapesMatch(*spec.elem, *tf.elem)
	}
	return true
}

// projectedShape is the shape of a property whose objects an attribute holds
// as their projected member (specProjected): each object becomes one value.
func projectedShape(spec valueShape) valueShape {
	switch {
	case spec.kind == shapeObject:
		return valueShape{kind: shapeScalar}
	case spec.elem != nil:
		elem := projectedShape(*spec.elem)
		spec.elem = &elem
	}
	return spec
}

// openOnly reports whether a property, or the items or values of a
// collection, is an object with members under any name and no named ones.
func (s openAPISpec) openOnly(p specProperty) bool {
	if p.array {
		if p.itemSchema == nil {
			return false
		}
		item, err := s.property(*p.itemSchema, 0)
		if err != nil {
			return false
		}
		p = item
	}
	m := p.members()
	return p.openMap && (m == nil || !s.declares(*m, 0))
}

// shapeOf is the structure of a resolved property: an array or a map with the
// shape of its items or values, an object with members under any name, an
// object with named members, or a single value.
func (s openAPISpec) shapeOf(p specProperty) (valueShape, error) {
	m := p.members()
	named := m != nil && s.declares(*m, 0)
	switch {
	case !p.shaped:
		// Nothing says what it is ({}, or annotations alone): any value.
		return valueShape{kind: shapeAny}, nil
	case p.array:
		out := valueShape{kind: shapeArray}
		if p.isMap {
			out.kind = shapeMap
		}
		if p.itemSchema != nil {
			item, err := s.property(*p.itemSchema, 0)
			if err != nil {
				return valueShape{}, err
			}
			elem, err := s.shapeOf(item)
			if err != nil {
				return valueShape{}, err
			}
			out.elem = &elem
		}
		return out, nil
	case p.openMap && !named:
		return valueShape{kind: shapeOpen}, nil
	case p.object || named:
		return valueShape{kind: shapeObject}, nil
	}
	return valueShape{kind: shapeScalar}, nil
}

// checkNestedVia is checkNested; via is the path of flattened properties
// that led here, which the claims record. claims are the attribute claims of
// the Terraform object a describes: nil when descending into a new object,
// the caller's when flattening into the same one. It reports whether it
// spread an array's items over a (specNestedFlattened) at this level.
func (w *specWalk) checkNestedVia(typeName, key, via string, prop specProperty, a attrInfo, depth int, claims map[string]string) (flattened bool) {
	w.t.Helper()
	if a.children == nil {
		w.checkScalar(typeName, key, prop, a)
		return false
	}
	if w.spec.openOnly(prop) {
		// Members under any name, inline or by reference: nothing to compare
		// (checkNested compared the shape).
		return false
	}
	parentKey, label := key, key
	var props map[string]specProperty
	var err error
	switch {
	case prop.array && prop.inline != nil:
		// Inline items, or items composed of a reference and more members.
		props, err = w.spec.propertiesOf(*prop.inline)
	case prop.array && prop.items != "":
		label = w.spec.canonical(prop.items)
		props, err = w.spec.properties(prop.items)
	case prop.array:
		// An array of scalars: only its items' read-only flag to check.
		if prop.itemReadOnly && a.configurable {
			w.t.Errorf("%s: the items of %s are read-only in the spec but %q is configurable", typeName, key, a.name)
		}
		return false
	case prop.inline != nil && (len(prop.inline.AllOf) > 0 || prop.inline.Ref != ""):
		// A composition, or a reference with members of its own beside it:
		// the union of every part, keyed by the parent.
		props, err = w.spec.propertiesOf(*prop.inline)
	case prop.ref != "":
		label = w.spec.canonical(prop.ref)
		props, err = w.spec.properties(prop.ref)
	case prop.inline != nil:
		props, err = w.spec.propertiesOf(*prop.inline)
	default:
		return false
	}
	if err != nil {
		w.t.Errorf("%s: nested schema %s of %q does not resolve in the spec: %v", typeName, label, a.name, err)
		return false
	}
	if prop.array && prop.itemReadOnly && len(props) == 0 {
		// Items that refer to a read-only component without members: there is
		// no member to carry the flag to, and the attribute's own members are
		// compared with nothing.
		items := "its items are"
		if prop.items != "" {
			items = "its items refer to " + prop.items + ", which is"
		}
		w.t.Errorf("%s: cannot follow %s: %s read-only and without members in the spec, but %q has members", typeName, key, items, a.name)
		return false
	}
	if depth > specMaxDepth {
		w.t.Errorf("%s: nested walk reached depth %d at %s; a cycle in the spec or in specNestedFlattened?", typeName, depth, label)
		return false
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
			if prop.array {
				// Each object of the parent array has its own items; one list
				// cannot hold them per object.
				w.t.Errorf("%s: cannot follow %s: listed in specNestedFlattened, but %s is an array of the objects that hold it", typeName, key, parentKey)
				continue
			}
			if a.shape.kind != shapeUnknown && (a.shape.kind != shapeArray || a.shape.elem == nil || a.shape.elem.kind != shapeObject) {
				// The items are spread over a, which must hold a list of them.
				w.t.Errorf("%s: %s is listed in specNestedFlattened, so %q holds its items, but %q holds %s", typeName, key, a.name, a.name, a.shape)
				continue
			}
			w.expanded[key] = true
			flattened = true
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
	return flattened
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
	props, err := w.spec.propertiesOf(*m)
	return err == nil && len(props) == 0
}

// objectItems reports whether an array property's items have members.
func (w *specWalk) objectItems(p specProperty) bool {
	var props map[string]specProperty
	var err error
	if p.inline != nil {
		props, err = w.spec.propertiesOf(*p.inline)
	} else {
		props, err = w.spec.properties(p.items)
	}
	return err == nil && len(props) > 0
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
      # Items composed of a component and a description of one of its
      # members (a constraint there would be a declaration that differs).
      rules:
        type: array
        items:
          allOf:
            - $ref: '#/components/schemas/Item'
            - properties:
                name: {description: a short name}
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
		props, err := spec.properties(schema)
		if err != nil {
			t.Fatalf("%s did not resolve: %v", schema, err)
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

	// Two levels of flattening spread the array of each item of a spread
	// array: one list cannot hold them per item, so it is refused (#149).
	for _, k := range []string{"NestedGroups.a", "NestedGroups.b", "ProcGroup.members"} {
		specNestedFlattened[k] = true
		defer delete(specNestedFlattened, k)
	}
	rec = &specRecorder{}
	walk = &specWalk{t: rec, spec: spec, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	walk.checkNested("test", "Top.groups", specProperty{ref: "NestedGroups"}, attrInfo{name: "groups", configurable: true, children: map[string]attrInfo{"path": leaf("path")}}, 1)
	expect(rec.errs, "cannot follow ProcGroup.members")

	// Shapes the comparison cannot follow do not resolve, so the test fails
	// instead of checking less than it seems to.
	for _, name := range []string{"TwoArrayParts", "NamedArrayWithItems", "MapOfObjectLists", "MapWithNamed"} {
		if _, err := spec.properties(name); err == nil || !strings.Contains(err.Error(), name+".") || !strings.Contains(err.Error(), "cannot follow") {
			t.Errorf("%s: expected an unsupported shape refused by the name of its member, found %v", name, err)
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
		if _, err := s.properties(name); err == nil || !strings.Contains(err.Error(), name+": cannot follow") {
			t.Errorf("%s: expected the schema refused by name, found %v", name, err)
		}
	}
	if props, err := s.properties("Update"); err != nil || !props["name"].readOnly {
		t.Errorf("Update: expected name read-only through its read-only part, found %+v (%v)", props["name"], err)
	}
	holder := s.schemas["Holder"]
	for _, name := range []string{"conditional", "composedMap", "refMapWithMember"} {
		if _, err := s.property(holder.Properties[name], 0); err == nil || !strings.Contains(err.Error(), "cannot follow") {
			t.Errorf("%s: expected the property refused, found %v", name, err)
		}
	}
	if p, err := s.property(holder.Properties["aliased"], 0); err != nil || !p.isMap || p.inline == nil {
		t.Errorf("aliased: expected a map of the aliased object, found %+v (%v)", p, err)
	}
	if p, err := s.property(holder.Properties["groups"], 0); err != nil || !p.itemReadOnly {
		t.Errorf("groups: expected read-only items of items, found %+v (%v)", p, err)
	}
}

// specFixtureCheck runs the comparison of the request schema Request of a
// fixture spec, the way Test_SpecConformance runs it for every schema of a
// resource, and returns its findings.
func specFixtureCheck(t *testing.T, fixture string, attrs map[string]attrInfo) []string {
	t.Helper()
	return specFixtureCheckFlattened(t, fixture, "Request", nil, attrs, false)
}

// specFixtureCheckFlattened is specFixtureCheck for a request schema with
// flattened properties: flatten maps each to the schema it refers to, which
// the fixture resource lists as checked too.
func specFixtureCheckFlattened(t *testing.T, fixture, schema string, flatten map[string]string, attrs map[string]attrInfo, readOnly bool) []string {
	t.Helper()
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(fixture), &root); err != nil {
		t.Fatal(err)
	}
	if err := specYAMLAliases(&root); err != nil {
		// As loadSpec refuses the spec.
		return []string{"test: " + err.Error()}
	}
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
		t.Fatal(err)
	}
	rec := &specRecorder{}
	walk := &specWalk{t: rec, spec: openAPISpec{schemas: doc.Schemas}, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}}
	rm := specResource{typeName: "test", schemas: []specSchema{{schema: schema, flatten: flatten}}}
	for _, child := range flatten {
		rm.schemas = append(rm.schemas, specSchema{schema: child})
	}
	walk.checkRequest(rm, rm.schemas[0], attrs, map[string]string{}, readOnly)
	return rec.errs
}

// specFixtureAliases are the components T0 to T14 of a fixture: each refers
// to the next, and the last is a string.
func specFixtureAliases() string {
	const n = 14
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "  T%d: {$ref: '#/components/schemas/T%d'}\n", i, i+1)
	}
	fmt.Fprintf(&b, "  T%d: {type: string}\n", n)
	return b.String()
}

// specFixtureSiblings is a fixture whose Request declares holder in n allOf
// parts, alike but for the description.
func specFixtureSiblings(n int) string {
	var b strings.Builder
	b.WriteString("\nschemas:\n  Request:\n    allOf:\n")
	for i := range n {
		fmt.Fprintf(&b, "      - type: object\n        properties:\n          holder: {type: object, description: declaration %d, properties: {name: {type: string}}}\n", i+1)
	}
	return b.String()
}

// specFixtureChain is a fixture whose Request reaches Body through n
// components that only refer to the next one.
func specFixtureChain(n int) string {
	var b strings.Builder
	b.WriteString("\nschemas:\n")
	name := "Request"
	for i := 1; i < n; i++ {
		next := fmt.Sprintf("Link%d", i)
		fmt.Fprintf(&b, "  %s:\n    $ref: '#/components/schemas/%s'\n", name, next)
		name = next
	}
	fmt.Fprintf(&b, "  %s:\n    $ref: '#/components/schemas/Body'\n", name)
	b.WriteString("  Body:\n    type: object\n    properties:\n      name: {type: string}\n")
	return b.String()
}

// specFixtureAttrs builds the attributes of a fixture resource by name.
func specFixtureAttrs(attrs ...attrInfo) map[string]attrInfo {
	out := map[string]attrInfo{}
	for _, a := range attrs {
		out[a.name] = a
	}
	return out
}

// Test_specCheck_cannotFollow: each spec shape the comparison does not follow
// fails with a finding that says so and names the schema and the member. Every
// fixture hides a request member or a read-only flag: a comparison that passed
// it would report nothing.
func Test_specCheck_cannotFollow(t *testing.T) {
	leaf := func(name string) attrInfo { return attrInfo{name: name, configurable: true} }
	block := func(name string, members ...attrInfo) attrInfo {
		return attrInfo{name: name, configurable: true, children: specFixtureAttrs(members...)}
	}
	const body = `
  Body:
    type: object
    properties:
      name: {type: string}
`
	const named = `
  Named:
    type: object
    properties:
      name: {type: string}
      tags: {type: array}
`
	const frozenRange = `
  Frozen:
    type: object
    readOnly: true
    properties:
      id: {type: string}
  Range:
    type: object
    properties:
      start: {type: integer}
`
	tests := []struct {
		name      string
		fixture   string
		attrs     map[string]attrInfo
		projected map[string]string
		// want are parts of the one finding expected, beside "cannot follow".
		want []string
	}{
		{
			// Body.name is modelled nowhere.
			name: "a root array",
			fixture: `
schemas:
  Request:
    type: array
    items: {$ref: '#/components/schemas/Body'}` + body,
			want: []string{"schema Request ", "an array"},
		},
		{
			name: "a root array behind a reference",
			fixture: `
schemas:
  Request:
    $ref: '#/components/schemas/Bodies'
  Bodies:
    type: array
    items: {$ref: '#/components/schemas/Body'}` + body,
			want: []string{"schema Request ", "an array"},
		},
		{
			name: "a root array in a composition",
			fixture: `
schemas:
  Request:
    allOf:
      - type: array
        items: {$ref: '#/components/schemas/Body'}
      - description: the bodies` + body,
			want: []string{"schema Request ", "an array"},
		},
		{
			// Body.name is a member of every labels object and modelled nowhere.
			name: "a map with named members from a reference",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Body'
        additionalProperties: {type: string}` + body,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// Range.start is writable and modelled nowhere: the read-only items of
			// the first declaration make every member of the union read-only.
			name: "a property declared twice across allOf with different item schemas",
			fixture: `
schemas:
  Base:
    type: object
    properties:
      ranges:
        type: array
        items: {$ref: '#/components/schemas/Frozen'}
  Request:
    allOf:
      - $ref: '#/components/schemas/Base'
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Range'}
  Frozen:
    type: object
    readOnly: true
    properties:
      id: {type: string}
  Range:
    type: object
    properties:
      start: {type: integer}
`,
			attrs: specFixtureAttrs(block("ranges", attrInfo{name: "id"})),
			want:  []string{"Request.ranges", "a property declared twice and not alike"},
		},
		{
			// name is read-only and configurable.
			name: "a root reference with readOnly beside it",
			fixture: `
schemas:
  Request:
    $ref: '#/components/schemas/Body'
    readOnly: true` + body,
			attrs: specFixtureAttrs(leaf("name")),
			want:  []string{"Request.name", "readOnly"},
		},
		{
			// extra is modelled nowhere.
			name: "a root reference with if and then beside it",
			fixture: `
schemas:
  Request:
    $ref: '#/components/schemas/Body'
    if: {properties: {name: {const: x}}}
    then: {properties: {extra: {type: string}}}` + body,
			attrs: specFixtureAttrs(leaf("name")),
			want:  []string{"schema Request ", "if"},
		},
		{
			// name is read-only and configurable.
			name: "readOnly in its own allOf branch",
			fixture: `
schemas:
  Request:
    allOf:
      - $ref: '#/components/schemas/Body'
      - readOnly: true` + body,
			attrs: specFixtureAttrs(leaf("name")),
			want:  []string{"Request.name", "readOnly"},
		},
		{
			// The attribute would send a list of names where the API takes a map.
			name: "a projection of a map of objects",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      resources:
        type: object
        additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs:     specFixtureAttrs(leaf("resources")),
			projected: map[string]string{"Request.resources": "name"},
			want:      []string{"Request.resources", "a map"},
		},
		{
			// The items are read-only and tokens is configurable.
			name: "a referenced read-only scalar item",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tokens:
        type: array
        items: {$ref: '#/components/schemas/Token'}
  Token:
    type: string
    readOnly: true
`,
			attrs: specFixtureAttrs(block("tokens", leaf("value"))),
			want:  []string{"Request.tokens", "Token", "read-only"},
		},
		{
			name: "a read-only scalar item composed with a description",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tokens:
        type: array
        items:
          allOf:
            - $ref: '#/components/schemas/Token'
            - description: a token
  Token:
    type: string
    readOnly: true
`,
			attrs: specFixtureAttrs(block("tokens", leaf("value"))),
			want:  []string{"Request.tokens", "read-only"},
		},
		{
			// min_version is a list and version holds one value.
			name: "an array without items",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      version:
        type: object
        properties:
          min_version: {type: array}
`,
			attrs:     specFixtureAttrs(leaf("version")),
			projected: map[string]string{"Request.version": "min_version"},
			want:      []string{"Request.version", "min_version", "without items"},
		},
		{
			name: "an array without items as a request member",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tags: {type: array}
`,
			attrs: specFixtureAttrs(leaf("tags")),
			want:  []string{"Request.tags", "without items"},
		},
		{
			// Named.name is modelled nowhere. Named.tags does not resolve, which
			// must not make Named look like it has no members.
			name: "a map composed with a reference whose members do not all resolve",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        allOf:
          - type: object
            additionalProperties: {type: string}
          - $ref: '#/components/schemas/Named'` + named,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			name: "a composed map beside a reference whose members do not all resolve",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Named'
        allOf:
          - type: object
            additionalProperties: {type: string}` + named,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// Body.name is writable and modelled nowhere: the read-only items of
			// the first declaration have no members to tell them apart by.
			name: "a property declared twice, once with read-only items without members",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {type: object, readOnly: true}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the second time with read-only items without members",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {type: object, readOnly: true}` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// Body.name is a member of every x object and modelled nowhere.
			name: "a property declared as an object and again as a map",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          x:
            type: object
            additionalProperties: {type: string}` + body,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a property declared twice and not alike"},
		},
		{
			name: "a property declared as a map and again as an object",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: object
            additionalProperties: {type: string}
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a property declared twice and not alike"},
		},
		{
			// Range.start is writable and modelled nowhere: the read-only items
			// of the array make every member of the object read-only.
			name: "a property declared as an array and again as an object",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Frozen'}
      - type: object
        properties:
          ranges: {$ref: '#/components/schemas/Range'}
  Frozen:
    type: object
    readOnly: true
    properties:
      id: {type: string}
  Range:
    type: object
    properties:
      start: {type: integer}
`,
			attrs: specFixtureAttrs(block("ranges", attrInfo{name: "id"})),
			want:  []string{"Request.ranges", "a property declared twice and not alike"},
		},
		{
			// Body.name is modelled nowhere: a list of strings holds no members.
			name: "a property declared as an object and again as an array of strings",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          x:
            type: array
            items: {type: string}` + body,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a property declared twice and not alike"},
		},
		{
			// A map's values are not an array's items.
			name: "an array with map values in place of items",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        type: array
        additionalProperties: {type: string}
`,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a shape from more than one source"},
		},
		{
			name: "an array with map values in place of items, behind a reference",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x: {$ref: '#/components/schemas/Typed'}
  Typed:
    type: array
    additionalProperties: {type: string}
`,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a shape from more than one source"},
		},
		{
			name: "an array that refers to a map",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        type: array
        $ref: '#/components/schemas/Strings'
  Strings:
    type: object
    additionalProperties: {type: string}
`,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a shape from more than one source"},
		},
		{
			name: "an array composed with a map",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        type: array
        allOf:
          - type: object
            additionalProperties: {type: string}
`,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a shape from more than one source"},
		},
		{
			// Body.name is writable in the first declaration and modelled nowhere:
			// Frozen refers to Body, but with readOnly beside the reference it is
			// not the same schema.
			name: "a property declared twice, the second time with items of a read-only alias",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Frozen'}

  Frozen:
    $ref: '#/components/schemas/Body'
    readOnly: true` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the first time with items of a read-only alias",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Frozen'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}

  Frozen:
    $ref: '#/components/schemas/Body'
    readOnly: true` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the second time with items of an alias of a read-only alias",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Thawed'}

  Frozen:
    $ref: '#/components/schemas/Body'
    readOnly: true
  Thawed:
    $ref: '#/components/schemas/Frozen'` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// The second declaration requires hidden, which is modelled nowhere: a
			// part with a key that is not an annotation is not left out.
			name: "a property declared twice, the second time with items that require another member",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - required: [hidden]` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the first time with items that require another member",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - required: [hidden]
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// Not a schema, and gone from the decoded parts: only what the spec
			// writes shows that the allOf has a second part.
			name: "a property declared twice, the second time with a null part beside the items' reference",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - null` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// Body.name is writable in the first declaration and modelled nowhere:
			// readOnly is no annotation, so the part with it is not left out.
			name: "a property declared twice, the second time with a read-only part beside the items' reference",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - readOnly: true` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// Two references in one allOf stand for neither of them.
			name: "a property declared twice, the second time with two references in the items' allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Other'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - $ref: '#/components/schemas/Other'
  Other:
    type: object
    properties:
      o: {type: string}` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"), leaf("o"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the second time with a requirement beside the items' allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
              required: [hidden]` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// The decoded fields of the two item schemas are the same; required
			// is not one of them.
			name: "a property declared twice with inline items that differ in a requirement",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items:
              type: object
              properties:
                name: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items:
              type: object
              required: [hidden]
              properties:
                name: {type: string}
`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// The same items in fact, refused on purpose: a named component that
			// only annotates another is not followed like a pure reference.
			name: "a property declared twice, the second time with items of an annotating component",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Annotated'}

  Annotated:
    allOf:
      - $ref: '#/components/schemas/Body'
      - description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// Range.start is writable and modelled nowhere; the first declaration's
			// items come through a named array.
			name: "a property declared twice, the first time as a named array",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          ranges: {$ref: '#/components/schemas/FrozenList'}
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Range'}
  FrozenList:
    type: array
    items: {$ref: '#/components/schemas/Frozen'}` + frozenRange,
			attrs: specFixtureAttrs(block("ranges", attrInfo{name: "id"})),
			want:  []string{"Request.ranges", "a property declared twice and not alike"},
		},
		{
			name: "a property declared twice, the first time as an array in an allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          ranges:
            allOf:
              - type: array
                items: {$ref: '#/components/schemas/Frozen'}
              - description: the ranges
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Range'}` + frozenRange,
			attrs: specFixtureAttrs(block("ranges", attrInfo{name: "id"})),
			want:  []string{"Request.ranges", "a property declared twice and not alike"},
		},
		{
			name: "a property declared three times, with a description between the two item schemas",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Frozen'}
      - type: object
        properties:
          ranges: {description: the ranges}
      - type: object
        properties:
          ranges:
            type: array
            items: {$ref: '#/components/schemas/Range'}` + frozenRange,
			attrs: specFixtureAttrs(block("ranges", attrInfo{name: "id"})),
			want:  []string{"Request.ranges", "a property declared twice and not alike"},
		},
		{
			// A second branch, even one that only annotates, makes the oneOf a choice.
			name: "a property declared twice, the second time with two branches in the items' oneOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              oneOf:
                - $ref: '#/components/schemas/Body'
                - description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "oneOf or anyOf branches"},
		},
		{
			// A second branch, even one that only annotates, makes the anyOf a choice.
			name: "a property declared twice, the second time with two branches in the items' anyOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              anyOf:
                - $ref: '#/components/schemas/Body'
                - description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "oneOf or anyOf branches"},
		},
		{
			// description is a member here and not an annotation: the second
			// declaration has it and the first does not.
			name: "a property declared twice with inline items, one of them with a member named description",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              properties:
                name: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              properties:
                name: {type: string}
                description: {type: string}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// The member named description is a string in one declaration and a
			// number in the other.
			name: "a property declared twice with inline items whose members named description differ",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              properties:
                name: {type: string}
                description: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              properties:
                name: {type: string}
                description: {type: integer}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"), leaf("description"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// A failure inside the items reaches the finding with the member it is in.
			name: "items that are a choice between two schemas",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tags:
        type: array
        items:
          oneOf:
            - type: string
            - type: integer`,
			attrs: specFixtureAttrs(leaf("tags")),
			want:  []string{"Request.tags", "items", "oneOf or anyOf branches"},
		},
		{
			// So does a failure inside a part of a composition.
			name: "a choice between two schemas in a part of a property's allOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      target:
        allOf:
          - anyOf:
              - $ref: '#/components/schemas/Body'
              - $ref: '#/components/schemas/Named'
          - description: one of two` + body + named,
			attrs: specFixtureAttrs(block("target", leaf("name"))),
			want:  []string{"Request.target", "oneOf or anyOf branches"},
		},
		{
			// Composed.hidden is a member of every labels object and modelled nowhere.
			name: "a map beside a reference whose named members come through allOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Composed'
        additionalProperties: {type: string}
  Composed:
    allOf:
      - type: object
        properties:
          hidden: {type: string}`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// Composed.hidden is a member of every labels object and modelled nowhere.
			name: "a map beside a reference whose named members come through oneOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Composed'
        additionalProperties: {type: string}
  Composed:
    oneOf:
      - type: object
        properties:
          hidden: {type: string}`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// Composed.hidden is a member of every labels object and modelled nowhere.
			name: "a map beside a reference whose named members come through anyOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Composed'
        additionalProperties: {type: string}
  Composed:
    anyOf:
      - type: object
        properties:
          hidden: {type: string}`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// hidden is a member of labels and modelled nowhere.
			name: "a map with a named member beside its values",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        type: object
        additionalProperties: {type: string}
        properties:
          hidden: {type: string}
`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "named members or items beside its values"},
		},
		{
			// Body.name is a member of the items and modelled nowhere: the map's values
			// are all the comparison would see.
			name: "a map with items beside its values",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        type: object
        additionalProperties: {type: string}
        items: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// hidden is a member of labels and modelled nowhere.
			name: "a reference to a map with a named member beside it",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Labels'
        properties:
          hidden: {type: string}
  Labels:
    type: object
    additionalProperties: {type: string}`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  []string{"Request.labels", "a shape from more than one source"},
		},
		{
			// The one branch joins the parts of the allOf and does not replace
			// them: the part that requires hidden still tells the two apart.
			name: "a property declared twice, the second time with a requirement in an allOf part beside the items' oneOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - required: [hidden]
              oneOf:
                - $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// The one branch joins the parts of the allOf and does not replace
			// them: the part that requires hidden still tells the two apart.
			name: "a property declared twice, the second time with a requirement in an allOf part beside the items' anyOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - required: [hidden]
              anyOf:
                - $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
			want:  []string{"Request.bodies", "a property declared twice and not alike"},
		},
		{
			// A dictionary of objects declared again as a single value is neither:
			// the members of the dictionary's values would be compared with nothing.
			name: "a dictionary of objects declared again as a string",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          x: {type: string}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "a property declared twice and not alike"},
		},
		{
			name: "a dictionary of objects declared again as a boolean",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          x: {type: boolean}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "a property declared twice and not alike"},
		},
		{
			// One reference more than the resolver follows.
			name:    "a request schema behind 17 references",
			fixture: specFixtureChain(17),
			attrs:   specFixtureAttrs(leaf("name")),
			want:    []string{"schema Request ", "more than 16 deep"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, member := range tt.projected {
				specProjected[key] = member
				defer delete(specProjected, key)
			}
			errs := specFixtureCheck(t, tt.fixture, tt.attrs)
			if len(errs) != 1 {
				t.Fatalf("expected one finding, found %d: %v", len(errs), errs)
			}
			for _, want := range append([]string{"cannot follow"}, tt.want...) {
				if !strings.Contains(errs[0], want) {
					t.Errorf("expected the finding to contain %q, found %q", want, errs[0])
				}
			}
		})
	}
}

// Test_specCheck_followsNeighbours: the shapes next to the refused ones, which
// the comparison follows, are still compared and not refused.
func Test_specCheck_followsNeighbours(t *testing.T) {
	leaf := func(name string) attrInfo { return attrInfo{name: name, configurable: true} }
	computed := func(name string, members ...attrInfo) attrInfo {
		a := attrInfo{name: name}
		if len(members) > 0 {
			a.children = specFixtureAttrs(members...)
		}
		return a
	}
	block := func(name string, members ...attrInfo) attrInfo {
		return attrInfo{name: name, configurable: true, children: specFixtureAttrs(members...)}
	}
	const body = `
  Body:
    type: object
    properties:
      name: {type: string}
`
	// holderItems is a fixture whose Request declares holder twice. In each
	// declaration x is declared with a description and then as a reference to
	// Named with items beside it, which are written one way in the first holder
	// and another way in the second. Items beside named members are refused
	// (#149), however the two declarations are spelled.
	holderItems := func(first, second string) string {
		var b strings.Builder
		b.WriteString("\nschemas:\n  Request:\n    allOf:\n")
		for _, items := range []string{first, second} {
			b.WriteString("      - type: object\n        properties:\n          holder:\n            allOf:\n" +
				"              - type: object\n                properties:\n                  x: {description: the bodies}\n" +
				"              - type: object\n                properties:\n                  x: {$ref: '#/components/schemas/Named', items: " + items + "}\n")
		}
		b.WriteString("  Named:\n    type: object\n    properties:\n      hidden: {type: string}\n")
		return b.String() + body
	}
	// holderExtra is a fixture whose Request declares holder twice, each time
	// with the dictionary x of the fixtures above (a description, then the
	// reference) and a member extra, which the two declarations write as
	// given. A second walk of holder would fail on x, so the fixture passes
	// only while the two declarations count as one.
	holderExtra := func(first, second string) string {
		var b strings.Builder
		b.WriteString("\nschemas:\n  Request:\n    allOf:\n")
		for _, extra := range []string{first, second} {
			b.WriteString("      - type: object\n        properties:\n          holder:\n            allOf:\n" +
				"              - type: object\n                properties:\n                  x: {description: bodies by name}\n                  extra: " + extra + "\n" +
				"              - type: object\n                properties:\n                  x: {$ref: '#/components/schemas/Dict'}\n")
		}
		b.WriteString("  Dict:\n    type: object\n    additionalProperties: {$ref: '#/components/schemas/Body'}\n")
		return b.String() + body
	}
	// bodiesItems is a fixture whose Request declares the list bodies twice,
	// with the items written one way and then another.
	bodiesItems := func(first, second string) string {
		var b strings.Builder
		b.WriteString("\nschemas:\n  Request:\n    allOf:\n")
		for _, items := range []string{first, second} {
			b.WriteString("      - type: object\n        properties:\n          bodies:\n            type: array\n            items: " + items + "\n")
		}
		b.WriteString("  More:\n    type: object\n    properties:\n      more: {type: string}\n")
		return b.String() + body
	}
	// Three spellings of the same items, which the comparison of item schemas
	// takes for one schema.
	const (
		more       = "{$ref: '#/components/schemas/More'}"
		ref        = "{$ref: '#/components/schemas/Body'}"
		oneAndAny  = "{oneOf: [" + ref + "], anyOf: [" + ref + "]}"
		allAndOne  = "{allOf: [" + ref + "], oneOf: [" + ref + "]}"
		allOfTwice = "{allOf: [" + ref + ", " + ref + "]}"
	)
	tests := []struct {
		name      string
		fixture   string
		schema    string
		readOnly  bool
		flatten   map[string]string
		attrs     map[string]attrInfo
		projected map[string]string
		// want is part of the one finding expected; empty when there is none.
		want string
	}{
		{
			// Map values beside a reference to an object: two sources of the
			// shape, refused even when the object has no members (#149).
			name: "a map beside a reference without named members",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Free'
        additionalProperties: {type: string}
  Free:
    type: object
    description: any labels
`,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  "a shape from more than one source",
		},
		{
			// The reference's named members could be compared, the members under
			// any name beside them not: refused (#149).
			name: "an open object beside a reference with named members",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      labels:
        $ref: '#/components/schemas/Body'
        additionalProperties: true` + body,
			attrs: specFixtureAttrs(leaf("labels")),
			want:  "a shape from more than one source",
		},
		{
			name: "a property declared twice with the same item schema",
			fixture: `
schemas:
  Base:
    type: object
    properties:
      bodies:
        type: array
        items: {$ref: '#/components/schemas/Body'}
  Request:
    allOf:
      - $ref: '#/components/schemas/Base'
      - type: object
        properties:
          bodies:
            type: array
            description: the bodies
            items:
              allOf:
                - $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies")),
			want:  "Body.name (NetBird , inside \"bodies\") is neither modelled",
		},
		{
			name: "a read-only root whose members sit in the read-only part",
			fixture: `
schemas:
  Request:
    allOf:
      - $ref: '#/components/schemas/Frozen'
  Frozen:
    type: object
    readOnly: true
    properties:
      name: {type: string}
`,
			attrs: specFixtureAttrs(leaf("name")),
			want:  "Request.name is read-only in the spec but \"name\" is configurable",
		},
		{
			name: "a nested reference to a component with readOnly beside its reference",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      owner: {$ref: '#/components/schemas/Owner'}
  Owner:
    $ref: '#/components/schemas/Body'
    readOnly: true` + body,
			attrs: specFixtureAttrs(computed("owner", leaf("name"))),
			want:  "Body.name is read-only in the spec but \"name\" is configurable",
		},
		{
			name: "a nested object with readOnly in its own allOf branch",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      owner:
        allOf:
          - $ref: '#/components/schemas/Body'
          - readOnly: true` + body,
			attrs: specFixtureAttrs(computed("owner", leaf("name"))),
			want:  "Body.name is read-only in the spec but \"name\" is configurable",
		},
		{
			name: "a flattened schema with readOnly beside its reference, under a read-only property",
			fixture: `
schemas:
  Extra:
    $ref: '#/components/schemas/Body'
    readOnly: true` + body,
			schema:   "Extra",
			readOnly: true,
			attrs:    specFixtureAttrs(leaf("name")),
			want:     "Extra.name is read-only in the spec but \"name\" is configurable",
		},
		{
			name: "read-only scalar items under a plain attribute",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tokens:
        type: array
        items: {$ref: '#/components/schemas/Token'}
  Token:
    type: string
    readOnly: true
`,
			attrs: specFixtureAttrs(leaf("tokens")),
			want:  "the items of Request.tokens are read-only in the spec but \"tokens\" is configurable",
		},
		{
			name: "scalar items of a component under a plain attribute",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      tokens:
        type: array
        items: {$ref: '#/components/schemas/Token'}
  Token:
    type: string
`,
			attrs: specFixtureAttrs(leaf("tokens")),
		},
		{
			name: "a projection of an array of objects",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      resources:
        type: array
        items: {$ref: '#/components/schemas/Body'}` + body,
			attrs:     specFixtureAttrs(leaf("resources")),
			projected: map[string]string{"Request.resources": "name"},
		},
		{
			name: "an array of arrays of scalars",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      matrix:
        type: array
        items: {$ref: '#/components/schemas/Row'}
  Row:
    type: array
    items: {type: string}
`,
			attrs: specFixtureAttrs(leaf("matrix")),
		},
		{
			// A reference with items beside it, declared again: which of the two
			// x holds is not compared, so the shape is refused (#149).
			name: "a reference with items beside it, declared again",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            $ref: '#/components/schemas/Named'
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          x: {description: declared again}
  Named:
    type: object
    properties:
      hidden: {type: string}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  "a shape from more than one source",
		},
		{
			name: "a property declared twice, the second time with items of an alias",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Alias'}
  Alias:
    $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice, the second time with the items in an annotated allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
                - description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// Items that differ, even without members, are two declarations
			// that are not alike (#195).
			name: "a property declared twice with different scalar items",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          tokens:
            type: array
            items: {$ref: '#/components/schemas/Token'}
      - type: object
        properties:
          tokens:
            type: array
            items: {type: string}
  Token:
    type: string
    readOnly: true
`,
			attrs: specFixtureAttrs(leaf("tokens")),
			want:  "cannot follow a property declared twice and not alike",
		},
		{
			name: "a property declared twice, the second time with items of an alias of an alias",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Second'}

  Second:
    $ref: '#/components/schemas/First'
  First:
    $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice, the second time with the items in an allOf with a description beside it",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items:
              allOf:
                - $ref: '#/components/schemas/Body'
              description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// Written the same way twice, required member and all: one schema.
			name: "a property declared twice with the same inline items",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items:
              type: object
              required: [name]
              properties:
                name: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items:
              type: object
              required: [name]
              properties:
                name: {type: string}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// Two declarations of an object alike but for an annotation are one
			// (#195): the list is one member, not one declared twice with
			// different items.
			name: "an object declared twice, alike but for a description inside its items",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            type: object
            properties:
              list:
                type: array
                items:
                  type: object
                  description: one
                  properties:
                    name: {type: string}
      - type: object
        properties:
          holder:
            type: object
            properties:
              list:
                type: array
                items:
                  type: object
                  description: another
                  properties:
                    name: {type: string}
`,
			attrs: specFixtureAttrs(block("holder", block("list", leaf("name")))),
		},
		{
			// One branch is no choice: the resolver reads it as an allOf, and so does
			// the comparison of the item schemas.
			name: "a property declared twice, the second time with the items in a oneOf of one branch",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              oneOf:
                - $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// One branch is no choice: the resolver reads it as an allOf, and so does
			// the comparison of the item schemas.
			name: "a property declared twice, the second time with the items in an anyOf of one branch",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              anyOf:
                - $ref: '#/components/schemas/Body'` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice, the second time with a description beside the items' reference",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              $ref: '#/components/schemas/Body'
              description: a body` + body,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice with inline items that differ in a description",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              description: a body
              properties:
                name: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              description: another body
              properties:
                name: {type: string, description: its name}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// The member named description is the same in both; only the annotation of
			// that name differs.
			name: "a property declared twice with inline items that have a member named description",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              description: a body
              properties:
                description: {type: string}
      - type: object
        properties:
          bodies:
            type: array
            items: 
              type: object
              properties:
                description: {type: string, description: what it is}`,
			attrs: specFixtureAttrs(block("bodies", leaf("description"))),
		},
		{
			// The aliases before a request schema have a limit of their own: the
			// schema they lead to is followed as deep as one reached directly.
			name:    "a request schema behind 16 references that is a composition",
			fixture: strings.Replace(specFixtureChain(16), "  Body:\n    type: object\n", "  Body:\n    allOf:\n      - type: object\n", 1),
			attrs:   specFixtureAttrs(leaf("name")),
		},
		{
			name: "an array whose items come from the component it refers to",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      names:
        type: array
        $ref: '#/components/schemas/Names'
  Names:
    type: array
    items: {type: string}`,
			attrs: specFixtureAttrs(leaf("names")),
		},
		{
			name: "an array whose items come from a part of its allOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      names:
        type: array
        allOf:
          - $ref: '#/components/schemas/Names'
          - description: the names
  Names:
    type: array
    items: {type: string}`,
			attrs: specFixtureAttrs(leaf("names")),
		},
		{
			name: "an object declared twice, alike but for a description inside its allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder: {type: object, allOf: [{type: object, properties: {list: {type: array, items: {type: object, description: one, properties: {name: {type: string}}}}}}]}
      - type: object
        properties:
          holder: {type: object, allOf: [{type: object, properties: {list: {type: array, items: {type: object, description: another, properties: {name: {type: string}}}}}}]}`,
			attrs: specFixtureAttrs(block("holder", block("list", leaf("name")))),
		},
		{
			name: "an object declared twice, alike but for a description inside its oneOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder: {type: object, oneOf: [{type: object, properties: {list: {type: array, items: {type: object, description: one, properties: {name: {type: string}}}}}}]}
      - type: object
        properties:
          holder: {type: object, oneOf: [{type: object, properties: {list: {type: array, items: {type: object, description: another, properties: {name: {type: string}}}}}}]}`,
			attrs: specFixtureAttrs(block("holder", block("list", leaf("name")))),
		},
		{
			name: "an object declared twice, alike but for a description inside its anyOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder: {type: object, anyOf: [{type: object, properties: {list: {type: array, items: {type: object, description: one, properties: {name: {type: string}}}}}}]}
      - type: object
        properties:
          holder: {type: object, anyOf: [{type: object, properties: {list: {type: array, items: {type: object, description: another, properties: {name: {type: string}}}}}}]}`,
			attrs: specFixtureAttrs(block("holder", block("list", leaf("name")))),
		},
		{
			name: "an object declared twice, alike but for a description inside the values of its map",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder: {type: object, properties: {by_name: {type: object, additionalProperties: {type: object, description: one, properties: {name: {type: string}}}}}}
      - type: object
        properties:
          holder: {type: object, properties: {by_name: {type: object, additionalProperties: {type: object, description: another, properties: {name: {type: string}}}}}}`,
			attrs: specFixtureAttrs(block("holder", block("by_name", leaf("name")))),
		},
		{
			// A failure inside a nested schema reaches the finding with the member it
			// is in.
			name: "a nested member that refers to a component the spec lacks",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      holder: {$ref: '#/components/schemas/Holder'}
  Holder:
    type: object
    properties:
      child: {$ref: '#/components/schemas/Missing'}`,
			attrs: specFixtureAttrs(block("holder", leaf("child"))),
			want:  "Holder.child: refers to Missing, which is not in the spec",
		},
		{
			// The two declarations of holder differ in their description alone, so
			// they are one declaration and its members are not walked a second
			// time: a second walk would meet x with the dictionary merged in.
			name: "an object declared twice, alike but for its description, with a member declared twice inside",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            description: a holder
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          holder:
            description: the same holder
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("holder", block("x", leaf("name")))),
		},
		{
			// The same object with Body.name not modelled: it is compared, and missed.
			name: "an object declared twice, alike but for its description, with a member of its dictionary not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            description: a holder
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          holder:
            description: the same holder
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("holder", block("x"))),
			want:  "Body.name (NetBird , inside \"x\") is neither modelled nor listed in specUnmodelled",
		},
		{
			// However often it is declared, an object that differs in its description
			// alone is no deeper than one declared once.
			name:    "an object declared 17 times, alike but for its description",
			fixture: specFixtureSiblings(17),
			attrs:   specFixtureAttrs(block("holder", leaf("name"))),
		},
		{
			// One branch is no choice, around an inline object as around a reference.
			name: "a property declared twice with the same inline items in the only part of allOf and of oneOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {allOf: [{type: object, properties: {name: {type: string}}}]}
      - type: object
        properties:
          bodies:
            type: array
            items: {oneOf: [{type: object, properties: {name: {type: string}}}]}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice with the same inline items in the only part of oneOf and of anyOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {oneOf: [{type: object, properties: {name: {type: string}}}]}
      - type: object
        properties:
          bodies:
            type: array
            items: {anyOf: [{type: object, properties: {name: {type: string}}}]}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name: "a property declared twice with the same inline items in the only part of anyOf and of allOf",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: {anyOf: [{type: object, properties: {name: {type: string}}}]}
      - type: object
        properties:
          bodies:
            type: array
            items: {allOf: [{type: object, properties: {name: {type: string}}}]}`,
			attrs: specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// The one branch of a oneOf and of an anyOf are parts of the allOf in the
			// order the resolver reads them: the oneOf first, each after the parts
			// the allOf has. Body and More differ, so another order is another schema.
			name:    "a property declared twice with its items as a oneOf and an anyOf of different schemas, then as an allOf of the two",
			fixture: bodiesItems("{oneOf: ["+ref+"], anyOf: ["+more+"]}", "{allOf: ["+ref+", "+more+"]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"), leaf("more"))),
		},
		{
			name:    "a property declared twice with its items as an allOf beside a oneOf of another schema, then as an allOf of the two",
			fixture: bodiesItems("{allOf: ["+ref+"], oneOf: ["+more+"]}", "{allOf: ["+ref+", "+more+"]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"), leaf("more"))),
		},
		{
			name:    "a property declared twice with its items as an allOf beside an anyOf of another schema, then as an allOf of the two",
			fixture: bodiesItems("{allOf: ["+ref+"], anyOf: ["+more+"]}", "{allOf: ["+ref+", "+more+"]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"), leaf("more"))),
		},
		{
			// One branch is no choice inside the item schema either: in a member, in
			// the items of a member, in the values of a map, in a part of an allOf
			// and in the one branch of a oneOf or an anyOf.
			name:    "a property declared twice whose items spell a member as a oneOf of one branch and as an allOf",
			fixture: bodiesItems("{type: object, properties: {inner: {oneOf: ["+ref+"]}}}", "{type: object, properties: {inner: {allOf: ["+ref+"]}}}"),
			attrs:   specFixtureAttrs(block("bodies", block("inner", leaf("name")))),
		},
		{
			name: "a property declared twice whose items spell the items of a member as a oneOf of one branch and as an allOf",
			fixture: bodiesItems("{type: object, properties: {inner: {type: array, items: {oneOf: ["+ref+"]}}}}",
				"{type: object, properties: {inner: {type: array, items: {allOf: ["+ref+"]}}}}"),
			attrs: specFixtureAttrs(block("bodies", block("inner", leaf("name")))),
		},
		{
			name: "a property declared twice whose items spell the values of a map as a oneOf of one branch and as an allOf",
			fixture: bodiesItems("{type: object, properties: {inner: {type: object, additionalProperties: {oneOf: ["+ref+"]}}}}",
				"{type: object, properties: {inner: {type: object, additionalProperties: {allOf: ["+ref+"]}}}}"),
			attrs: specFixtureAttrs(block("bodies", block("inner", leaf("name")))),
		},
		{
			name:    "a property declared twice whose items spell a part of their allOf as a oneOf of one branch and as an allOf",
			fixture: bodiesItems("{allOf: [{oneOf: ["+ref+"]}, "+more+"]}", "{allOf: [{allOf: ["+ref+"]}, "+more+"]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"), leaf("more"))),
		},
		{
			name:    "a property declared twice whose items spell the branch of their oneOf as an anyOf of one branch and as an allOf",
			fixture: bodiesItems("{oneOf: [{anyOf: ["+ref+"]}]}", "{oneOf: [{allOf: ["+ref+"]}]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			name:    "a property declared twice whose items spell the branch of their anyOf as a oneOf of one branch and as an allOf",
			fixture: bodiesItems("{anyOf: [{oneOf: ["+ref+"]}]}", "{anyOf: [{allOf: ["+ref+"]}]}"),
			attrs:   specFixtureAttrs(block("bodies", leaf("name"))),
		},
		{
			// Two declarations that are the same are one: x keeps its reference and
			// gets no members of its own beside it.
			name: "a flattened property declared twice with the same reference",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          x: {$ref: '#/components/schemas/Body'}` + body,
			flatten: map[string]string{"x": "Body"},
			attrs:   specFixtureAttrs(leaf("name")),
		},
		{
			// The two declarations of holder spell the items of x differently.
			// However the items are spelled, x has them beside the members of
			// Named, which is refused (#149).
			name:    "an object declared twice with its list items spelled as a oneOf and an anyOf, then an allOf of two",
			fixture: holderItems(oneAndAny, allOfTwice),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			name:    "an object declared twice with its list items spelled as an allOf of two, then a oneOf and an anyOf",
			fixture: holderItems(allOfTwice, oneAndAny),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			name:    "an object declared twice with its list items spelled as an allOf and a oneOf, then an allOf of two",
			fixture: holderItems(allAndOne, allOfTwice),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			name:    "an object declared twice with its list items spelled as an allOf of two, then an allOf and a oneOf",
			fixture: holderItems(allOfTwice, allAndOne),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			name:    "an object declared twice with its list items spelled as a oneOf and an anyOf, then an allOf and a oneOf",
			fixture: holderItems(oneAndAny, allAndOne),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			name:    "an object declared twice with its list items spelled as an allOf and a oneOf, then a oneOf and an anyOf",
			fixture: holderItems(allAndOne, oneAndAny),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:    "a shape from more than one source",
		},
		{
			// The same object with Named.hidden modelled: refused all the same.
			name:    "an object declared twice with its list items spelled two ways, every member modelled",
			fixture: holderItems(oneAndAny, allOfTwice),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name"), leaf("hidden")))),
			want:    "a shape from more than one source",
		},
		{
			// The second declaration of holder requires x: the two are not alike,
			// so they are refused rather than merged as one (#195, item 10).
			name: "an object declared twice, once with its dictionary required",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          holder:
            required: [x]
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("holder", block("x", leaf("name")))),
			want:  "cannot follow a property declared twice and not alike",
		},
		{
			// The same object with Body.name not modelled: refused before it is
			// compared, as the two declarations are not alike.
			name: "an object declared twice, once with its dictionary required, with a member of the dictionary not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
      - type: object
        properties:
          holder:
            required: [x]
            allOf:
              - type: object
                properties:
                  x: {description: bodies by name}
              - type: object
                properties:
                  x: {$ref: '#/components/schemas/Dict'}
  Dict:
    type: object
    additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("holder", block("x"))),
			want:  "cannot follow a property declared twice and not alike",
		},
		{
			// x is a map of strings, then a reference to Named with items beside it,
			// then a description: items beside named members are refused (#149).
			name: "a property declared as a map, as a reference with items and with a description, every member modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: object
            additionalProperties: {$ref: '#/components/schemas/Text'}
      - type: object
        properties:
          x:
            $ref: '#/components/schemas/Named'
            items: {$ref: '#/components/schemas/Text'}
      - type: object
        properties:
          x: {description: labels}
  Text:
    type: string
  Named:
    type: object
    properties:
      hidden: {type: string}
`,
			attrs: specFixtureAttrs(block("x", leaf("hidden"))),
			want:  "a shape from more than one source",
		},
		{
			name: "a property declared as a map, as a reference with items and with a description, a member not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: object
            additionalProperties: {$ref: '#/components/schemas/Text'}
      - type: object
        properties:
          x:
            $ref: '#/components/schemas/Named'
            items: {$ref: '#/components/schemas/Text'}
      - type: object
        properties:
          x: {description: labels}
  Text:
    type: string
  Named:
    type: object
    properties:
      hidden: {type: string}
`,
			attrs: specFixtureAttrs(block("x")),
			want:  "a shape from more than one source",
		},
		{
			// The two declarations of holder differ in the spelling of an empty
			// composition, and name is 14 aliases away from a string: the union of
			// the two stays within the depth the resolver follows.
			name: "an object declared with an empty allOf and again with an empty oneOf, its member behind 14 aliases",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            type: object
            allOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
      - type: object
        properties:
          holder:
            type: object
            oneOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
` + specFixtureAliases(),
			attrs: specFixtureAttrs(block("holder", leaf("name"))),
		},
		{
			name: "an object declared with an empty allOf and again with an empty oneOf, its member not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            type: object
            allOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
      - type: object
        properties:
          holder:
            type: object
            oneOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
` + specFixtureAliases(),
			attrs: specFixtureAttrs(block("holder")),
			want:  "Request.holder.name (NetBird , inside \"holder\") is neither modelled nor listed in specUnmodelled",
		},
		{
			name: "an object declared with an empty allOf and again with an empty anyOf, its member behind 14 aliases",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            type: object
            allOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
      - type: object
        properties:
          holder:
            type: object
            anyOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
` + specFixtureAliases(),
			attrs: specFixtureAttrs(block("holder", leaf("name"))),
		},
		{
			name: "an object declared with an empty allOf and again with an empty anyOf, its member not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          holder:
            type: object
            allOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
      - type: object
        properties:
          holder:
            type: object
            anyOf: [{}]
            properties:
              name: {$ref: '#/components/schemas/T0'}
` + specFixtureAliases(),
			attrs: specFixtureAttrs(block("holder")),
			want:  "Request.holder.name (NetBird , inside \"holder\") is neither modelled nor listed in specUnmodelled",
		},
		{
			// An object declared again with a description alone keeps its members.
			name: "an inline object declared again with a description",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: object
            properties:
              name: {type: string}
      - type: object
        properties:
          x: {description: labels}
`,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
		},
		{
			name: "an inline object declared again with a description, its member not modelled",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: object
            properties:
              name: {type: string}
      - type: object
        properties:
          x: {description: labels}
`,
			attrs: specFixtureAttrs(block("x")),
			want:  "Request.x.name (NetBird , inside \"x\") is neither modelled nor listed in specUnmodelled",
		},
		{
			// The two declarations of holder differ in a description further in,
			// wherever a schema holds another: they are one declaration all the same.
			name:    "an object declared twice, alike but for a description in a member of a member",
			fixture: holderExtra("{type: object, properties: {inner: {type: string, description: one}}}", "{type: object, properties: {inner: {type: string, description: another}}}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), block("extra", leaf("inner")))),
		},
		{
			name:    "an object declared twice, alike but for a description in its items of a member",
			fixture: holderExtra("{type: array, items: {type: string, description: one}}", "{type: array, items: {type: string, description: another}}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), leaf("extra"))),
		},
		{
			name:    "an object declared twice, alike but for a description in the values of its map of a member",
			fixture: holderExtra("{type: object, additionalProperties: {type: string, description: one}}", "{type: object, additionalProperties: {type: string, description: another}}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), leaf("extra"))),
		},
		{
			name:    "an object declared twice, alike but for a description in a part of its allOf of a member",
			fixture: holderExtra("{allOf: [{type: string, description: one}]}", "{allOf: [{type: string, description: another}]}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), leaf("extra"))),
		},
		{
			name:    "an object declared twice, alike but for a description in the branch of its oneOf of a member",
			fixture: holderExtra("{oneOf: [{type: string, description: one}]}", "{oneOf: [{type: string, description: another}]}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), leaf("extra"))),
		},
		{
			name:    "an object declared twice, alike but for a description in the branch of its anyOf of a member",
			fixture: holderExtra("{anyOf: [{type: string, description: one}]}", "{anyOf: [{type: string, description: another}]}"),
			attrs:   specFixtureAttrs(block("holder", block("x", leaf("name")), leaf("extra"))),
		},
		{
			// As many references as the resolver follows.
			name:    "a request schema behind 16 references",
			fixture: specFixtureChain(16),
			attrs:   specFixtureAttrs(leaf("name")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, member := range tt.projected {
				specProjected[key] = member
				defer delete(specProjected, key)
			}
			schema := tt.schema
			if schema == "" {
				schema = "Request"
			}
			errs := specFixtureCheckFlattened(t, tt.fixture, schema, tt.flatten, tt.attrs, tt.readOnly)
			switch {
			case tt.want == "" && len(errs) != 0:
				t.Errorf("expected no finding, found %v", errs)
			case tt.want != "" && (len(errs) != 1 || !strings.Contains(errs[0], tt.want)):
				t.Errorf("expected the one finding %q, found %v", tt.want, errs)
			}
		})
	}
}

// Test_specCheck_annotations pins the annotations of specKeywords key by
// key. The items of a property are declared twice, the second time with one
// more key: the two are one schema when the key is an annotation, and are
// refused with any other key (as not alike, or as a keyword not followed). The key is tried in each place the comparison meets one:
// beside the items' reference, in a wrapper of the reference (a part of its
// allOf, or beside the allOf) and in an inline item schema.
func Test_specCheck_annotations(t *testing.T) {
	keys := []struct {
		key, value string
		annotation bool
	}{
		{"description", "a body", true},
		{"title", "Body", true},
		{"example", "{name: a}", true},
		{"examples", "[{name: a}]", true},
		{"deprecated", "true", true},
		{"externalDocs", "{url: 'https://example.com'}", true},
		{"x-experimental", "true", true},
		{"x-omit-from-example", "true", true},
		// Each of these says what may be written, or by whom; the last may
		// say anything.
		{"const", "{name: a}", false},
		{"enum", "[{name: a}]", false},
		{"required", "[hidden]", false},
		{"readOnly", "true", false},
		{"nullable", "true", false},
		{"type", "object", false},
		{"x-netbird-internal", "true", false},
	}
	var annotations, listed []string
	for _, k := range keys {
		if k.annotation {
			annotations = append(annotations, k.key)
		}
	}
	for key, class := range specKeywords {
		if class == keywordAnnotation {
			listed = append(listed, key)
		}
	}
	slices.Sort(annotations)
	slices.Sort(listed)
	if !slices.Equal(listed, annotations) {
		t.Errorf("specKeywords has the annotations %v and this test covers %v: a key belongs in both, with the reason it asserts nothing", listed, annotations)
	}

	const fixture = `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          bodies:
            type: array
            items: %s
      - type: object
        properties:
          bodies:
            type: array
            items: %s
  Body:
    type: object
    properties:
      name: {type: string}
`
	leaf := func(name string) attrInfo { return attrInfo{name: name, configurable: true} }
	bodies := func(members ...attrInfo) map[string]attrInfo {
		return specFixtureAttrs(attrInfo{name: "bodies", configurable: true, children: specFixtureAttrs(members...)})
	}
	const ref, inline = "{$ref: '#/components/schemas/Body'}", "{properties: {name: {type: string}}}"
	// Each place is the item schema of the first declaration and the one of
	// the second, which takes the key.
	places := []struct{ name, first, second string }{
		{"beside the reference", ref, "{$ref: '#/components/schemas/Body', %s}"},
		{"in a part of the allOf", ref, "{allOf: [" + ref + ", {%s}]}"},
		{"beside the allOf", ref, "{allOf: [" + ref + "], %s}"},
		{"in an inline schema", inline, "{properties: {name: {type: string}}, %s}"},
	}
	for _, k := range keys {
		for _, place := range places {
			t.Run(k.key+" "+place.name, func(t *testing.T) {
				second := fmt.Sprintf(place.second, k.key+": "+k.value)
				errs := specFixtureCheck(t, fmt.Sprintf(fixture, place.first, second), bodies(leaf("name")))
				switch {
				case k.annotation && len(errs) != 0:
					t.Errorf("%s is an annotation: expected no finding, found %v", k.key, errs)
				case !k.annotation && (len(errs) != 1 || !strings.Contains(errs[0], "Request.bodies") || !strings.Contains(errs[0], "cannot follow")):
					t.Errorf("%s is no annotation: expected the one finding that Request.bodies cannot be followed, found %v", k.key, errs)
				}
			})
		}
	}

	// An annotation is left out wherever the item schema holds a schema of
	// its own: the two declarations differ in one description, further in.
	nested := []struct {
		name, first, second string
		attrs               map[string]attrInfo
	}{
		{
			"in a member",
			"{type: object, properties: {name: {type: string}}}",
			"{type: object, properties: {name: {type: string, description: its name}}}",
			bodies(leaf("name")),
		},
		{
			"in the items of a member",
			"{type: object, properties: {tags: {type: array, items: {type: string}}}}",
			"{type: object, properties: {tags: {type: array, items: {type: string, description: a tag}}}}",
			bodies(leaf("tags")),
		},
		{
			"in the values of a member's map",
			"{type: object, properties: {labels: {type: object, additionalProperties: {type: string}}}}",
			"{type: object, properties: {labels: {type: object, additionalProperties: {type: string, description: a label}}}}",
			bodies(leaf("labels")),
		},
		{
			"in a part of an allOf",
			"{allOf: [" + inline + ", {required: [name]}]}",
			"{allOf: [{properties: {name: {type: string}}, description: a body}, {required: [name]}]}",
			bodies(leaf("name")),
		},
		{
			"in the branch of a oneOf",
			"{oneOf: [" + inline + "], required: [name]}",
			"{oneOf: [{properties: {name: {type: string}}, description: a body}], required: [name]}",
			bodies(leaf("name")),
		},
		{
			"in the branch of an anyOf",
			"{anyOf: [" + inline + "], required: [name]}",
			"{anyOf: [{properties: {name: {type: string}}, description: a body}], required: [name]}",
			bodies(leaf("name")),
		},
	}
	for _, tt := range nested {
		t.Run("a description "+tt.name, func(t *testing.T) {
			if errs := specFixtureCheck(t, fmt.Sprintf(fixture, tt.first, tt.second), tt.attrs); len(errs) != 0 {
				t.Errorf("expected no finding, found %v", errs)
			}
		})
	}
}

// Test_specSameSchema holds the cases of sameSchema that no fixture reaches,
// because the resolver refuses the schema before two declarations of it are
// compared: a oneOf or anyOf of several branches is a choice and no allOf,
// also when all but one of the branches only annotate, and schemas that were
// not read from a spec are never the same. The spellings of one branch are
// here as their controls.
func Test_specSameSchema(t *testing.T) {
	const fixture = `
schemas:
  Body:
    type: object
    properties:
      name: {type: string}
  Ref: {$ref: '#/components/schemas/Body'}
  OneOf: {oneOf: [{$ref: '#/components/schemas/Body'}]}
  AnyOf: {anyOf: [{$ref: '#/components/schemas/Body'}]}
  OneOfTwo: {oneOf: [{$ref: '#/components/schemas/Body'}, {description: a body}]}
  AnyOfTwo: {anyOf: [{$ref: '#/components/schemas/Body'}, {description: a body}]}
  InlineAllOf: {allOf: [{properties: {name: {type: string}}}]}
  InlineOneOf: {oneOf: [{properties: {name: {type: string}}}]}
  InlineAnyOf: {anyOf: [{properties: {name: {type: string}}}]}
  InlineAllOfTwo: {allOf: [{properties: {name: {type: string}}}, {properties: {more: {type: string}}}]}
  InlineOneOfTwo: {oneOf: [{properties: {name: {type: string}}}, {properties: {more: {type: string}}}]}
  InlineAnyOfTwo: {anyOf: [{properties: {name: {type: string}}}, {properties: {more: {type: string}}}]}
`
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
		t.Fatal(err)
	}
	s := openAPISpec{schemas: doc.Schemas}
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"Ref", "Ref", true},
		{"Ref", "OneOf", true},
		{"Ref", "AnyOf", true},
		{"OneOf", "AnyOf", true},
		{"Ref", "OneOfTwo", false},
		{"Ref", "AnyOfTwo", false},
		{"InlineAllOf", "InlineOneOf", true},
		{"InlineAllOf", "InlineAnyOf", true},
		{"InlineOneOf", "InlineAnyOf", true},
		{"InlineAllOfTwo", "InlineOneOfTwo", false},
		{"InlineAllOfTwo", "InlineAnyOfTwo", false},
		{"InlineOneOfTwo", "InlineAnyOfTwo", false},
	} {
		for _, pair := range [][2]string{{tt.a, tt.b}, {tt.b, tt.a}} {
			if got := s.sameSchema(s.schemas[pair[0]], s.schemas[pair[1]]); got != tt.want {
				t.Errorf("%s and %s: expected the same schema: %t, found %t", pair[0], pair[1], tt.want, got)
			}
		}
	}
	if s.sameSchema(schemaDoc{}, schemaDoc{}) {
		t.Error("two schemas that were not read from a spec count as the same")
	}
}
