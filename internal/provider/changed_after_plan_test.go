// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// testStaleSchema has one attribute of each kind the guard treats apart.
var testStaleSchema = schema.Schema{Attributes: map[string]schema.Attribute{
	"name":        schema.StringAttribute{Required: true},
	"description": schema.StringAttribute{Optional: true, Computed: true},
	"tags":        schema.ListAttribute{Optional: true, ElementType: types.StringType},
	"secret":      schema.StringAttribute{Optional: true, Sensitive: true},
	"count":       schema.Int64Attribute{Computed: true},
	"own_rules":   schema.StringAttribute{Optional: true},
}}

type testStaleModel struct {
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Tags        types.List   `tfsdk:"tags"`
	Secret      types.String `tfsdk:"secret"`
	Count       types.Int64  `tfsdk:"count"`
	OwnRules    types.String `tfsdk:"own_rules"`
}

func testStaleBase() testStaleModel {
	return testStaleModel{
		Name: types.StringValue("a"), Description: types.StringValue("d"),
		Tags:   types.ListValueMust(types.StringType, []attr.Value{types.StringValue("x"), types.StringValue("y")}),
		Secret: types.StringValue("s3cret"), Count: types.Int64Value(1), OwnRules: types.StringValue("r"),
	}
}

func Test_changedAfterPlan(t *testing.T) {
	ctx := context.Background()
	tags := func(v ...string) types.List {
		elems := make([]attr.Value, 0, len(v))
		for _, s := range v {
			elems = append(elems, types.StringValue(s))
		}
		return types.ListValueMust(types.StringType, elems)
	}
	for name, tc := range map[string]struct {
		plan, config, live func(*testStaleModel)
		opts               changedAfterPlanOptions
		want               []string
	}{
		"nothing changed": {},
		// The plan changes a to b, the server holds c by then: writing b
		// would discard a change the plan never showed.
		"planned change, server changed to a third value": {
			plan: func(m *testStaleModel) { m.Name = types.StringValue("b") }, config: func(m *testStaleModel) { m.Name = types.StringValue("b") },
			live: func(m *testStaleModel) { m.Name = types.StringValue("c") }, want: []string{"name"}},
		"planned change, server holds the planned value": {
			plan: func(m *testStaleModel) { m.Name = types.StringValue("b") }, config: func(m *testStaleModel) { m.Name = types.StringValue("b") },
			live: func(m *testStaleModel) { m.Name = types.StringValue("b") }},
		"kept, changed on the server": {live: func(m *testStaleModel) { m.Name = types.StringValue("c") }, want: []string{"name"}},
		"left out, changed on the server": {
			config: func(m *testStaleModel) { m.Description = types.StringNull() },
			live:   func(m *testStaleModel) { m.Description = types.StringValue("e") }, want: []string{"description"}},
		"left out, unknown in the plan": {
			plan:   func(m *testStaleModel) { m.Description = types.StringUnknown() },
			config: func(m *testStaleModel) { m.Description = types.StringNull() },
			live:   func(m *testStaleModel) { m.Description = types.StringValue("e") }},
		"the server holds the planned value": {
			plan: func(m *testStaleModel) { m.Name = types.StringValue("b") }, config: func(m *testStaleModel) { m.Name = types.StringValue("x") },
			live: func(m *testStaleModel) { m.Name = types.StringValue("b") }},
		"ignore_changes keeps a value that changed": {
			config: func(m *testStaleModel) { m.Name = types.StringValue("configured") },
			live:   func(m *testStaleModel) { m.Name = types.StringValue("c") }, want: []string{"name"}},
		"string list reordered by the server": {live: func(m *testStaleModel) { m.Tags = tags("y", "x") }},
		"string list changed on the server":   {live: func(m *testStaleModel) { m.Tags = tags("x", "z") }, want: []string{"tags"}},
		"computed only":                       {live: func(m *testStaleModel) { m.Count = types.Int64Value(2) }},
		"sensitive":                           {live: func(m *testStaleModel) { m.Secret = types.StringValue("other") }, want: []string{"secret"}},
		"checked by the resource": {
			live: func(m *testStaleModel) { m.OwnRules = types.StringValue("q") }, opts: changedAfterPlanOptions{skip: []string{"own_rules"}}},
		"several, sorted": {
			live: func(m *testStaleModel) { m.Name = types.StringValue("c"); m.Tags = tags("z") }, want: []string{"name", "tags"}},
	} {
		t.Run(name, func(t *testing.T) {
			prior, plan, config, live := testStaleBase(), testStaleBase(), testStaleBase(), testStaleBase()
			for _, f := range []struct {
				fn func(*testStaleModel)
				m  *testStaleModel
			}{{tc.plan, &plan}, {tc.config, &config}, {tc.live, &live}} {
				if f.fn != nil {
					f.fn(f.m)
				}
			}
			stale, diags := changedAfterPlan(ctx, "netbird_test", testStaleState(t, prior), tfsdk.Plan(testStaleState(t, plan)),
				tfsdk.Config(testStaleState(t, config)), testStaleState(t, live), tc.opts)
			if diags.HasError() {
				t.Fatal(diags)
			}
			if got := strings.Join(staleNames(stale), ","); got != strings.Join(tc.want, ",") {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
			if detail := changedAfterPlanDetail("thing", stale); strings.Contains(detail, "s3cret") || strings.Contains(detail, `"other"`) {
				t.Errorf("a sensitive value is shown: %s", detail)
			}
		})
	}
}

func testStaleState(t *testing.T, m testStaleModel) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: testStaleSchema, Raw: tftypes.NewValue(testStaleSchema.Type().TerraformType(context.Background()), nil)}
	if d := s.Set(context.Background(), m); d.HasError() {
		t.Fatal(d)
	}
	return s
}

// testLeafSchema has a list of objects keyed by a computed id (as policy
// rules), one without an id (as nameservers), a string list and a description.
var testLeafSchema = schema.Schema{Attributes: map[string]schema.Attribute{
	"description": schema.StringAttribute{Optional: true, Computed: true},
	"groups":      schema.ListAttribute{Optional: true, ElementType: types.StringType},
	"tags":        schema.SetAttribute{Optional: true, ElementType: types.StringType},
	"extra":       schema.MapAttribute{Optional: true, Sensitive: true, ElementType: types.StringType},
	"servers": schema.ListNestedAttribute{Optional: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
		"ip":   schema.StringAttribute{Required: true},
		"port": schema.Int64Attribute{Optional: true, Computed: true},
	}}},
	"rules": schema.ListNestedAttribute{Optional: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
		"id":      schema.StringAttribute{Computed: true},
		"name":    schema.StringAttribute{Required: true},
		"enabled": schema.BoolAttribute{Optional: true, Computed: true},
		"hits":    schema.Int64Attribute{Computed: true},
	}}},
	// An object whose only member may be null, as an account's
	// dashboard_features.
	"features": schema.SingleNestedAttribute{Optional: true, Computed: true, Attributes: map[string]schema.Attribute{
		"agent": schema.BoolAttribute{Optional: true, Computed: true},
	}},
}}

var testFeaturesType = types.ObjectType{AttrTypes: map[string]attr.Type{"agent": types.BoolType}}

// testFeaturesNullMember is the object features with its member null.
func testFeaturesNullMember() types.Object {
	return types.ObjectValueMust(testFeaturesType.AttrTypes, map[string]attr.Value{"agent": types.BoolNull()})
}

var (
	testServerType = types.ObjectType{AttrTypes: map[string]attr.Type{"ip": types.StringType, "port": types.Int64Type}}
	testRuleType   = types.ObjectType{AttrTypes: map[string]attr.Type{"id": types.StringType, "name": types.StringType, "enabled": types.BoolType, "hits": types.Int64Type}}
)

type testLeafModel struct {
	Description types.String `tfsdk:"description"`
	Groups      types.List   `tfsdk:"groups"`
	Tags        types.Set    `tfsdk:"tags"`
	Extra       types.Map    `tfsdk:"extra"`
	Servers     types.List   `tfsdk:"servers"`
	Rules       types.List   `tfsdk:"rules"`
	Features    types.Object `tfsdk:"features"`
}

func testServers(port int64, ip string) types.List {
	return types.ListValueMust(testServerType, []attr.Value{types.ObjectValueMust(testServerType.AttrTypes,
		map[string]attr.Value{"ip": types.StringValue(ip), "port": types.Int64Value(port)})})
}

// testRules builds rules from id:name:enabled:hits.
func testRules(rules ...[4]string) types.List {
	elems := make([]attr.Value, 0, len(rules))
	for _, r := range rules {
		id := types.StringValue(r[0])
		if r[0] == "?" {
			id = types.StringUnknown()
		}
		hits, _ := strconv.ParseInt(r[3], 10, 64)
		elems = append(elems, types.ObjectValueMust(testRuleType.AttrTypes, map[string]attr.Value{
			"id": id, "name": types.StringValue(r[1]), "enabled": types.BoolValue(r[2] == "true"), "hits": types.Int64Value(hits)}))
	}
	return types.ListValueMust(testRuleType, elems)
}

func testLeafBase() testLeafModel {
	return testLeafModel{
		Description: types.StringValue("d"),
		Groups:      types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
		Tags:        types.SetValueMust(types.StringType, []attr.Value{types.StringValue("t")}),
		Extra:       types.MapValueMust(types.StringType, map[string]attr.Value{"k": types.StringValue("v")}),
		Servers:     testServers(53, "1.1.1.1"),
		Rules:       testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r2", "two", "true", "1"}),
		Features:    types.ObjectNull(testFeaturesType.AttrTypes),
	}
}

func testLeafState(t *testing.T, m testLeafModel) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: testLeafSchema, Raw: tftypes.NewValue(testLeafSchema.Type().TerraformType(context.Background()), nil)}
	if d := s.Set(context.Background(), m); d.HasError() {
		t.Fatal(d)
	}
	return s
}

// Test_changedAfterPlan_leaves: the guard compares leaves, not whole nested
// values; strings after NFC normalization; rules by their id; a null prior is
// a baseline like any value; computed-only leaves never count.
func Test_changedAfterPlan_leaves(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		prior, plan, config, live func(*testLeafModel)
		want                      []string
	}{
		// Only the IP is planned; the port changed after the plan and would
		// be written back.
		"nested leaf changed, sibling planned": {
			plan:   func(m *testLeafModel) { m.Servers = testServers(53, "2.2.2.2") },
			config: func(m *testLeafModel) { m.Servers = testServers(53, "2.2.2.2") },
			live:   func(m *testLeafModel) { m.Servers = testServers(5353, "1.1.1.1") },
			want:   []string{"servers[0].port"}},
		// ignore_changes keeps the port (the configuration says 54) and it
		// did not change: the planned IP is no reason to stop.
		"ignored leaf unchanged, sibling planned": {
			plan:   func(m *testLeafModel) { m.Servers = testServers(53, "2.2.2.2") },
			config: func(m *testLeafModel) { m.Servers = testServers(54, "2.2.2.2") }},
		"description, other normalization form": {
			prior:  func(m *testLeafModel) { m.Description = types.StringValue("cafe\u0301") },
			plan:   func(m *testLeafModel) { m.Description = types.StringValue("cafe\u0301") },
			config: func(m *testLeafModel) { m.Description = types.StringValue("caf\u00e9") },
			live:   func(m *testLeafModel) { m.Description = types.StringValue("caf\u00e9") }},
		"rule disabled after the plan, another rule renamed by it": {
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r2", "renamed", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "one", "true", "0"}, [4]string{"", "renamed", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "false", "1"}, [4]string{"r2", "two", "true", "1"})
			},
			want: []string{"rules[0].enabled"}},
		// The plan changes the rule, so its computed id is unknown there.
		"rule changed by the plan and disabled after it": {
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"?", "renamed", "true", "1"}, [4]string{"r2", "two", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "renamed", "true", "0"}, [4]string{"", "two", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "false", "1"}, [4]string{"r2", "two", "true", "1"})
			},
			want: []string{"rules[0].enabled"}},
		// The plan changes a rule's name, the server renamed it to a third
		// name meanwhile.
		"rule changed by the plan, and to a third value on the server": {
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"?", "renamed", "true", "1"}, [4]string{"r2", "two", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "renamed", "true", "0"}, [4]string{"", "two", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "elsewhere", "true", "1"}, [4]string{"r2", "two", "true", "1"})
			},
			want: []string{"rules[0].name"}},
		// Another normalization form inside collections is the same value.
		"list element, map key and set element in another form": {
			prior: func(m *testLeafModel) {
				m.Groups = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Tags = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{"caf\u00e9": types.StringValue("caf\u00e9")})
			},
			plan: func(m *testLeafModel) {
				m.Groups = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Tags = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{"caf\u00e9": types.StringValue("caf\u00e9")})
			},
			config: func(m *testLeafModel) {
				m.Groups = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Tags = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("caf\u00e9")})
				m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{"caf\u00e9": types.StringValue("caf\u00e9")})
			},
			live: func(m *testLeafModel) {
				m.Groups = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("cafe\u0301")})
				m.Tags = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("cafe\u0301")})
				m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{"cafe\u0301": types.StringValue("cafe\u0301")})
			}},
		// A changed map is reported as the map: a key can be sensitive.
		"map key added on the server": {
			live: func(m *testLeafModel) {
				m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{"k": types.StringValue("v"), "secret-key": types.StringValue("v")})
			},
			want: []string{"extra"}},
		// Of elements sharing an id the first is the effective one (NetBird
		// keeps the first model with an id): a change to it is reported at
		// its index.
		"duplicate ids": {
			prior: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r1", "two", "true", "1"})
			},
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r1", "two", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "one", "true", "0"}, [4]string{"", "two", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "false", "1"}, [4]string{"r1", "two", "true", "1"})
			},
			want: []string{"rules[0].enabled"}},
		// The server swapped the two: the second, now first, became the
		// effective one, which the plan (made when the other was) would
		// overwrite unseen.
		"duplicate ids swapped after the plan": {
			prior: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "two", "true", "1"}, [4]string{"r1", "one", "true", "1"})
			},
			plan:   func(m *testLeafModel) { m.Rules = testRules([4]string{"r1", "three", "true", "1"}) },
			config: func(m *testLeafModel) { m.Rules = testRules([4]string{"", "three", "true", "0"}) },
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r1", "two", "true", "1"})
			},
			want: []string{"rules[0].name"}},
		// Only the later, ineffective duplicate changed.
		"duplicate ids, the shadowed one changed": {
			prior: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "two", "true", "1"}, [4]string{"r1", "one", "true", "1"})
			},
			plan:   func(m *testLeafModel) { m.Rules = testRules([4]string{"r1", "three", "true", "1"}) },
			config: func(m *testLeafModel) { m.Rules = testRules([4]string{"", "three", "true", "0"}) },
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "two", "true", "1"}, [4]string{"r1", "four", "false", "1"})
			}},
		// Maps compare key by key: the server holds the planned x and the
		// prior y, which the write loses nothing of.
		"map, each key prior or planned": {
			prior:  func(m *testLeafModel) { m.Extra = testMap("x", "1", "y", "1") },
			plan:   func(m *testLeafModel) { m.Extra = testMap("x", "2", "y", "2") },
			config: func(m *testLeafModel) { m.Extra = testMap("x", "2", "y", "2") },
			live:   func(m *testLeafModel) { m.Extra = testMap("x", "2", "y", "1") }},
		"map, a key at a third value": {
			prior:  func(m *testLeafModel) { m.Extra = testMap("x", "1", "y", "1") },
			plan:   func(m *testLeafModel) { m.Extra = testMap("x", "2", "y", "2") },
			config: func(m *testLeafModel) { m.Extra = testMap("x", "2", "y", "2") },
			live:   func(m *testLeafModel) { m.Extra = testMap("x", "3", "y", "1") },
			want:   []string{"extra"}},
		"rule id in another form, nothing changed": {
			prior: func(m *testLeafModel) { m.Rules = testRules([4]string{"caf\u00e9", "one", "true", "1"}) },
			plan:  func(m *testLeafModel) { m.Rules = testRules([4]string{"caf\u00e9", "one", "true", "1"}) },
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "one", "true", "0"})
			},
			live: func(m *testLeafModel) { m.Rules = testRules([4]string{"cafe\u0301", "one", "true", "1"}) }},
		// The planned first element applied, the plan's second one behind it:
		// the effective element is the planned one.
		"duplicate ids, planned first element applied": {
			prior: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r1", "b", "true", "1"})
			},
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "b", "false", "1"}, [4]string{"r1", "a", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "b", "false", "0"}, [4]string{"", "a", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "b", "false", "7"}, [4]string{"r1", "a", "true", "7"})
			}},
		"duplicate ids, first element at a third value": {
			prior: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r1", "b", "true", "1"})
			},
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "b", "false", "1"}, [4]string{"r1", "a", "true", "1"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "b", "false", "0"}, [4]string{"", "a", "true", "0"})
			},
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "c", "true", "1"}, [4]string{"r1", "b", "false", "1"})
			},
			want: []string{"rules[0].name"}},
		"rules listed in another order by the server": {
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r2", "two", "true", "1"}, [4]string{"r1", "one", "true", "1"})
			}},
		"rule deleted after the plan": {
			live: func(m *testLeafModel) { m.Rules = testRules([4]string{"r1", "one", "true", "1"}) },
			// The rule is gone: reported as a whole, not member by member.
			want: []string{"rules[1]"}},
		"new rule planned": {
			plan: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "1"}, [4]string{"r2", "two", "true", "1"}, [4]string{"?", "three", "true", "0"})
			},
			config: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"", "one", "true", "0"}, [4]string{"", "two", "true", "0"}, [4]string{"", "three", "true", "0"})
			}},
		"computed-only leaf": {
			live: func(m *testLeafModel) {
				m.Rules = testRules([4]string{"r1", "one", "true", "9"}, [4]string{"r2", "two", "true", "9"})
			}},
		// Presence is a leaf of its own: an object, map or list of objects
		// that appears or goes away after the plan changed, even when
		// every member it holds is null or it holds none (#208).
		"an object that appears with its member null": {
			live: func(m *testLeafModel) { m.Features = testFeaturesNullMember() },
			want: []string{"features"}},
		"an object that goes away, its member null": {
			prior: func(m *testLeafModel) { m.Features = testFeaturesNullMember() },
			plan:  func(m *testLeafModel) { m.Features = testFeaturesNullMember() },
			live:  func(m *testLeafModel) { m.Features = types.ObjectNull(testFeaturesType.AttrTypes) },
			want:  []string{"features"}},
		"an object the plan adds, there on the server": {
			plan: func(m *testLeafModel) { m.Features = testFeaturesNullMember() },
			live: func(m *testLeafModel) { m.Features = testFeaturesNullMember() }},
		"a map that appears empty": {
			prior: func(m *testLeafModel) { m.Extra = types.MapNull(types.StringType) },
			plan:  func(m *testLeafModel) { m.Extra = types.MapNull(types.StringType) },
			live:  func(m *testLeafModel) { m.Extra = types.MapValueMust(types.StringType, map[string]attr.Value{}) },
			want:  []string{"extra"}},
		"a list of objects that appears empty": {
			prior: func(m *testLeafModel) { m.Servers = types.ListNull(testServerType) },
			plan:  func(m *testLeafModel) { m.Servers = types.ListNull(testServerType) },
			live:  func(m *testLeafModel) { m.Servers = types.ListValueMust(testServerType, []attr.Value{}) },
			want:  []string{"servers"}},
		"null prior is a baseline": {
			prior:  func(m *testLeafModel) { m.Groups = types.ListNull(types.StringType) },
			plan:   func(m *testLeafModel) { m.Groups = types.ListNull(types.StringType) },
			config: func(m *testLeafModel) { m.Groups = types.ListNull(types.StringType) },
			live: func(m *testLeafModel) {
				m.Groups = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("x")})
			},
			want: []string{"groups"}},
	} {
		t.Run(name, func(t *testing.T) {
			prior, plan, config, live := testLeafBase(), testLeafBase(), testLeafBase(), testLeafBase()
			for _, f := range []struct {
				fn func(*testLeafModel)
				m  *testLeafModel
			}{{tc.prior, &prior}, {tc.plan, &plan}, {tc.config, &config}, {tc.live, &live}} {
				if f.fn != nil {
					f.fn(f.m)
				}
			}
			if tc.prior != nil && tc.live == nil {
				live = prior
			}
			stale, diags := changedAfterPlan(ctx, "netbird_test", testLeafState(t, prior), tfsdk.Plan(testLeafState(t, plan)),
				tfsdk.Config(testLeafState(t, config)), testLeafState(t, live), changedAfterPlanOptions{})
			if diags.HasError() {
				t.Fatal(diags)
			}
			if got := strings.Join(staleNames(stale), ","); got != strings.Join(tc.want, ",") {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_changedAfterPlanDetail_noValues: the message names paths only, also
// for a value the configuration marks sensitive with sensitive().
func Test_changedAfterPlanDetail_noValues(t *testing.T) {
	ctx := context.Background()
	prior, live := testLeafBase(), testLeafBase()
	live.Description = types.StringValue("literal-from-sensitive")
	stale, _ := changedAfterPlan(ctx, "netbird_test", testLeafState(t, prior), tfsdk.Plan(testLeafState(t, prior)),
		tfsdk.Config(testLeafState(t, prior)), testLeafState(t, live), changedAfterPlanOptions{})
	detail := changedAfterPlanDetail("thing", stale)
	if strings.Contains(detail, "literal-from-sensitive") || strings.Contains(detail, `"d"`) || !strings.Contains(detail, "- description") {
		t.Errorf("expected the path only, found %s", detail)
	}
}

// Test_sameValue_float: a number Terraform holds exactly (0.00015 from the
// configuration) is the float64 the API returns for it.
func Test_sameValue_float(t *testing.T) {
	ctx := context.Background()
	exact, _, err := big.ParseFloat("0.00015", 10, 512, big.ToNearestEven)
	if err != nil {
		t.Fatal(err)
	}
	fromConfig := types.Float64Value(0)
	if v, d := types.Float64Type.ValueFromTerraform(ctx, tftypes.NewValue(tftypes.Number, exact)); d == nil {
		fromConfig, _ = v.(types.Float64)
	}
	if !sameValue(ctx, fromConfig, types.Float64Value(0.00015)) {
		t.Errorf("expected %v and 0.00015 the same", fromConfig)
	}
	if sameValue(ctx, fromConfig, types.Float64Value(0.00016)) {
		t.Error("expected 0.00015 and 0.00016 to differ")
	}
}

// Test_changedAfterPlanText_hints: every refusal says the change can come from
// another resource of the same apply and what to do; a peer whose address
// moved is told that NetBird moved it, as after a network range change.
func Test_changedAfterPlanText_hints(t *testing.T) {
	if text := changedAfterPlanText("group", []string{"- name"}); !strings.Contains(text, "another resource in the same apply") ||
		!strings.Contains(text, "run plan and apply again") {
		t.Errorf("expected the general hint, found %s", text)
	}
	for _, tc := range []struct {
		lines []string
		moved bool
	}{
		{[]string{"- ipv6"}, true},
		{[]string{"- name", "- ip"}, true},
		{[]string{"- name"}, false},
	} {
		text := peerChangedAfterPlanText(tc.lines)
		if got := strings.Contains(text, "NetBird moved the peer's address"); got != tc.moved {
			t.Errorf("%v: expected the address hint %v, found %s", tc.lines, tc.moved, text)
		}
	}
}

func testMap(kv ...string) types.Map {
	elems := map[string]attr.Value{}
	for i := 0; i+1 < len(kv); i += 2 {
		elems[kv[i]] = types.StringValue(kv[i+1])
	}
	return types.MapValueMust(types.StringType, elems)
}

// Test_changedAfterPlan_ambiguous: two entries that differ only in Unicode
// form cannot be compared one to one, so the update is refused instead of
// merging them.
func Test_changedAfterPlan_ambiguous(t *testing.T) {
	ctx := context.Background()
	prior, live := testLeafBase(), testLeafBase()
	live.Extra = testMap("caf\u00e9", "1", "cafe\u0301", "2")
	_, diags := changedAfterPlan(ctx, "netbird_test", testLeafState(t, prior), tfsdk.Plan(testLeafState(t, prior)),
		tfsdk.Config(testLeafState(t, prior)), testLeafState(t, live), changedAfterPlanOptions{})
	if !diags.HasError() || !strings.Contains(diags.Errors()[0].Detail(), "differ only in Unicode form") {
		t.Fatalf("expected the ambiguity refused, found %v", diags)
	}
	if strings.Contains(diags.Errors()[0].Detail(), "caf") {
		t.Errorf("the keys must not be shown: %v", diags)
	}
}

// Test_changedAfterPlan_orderedList: a list whose order NetBird uses (models)
// is compared by index, every element, ids or not: a swap after the plan, or
// a change to any element the plan keeps (also under ignore_changes), stops.
func Test_changedAfterPlan_orderedList(t *testing.T) {
	ctx := context.Background()
	opts := changedAfterPlanOptions{ordered: []string{"rules"}}
	for name, tc := range map[string]struct {
		prior, plan, live types.List
		want              []string
	}{
		"swapped after the plan": {
			prior: testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r2", "b", "true", "1"}),
			plan:  testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r2", "b", "true", "1"}),
			live:  testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"}),
			want:  []string{"rules[0].name", "rules[1].name"}},
		"second duplicate changed, list kept by the plan": {
			prior: testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r1", "b", "true", "1"}),
			plan:  testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r1", "b", "true", "1"}),
			live:  testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r1", "c", "true", "1"}),
			want:  []string{"rules[1].name"}},
		"unchanged": {
			prior: testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"}),
			plan:  testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"}),
			live:  testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"})},
		"planned order applied": {
			prior: testRules([4]string{"r1", "a", "true", "1"}, [4]string{"r2", "b", "true", "1"}),
			plan:  testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"}),
			live:  testRules([4]string{"r2", "b", "true", "1"}, [4]string{"r1", "a", "true", "1"})},
	} {
		t.Run(name, func(t *testing.T) {
			prior, plan, live := testLeafBase(), testLeafBase(), testLeafBase()
			prior.Rules, plan.Rules, live.Rules = tc.prior, tc.plan, tc.live
			stale, diags := changedAfterPlan(ctx, "netbird_test", testLeafState(t, prior), tfsdk.Plan(testLeafState(t, plan)),
				tfsdk.Config(testLeafState(t, plan)), testLeafState(t, live), opts)
			if diags.HasError() {
				t.Fatal(diags)
			}
			if got := strings.Join(staleNames(stale), ","); got != strings.Join(tc.want, ",") {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_changedAfterPlan_idsByBytes: an ID registered in idAttributes is
// compared on its bytes, before the guard normalizes strings to NFC: an ID
// in another Unicode form names another object for NetBird, so a group's
// peer ID changed to one is a change, while a name in another form is not.
func Test_changedAfterPlan_idsByBytes(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Group{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	group := func(name string, peers ...string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "g1")
		values["name"] = tftypes.NewValue(tftypes.String, name)
		list := make([]tftypes.Value, len(peers))
		for i, p := range peers {
			list[i] = tftypes.NewValue(tftypes.String, p)
		}
		values["peers"] = tftypes.NewValue(typ.AttributeTypes["peers"], list)
		return tftypes.NewValue(typ, values)
	}
	state := func(v tftypes.Value) tfsdk.State { return tfsdk.State{Schema: sch.Schema, Raw: v} }
	for name, tc := range map[string]struct {
		live tftypes.Value
		want []string
	}{
		"a peer ID in another Unicode form": {live: group("caf\u00e9", "p\u00e9er"), want: []string{"peers"}},
		"the name in another Unicode form":  {live: group("cafe\u0301", "p\u00e9er")},
	} {
		t.Run(name, func(t *testing.T) {
			prior := group("caf\u00e9", "p\u00e9er")
			plan := group("caf\u00e9-renamed", "p\u00e9er")
			if name == "a peer ID in another Unicode form" {
				tc.live = group("caf\u00e9", "pe\u0301er")
			}
			stale, diags := changedAfterPlan(ctx, "netbird_group", state(prior), tfsdk.Plan(state(plan)), tfsdk.Config(state(plan)), state(tc.live),
				changedAfterPlanOptions{})
			if diags.HasError() {
				t.Fatal(diags)
			}
			if got := staleNames(stale); !slices.Equal(got, tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_changedAfterPlan_idsByBytesPerLeaf: IDs are compared on their bytes
// at the leaf the guard matched, not as a collection. Models [café, B, C]
// are planned as [café, B2, C2]; on the server the first ID is then in
// another Unicode form and the second already B2. As a collection the
// live IDs read like neither the prior nor the planned ones only in NFC,
// so only the leaf shows that the first model is another one now.
func Test_changedAfterPlan_idsByBytesPerLeaf(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&AgentNetworkProvider{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	modelsType, ok := typ.AttributeTypes["models"].(tftypes.List)
	if !ok {
		t.Fatal("models is not a list")
	}
	modelType, ok := modelsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a model is not an object")
	}
	provider := func(ids ...string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "p1")
		models := make([]tftypes.Value, len(ids))
		for i, id := range ids {
			m := map[string]tftypes.Value{}
			for n, at := range modelType.AttributeTypes {
				m[n] = tftypes.NewValue(at, nil)
			}
			m["id"] = tftypes.NewValue(tftypes.String, id)
			m["input_per_1k"] = tftypes.NewValue(tftypes.Number, 1)
			m["output_per_1k"] = tftypes.NewValue(tftypes.Number, 2)
			models[i] = tftypes.NewValue(modelType, m)
		}
		values["models"] = tftypes.NewValue(modelsType, models)
		return tftypes.NewValue(typ, values)
	}
	state := func(v tftypes.Value) tfsdk.State { return tfsdk.State{Schema: sch.Schema, Raw: v} }
	prior := provider("caf\u00e9", "B", "C")
	plan := provider("caf\u00e9", "B2", "C2")
	for name, tc := range map[string]struct {
		live tftypes.Value
		want []string
	}{
		"first ID in another form, second already planned": {live: provider("cafe\u0301", "B2", "C"), want: []string{"models[0].id"}},
		"partly applied, same bytes":                       {live: provider("caf\u00e9", "B2", "C")},
		"third model already planned":                      {live: provider("caf\u00e9", "B2", "C2")},
	} {
		t.Run(name, func(t *testing.T) {
			stale, diags := changedAfterPlan(ctx, "netbird_agent_network_provider", state(prior), tfsdk.Plan(state(plan)), tfsdk.Config(state(plan)), state(tc.live),
				changedAfterPlanOptions{ordered: []string{"models"}})
			if diags.HasError() {
				t.Fatal(diags)
			}
			if got := staleNames(stale); !slices.Equal(got, tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_changedAfterPlan_needsTypeName: the guard compares IDs by the
// resource type's declarations (idAttributes), so a caller without a type
// is refused rather than silently comparing IDs in NFC.
func Test_changedAfterPlan_needsTypeName(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Group{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	s := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if _, diags := changedAfterPlan(ctx, "", s, tfsdk.Plan(s), tfsdk.Config(s), s, changedAfterPlanOptions{}); !diags.HasError() {
		t.Error("expected an error for a guard without a resource type")
	}
}

// Test_changedAfterPlan_routingByBytes: a value NetBird routes by its bytes
// (byteExactAttributes) keeps them in the form the guard compares, like an
// ID; display text is compared in NFC.
func Test_changedAfterPlan_routingByBytes(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		p    path.Path
		kept bool
	}{
		"domain":       {p: path.Root("domain"), kept: true},
		"target path":  {p: path.Root("targets").AtListIndex(0).AtName("path"), kept: true},
		"target host":  {p: path.Root("targets").AtListIndex(0).AtName("host"), kept: true},
		"service name": {p: path.Root("name")},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := canonical(ctx, "netbird_reverse_proxy_service", tc.p, types.StringValue("cafe\u0301"), nil)
			if want := map[bool]string{true: "cafe\u0301", false: "caf\u00e9"}[tc.kept]; !got.Equal(types.StringValue(want)) {
				t.Errorf("expected %q, found %v", want, got)
			}
		})
	}
}
