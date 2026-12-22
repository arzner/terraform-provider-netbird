// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A rule's ports and port ranges are lists NetBird keeps in the order given
// (#243): they are read as the policy's ID lists are (#242), in the state's
// order when it holds the same elements and in NetBird's order otherwise,
// recorded by position for the changed-after-plan check, and an update that
// only reorders them warns that NetBird kept the previous order.

// portRanges is a list of port ranges, each given as start and end.
func portRanges(bounds ...int32) types.List {
	rangeType := PolicyRulePortRangeModel{}.TFType()
	elems := []attr.Value{}
	for i := 0; i+1 < len(bounds); i += 2 {
		elems = append(elems, types.ObjectValueMust(rangeType.AttrTypes, map[string]attr.Value{
			"start": types.Int32Value(bounds[i]), "end": types.Int32Value(bounds[i+1]),
		}))
	}
	return types.ListValueMust(rangeType, elems)
}

// apiPortRanges is portRanges as NetBird answers them.
func apiPortRanges(bounds ...int) *[]api.RulePortRange {
	var out []api.RulePortRange
	for i := 0; i+1 < len(bounds); i += 2 {
		out = append(out, api.RulePortRange{Start: bounds[i], End: bounds[i+1]})
	}
	return &out
}

// portRule is a rule of the state or plan with ports and port ranges.
func portRule(ports, ranges types.List) attr.Value {
	return types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
		"id": types.StringValue("r1"), "name": types.StringValue("r"), "description": types.StringNull(),
		"action": types.StringValue("accept"), "protocol": types.StringValue("tcp"),
		"ports": ports, "port_ranges": ranges,
		"enabled": types.BoolValue(true), "bidirectional": types.BoolValue(true),
		"sources": strList("g1"), "source_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
		"destinations": strList("g2"), "destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
		"authorized_groups": types.MapNull(types.ListType{ElemType: types.StringType}),
	})
}

func Test_policyAPIToTerraform_portOrder(t *testing.T) {
	ctx := context.Background()
	nullPorts, nullRanges := types.ListNull(types.StringType), types.ListNull(PolicyRulePortRangeModel{}.TFType())
	for name, tc := range map[string]struct {
		prior                    types.List // the rules of the state; null for an import
		ports                    *[]string
		ranges                   *[]api.RulePortRange
		wantPorts, wantRanges    types.List
		wantDSPorts, wantDSRange types.List
	}{
		"import reads NetBird's order": {
			prior: types.ListNull(PolicyRuleModel{}.TFType()), ports: &[]string{"8080", "443"},
			wantPorts: strList("8080", "443"), wantRanges: nullRanges, wantDSPorts: strList("443", "8080"), wantDSRange: nullRanges,
		},
		"import reads NetBird's order of the ranges": {
			prior: types.ListNull(PolicyRuleModel{}.TFType()), ranges: apiPortRanges(9000, 9100, 8000, 8080),
			wantPorts: nullPorts, wantRanges: portRanges(9000, 9100, 8000, 8080), wantDSPorts: nullPorts, wantDSRange: portRanges(8000, 8080, 9000, 9100),
		},
		"same ports keep the state's order": {
			prior: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(strList("443", "8080"), nullRanges)}),
			ports: &[]string{"8080", "443"}, wantPorts: strList("443", "8080"), wantRanges: nullRanges,
			wantDSPorts: strList("443", "8080"), wantDSRange: nullRanges,
		},
		"same ranges keep the state's order": {
			prior:  types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(nullPorts, portRanges(8000, 8080, 9000, 9100))}),
			ranges: apiPortRanges(9000, 9100, 8000, 8080), wantPorts: nullPorts, wantRanges: portRanges(8000, 8080, 9000, 9100),
			wantDSPorts: nullPorts, wantDSRange: portRanges(8000, 8080, 9000, 9100),
		},
		"other ports read NetBird's order, not sorted": {
			prior: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(strList("443", "8080"), nullRanges)}),
			ports: &[]string{"8443", "22", "443"}, wantPorts: strList("8443", "22", "443"), wantRanges: nullRanges,
			wantDSPorts: strList("22", "443", "8443"), wantDSRange: nullRanges,
		},
		"other ranges read NetBird's order, not sorted": {
			prior:  types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(nullPorts, portRanges(8000, 8080))}),
			ranges: apiPortRanges(9000, 9100, 7000, 7100), wantPorts: nullPorts, wantRanges: portRanges(9000, 9100, 7000, 7100),
			wantDSPorts: nullPorts, wantDSRange: portRanges(7000, 7100, 9000, 9100),
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy := &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
				Id: valPtr("r1"), Name: "r", Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolTcp, Enabled: true,
				Ports: tc.ports, PortRanges: tc.ranges,
			}}}
			read := func(convert func(context.Context, *api.Policy, *PolicyModel) diag.Diagnostics, prior types.List) PolicyRuleModel {
				t.Helper()
				data := PolicyModel{Rules: prior, SourcePostureChecks: types.ListNull(types.StringType)}
				if d := convert(ctx, policy, &data); d.HasError() {
					t.Fatal(d)
				}
				var rules []PolicyRuleModel
				if d := data.Rules.ElementsAs(ctx, &rules, false); d.HasError() || len(rules) != 1 {
					t.Fatalf("%v %v", d, rules)
				}
				return rules[0]
			}
			got := read(policyAPIToTerraform, tc.prior)
			if !got.Ports.Equal(tc.wantPorts) || !got.PortRanges.Equal(tc.wantRanges) {
				t.Errorf("the resource read ports %v and port_ranges %v, want %v and %v", got.Ports, got.PortRanges, tc.wantPorts, tc.wantRanges)
			}
			ds := read(policyDataSourceAPIToTerraform, types.ListNull(PolicyRuleModel{}.TFType()))
			if !ds.Ports.Equal(tc.wantDSPorts) || !ds.PortRanges.Equal(tc.wantDSRange) {
				t.Errorf("the data source read ports %v and port_ranges %v, want them sorted: %v and %v", ds.Ports, ds.PortRanges, tc.wantDSPorts, tc.wantDSRange)
			}
		})
	}
}

// Test_policyIDLists_ports: the record, the request and the state name a
// rule's ports and port ranges at their paths, in their order, a range as
// start-end, so the record compares them by position.
func Test_policyIDLists_ports(t *testing.T) {
	ctx := context.Background()
	at := path.Root("rule").AtListIndex(0)
	want := map[string][]string{
		at.AtName("ports").String():       {"8080", "443"},
		at.AtName("port_ranges").String(): {"9000-9100", "8000-8080"},
	}
	check := func(source string, lists []idListOrder) {
		t.Helper()
		for p, ids := range want {
			found := false
			for _, l := range lists {
				if l.at.String() == p {
					found = true
					if !slices.Equal(l.ids, ids) {
						t.Errorf("%s: %s is %v, want %v", source, p, l.ids, ids)
					}
				}
			}
			if !found {
				t.Errorf("%s: no list at %s", source, p)
			}
		}
	}
	check("stored", policyStoredIDLists(&api.Policy{Rules: []api.PolicyRule{{
		Ports: &[]string{"8080", "443"}, PortRanges: apiPortRanges(9000, 9100, 8000, 8080),
	}}}))
	check("request", policyRequestIDLists(api.PolicyUpdate{Rules: []api.PolicyRuleUpdate{{
		Ports: &[]string{"8080", "443"}, PortRanges: apiPortRanges(9000, 9100, 8000, 8080),
	}}}))
	check("state", policyPriorIDLists(ctx, PolicyModel{
		SourcePostureChecks: types.ListNull(types.StringType),
		Rules:               types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(strList("8080", "443"), portRanges(9000, 9100, 8000, 8080))}),
	}))
	// A rule without ports is recorded as an empty list, as NetBird stores
	// an empty list as none.
	for _, l := range policyStoredIDLists(&api.Policy{Rules: []api.PolicyRule{{}}}) {
		if (l.at.Equal(at.AtName("ports")) || l.at.Equal(at.AtName("port_ranges"))) && len(l.ids) != 0 {
			t.Errorf("a rule without ports records %v at %s", l.ids, l.at)
		}
	}
	// A reorder of the ports after the plan stops the update.
	live := policyStoredIDLists(&api.Policy{Rules: []api.PolicyRule{{Ports: &[]string{"443", "8080"}, PortRanges: apiPortRanges(9000, 9100, 8000, 8080)}}})
	recorded := policyStoredIDLists(&api.Policy{Rules: []api.PolicyRule{{Ports: &[]string{"8080", "443"}, PortRanges: apiPortRanges(9000, 9100, 8000, 8080)}}})
	private := fakePrivate{}
	if d := saveIDListOrder(ctx, private, recorded, recorded, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	var diags diag.Diagnostics
	if !idListsChangedAfterPlan(ctx, private, "policy", live, recorded, tfsdk.State{}, &diags) {
		t.Error("a reorder of the ports after the plan did not stop the update")
	}
}

// Test_policy_portReorderWarning: an update that only reorders a rule's
// ports or port ranges reads the policy back and warns when NetBird kept the
// previous order, as for its ID lists.
func Test_policy_portReorderWarning(t *testing.T) {
	ctx := context.Background()
	at := path.Root("rule").AtListIndex(0)
	policy := func(ports []string, ranges []int) map[string]any {
		rule := map[string]any{
			"id": "r1", "name": "r", "action": "accept", "protocol": "tcp", "enabled": true, "bidirectional": true,
			"sources":      []map[string]any{{"id": "g1", "name": "g1", "peers_count": 0}},
			"destinations": []map[string]any{{"id": "g2", "name": "g2", "peers_count": 0}},
		}
		if ports != nil {
			rule["ports"] = ports
		}
		if ranges != nil {
			var rs []map[string]any
			for i := 0; i+1 < len(ranges); i += 2 {
				rs = append(rs, map[string]any{"start": ranges[i], "end": ranges[i+1]})
			}
			rule["port_ranges"] = rs
		}
		return map[string]any{"id": "p1", "name": "p", "enabled": true, "rules": []map[string]any{rule}}
	}
	type lists struct {
		ports  []string
		ranges []int
	}
	nullRanges := types.ListNull(PolicyRulePortRangeModel{}.TFType())
	tfLists := func(l lists) (types.List, types.List) {
		ports, ranges := types.ListNull(types.StringType), nullRanges
		if l.ports != nil {
			ports = strList(l.ports...)
		}
		if l.ranges != nil {
			b := make([]int32, len(l.ranges))
			for i, v := range l.ranges {
				b[i] = int32(v)
			}
			ranges = portRanges(b...)
		}
		return ports, ranges
	}
	for name, tc := range map[string]struct {
		state, plan, stored lists
		want                []path.Path
	}{
		"ports not stored": {
			state: lists{ports: []string{"8080", "443"}}, plan: lists{ports: []string{"443", "8080"}},
			stored: lists{ports: []string{"8080", "443"}}, want: []path.Path{at.AtName("ports")},
		},
		"ranges not stored": {
			state: lists{ranges: []int{9000, 9100, 8000, 8080}}, plan: lists{ranges: []int{8000, 8080, 9000, 9100}},
			stored: lists{ranges: []int{9000, 9100, 8000, 8080}}, want: []path.Path{at.AtName("port_ranges")},
		},
		"ports stored": {
			state: lists{ports: []string{"8080", "443"}}, plan: lists{ports: []string{"443", "8080"}},
			stored: lists{ports: []string{"443", "8080"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, reads := reorderServer(t, policy(tc.state.ports, tc.state.ranges), policy(tc.stored.ports, tc.stored.ranges), func(body map[string]any) any {
				rules, _ := body["rules"].([]any)
				rule, _ := rules[0].(map[string]any)
				var ports []string
				if list, ok := rule["ports"].([]any); ok {
					for _, e := range list {
						s, _ := e.(string)
						ports = append(ports, s)
					}
				}
				var ranges []int
				if list, ok := rule["port_ranges"].([]any); ok {
					for _, e := range list {
						m, _ := e.(map[string]any)
						s, _ := m["start"].(float64)
						en, _ := m["end"].(float64)
						ranges = append(ranges, int(s), int(en))
					}
				}
				return policy(ports, ranges)
			})
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			model := func(l lists) PolicyModel {
				ports, ranges := tfLists(l)
				return PolicyModel{
					Id: types.StringValue("p1"), Name: types.StringValue("p"), Description: types.StringNull(), Enabled: types.BoolValue(true),
					SourcePostureChecks: types.ListNull(types.StringType),
					Rules:               types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{portRule(ports, ranges)}),
				}
			}
			plan := tfsdk.Plan{Schema: sch.Schema}
			state := tfsdk.State{Schema: sch.Schema}
			if d := plan.Set(ctx, model(tc.plan)); d.HasError() {
				t.Fatal(d)
			}
			if d := state.Set(ctx, model(tc.state)); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan.Raw}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update failed: %v", resp.Diagnostics)
			}
			if *reads == 0 {
				t.Error("the update did not read the policy back")
			}
			if got := orderWarnings(t, resp.Diagnostics, "netbird_policy", []path.Path{at.AtName("ports"), at.AtName("port_ranges")},
				"8080", "9000"); !slices.EqualFunc(got, tc.want, path.Path.Equal) {
				t.Errorf("expected warnings at %v, found %v", tc.want, got)
			}
		})
	}
}
