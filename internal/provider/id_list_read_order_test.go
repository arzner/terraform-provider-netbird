// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_idListsInNetBirdOrder (#243): a refresh takes a list's order from
// NetBird unless the record of the last refresh or verified write backs it,
// that is NetBird's order is the recorded one; without a record, as in a
// state an older version wrote, every list is read in NetBird's order, as
// is a list whose record was written for another order of the state (#254).
// An empty list has no order.
func Test_idListsInNetBirdOrder(t *testing.T) {
	ctx := context.Background()
	a, b := path.Root("a"), path.Root("b")
	live := []idListOrder{{a, []string{"g2", "g1"}}, {b, []string{"g3"}}, {path.Root("empty"), nil}}
	prior := []idListOrder{{a, []string{"g1", "g2"}}, {b, []string{"g3"}}}
	for name, tc := range map[string]struct {
		record []idListOrder
		state  []idListOrder // the state recorded with it, prior when nil
		want   []string
	}{
		"no record":           {want: []string{a.String(), b.String()}},
		"record of the order": {record: live, want: nil},
		"reordered outside":   {record: []idListOrder{{a, []string{"g1", "g2"}}, {b, []string{"g3"}}}, want: []string{a.String()}},
		"another list only":   {record: []idListOrder{{b, []string{"g3"}}}, want: []string{a.String()}},
		"record of an empty":  {record: []idListOrder{{a, nil}, {b, []string{"g3"}}}, want: []string{a.String()}},
		"other state order":   {record: live, state: []idListOrder{{a, []string{"g2", "g1"}}, {b, []string{"g3"}}}, want: []string{a.String()}},
	} {
		t.Run(name, func(t *testing.T) {
			private := fakePrivate{}
			if tc.record != nil {
				state := tc.state
				if state == nil {
					state = prior
				}
				if d := saveIDListOrder(ctx, private, tc.record, state, tfsdk.State{}); d.HasError() {
					t.Fatal(d)
				}
			}
			got, d := idListsInNetBirdOrder(ctx, private, live, prior, tfsdk.State{})
			if d.HasError() {
				t.Fatal(d)
			}
			if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, tc.want) {
				t.Errorf("expected %v read in NetBird's order, found %v", tc.want, keys)
			}
		})
	}
	// A data source or an import has no private state: NetBird's order.
	if got, _ := idListsInNetBirdOrder(ctx, nil, live, prior, tfsdk.State{}); len(got) != 2 {
		t.Errorf("expected both lists in NetBird's order without a private state, found %v", got)
	}
}

// Test_readInNetBirdOrder: only the lists idListsInNetBirdOrder names lose
// their prior value, so the mapping keeps the state's order of the others.
func Test_readInNetBirdOrder(t *testing.T) {
	ctx := context.Background()
	live := []idListOrder{{path.Root("groups"), []string{"g2", "g1"}}, {path.Root("domains"), []string{"b", "a"}}}
	private := fakePrivate{}
	saveIDListOrder(ctx, private, []idListOrder{{path.Root("groups"), []string{"g1", "g2"}}, {path.Root("domains"), []string{"b", "a"}}},
		[]idListOrder{{path.Root("groups"), []string{"g1", "g2"}}, {path.Root("domains"), []string{"a", "b"}}}, tfsdk.State{})
	groups, domains := testStringList("g1", "g2"), testStringList("a", "b")
	if d := readInNetBirdOrder(ctx, private, live, map[string]*types.List{"groups": &groups, "domains": &domains}, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if !groups.IsNull() {
		t.Errorf("expected the reordered groups without a prior value, found %v", groups)
	}
	if !domains.Equal(testStringList("a", "b")) {
		t.Errorf("expected the recorded domains to keep their prior value, found %v", domains)
	}
	if got, _ := apiOrderStringList(ctx, groups, []string{"g2", "g1"}); !got.Equal(testStringList("g2", "g1")) {
		t.Errorf("expected NetBird's order, found %v", got)
	}
}

// Test_policyReadInNetBirdOrder (#243): a policy's refresh reads each of
// source_posture_checks and a rule's sources, destinations, ports and port
// ranges in NetBird's order unless the record backs it.
func Test_policyReadInNetBirdOrder(t *testing.T) {
	ctx := context.Background()
	// in builds the policy with each list in the order of the indexes.
	in := func(i, j int) *api.Policy {
		g := []string{"g1", "g2"}
		pc := []string{"pc1", "pc2"}
		ports := []string{"80", "443"}
		ranges := []api.RulePortRange{{Start: 1000, End: 1999}, {Start: 2000, End: 2999}}
		return &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, SourcePostureChecks: []string{pc[i], pc[j]}, Rules: []api.PolicyRule{{
			Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolTcp,
			Sources: &[]api.GroupMinimum{{Id: g[i]}, {Id: g[j]}}, Destinations: &[]api.GroupMinimum{{Id: g[i]}, {Id: g[j]}},
			Ports: &[]string{ports[i], ports[j]}, PortRanges: &[]api.RulePortRange{ranges[i], ranges[j]},
		}}}
	}
	state := func(t *testing.T) PolicyModel {
		data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.Protocol = types.StringValue("tcp")
			r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
		}))
		if d := policyAPIToTerraform(ctx, in(0, 1), &data); d.HasError() {
			t.Fatal(d)
		}
		return data
	}
	// order is the order data holds each list in: 0 for that of in(0, 1).
	order := func(t *testing.T, data PolicyModel) map[string]int {
		t.Helper()
		rule := listElementObject(data.Rules, 0).Attributes()
		list := func(name string) types.List {
			l, ok := rule[name].(types.List)
			if !ok {
				t.Fatalf("%s is not a list", name)
			}
			return l
		}
		ranges := list("port_ranges")
		if len(ranges.Elements()) == 0 {
			t.Fatal("no port ranges")
		}
		first := map[string]string{
			"source_posture_checks": fmt.Sprint(listIDs(ctx, data.SourcePostureChecks)),
			"sources":               fmt.Sprint(listIDs(ctx, list("sources"))),
			"destinations":          fmt.Sprint(listIDs(ctx, list("destinations"))),
			"ports":                 fmt.Sprint(listIDs(ctx, list("ports"))),
			"port_ranges":           fmt.Sprint(listElementObject(ranges, 0).Attributes()["start"]),
		}
		want := map[string]string{"source_posture_checks": "[pc1 pc2]", "sources": "[g1 g2]", "destinations": "[g1 g2]", "ports": "[80 443]", "port_ranges": "1000"}
		out := map[string]int{}
		for k, v := range first {
			if v != want[k] {
				out[k] = 1
			}
		}
		return out
	}
	all := map[string]int{"source_posture_checks": 1, "sources": 1, "destinations": 1, "ports": 1, "port_ranges": 1}
	for name, tc := range map[string]struct {
		record *api.Policy
		want   map[string]int
	}{
		// Another client reordered every list after the last apply.
		"reordered outside": {record: in(0, 1), want: all},
		// An update only reordered them, which NetBird did not store.
		"order not stored": {record: in(1, 0), want: map[string]int{}},
		// A state an older version wrote.
		"no record": {want: all},
	} {
		t.Run(name, func(t *testing.T) {
			private := fakePrivate{}
			if tc.record != nil {
				saveIDListOrder(ctx, private, policyStoredIDLists(tc.record), policyPriorIDLists(ctx, state(t)), tfsdk.State{})
			}
			data := state(t)
			live := in(1, 0)
			if d := policyReadInNetBirdOrder(ctx, private, live, &data, tfsdk.State{}); d.HasError() {
				t.Fatal(d)
			}
			if d := policyAPIToTerraform(ctx, live, &data); d.HasError() {
				t.Fatal(d)
			}
			if got := order(t, data); !maps.Equal(got, tc.want) {
				t.Errorf("expected the lists in NetBird's order %v, found %v", tc.want, got)
			}
		})
	}
	// One list reordered outside: only that one takes NetBird's order.
	private := fakePrivate{}
	recorded := in(1, 0)
	(*recorded.Rules[0].Ports)[0], (*recorded.Rules[0].Ports)[1] = "80", "443"
	saveIDListOrder(ctx, private, policyStoredIDLists(recorded), policyPriorIDLists(ctx, state(t)), tfsdk.State{})
	data := state(t)
	live := in(1, 0)
	policyReadInNetBirdOrder(ctx, private, live, &data, tfsdk.State{})
	policyAPIToTerraform(ctx, live, &data)
	if got := order(t, data); !maps.Equal(got, map[string]int{"ports": 1}) {
		t.Errorf("expected only the ports in NetBird's order, found %v", got)
	}
	// A policy without rules in the state leaves the rules alone.
	empty := PolicyModel{SourcePostureChecks: testStringList("pc1"), Rules: types.ListNull(PolicyRuleModel{}.TFType())}
	if d := policyReadInNetBirdOrder(ctx, fakePrivate{}, in(1, 0), &empty, tfsdk.State{}); d.HasError() || !empty.SourcePostureChecks.IsNull() || !empty.Rules.IsNull() {
		t.Errorf("expected only source_posture_checks cleared, found %v %v", empty.SourcePostureChecks, d)
	}
}
