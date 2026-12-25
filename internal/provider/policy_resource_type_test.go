// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_policyResourceTypes: the table is what NetBird's generated
// ResourceType.Valid takes, by case.
func Test_policyResourceTypes(t *testing.T) {
	known := []api.ResourceType{api.ResourceTypePeer, api.ResourceTypeDomain, api.ResourceTypeHost, api.ResourceTypeSubnet, api.ResourceTypeExitNode}
	for _, k := range known {
		if !policyResourceTypes.accepts(string(k)) {
			t.Errorf("NetBird's resource type %q is missing from policyResourceTypes", k)
		}
	}
	for _, v := range append(slices.Clone(policyResourceTypes.values), "Host", "PEER", "", "network", "review-dst") {
		if got, want := policyResourceTypes.accepts(v), api.ResourceType(v).Valid(); got != want {
			t.Errorf("%q: the table accepts %t, NetBird's ResourceType.Valid %t", v, got, want)
		}
	}
	// A source resource is used only as a peer.
	if !slices.Equal(policySourceResourceTypes.values, []string{string(api.ResourceTypePeer)}) || policySourceResourceTypes.foldCase {
		t.Errorf("expected only peer for a source resource, found %+v", policySourceResourceTypes)
	}
}

// policyRulesWith is a list of one rule with the given resource selectors
// (nil leaves one null) and every other attribute null.
func policyRulesWith(source, destination attr.Value) types.List {
	ruleType := PolicyRuleModel{}.TFType()
	values := map[string]attr.Value{}
	for name, typ := range ruleType.AttrTypes {
		v, err := typ.ValueFromTerraform(context.Background(), tftypes.NewValue(typ.TerraformType(context.Background()), nil))
		if err != nil {
			panic(err)
		}
		values[name] = v
	}
	if source != nil {
		values["source_resource"] = source
	}
	if destination != nil {
		values["destination_resource"] = destination
	}
	return types.ListValueMust(ruleType, []attr.Value{types.ObjectValueMust(ruleType.AttrTypes, values)})
}

func policySelector(typ types.String) attr.Value {
	return types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{"id": types.StringValue("r1"), "type": typ})
}

func policySelectorWithID(id types.String, typ string) attr.Value {
	return types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{"id": id, "type": types.StringValue(typ)})
}

// Test_policyResourceTypeRule (#246): a known null type in a resource
// selector is a problem Create and Update refuse; a destination of a type
// NetBird does not know, and a source that is not a peer, only warn. The
// plan never fails on either. The diagnostics name the attribute in the
// text, are not tied to it (Terraform would print the configuration line,
// with the resource ID), and do not repeat the value.
func Test_policyResourceTypeRule(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	unknownSelector := types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes)
	for _, tc := range []struct {
		name                string
		source, destination attr.Value
		problems, warnings  []string // the attributes the text names, in order
	}{
		{"a source peer", policySelector(types.StringValue("peer")), nil, nil, nil},
		{"a source subnet", policySelector(types.StringValue("subnet")), nil, nil, []string{"rule[0].source_resource.type"}},
		{"a source of another type", policySelector(types.StringValue("review-src")), nil, nil, []string{"rule[0].source_resource.type"}},
		{"a source in another case", policySelector(types.StringValue("Peer")), nil, nil, []string{"rule[0].source_resource.type"}},
		{"a destination host", nil, policySelector(types.StringValue("host")), nil, nil},
		{"a destination subnet", nil, policySelector(types.StringValue("subnet")), nil, nil},
		{"a destination domain", nil, policySelector(types.StringValue("domain")), nil, nil},
		{"a destination peer", nil, policySelector(types.StringValue("peer")), nil, nil},
		{"a destination exit node", nil, policySelector(types.StringValue("exit_node")), nil, nil},
		{"a source exit node", policySelector(types.StringValue("exit_node")), nil, nil, []string{"rule[0].source_resource.type"}},
		{"a destination of another type", nil, policySelector(types.StringValue("review-dst")), nil, []string{"rule[0].destination_resource.type"}},
		{"a destination in another case", nil, policySelector(types.StringValue("Host")), nil, []string{"rule[0].destination_resource.type"}},
		{"a source type left null", policySelector(types.StringNull()), nil, []string{"rule[0].source_resource.type"}, nil},
		{"a destination type left null", nil, policySelector(types.StringNull()), []string{"rule[0].destination_resource.type"}, nil},
		{"a destination exit node without an ID", nil, policySelectorWithID(types.StringNull(), "exit_node"), []string{"rule[0].destination_resource"}, nil},
		{"a destination exit node with an empty ID", nil, policySelectorWithID(types.StringValue(""), "exit_node"), []string{"rule[0].destination_resource"}, nil},
		{"a destination exit node with a blank ID", nil, policySelectorWithID(types.StringValue(" \u00a0"), "exit_node"), []string{"rule[0].destination_resource"}, nil},
		{"a destination exit node known only at apply", nil, policySelectorWithID(types.StringUnknown(), "exit_node"), nil, nil},
		{"a destination host without an ID", nil, policySelectorWithID(types.StringValue(""), "host"), nil, nil},
		{"both sides", policySelector(types.StringNull()), policySelector(types.StringValue("")), []string{"rule[0].source_resource.type"}, []string{"rule[0].destination_resource.type"}},
		{"types known only at apply", policySelector(types.StringUnknown()), policySelector(types.StringUnknown()), nil, nil},
		{"selectors known only at apply", unknownSelector, unknownSelector, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := policyRulesWith(tc.source, tc.destination)
			problems, warnings := policyPlanProblems(rules), policyResourceTypeWarnings(rules)
			check := func(kind string, got diag.Diagnostics, want []string, errs bool) {
				t.Helper()
				if len(got) != len(want) || (got.ErrorsCount() == len(want)) != errs && len(want) > 0 {
					t.Fatalf("expected the %s %v, found %v", kind, want, got)
				}
				for i, d := range got {
					if wp, ok := d.(diag.DiagnosticWithPath); ok && len(wp.Path().Steps()) > 0 {
						t.Errorf("%s tied to %s: Terraform would print the configuration line", kind, wp.Path())
					}
					if !strings.Contains(d.Detail(), want[i]) {
						t.Errorf("expected the %s to name %s, found %v", kind, want[i], d)
					}
					for _, v := range []string{"review-src", "review-dst", "Host", "Peer", "r1"} {
						if strings.Contains(d.Detail(), v) || strings.Contains(d.Summary(), v) {
							t.Errorf("the %s repeats the value: %v", kind, d)
						}
					}
				}
			}
			check("problems", problems, tc.problems, true)
			check("warnings", warnings, tc.warnings, false)
			if warnings.HasError() {
				t.Errorf("a type NetBird stores is not refused: %v", warnings)
			}
			// The plan only warns: about the problems and the types.
			plan := tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
			model := PolicyModel{Id: types.StringUnknown(), Name: types.StringValue("p"), Description: types.StringValue(""), Enabled: types.BoolValue(true),
				SourcePostureChecks: types.ListNull(types.StringType), Rules: rules}
			if d := plan.Set(ctx, &model); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ModifyPlanResponse{Plan: plan}
			(&Policy{}).ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: plan}, &resp)
			if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != len(tc.problems)+len(tc.warnings) {
				t.Errorf("expected %d warnings and no error, found %v", len(tc.problems)+len(tc.warnings), resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if wp, ok := d.(diag.DiagnosticWithPath); ok && len(wp.Path().Steps()) > 0 {
					t.Errorf("plan warning tied to %s", wp.Path())
				}
			}
		})
	}
}

// Test_sourceListedTwice (#243): a planned rule's source group listed twice,
// which ignore_changes on one index can plan, is refused at its later index,
// naming indexes only; an unknown element or list passes, and destinations
// may repeat a group, as NetBird keeps them as given.
func Test_sourceListedTwice(t *testing.T) {
	unknown := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringUnknown(), types.StringValue("g2")})
	for name, tc := range map[string]struct {
		sources, destinations types.List
		want                  []string
	}{
		"each once":         {sources: testStringList("g1", "g2"), destinations: testStringList("g3")},
		"twice":             {sources: testStringList("g2", "g2"), destinations: testStringList("g3"), want: []string{"rule[0].sources[1] is the group at rule[0].sources[0]"}},
		"twice, apart":      {sources: testStringList("g1", "g2", "g1", "g1"), destinations: testStringList("g3"), want: []string{"rule[0].sources[2] is the group at rule[0].sources[0]", "rule[0].sources[3] is the group at rule[0].sources[0]"}},
		"twice, not first":  {sources: testStringList("g1", "g2", "g2"), destinations: testStringList("g3"), want: []string{"rule[0].sources[2] is the group at rule[0].sources[1]"}},
		"unknown element":   {sources: unknown, destinations: testStringList("g3")},
		"unknown list":      {sources: types.ListUnknown(types.StringType), destinations: testStringList("g3")},
		"destination twice": {sources: testStringList("g1"), destinations: testStringList("g3", "g3")},
		"no sources (null)": {sources: types.ListNull(types.StringType), destinations: testStringList("g3")},
	} {
		t.Run(name, func(t *testing.T) {
			rules := types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Sources, r.Destinations = tc.sources, tc.destinations
			})})
			d := policyPlanProblems(rules)
			if len(d) != len(tc.want) || d.ErrorsCount() != len(tc.want) {
				t.Fatalf("expected %v, found %v", tc.want, d)
			}
			for i, e := range d {
				if e.Summary() != sourceListedTwiceSummary || !strings.Contains(e.Detail(), tc.want[i]+" in the plan") || strings.Contains(e.Detail(), "g1") || strings.Contains(e.Detail(), "g2") {
					t.Errorf("unexpected diagnostic %v", e)
				}
				if wp, ok := e.(diag.DiagnosticWithPath); ok && len(wp.Path().Steps()) > 0 {
					t.Errorf("tied to %s: Terraform would print the configuration line", wp.Path())
				}
			}
		})
	}
}
