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

// Test_policyResourceTypes: the table is what NetBird's ResourceType.Valid
// takes, by case (the generated api.ResourceType has the same values as the
// server's in shared/management/types).
func Test_policyResourceTypes(t *testing.T) {
	known := []api.ResourceType{api.ResourceTypePeer, api.ResourceTypeDomain, api.ResourceTypeHost, api.ResourceTypeSubnet}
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

// Test_policyResourceTypeRule: a resource selector of a type NetBird does
// not route is one problem per selector, without the value; the plan only
// warns about it, and a type known only at apply passes.
func Test_policyResourceTypeRule(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	for _, tc := range []struct {
		name                string
		source, destination attr.Value
		problems            []string // the attributes, in order
	}{
		{"a source peer", policySelector(types.StringValue("peer")), nil, nil},
		{"a source subnet", policySelector(types.StringValue("subnet")), nil, nil},
		{"a source of another type", policySelector(types.StringValue("review-src")), nil, []string{"source_resource"}},
		{"a source in another case", policySelector(types.StringValue("Peer")), nil, []string{"source_resource"}},
		{"a destination host", nil, policySelector(types.StringValue("host")), nil},
		{"a destination subnet", nil, policySelector(types.StringValue("subnet")), nil},
		{"a destination domain", nil, policySelector(types.StringValue("domain")), nil},
		{"a destination peer", nil, policySelector(types.StringValue("peer")), nil},
		{"a destination of another type", nil, policySelector(types.StringValue("review-dst")), []string{"destination_resource"}},
		{"a destination in another case", nil, policySelector(types.StringValue("Host")), []string{"destination_resource"}},
		{"both sides", policySelector(types.StringValue("review-src")), policySelector(types.StringValue("")), []string{"source_resource", "destination_resource"}},
		{"types known only at apply", policySelector(types.StringUnknown()), policySelector(types.StringUnknown()), nil},
		{"selectors known only at apply", types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes), types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := policyRulesWith(tc.source, tc.destination)
			problems := policyPlanProblems(rules)
			if len(problems) != len(tc.problems) || problems.ErrorsCount() != len(tc.problems) {
				t.Fatalf("expected the problems %v, found %v", tc.problems, problems)
			}
			for i, d := range problems {
				for _, v := range []string{"review-src", "review-dst", "Host", "Peer"} {
					if strings.Contains(d.Detail(), v) || strings.Contains(d.Summary(), v) {
						t.Errorf("the problem repeats the value: %v", d)
					}
				}
				wp, ok := d.(diag.DiagnosticWithPath)
				if want := "rule[0]." + tc.problems[i]; !ok || wp.Path().String() != want {
					t.Errorf("expected the problem at %s, found %v", want, d)
				}
			}
			// The plan only warns, once per problem.
			plan := tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
			model := PolicyModel{Id: types.StringUnknown(), Name: types.StringValue("p"), Description: types.StringValue(""), Enabled: types.BoolValue(true),
				SourcePostureChecks: types.ListNull(types.StringType), Rules: rules}
			if d := plan.Set(ctx, &model); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ModifyPlanResponse{Plan: plan}
			(&Policy{}).ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: plan}, &resp)
			if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != len(tc.problems) {
				t.Errorf("expected %d warnings and no error, found %v", len(tc.problems), resp.Diagnostics)
			}
		})
	}
}
