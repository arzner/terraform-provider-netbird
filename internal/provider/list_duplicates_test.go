// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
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

var duplicatesTestSchema = schema.Schema{Attributes: map[string]schema.Attribute{
	"l": schema.ListAttribute{ElementType: types.StringType, Optional: true},
	"auth": schema.SingleNestedAttribute{Optional: true, Attributes: map[string]schema.Attribute{
		"bearer_auth": schema.SingleNestedAttribute{Optional: true, Attributes: map[string]schema.Attribute{
			"distribution_groups": schema.ListAttribute{ElementType: types.StringType, Optional: true},
		}},
	}},
}}

var duplicatesTestLists = []duplicateList{{at: path.Root("l")}, {at: path.Root("auth").AtName("bearer_auth").AtName("distribution_groups")}}

func duplicatesTestPlan(t *testing.T, values map[string]attr.Value) tfsdk.Plan {
	t.Helper()
	ctx := context.Background()
	p := tfsdk.Plan{Schema: duplicatesTestSchema, Raw: tftypes.NewValue(duplicatesTestSchema.Type().TerraformType(ctx), nil)}
	for at, v := range values {
		var target path.Path
		if at == "l" {
			target = path.Root("l")
		} else {
			target = path.Root("auth").AtName("bearer_auth").AtName("distribution_groups")
		}
		if d := p.SetAttribute(ctx, target, v); d.HasError() {
			t.Fatal(d)
		}
	}
	return p
}

func duplicatesTestList(vals ...string) types.List {
	elems := make([]attr.Value, len(vals))
	for i, v := range vals {
		if v == "?" {
			elems[i] = types.StringUnknown()
			continue
		}
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func Test_duplicatesIntroduced(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		plan, prior map[string]attr.Value // prior nil: none
		want        []string              // the index pairs of the errors
	}{
		"no repeat":               {plan: map[string]attr.Value{"l": duplicatesTestList("a", "b")}},
		"repeat on create":        {plan: map[string]attr.Value{"l": duplicatesTestList("a", "b", "a")}, want: []string{"l[2] repeats l[0]"}},
		"repeat replacing b":      {plan: map[string]attr.Value{"l": duplicatesTestList("a", "a")}, prior: map[string]attr.Value{"l": duplicatesTestList("a", "b")}, want: []string{"l[1] repeats l[0]"}},
		"repeat the state holds":  {plan: map[string]attr.Value{"l": duplicatesTestList("a", "a", "c")}, prior: map[string]attr.Value{"l": duplicatesTestList("a", "b", "a")}},
		"one more than the state": {plan: map[string]attr.Value{"l": duplicatesTestList("a", "a", "a")}, prior: map[string]attr.Value{"l": duplicatesTestList("a", "a")}, want: []string{"l[2] repeats l[0]"}},
		"other spelling":          {plan: map[string]attr.Value{"l": duplicatesTestList("caf\u00e9", "cafe\u0301")}},
		"unknown element":         {plan: map[string]attr.Value{"l": duplicatesTestList("a", "?", "?")}},
		"unknown list":            {plan: map[string]attr.Value{"l": types.ListUnknown(types.StringType)}},
		"null nested":             {plan: map[string]attr.Value{"l": duplicatesTestList("a")}},
		"nested repeat":           {plan: map[string]attr.Value{"d": duplicatesTestList("g", "g")}, want: []string{"auth.bearer_auth.distribution_groups[1] repeats auth.bearer_auth.distribution_groups[0]"}},
	} {
		t.Run(name, func(t *testing.T) {
			plan := duplicatesTestPlan(t, tc.plan)
			var prior attributeGetter
			if tc.prior != nil {
				p := duplicatesTestPlan(t, tc.prior)
				prior = tfsdk.State(p)
			}
			diags := duplicatesIntroduced(ctx, plan, prior, duplicatesTestLists)
			if len(diags) != len(tc.want) || diags.ErrorsCount() != len(tc.want) {
				t.Fatalf("expected %d errors, got %v", len(tc.want), diags)
			}
			for i, d := range diags {
				if d.Summary() != duplicateListedTwice || !strings.HasPrefix(d.Detail(), tc.want[i]+".") {
					t.Errorf("unexpected diagnostic %q: %q", d.Summary(), d.Detail())
				}
				for _, v := range []string{`"a"`, `"g"`, " a ", " g "} {
					if strings.Contains(d.Detail(), v) {
						t.Errorf("the diagnostic names a value: %q", d.Detail())
					}
				}
				if !strings.Contains(d.Detail(), "ignore_changes") || !strings.Contains(d.Detail(), "NetBird's order") {
					t.Errorf("the diagnostic lacks the advice: %q", d.Detail())
				}
			}
			warnings := warnDuplicatesIntroduced(ctx, plan, prior, duplicatesTestLists)
			if len(warnings) != len(tc.want) || warnings.WarningsCount() != len(tc.want) {
				t.Errorf("expected %d warnings, got %v", len(tc.want), warnings)
			}
			for i, w := range warnings {
				detail := w.Detail()
				if !strings.HasPrefix(detail, tc.want[i]) {
					t.Errorf("unexpected warning %q", detail)
				}
				if prior == nil {
					// A create's repeat is the configuration's own: no
					// ignore_changes, and nothing is replaced.
					if !strings.Contains(detail, "the configuration lists a value twice, and NetBird stores it as given") ||
						strings.Contains(detail, "ignore_changes") || strings.Contains(detail, "gone") {
						t.Errorf("unexpected warning for a create: %q", detail)
					}
				} else if !strings.Contains(detail, "ignore_changes") || !strings.Contains(detail, "An update stops before writing") {
					t.Errorf("unexpected warning for an update: %q", detail)
				}
			}
		})
	}
}

// Test_duplicateListsCovered checks that each resource the rule covers
// (#254) checks its lists, by the paths of its schema.
func Test_duplicateListsCovered(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		r     resource.Resource
		lists []duplicateList
		want  []string
	}{
		"route":          {&Route{}, routeDuplicateLists, []string{"groups", "peer_groups", "access_control_groups", "domains"}},
		"network router": {&NetworkRouter{}, networkRouterDuplicateLists, []string{"peer_groups"}},
		"group":          {&Group{}, groupDuplicateLists, []string{"resources"}},
		"budget rule":    {&AgentNetworkBudgetRule{}, budgetRuleDuplicateLists, []string{"target_groups", "target_users"}},
		"account":        {&AccountSettings{}, accountSettingsDuplicateLists, []string{"jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups"}},
		"reverse proxy":  {&ReverseProxyService{}, reverseProxyServiceDuplicateLists, []string{"access_groups", "auth.bearer_auth.distribution_groups"}},
	} {
		t.Run(name, func(t *testing.T) {
			if len(tc.lists) != len(tc.want) {
				t.Fatalf("expected %d lists, got %d", len(tc.want), len(tc.lists))
			}
			var sch resource.SchemaResponse
			tc.r.Schema(ctx, resource.SchemaRequest{}, &sch)
			for i, l := range tc.lists {
				if l.at.String() != tc.want[i] {
					t.Errorf("list %d is %s, want %s", i, l.at, tc.want[i])
				}
				a, d := sch.Schema.AttributeAtPath(ctx, l.at)
				if d.HasError() {
					t.Fatalf("%s: %v", l.at, d)
				}
				if _, ok := a.GetType().(types.ListType); !ok {
					t.Errorf("%s is not a list", l.at)
				}
			}
		})
	}
}
