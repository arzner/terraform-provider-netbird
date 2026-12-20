// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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
		"planned change, server changed too": {
			plan: func(m *testStaleModel) { m.Name = types.StringValue("b") }, config: func(m *testStaleModel) { m.Name = types.StringValue("b") },
			live: func(m *testStaleModel) { m.Name = types.StringValue("c") }},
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
		"null prior, skipped": {
			plan: func(m *testStaleModel) { m.Description = types.StringNull() }, config: func(m *testStaleModel) { m.Description = types.StringNull() },
			live: func(m *testStaleModel) { m.Description = types.StringValue("e") }, opts: changedAfterPlanOptions{skipNullPrior: true}},
		"checked by the resource": {
			live: func(m *testStaleModel) { m.OwnRules = types.StringValue("q") }, opts: changedAfterPlanOptions{skip: []string{"own_rules"}}},
		"several, sorted": {
			live: func(m *testStaleModel) { m.Name = types.StringValue("c"); m.Tags = tags("z") }, want: []string{"name", "tags"}},
	} {
		t.Run(name, func(t *testing.T) {
			prior, plan, config, live := testStaleBase(), testStaleBase(), testStaleBase(), testStaleBase()
			if name == "null prior, skipped" {
				prior.Description = types.StringNull()
			}
			for _, f := range []struct {
				fn func(*testStaleModel)
				m  *testStaleModel
			}{{tc.plan, &plan}, {tc.config, &config}, {tc.live, &live}} {
				if f.fn != nil {
					f.fn(f.m)
				}
			}
			stale, diags := changedAfterPlan(ctx, testStaleState(t, prior), tfsdk.Plan(testStaleState(t, plan)),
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
