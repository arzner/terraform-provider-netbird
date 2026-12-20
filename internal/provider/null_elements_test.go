// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"sort"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	eschema "github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// nullElementsPending are resources whose own pull requests add the
// validator and remove themselves from here; none are pending.
var nullElementsPending = map[string]bool{}

// Test_listsRejectNullElements: every list, set or map a configuration can
// set, at any nesting level, refuses a null element while planning (#185),
// in resources, data source inputs and ephemeral resource inputs. An element validator skips nulls,
// so ["a", null] or { k = null } would otherwise reach the apply, where it
// fails after a replacement has deleted the object, or is sent as a null
// list, which can widen what the object applies to.
func Test_listsRejectNullElements(t *testing.T) {
	ctx := context.Background()
	p := &NetBirdProvider{}
	var missing []string
	checked := 0
	for _, newResource := range p.Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		if nullElementsPending[meta.TypeName] {
			continue
		}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		missing = append(missing, nullElementGaps(ctx, meta.TypeName+".", resourceChildren(sch.Schema.Attributes, sch.Schema.Blocks))...)
		checked++
	}
	for _, newDataSource := range p.DataSources(ctx) {
		d := newDataSource()
		var meta datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		var sch datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sch)
		missing = append(missing, nullElementGaps(ctx, "data."+meta.TypeName+".", dataSourceChildren(sch.Schema.Attributes, sch.Schema.Blocks))...)
		checked++
	}
	for _, newEphemeral := range p.EphemeralResources(ctx) {
		e := newEphemeral()
		var meta ephemeral.MetadataResponse
		e.Metadata(ctx, ephemeral.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		var sch ephemeral.SchemaResponse
		e.Schema(ctx, ephemeral.SchemaRequest{}, &sch)
		missing = append(missing, nullElementGaps(ctx, "ephemeral."+meta.TypeName+".", ephemeralChildren(sch.Schema.Attributes))...)
		checked++
	}
	if checked < 40 {
		t.Fatalf("walked only %d resources and data sources", checked)
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s accepts a null element; add listvalidator, setvalidator or mapvalidator.NoNullValues()", m)
	}
}

// schemaNode is an attribute or block of either schema package, with the
// attributes and blocks nested in it.
type schemaNode struct {
	value    any
	children map[string]schemaNode
}

// nullElementGaps lists the settable lists, sets and maps under nodes that
// lack NoNullValues. Blocks are never null themselves, but are walked.
func nullElementGaps(ctx context.Context, prefix string, nodes map[string]schemaNode) []string {
	noNull := map[string]bool{
		listvalidator.NoNullValues().Description(ctx): true,
		setvalidator.NoNullValues().Description(ctx):  true,
		mapvalidator.NoNullValues().Description(ctx):  true,
	}
	has := func(descriptions []string) bool {
		for _, d := range descriptions {
			if noNull[d] {
				return true
			}
		}
		return false
	}
	var gaps []string
	for name, n := range nodes {
		path := prefix + name
		if a, ok := n.value.(interface {
			IsRequired() bool
			IsOptional() bool
		}); ok && (a.IsRequired() || a.IsOptional()) {
			var descriptions []string
			collection := true
			switch v := n.value.(type) {
			case interface{ ListValidators() []validator.List }:
				for _, x := range v.ListValidators() {
					descriptions = append(descriptions, x.Description(ctx))
				}
			case interface{ SetValidators() []validator.Set }:
				for _, x := range v.SetValidators() {
					descriptions = append(descriptions, x.Description(ctx))
				}
			case interface{ MapValidators() []validator.Map }:
				for _, x := range v.MapValidators() {
					descriptions = append(descriptions, x.Description(ctx))
				}
			default:
				collection = false
			}
			if collection && !has(descriptions) {
				gaps = append(gaps, path)
			}
		}
		gaps = append(gaps, nullElementGaps(ctx, path+".", n.children)...)
	}
	return gaps
}

func ephemeralChildren(attrs map[string]eschema.Attribute) map[string]schemaNode {
	nodes := map[string]schemaNode{}
	for name, a := range attrs {
		n := schemaNode{value: a}
		switch a := a.(type) {
		case eschema.ListNestedAttribute:
			n.children = ephemeralChildren(a.NestedObject.Attributes)
		case eschema.SetNestedAttribute:
			n.children = ephemeralChildren(a.NestedObject.Attributes)
		case eschema.MapNestedAttribute:
			n.children = ephemeralChildren(a.NestedObject.Attributes)
		case eschema.SingleNestedAttribute:
			n.children = ephemeralChildren(a.Attributes)
		}
		nodes[name] = n
	}
	return nodes
}

func resourceChildren(attrs map[string]schema.Attribute, blocks map[string]schema.Block) map[string]schemaNode {
	nodes := map[string]schemaNode{}
	for name, a := range attrs {
		n := schemaNode{value: a}
		switch a := a.(type) {
		case schema.ListNestedAttribute:
			n.children = resourceChildren(a.NestedObject.Attributes, nil)
		case schema.SetNestedAttribute:
			n.children = resourceChildren(a.NestedObject.Attributes, nil)
		case schema.MapNestedAttribute:
			n.children = resourceChildren(a.NestedObject.Attributes, nil)
		case schema.SingleNestedAttribute:
			n.children = resourceChildren(a.Attributes, nil)
		}
		nodes[name] = n
	}
	for name, b := range blocks {
		n := schemaNode{value: b}
		switch b := b.(type) {
		case schema.ListNestedBlock:
			n.children = resourceChildren(b.NestedObject.Attributes, b.NestedObject.Blocks)
		case schema.SetNestedBlock:
			n.children = resourceChildren(b.NestedObject.Attributes, b.NestedObject.Blocks)
		case schema.SingleNestedBlock:
			n.children = resourceChildren(b.Attributes, b.Blocks)
		}
		nodes[name] = n
	}
	return nodes
}

func dataSourceChildren(attrs map[string]dsschema.Attribute, blocks map[string]dsschema.Block) map[string]schemaNode {
	nodes := map[string]schemaNode{}
	for name, a := range attrs {
		n := schemaNode{value: a}
		switch a := a.(type) {
		case dsschema.ListNestedAttribute:
			n.children = dataSourceChildren(a.NestedObject.Attributes, nil)
		case dsschema.SetNestedAttribute:
			n.children = dataSourceChildren(a.NestedObject.Attributes, nil)
		case dsschema.MapNestedAttribute:
			n.children = dataSourceChildren(a.NestedObject.Attributes, nil)
		case dsschema.SingleNestedAttribute:
			n.children = dataSourceChildren(a.Attributes, nil)
		}
		nodes[name] = n
	}
	for name, b := range blocks {
		n := schemaNode{value: b}
		switch b := b.(type) {
		case dsschema.ListNestedBlock:
			n.children = dataSourceChildren(b.NestedObject.Attributes, b.NestedObject.Blocks)
		case dsschema.SetNestedBlock:
			n.children = dataSourceChildren(b.NestedObject.Attributes, b.NestedObject.Blocks)
		case dsschema.SingleNestedBlock:
			n.children = dataSourceChildren(b.Attributes, b.Blocks)
		}
		nodes[name] = n
	}
	return nodes
}

// Test_noNullValues_acceptsOmittedAndUnknown: the validator refuses only a
// known null element. An omitted list, an unknown list and an unknown
// element (a value known only at apply) still plan.
func Test_noNullValues_acceptsOmittedAndUnknown(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		value   types.List
		wantErr bool
	}{
		"omitted":         {types.ListNull(types.StringType), false},
		"unknown list":    {types.ListUnknown(types.StringType), false},
		"unknown element": {types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringUnknown()}), false},
		"null element":    {types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringNull()}), true},
	} {
		t.Run(name, func(t *testing.T) {
			var resp validator.ListResponse
			listvalidator.NoNullValues().ValidateList(ctx, validator.ListRequest{ConfigValue: tc.value}, &resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("expected an error %v, found %v", tc.wantErr, resp.Diagnostics)
			}
		})
	}
}
