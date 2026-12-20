// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Plural data sources (netbird_policies, netbird_networks, ...) list the
// objects matching their filters, each with the attributes of the singular
// data source, read through its mapping. Their item schema is derived from
// the singular data source's schema rather than written again, so the two
// cannot drift apart.

// itemAttributes returns the attributes, and blocks turned into nested
// attributes, of a singular data source's schema, all computed: the items of
// a plural data source are read, never configured.
func itemAttributes(singular datasource.DataSource) map[string]schema.Attribute {
	var resp datasource.SchemaResponse
	singular.Schema(context.Background(), datasource.SchemaRequest{}, &resp)
	attrs := computedAttributes(resp.Schema.Attributes)
	for name, b := range resp.Schema.Blocks {
		attrs[name] = blockAsAttribute(b)
	}
	return attrs
}

func computedAttributes(attrs map[string]schema.Attribute) map[string]schema.Attribute {
	out := make(map[string]schema.Attribute, len(attrs))
	for name, a := range attrs {
		out[name] = computedAttribute(a)
	}
	return out
}

// computedAttribute is a as a computed-only attribute, without validators,
// which only check configured values.
func computedAttribute(a schema.Attribute) schema.Attribute {
	switch a := a.(type) {
	case schema.StringAttribute:
		return schema.StringAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.BoolAttribute:
		return schema.BoolAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.Int64Attribute:
		return schema.Int64Attribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.Int32Attribute:
		return schema.Int32Attribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.Float64Attribute:
		return schema.Float64Attribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.NumberAttribute:
		return schema.NumberAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType}
	case schema.ListAttribute:
		return schema.ListAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, ElementType: a.ElementType, CustomType: a.CustomType}
	case schema.SetAttribute:
		return schema.SetAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, ElementType: a.ElementType, CustomType: a.CustomType}
	case schema.MapAttribute:
		return schema.MapAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, ElementType: a.ElementType, CustomType: a.CustomType}
	case schema.ObjectAttribute:
		return schema.ObjectAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive, AttributeTypes: a.AttributeTypes, CustomType: a.CustomType}
	case schema.SingleNestedAttribute:
		return schema.SingleNestedAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive,
			Attributes: computedAttributes(a.Attributes), CustomType: a.CustomType}
	case schema.ListNestedAttribute:
		return schema.ListNestedAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive,
			NestedObject: schema.NestedAttributeObject{Attributes: computedAttributes(a.NestedObject.Attributes), CustomType: a.NestedObject.CustomType}, CustomType: a.CustomType}
	case schema.SetNestedAttribute:
		return schema.SetNestedAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive,
			NestedObject: schema.NestedAttributeObject{Attributes: computedAttributes(a.NestedObject.Attributes), CustomType: a.NestedObject.CustomType}, CustomType: a.CustomType}
	case schema.MapNestedAttribute:
		return schema.MapNestedAttribute{MarkdownDescription: a.MarkdownDescription, Computed: true, Sensitive: a.Sensitive,
			NestedObject: schema.NestedAttributeObject{Attributes: computedAttributes(a.NestedObject.Attributes), CustomType: a.NestedObject.CustomType}, CustomType: a.CustomType}
	}
	// A new attribute type has to be added above; a test walks every
	// singular data source the plural ones use.
	panic(fmt.Sprintf("computedAttribute: unsupported attribute type %T", a))
}

// blockAsAttribute turns a block into the computed nested attribute of the
// same type, since a nested attribute cannot hold a block.
func blockAsAttribute(b schema.Block) schema.Attribute {
	switch b := b.(type) {
	case schema.ListNestedBlock:
		return schema.ListNestedAttribute{MarkdownDescription: b.MarkdownDescription, Computed: true,
			NestedObject: schema.NestedAttributeObject{Attributes: blockObjectAttributes(b.NestedObject)}}
	case schema.SetNestedBlock:
		return schema.SetNestedAttribute{MarkdownDescription: b.MarkdownDescription, Computed: true,
			NestedObject: schema.NestedAttributeObject{Attributes: blockObjectAttributes(b.NestedObject)}}
	case schema.SingleNestedBlock:
		attrs := computedAttributes(b.Attributes)
		for name, inner := range b.Blocks {
			attrs[name] = blockAsAttribute(inner)
		}
		return schema.SingleNestedAttribute{MarkdownDescription: b.MarkdownDescription, Computed: true, Attributes: attrs}
	}
	panic(fmt.Sprintf("blockAsAttribute: unsupported block type %T", b))
}

func blockObjectAttributes(o schema.NestedBlockObject) map[string]schema.Attribute {
	attrs := computedAttributes(o.Attributes)
	for name, inner := range o.Blocks {
		attrs[name] = blockAsAttribute(inner)
	}
	return attrs
}

// pluralItems keeps the objects keep accepts, sorts them by ID (the API
// lists them in no defined order, so an unchanged account gives the same
// list, and the same index, on every read), and maps each through the
// singular data source's mapping. It returns the items and their IDs.
func pluralItems[A any, M any](ctx context.Context, objects []A, keep func(*A) bool, id func(*A) string,
	mapItem func(context.Context, *A, *M) diag.Diagnostics) ([]M, types.List, diag.Diagnostics) {
	var ret diag.Diagnostics
	kept := make([]*A, 0, len(objects))
	for i := range objects {
		if keep(&objects[i]) {
			kept = append(kept, &objects[i])
		}
	}
	slices.SortFunc(kept, func(a, b *A) int { return compareIDs(id(a), id(b)) })
	items := make([]M, len(kept))
	ids := make([]string, len(kept))
	for i, o := range kept {
		ids[i] = id(o)
		ret.Append(mapItem(ctx, o, &items[i])...)
	}
	l, d := types.ListValueFrom(ctx, types.StringType, ids)
	ret.Append(d...)
	return items, l, ret
}

// stringOrEmpty is *s, or "" for nil.
func stringOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
