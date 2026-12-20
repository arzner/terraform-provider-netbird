// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"sort"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// nullElementsPending are resources whose own pull requests add the
// validator and remove themselves from here (#175, #182, #183).
var nullElementsPending = map[string]bool{
	"netbird_reverse_proxy_service": true,
	"netbird_user_invite":           true,
	"netbird_reverse_proxy_token":   true,
}

// Test_listsRejectNullElements: every list or set a configuration can set,
// at any nesting level, refuses a null element while planning (#185). An
// element validator skips nulls, so ["a", null] would otherwise reach the
// apply, where it fails after a replacement has deleted the object, or is
// sent as a null list, which can widen what the object applies to.
func Test_listsRejectNullElements(t *testing.T) {
	ctx := context.Background()
	noNullList := listvalidator.NoNullValues().Description(ctx)
	noNullSet := setvalidator.NoNullValues().Description(ctx)
	hasList := func(vs []validator.List) bool {
		for _, v := range vs {
			if v.Description(ctx) == noNullList {
				return true
			}
		}
		return false
	}
	hasSet := func(vs []validator.Set) bool {
		for _, v := range vs {
			if v.Description(ctx) == noNullSet {
				return true
			}
		}
		return false
	}
	var missing []string
	var walkAttrs func(prefix string, attrs map[string]schema.Attribute)
	var walkBlocks func(prefix string, blocks map[string]schema.Block)
	settable := func(a schema.Attribute) bool { return a.IsRequired() || a.IsOptional() }
	walkAttrs = func(prefix string, attrs map[string]schema.Attribute) {
		for name, a := range attrs {
			p := prefix + name
			switch a := a.(type) {
			case schema.ListAttribute:
				if settable(a) && !hasList(a.Validators) {
					missing = append(missing, p)
				}
			case schema.SetAttribute:
				if settable(a) && !hasSet(a.Validators) {
					missing = append(missing, p)
				}
			case schema.ListNestedAttribute:
				if settable(a) && !hasList(a.Validators) {
					missing = append(missing, p)
				}
				walkAttrs(p+".", a.NestedObject.Attributes)
			case schema.SetNestedAttribute:
				if settable(a) && !hasSet(a.Validators) {
					missing = append(missing, p)
				}
				walkAttrs(p+".", a.NestedObject.Attributes)
			case schema.SingleNestedAttribute:
				walkAttrs(p+".", a.Attributes)
			case schema.MapNestedAttribute:
				walkAttrs(p+".", a.NestedObject.Attributes)
			}
		}
	}
	walkBlocks = func(prefix string, blocks map[string]schema.Block) {
		// A block element is never null; its attributes are walked.
		for name, b := range blocks {
			p := prefix + name
			switch b := b.(type) {
			case schema.ListNestedBlock:
				walkAttrs(p+".", b.NestedObject.Attributes)
				walkBlocks(p+".", b.NestedObject.Blocks)
			case schema.SetNestedBlock:
				walkAttrs(p+".", b.NestedObject.Attributes)
				walkBlocks(p+".", b.NestedObject.Blocks)
			case schema.SingleNestedBlock:
				walkAttrs(p+".", b.Attributes)
				walkBlocks(p+".", b.Blocks)
			}
		}
	}
	checked := 0
	for _, newResource := range (&NetBirdProvider{}).Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		if nullElementsPending[meta.TypeName] {
			continue
		}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		walkAttrs(meta.TypeName+".", sch.Schema.Attributes)
		walkBlocks(meta.TypeName+".", sch.Schema.Blocks)
		checked++
	}
	if checked < 20 {
		t.Fatalf("walked only %d resources", checked)
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s accepts a null element; add listvalidator.NoNullValues() or setvalidator.NoNullValues()", m)
	}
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
