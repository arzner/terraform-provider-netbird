// Copyright (c) HashiCorp, Inc.

package provider

import (
	"strings"
	"testing"

	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Test_specCheck_keywords covers #195: keywords the comparison does not
// model, the form of a reference, scalars as written, and when two
// declarations of a property are one. Before it, the keyword, reference and
// required fixtures (items 10 to 13) passed without a finding, and the
// dictionary and item spelling fixtures (items 9, 14, 15) were refused.
func Test_specCheck_keywords(t *testing.T) {
	str := rschema.StringAttribute{Optional: true}
	named := map[string]rschema.Attribute{"name": str}
	hiddenNamed := map[string]rschema.Attribute{"name": str, "hidden": str}
	attrs := func(a map[string]rschema.Attribute) map[string]attrInfo { return schemaMembers(a, nil) }
	listOf := func(members map[string]rschema.Attribute) map[string]attrInfo {
		return attrs(map[string]rschema.Attribute{"x": rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: members}}})
	}
	const body = `
  Body:
    type: object
    properties:
      name: {type: string}
`
	const more = `
  More:
    type: object
    properties:
      hidden: {type: string}
`
	// property is a fixture whose Request has the one property x.
	property := func(x string, extra ...string) string {
		return "\nschemas:\n  Request:\n    type: object\n    properties:\n      x: " + x + strings.Join(extra, "")
	}
	// twice is a fixture whose Request declares x twice, across allOf.
	twice := func(first, second string, extra ...string) string {
		return "\nschemas:\n  Request:\n    allOf:\n" +
			"      - type: object\n        properties:\n          x: " + first + "\n" +
			"      - type: object\n        properties:\n          x: " + second + strings.Join(extra, "")
	}
	ref := func(name string) string { return "{$ref: '#/components/schemas/" + name + "'}" }
	tests := []struct {
		name    string
		fixture string
		attrs   map[string]attrInfo
		want    string // the one finding; none when empty
	}{
		// The keyword list: what the specs use is followed, anything else
		// on a node the walk visits is refused.
		{
			name:    "a keyword outside the list",
			fixture: property("{type: array, maxItems: 3, items: "+ref("Body")+"}", body),
			attrs:   listOf(named),
			want:    `Request.x: cannot follow the keyword "maxItems"`,
		},
		{
			name:    "a vendor extension outside the list",
			fixture: property("{type: string, x-go-type: big.Int}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x: cannot follow the keyword "x-go-type"`,
		},
		{
			name:    "a keyword outside the list in a component the walk does not visit",
			fixture: property("{type: string}", "\n  Unused:\n    type: object\n    maxProperties: 3\n"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
		},
		{
			name:    "the keywords the supported specs use",
			fixture: property("{type: string, description: d, example: e, x-experimental: true, x-omit-from-example: true, enum: [a, b], default: a, format: hostname, pattern: '^a', minLength: 1, maxLength: 9}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
		},
		// Item 12: one form of reference.
		{
			name:    "a reference by bare name",
			fixture: property("{$ref: Body}", body),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
			want:    `Request.x: cannot follow the reference "Body"`,
		},
		{
			name:    "a reference with a base",
			fixture: property("{$id: 'https://example.com/a', $ref: '#/components/schemas/Body'}", body),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
			want:    `Request.x: cannot follow the keyword "$id"`,
		},
		// Items 10, 11 and 13: two declarations merge only when written alike.
		{
			// The second declaration requires hidden, which no attribute models.
			name:    "items declared twice, the second requiring a member",
			fixture: twice("{type: array, items: {type: object}}", "{type: array, items: {type: object, required: [hidden]}}"),
			attrs:   listOf(named),
			want:    "Request.x: cannot follow a property declared twice and not alike",
		},
		{
			// holder twice, its list items differing only in required.
			name: "an enclosing object declared twice, its items differing in required",
			fixture: "\nschemas:\n  Request:\n    allOf:\n" +
				"      - type: object\n        properties:\n          holder: {type: object, properties: {x: {type: array, items: {type: object, properties: {name: {type: string}, hidden: {type: string, readOnly: true}}}}}}\n" +
				"      - type: object\n        properties:\n          holder: {type: object, properties: {x: {type: array, items: {type: object, required: [hidden], properties: {name: {type: string}, hidden: {type: string, readOnly: true}}}}}}\n",
			attrs: attrs(map[string]rschema.Attribute{"holder": rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{
				"x": rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}}}),
			want: "Request.holder: cannot follow a property declared twice and not alike",
		},
		{
			// Decoded, the two constants are one float.
			name:    "a value declared twice with constants that differ beyond float precision",
			fixture: twice("{type: integer, enum: [18446744073709551616]}", "{type: integer, enum: [18446744073709551617]}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.Int64Attribute{Optional: true}}),
			want:    "Request.x: cannot follow a property declared twice and not alike",
		},
		{
			name:    "a value declared twice, alike but for the description",
			fixture: twice("{type: integer, description: one, enum: [18446744073709551616]}", "{type: integer, description: two, enum: [18446744073709551616]}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.Int64Attribute{Optional: true}}),
		},
		{
			// The same text, another tag: a number and a string.
			name:    "a value declared twice, its enum once a number and once a string",
			fixture: twice("{type: string, enum: [1]}", "{type: string, enum: ['1']}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    "Request.x: cannot follow a property declared twice and not alike",
		},
		{
			name:    "an empty reference",
			fixture: property("{$ref: ''}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x: cannot follow the reference ""`,
		},
		// Schema-valued keywords are checked like any schema the walk visits.
		{
			name:    "a keyword outside the list in the names of a map",
			fixture: property("{type: object, propertyNames: {not: {}}, additionalProperties: {type: string}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
			want:    `Request.x: cannot follow the keyword "not"`,
		},
		{
			name:    "a reference to a missing component in the names of a map",
			fixture: property("{type: object, propertyNames: " + ref("Missing") + ", additionalProperties: {type: string}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
			want:    "Missing, which is not in the spec",
		},
		{
			name:    "the names of a map restricted by a pattern",
			fixture: property("{type: object, propertyNames: {type: string, pattern: '^[a-z]+$'}, additionalProperties: {type: string}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
		},
		// Item 9: a declaration that only annotates keeps the other whole.
		{
			name:    "a dictionary of objects declared again with a description",
			fixture: twice(ref("Dict"), "{description: by name}", "\n  Dict:\n    type: object\n    additionalProperties: "+ref("Body"), body),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
		},
		{
			name:    "a description declared again as a dictionary of objects",
			fixture: twice("{description: by name}", ref("Dict"), "\n  Dict:\n    type: object\n    additionalProperties: "+ref("Body"), body),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
		},
		// Items 14 and 15: one equality, what the parts declare.
		{
			name:    "items declared twice, once wrapped in a oneOf of one branch",
			fixture: twice("{type: array, items: "+ref("Body")+"}", "{type: array, items: {oneOf: ["+ref("Body")+"]}}", body),
			attrs:   listOf(named),
		},
		{
			name:    "items declared twice, once wrapped in two allOf of one branch",
			fixture: twice("{type: array, items: "+ref("Body")+"}", "{type: array, items: {allOf: [{allOf: ["+ref("Body")+"]}]}}", body),
			attrs:   listOf(named),
		},
		{
			name:    "items declared twice, inline and in an anyOf of one branch",
			fixture: twice("{type: array, items: {type: object, properties: {name: {type: string}}}}", "{type: array, items: {anyOf: [{type: object, properties: {name: {type: string}}}]}}"),
			attrs:   listOf(named),
		},
		{
			name:    "items declared twice, their allOf parts in another order",
			fixture: twice("{type: array, items: {allOf: ["+ref("Body")+", "+ref("More")+"]}}", "{type: array, items: {allOf: ["+ref("More")+", "+ref("Body")+"]}}", body, more),
			attrs:   listOf(hiddenNamed),
		},
		{
			// Equality follows pure aliases at any depth: the same items.
			name: "items declared twice, a member referring to the component or to an alias of it",
			fixture: twice("{type: array, items: {type: object, properties: {child: "+ref("Body")+"}}}",
				"{type: array, items: {type: object, properties: {child: "+ref("Alias")+"}}}", "\n  Alias:\n    $ref: '#/components/schemas/Body'\n    description: another name", body),
			attrs: listOf(map[string]rschema.Attribute{"child": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
		},
		{
			// An alias with anything beside the reference is a schema of its own.
			name: "items declared twice, a member referring to the component or to a read-only alias of it",
			fixture: twice("{type: array, items: {type: object, properties: {child: "+ref("Frozen")+"}}}",
				"{type: array, items: {type: object, properties: {child: "+ref("Body")+"}}}", "\n  Frozen:\n    $ref: '#/components/schemas/Body'\n    readOnly: true", body),
			attrs: listOf(map[string]rschema.Attribute{"child": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
			want:  "Request.x: cannot follow a property declared twice and not alike",
		},
		{
			// A composition without parts is no valid schema.
			name:    "an empty oneOf",
			fixture: property("{type: string, oneOf: []}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x: cannot follow an empty "oneOf"`,
		},
		{
			name:    "an empty allOf",
			fixture: property("{type: string, allOf: []}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x: cannot follow an empty "allOf"`,
		},
		{
			name:    "items declared twice, one allOf part more",
			fixture: twice("{type: array, items: {allOf: ["+ref("Body")+"]}}", "{type: array, items: {allOf: ["+ref("Body")+", "+ref("More")+"]}}", body, more),
			attrs:   listOf(hiddenNamed),
			want:    "Request.x: cannot follow a property declared twice and not alike",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := specFixtureCheck(t, tt.fixture, tt.attrs)
			switch {
			case tt.want == "" && len(errs) != 0:
				t.Errorf("expected no finding, found %v", errs)
			case tt.want != "" && (len(errs) != 1 || !strings.Contains(errs[0], tt.want)):
				t.Errorf("expected the one finding %q, found %v", tt.want, errs)
			}
		})
	}
}

// Test_specCheck_yamlAliases: the supported specs use no YAML anchor, alias
// or merge key, so a spec with any of them is refused as a whole: an alias
// is read once by the decoder and once by what the spec writes, and the two
// need not agree (#195).
func Test_specCheck_yamlAliases(t *testing.T) {
	str := rschema.StringAttribute{Optional: true}
	attrs := schemaMembers(map[string]rschema.Attribute{"x": str, "name": str}, nil)
	for name, fixture := range map[string]string{
		"an alias as a member name": `
schemas:
  Request:
    type: object
    properties:
      x: {type: string, description: &name hidden}
      *name: {type: string}
`,
		"an aliased keyword": `
schemas:
  Base:
    type: object
    &kw not: {}
  Request:
    type: object
    properties:
      x: {type: string}
`,
		"a merge key": `
schemas:
  Common: &common
    type: string
  Request:
    type: object
    properties:
      x:
        <<: *common
`,
	} {
		t.Run(name, func(t *testing.T) {
			errs := specFixtureCheck(t, fixture, attrs)
			if len(errs) != 1 || !strings.Contains(errs[0], "cannot follow") || !strings.Contains(errs[0], "YAML") {
				t.Errorf("expected the one finding that the spec's YAML anchors cannot be followed, found %v", errs)
			}
		})
	}
}
