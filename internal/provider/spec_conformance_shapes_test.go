// Copyright (c) HashiCorp, Inc.

package provider

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"go.yaml.in/yaml/v3"
)

// specCustomList is a custom list type, as a provider defines one by
// embedding the basetypes type.
type specCustomList struct{ basetypes.ListType }

// Test_specCheck_shapes compares the structure of a property with that of
// its attribute before any member: one value, an object, an object with
// members under any name, an array or a map, through their items and values
// (#149). The attributes come from real schema types. Every fixture with a
// finding passed without one before; the others must pass.
func Test_specCheck_shapes(t *testing.T) {
	str := rschema.StringAttribute{Optional: true}
	named := map[string]rschema.Attribute{"name": str}
	attrs := func(a map[string]rschema.Attribute) map[string]attrInfo { return schemaMembers(a, nil) }
	blocks := func(b map[string]rschema.Block) map[string]attrInfo { return schemaMembers(nil, b) }
	listBlock := rschema.ListNestedBlock{NestedObject: rschema.NestedBlockObject{Attributes: named}}
	const body = `
  Body:
    type: object
    properties:
      name: {type: string}
`
	const text = `
  Text:
    type: string
`
	const open = `
  Open:
    type: object
    additionalProperties: true
`
	const ref = `
  Ref:
    type: object
    properties:
      id: {type: string}
`
	// property is a fixture whose Request has the one property x.
	property := func(x string, more ...string) string {
		return "\nschemas:\n  Request:\n    type: object\n    properties:\n      x: " + x + strings.Join(more, "")
	}
	// twice is a fixture whose Request declares x twice, across allOf.
	twice := func(first, second string, more ...string) string {
		return "\nschemas:\n  Request:\n    allOf:\n" +
			"      - type: object\n        properties:\n          x: " + first + "\n" +
			"      - type: object\n        properties:\n          x: " + second + strings.Join(more, "")
	}
	tests := []struct {
		name      string
		fixture   string
		flatten   map[string]string
		attrs     map[string]attrInfo
		projected map[string]string
		nested    []string // specNestedFlattened entries
		want      string   // the one finding; none when empty
	}{
		// #149, items 1 and 7: items beside named members.
		{
			name:    "named members beside an array in a nested allOf",
			fixture: property("{allOf: [{$ref: '#/components/schemas/Items'}, {properties: {hidden: {type: string}}}]}", "\n  Items:\n    items: {$ref: '#/components/schemas/Body'}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow named members beside an array's items",
		},
		{
			name:    "named members beside an array, written directly",
			fixture: property("{$ref: '#/components/schemas/Hidden', items: {$ref: '#/components/schemas/Body'}}", "\n  Hidden:\n    type: object\n    properties:\n      hidden: {type: string}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow named members beside an array's items",
		},
		// #149, item 2, and the projection of finding 2.
		{
			name:      "a projection of an array of objects to one value",
			fixture:   property("{type: array, items: {$ref: '#/components/schemas/Ref'}}", ref),
			attrs:     attrs(map[string]rschema.Attribute{"x": str}),
			projected: map[string]string{"Request.x": "id"},
			want:      `Request.x is an array of (a single value) in the spec but "x" holds a single value`,
		},
		{
			name:      "a projection of an array of objects to a list of lists",
			fixture:   property("{type: array, items: {$ref: '#/components/schemas/Ref'}}", ref),
			attrs:     attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.ListType{ElemType: types.StringType}}}),
			projected: map[string]string{"Request.x": "id"},
			want:      `Request.x is an array of (a single value) in the spec but "x" holds an array of (an array of (a single value))`,
		},
		{
			name:      "a projection of an array of objects to a list of values",
			fixture:   property("{type: array, items: {$ref: '#/components/schemas/Ref'}}", ref),
			attrs:     attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.StringType}}),
			projected: map[string]string{"Request.x": "id"},
		},
		// #149, items 3 and 5, and finding 1: the structure itself.
		{
			name:    "an open object under a single-value attribute",
			fixture: property("{type: object, additionalProperties: true}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x is an object with members under any name in the spec but "x" holds a single value`,
		},
		{
			name:    "an array of single values against a list of objects",
			fixture: property("{type: array, items: {type: string}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
			want:    `Request.x is an array of (a single value) in the spec but "x" holds an array of (an object)`,
		},
		{
			name:    "a single value against an object",
			fixture: property("{type: string}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
			want:    `Request.x is a single value in the spec but "x" holds an object`,
		},
		{
			name:    "a single value behind a reference against an object",
			fixture: property("{$ref: '#/components/schemas/Text'}", text),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.SingleNestedAttribute{Optional: true, Attributes: named}}),
			want:    `Request.x is a single value in the spec but "x" holds an object`,
		},
		{
			name:    "items behind a reference to a single value against a list of objects",
			fixture: property("{type: array, items: {$ref: '#/components/schemas/Text'}}", text),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
			want:    `Request.x is an array of (a single value) in the spec but "x" holds an array of (an object)`,
		},
		{
			name:    "map values behind a reference to a single value against a map of objects",
			fixture: property("{type: object, additionalProperties: {$ref: '#/components/schemas/Text'}}", text),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
			want:    `Request.x is a map of (a single value) in the spec but "x" holds a map of (an object)`,
		},
		{
			name:    "a single object against a list of objects, nothing spread over it",
			fixture: property("{$ref: '#/components/schemas/Body'}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    `Request.x is an object in the spec but "x" holds an array of (an object)`,
		},
		// Finding 2: what the items and values of a collection hold.
		{
			name:    "inline open items against a list of values",
			fixture: property("{type: array, items: {type: object, additionalProperties: true}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.StringType}}),
			want:    `Request.x is an array of (an object with members under any name) in the spec but "x" holds an array of (a single value)`,
		},
		{
			name:    "open items behind a reference against a list of maps",
			fixture: property("{type: array, items: {$ref: '#/components/schemas/Open'}}", open),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.MapType{ElemType: types.StringType}}}),
		},
		{
			name:    "inline open values against a map of values",
			fixture: property("{type: object, additionalProperties: {type: object, additionalProperties: true}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
			want:    `Request.x is a map of (an object with members under any name) in the spec but "x" holds a map of (a single value)`,
		},
		{
			name:    "open values behind a reference against a map of maps",
			fixture: property("{type: object, additionalProperties: {$ref: '#/components/schemas/Open'}}", open),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.MapType{ElemType: types.StringType}}}),
		},
		// Item 3: an open object alike inline and by reference.
		{
			name:    "an inline open object against a map",
			fixture: property("{type: object, additionalProperties: true}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
		},
		{
			name:    "an open object behind a reference against a map",
			fixture: property("{$ref: '#/components/schemas/Open'}", open),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.MapAttribute{Optional: true, ElementType: types.StringType}}),
		},
		{
			name:    "an open object behind a reference against a single value",
			fixture: property("{$ref: '#/components/schemas/Open'}", open),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x is an object with members under any name in the spec but "x" holds a single value`,
		},
		// #149, item 8, and finding 3: an array and a map in one property.
		{
			// A map of Body in Terraform: merged, the two declarations read as one.
			name: "a property declared as an array and again as a map",
			fixture: twice("{type: array, items: {$ref: '#/components/schemas/Body'}}",
				"{type: object, additionalProperties: {$ref: '#/components/schemas/Body'}}", body),
			attrs: attrs(map[string]rschema.Attribute{"x": rschema.MapNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: named}}}),
			want:  "Request.x: cannot follow a property declared as an array and again as a map",
		},
		{
			name:    "a property declared as an array and again as an open object",
			fixture: twice("{type: array, items: {$ref: '#/components/schemas/Body'}}", "{type: object, additionalProperties: True}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow a property declared as an array and again as a map",
		},
		{
			name:    "a property declared as an open object and again as an array",
			fixture: twice("{type: object, additionalProperties: True}", "{type: array, items: {$ref: '#/components/schemas/Body'}}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow a property declared as an array and again as a map",
		},
		{
			name:    "items and an open object in two allOf parts",
			fixture: property("{allOf: [{items: {$ref: '#/components/schemas/Body'}}, {additionalProperties: True}]}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow members under any name (additionalProperties) beside named members or items",
		},
		{
			name:    "an open object and items in two allOf parts",
			fixture: property("{allOf: [{additionalProperties: True}, {items: {$ref: '#/components/schemas/Body'}}]}", body),
			attrs:   blocks(map[string]rschema.Block{"x": listBlock}),
			want:    "Request.x: cannot follow members under any name (additionalProperties) beside named members or items",
		},
		// Finding 4: a declaration that only annotates takes nothing away.
		{
			name:    "an open object declared again with a description",
			fixture: twice("{type: object, additionalProperties: true}", "{description: any labels}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x is an object with members under any name in the spec but "x" holds a single value`,
		},
		{
			name:    "a description declared again as an open object",
			fixture: twice("{description: any labels}", "{type: object, additionalProperties: true}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": str}),
			want:    `Request.x is an object with members under any name in the spec but "x" holds a single value`,
		},
		// #149, item 4, and finding 3: what the flattening path checks.
		{
			// Other.hidden is checked nowhere: only Child is flattened.
			name:    "a flattened property that is also an array",
			fixture: property("{type: array, $ref: '#/components/schemas/Child', items: {$ref: '#/components/schemas/Other'}}", "\n  Child:\n    type: object\n  Other:\n    type: object\n    properties:\n      hidden: {type: string}"),
			flatten: map[string]string{"x": "Child"},
			want:    "cannot follow Request.x: an array of (an object) on the flattening path",
		},
		{
			name:    "a flattened empty object beside members under any name",
			fixture: property("{$ref: '#/components/schemas/Child', additionalProperties: true}", "\n  Child:\n    type: object"),
			flatten: map[string]string{"x": "Child"},
			want:    "cannot follow Request.x: an object with members under any name on the flattening path",
		},
		// Finding 5: an array spread over a block needs a list of its items.
		{
			name:    "an array spread over a single nested block",
			fixture: property("{$ref: '#/components/schemas/Check'}", process),
			attrs:   blocks(map[string]rschema.Block{"x": rschema.SingleNestedBlock{Attributes: map[string]rschema.Attribute{"path": str}}}),
			nested:  []string{"Check.processes"},
			want:    `Check.processes is listed in specNestedFlattened, so "x" holds its items, but "x" holds an object`,
		},
		{
			name:    "an array spread over a list block",
			fixture: property("{$ref: '#/components/schemas/Check'}", process),
			attrs:   blocks(map[string]rschema.Block{"x": rschema.ListNestedBlock{NestedObject: rschema.NestedBlockObject{Attributes: map[string]rschema.Attribute{"path": str}}}}),
			nested:  []string{"Check.processes"},
		},
		// Finding 6: the shape comes from the type, whatever schema struct holds it.
		{
			name:    "an array against a pointer to a list block",
			fixture: property("{type: array, items: {$ref: '#/components/schemas/Body'}}", body),
			attrs:   blocks(map[string]rschema.Block{"x": &rschema.ListNestedBlock{NestedObject: rschema.NestedBlockObject{Attributes: named}}}),
		},
		{
			name:    "an array against a pointer to a set block",
			fixture: property("{type: array, items: {$ref: '#/components/schemas/Body'}}", body),
			attrs:   blocks(map[string]rschema.Block{"x": &rschema.SetNestedBlock{NestedObject: rschema.NestedBlockObject{Attributes: named}}}),
		},
		{
			name:    "an object against a pointer to a list block",
			fixture: property("{$ref: '#/components/schemas/Body'}", body),
			attrs:   blocks(map[string]rschema.Block{"x": &rschema.ListNestedBlock{NestedObject: rschema.NestedBlockObject{Attributes: named}}}),
			want:    `Request.x is an object in the spec but "x" holds an array of (an object)`,
		},
		{
			name:    "an array of values against a custom list type",
			fixture: property("{type: array, items: {type: string}}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.StringType, CustomType: specCustomList{basetypes.ListType{ElemType: types.StringType}}}}),
		},
		{
			name:    "a single value against a custom list type",
			fixture: property("{type: string}"),
			attrs:   attrs(map[string]rschema.Attribute{"x": rschema.ListAttribute{Optional: true, ElementType: types.StringType, CustomType: specCustomList{basetypes.ListType{ElemType: types.StringType}}}}),
			want:    `Request.x is a single value in the spec but "x" holds an array of (a single value)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, member := range tt.projected {
				specProjected[key] = member
				defer delete(specProjected, key)
			}
			for _, key := range tt.nested {
				specNestedFlattened[key] = true
				defer delete(specNestedFlattened, key)
			}
			errs := specFixtureCheckFlattened(t, tt.fixture, "Request", tt.flatten, tt.attrs, false)
			switch {
			case tt.want == "" && len(errs) != 0:
				t.Errorf("expected no finding, found %v", errs)
			case tt.want != "" && (len(errs) != 1 || !strings.Contains(errs[0], tt.want)):
				t.Errorf("expected the one finding %q, found %v", tt.want, errs)
			}
		})
	}
}

// process is a fixture component Check whose array processes the provider
// spreads over the block that models Check.
const process = `
  Check:
    type: object
    properties:
      processes:
        type: array
        items: {$ref: '#/components/schemas/Process'}
  Process:
    type: object
    properties:
      path: {type: string}
`

// Test_typeShape classifies Terraform types by what they hold, custom types
// included.
func Test_typeShape(t *testing.T) {
	for _, tt := range []struct {
		typ  attr.Type
		want string
	}{
		{types.StringType, "a single value"},
		{types.ObjectType{}, "an object"},
		{types.SetType{ElemType: types.ObjectType{}}, "an array of (an object)"},
		{types.MapType{ElemType: types.ListType{ElemType: types.StringType}}, "a map of (an array of (a single value))"},
		{specCustomList{basetypes.ListType{ElemType: types.StringType}}, "an array of (a single value)"},
	} {
		if got := typeShape(tt.typ).String(); got != tt.want {
			t.Errorf("%T: expected %q, found %q", tt.typ, tt.want, got)
		}
	}
}

// specHasMember reports whether a request schema of the spec has a member,
// for tests that adapt to the server's NetBird line. It resolves the schema as
// the comparison does, root included: properties alone would read a root
// alias as the schema it names and miss what stands beside it.
func (s openAPISpec) specHasMember(schema, member string) (bool, error) {
	props, err := s.request(schema, false)
	if err != nil {
		return false, err
	}
	_, ok := props[member]
	return ok, nil
}

// Test_specHasMember: a root alias with siblings the comparison does not
// follow is refused, not read as the schema it names (#149).
func Test_specHasMember(t *testing.T) {
	spec := func(fixture string) openAPISpec {
		var doc struct {
			Schemas map[string]schemaDoc `yaml:"schemas"`
		}
		if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
			t.Fatal(err)
		}
		return openAPISpec{schemas: doc.Schemas}
	}
	plain := spec(`
schemas:
  Settings:
    $ref: '#/components/schemas/Base'
  Base:
    type: object
    properties:
      mode: {type: string}
`)
	if has, err := plain.specHasMember("Settings", "mode"); err != nil || !has {
		t.Errorf("an alias of a schema with the member: expected true, found %v, %v", has, err)
	}
	if has, err := plain.specHasMember("Settings", "other"); err != nil || has {
		t.Errorf("a member the schema lacks: expected false, found %v, %v", has, err)
	}
	// The member is declared beside the alias, under if/then.
	conditional := spec(`
schemas:
  Settings:
    $ref: '#/components/schemas/Base'
    if: {properties: {kind: {const: pq}}}
    then:
      properties:
        pq_mlkem_mode: {type: string}
  Base:
    type: object
    properties:
      kind: {type: string}
`)
	if has, err := conditional.specHasMember("Settings", "pq_mlkem_mode"); err == nil || !strings.Contains(err.Error(), "cannot follow") {
		t.Errorf("a root alias with if/then: expected a refusal, found %v, %v", has, err)
	}
}
