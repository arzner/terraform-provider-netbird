// Copyright (c) HashiCorp, Inc.

package provider

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Test_specCheck_silentShapes covers spec shapes the comparison used to pass
// without comparing what they hold (#149). Each fixture hides a request
// member or models it with an attribute of another kind; each must now give
// one finding.
func Test_specCheck_silentShapes(t *testing.T) {
	leaf := func(name string) attrInfo { return attrInfo{name: name, configurable: true, kind: attrSingle} }
	block := func(name string, members ...attrInfo) attrInfo {
		return attrInfo{name: name, configurable: true, kind: attrList, children: specFixtureAttrs(members...)}
	}
	const body = `
  Body:
    type: object
    properties:
      name: {type: string}
`
	tests := []struct {
		name      string
		fixture   string
		schema    string
		flatten   map[string]string
		attrs     map[string]attrInfo
		projected map[string]string
		want      []string
	}{
		{
			// Named.hidden can be written when Items, which declares no type,
			// holds an object; it is compared with nothing.
			name: "named members beside an array in a nested allOf",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        allOf:
          - $ref: '#/components/schemas/Items'
          - properties:
              hidden: {type: string}
  Items:
    items: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "cannot follow", "named members beside an array's items"},
		},
		{
			name: "named members beside an array, written directly",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        $ref: '#/components/schemas/Named'
        items: {$ref: '#/components/schemas/Body'}
  Named:
    type: object
    properties:
      hidden: {type: string}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "cannot follow", "named members beside an array's items"},
		},
		{
			// The attribute holds one ID; the spec sends a list of objects.
			name: "a projection of an array of objects to one value",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        type: array
        items: {$ref: '#/components/schemas/Ref'}
  Ref:
    type: object
    properties:
      id: {type: string}`,
			attrs:     specFixtureAttrs(leaf("x")),
			projected: map[string]string{"Request.x": "id"},
			want:      []string{"Request.x", "an array", `"x" holds a single value`},
		},
		{
			// A string attribute for an object with any members.
			name: "an open object under a single-value attribute",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x: {type: object, additionalProperties: true}`,
			attrs: specFixtureAttrs(leaf("x")),
			want:  []string{"Request.x", "a map", `"x" holds a single value`},
		},
		{
			// Other.hidden is checked nowhere: only Child is flattened.
			name: "a flattened property that is also an array",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      extra:
        type: array
        $ref: '#/components/schemas/Child'
        items: {$ref: '#/components/schemas/Other'}
  Child:
    type: object
  Other:
    type: object
    properties:
      hidden: {type: string}`,
			flatten: map[string]string{"extra": "Child"},
			want:    []string{"Request.extra", "cannot follow", "an array or a map on the flattening path"},
		},
		{
			// The spec sends strings; the attribute has object members.
			name: "an array of single values against an attribute with members",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x:
        type: array
        items: {type: string}`,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "single values", `"x" has members`},
		},
		{
			// A list of objects for one object, with no array of it spread over
			// the list (specNestedFlattened).
			name: "a single object against a list",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "a single value or object", `"x" holds a list or set`},
		},
		{
			// The spec sends a string; the attribute has object members.
			name: "a single value against an attribute with members",
			fixture: `
schemas:
  Request:
    type: object
    properties:
      x: {type: string}`,
			attrs: specFixtureAttrs(attrInfo{name: "x", configurable: true, kind: attrSingle, children: specFixtureAttrs(leaf("name"))}),
			want:  []string{"Request.x", "no members in the spec", `"x" has members`},
		},
		{
			// Merged, the two declarations read as one collection of Body.
			name: "a property declared as an array and again as a map",
			fixture: `
schemas:
  Request:
    allOf:
      - type: object
        properties:
          x:
            type: array
            items: {$ref: '#/components/schemas/Body'}
      - type: object
        properties:
          x:
            type: object
            additionalProperties: {$ref: '#/components/schemas/Body'}` + body,
			attrs: specFixtureAttrs(block("x", leaf("name"))),
			want:  []string{"Request.x", "cannot follow", "an array and again as a map"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, member := range tt.projected {
				specProjected[key] = member
				defer delete(specProjected, key)
			}
			errs := specFixtureCheckFlattened(t, tt.fixture, "Request", tt.flatten, tt.attrs, false)
			if len(errs) != 1 {
				t.Fatalf("expected one finding, found %d: %v", len(errs), errs)
			}
			for _, want := range tt.want {
				if !strings.Contains(errs[0], want) {
					t.Errorf("expected the finding to contain %q, found %q", want, errs[0])
				}
			}
		})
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

// Test_specCheck_openObjects: an object whose members are not named
// (additionalProperties: true) is compared the same way inline and by
// reference: it is a map, which a map attribute holds, and it has no members
// to compare (#149).
func Test_specCheck_openObjects(t *testing.T) {
	const named = `
schemas:
  Request:
    type: object
    properties:
      x: {$ref: '#/components/schemas/Open'}
  Open:
    type: object
    additionalProperties: true
`
	const inline = `
schemas:
  Request:
    type: object
    properties:
      x: {type: object, additionalProperties: true}
`
	mapAttr := specFixtureAttrs(attrInfo{name: "x", configurable: true, kind: attrMap})
	single := specFixtureAttrs(attrInfo{name: "x", configurable: true, kind: attrSingle})
	for _, tt := range []struct {
		name, fixture string
		attrs         map[string]attrInfo
		want          string
	}{
		{name: "inline, a map attribute", fixture: inline, attrs: mapAttr},
		{name: "by reference, a map attribute", fixture: named, attrs: mapAttr},
		{name: "inline, a single-value attribute", fixture: inline, attrs: single, want: `Request.x is a map in the spec but "x" holds a single value`},
		{name: "by reference, a single-value attribute", fixture: named, attrs: single, want: `Request.x is a map in the spec but "x" holds a single value`},
	} {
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
