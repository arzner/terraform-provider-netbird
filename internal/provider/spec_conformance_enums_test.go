// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"go.yaml.in/yaml/v3"
)

// The enum part of Test_SpecConformance (#211): every request property the
// spec restricts with enum is compared with what its attribute accepts, so a
// value NetBird adds (as cluster for ServiceTarget.target_type, #144) fails
// the check instead of being refused by the provider until someone reads the
// spec by hand.
//
//   - A spec value the attribute does not accept fails, unless
//     specEnumNotAccepted lists it with a reason.
//   - A value the attribute accepts that the spec does not have fails, unless
//     specEnumExtra lists it with a reason: NetBird would refuse it.
//   - A configurable attribute without a validator the check can read the
//     accepted values from fails, unless specEnumUnvalidated lists it with a
//     reason, so the comparison never skips one silently.
//
// Keys are the property key of the walk; the value lists key "=" value. An
// entry no check applied fails as stale, like the other lists.

// specEnumNotAccepted lists spec enum values an attribute deliberately does
// not accept.
var specEnumNotAccepted = map[string]string{}

// specEnumExtra lists values an attribute accepts that the spec's enum does
// not have.
var specEnumExtra = map[string]string{
	"IdentityProviderRequest.type=authentik": "NetBird accepts it (IdentityProviderType.IsValid), but the spec's enum leaves it out; Test_identityProviderTypes checks the accepted types against the server source",
	"IdentityProviderRequest.type=keycloak":  "NetBird accepts it (IdentityProviderType.IsValid), but the spec's enum leaves it out; Test_identityProviderTypes checks the accepted types against the server source",
}

// specEnumUnvalidated lists configurable attributes for an enum property
// whose accepted values the check cannot read.
var specEnumUnvalidated = map[string]string{
	// The allOf of NetworkResourceType and enum [peer] allows no value as
	// written; NetBird's ResourceType has domain, host, peer and subnet.
	"Resource.type": "a member of the object attributes source_resource and destination_resource, which carry no validators of their own; the spec's enum allows no value as written (allOf of NetworkResourceType and [peer]), and NetBird checks the type",
}

// specEnum is what enum keywords allow: set once any applies, values the
// ones every applying keyword allows.
type specEnum struct {
	set    bool
	values []string
}

// and is the values both allow: the parts of a composition and a reference
// beside an enum each restrict the value.
func (e specEnum) and(o specEnum) specEnum {
	switch {
	case !o.set:
		return e
	case !e.set:
		return o
	}
	out := specEnum{set: true, values: []string{}}
	for _, v := range e.values {
		if slices.Contains(o.values, v) {
			out.values = append(out.values, v)
		}
	}
	return out
}

// ownEnum is a node's own enum as written, each value as its text.
func ownEnum(d schemaDoc) specEnum {
	m, _ := d.written.(map[string]any)
	raw, ok := m["enum"]
	if !ok {
		return specEnum{}
	}
	out := specEnum{set: true, values: []string{}}
	list, _ := raw.([]any)
	for _, v := range list {
		if sc, ok := v.(specScalar); ok {
			out.values = append(out.values, sc.Value)
		} else {
			// Not a scalar: no attribute value equals it.
			out.values = append(out.values, fmt.Sprint(v))
		}
	}
	return out
}

// acceptedValues is what an attribute's validators accept: set when one of
// them accepts only listed values, values those every such validator
// accepts. err tells why the values could not be read.
type acceptedValues struct {
	set    bool
	values []string
	err    string
}

// attributeAccepts reads the accepted values of a string attribute's
// validators, or of a list's or set's element validators.
func attributeAccepts(a rschema.Attribute) acceptedValues {
	var validators []validator.String
	switch a := a.(type) {
	case interface{ StringValidators() []validator.String }:
		validators = a.StringValidators()
	default:
		// A list or set: element validators are wrapped in
		// listvalidator.ValueStringsAre and the like, which do not show
		// what they wrap, so such an attribute needs specEnumUnvalidated.
		return acceptedValues{}
	}
	var out acceptedValues
	for _, v := range validators {
		values, ok, err := oneOfValues(v)
		switch {
		case err != "":
			out.err = err
		case ok && !out.set:
			out.set, out.values = true, values
		case ok:
			var both []string
			for _, x := range out.values {
				if slices.Contains(values, x) {
					both = append(both, x)
				}
			}
			out.values = both
		}
	}
	return out
}

// stringOneOfType is the type stringvalidator.OneOf returns.
var stringOneOfType = reflect.TypeOf(stringvalidator.OneOf())

// oneOfValues reads the values a OneOf-style validator accepts: the
// provider's oneOfQuiet holds them, stringvalidator.OneOf names them in its
// description, each quoted. Each value read is confirmed against the
// validator itself, so a description in another form fails the check
// rather than misleading it.
func oneOfValues(v validator.String) ([]string, bool, string) {
	var values []string
	quiet, isQuiet := v.(oneOfQuiet)
	switch {
	case isQuiet:
		values = slices.Clone([]string(quiet))
	case reflect.TypeOf(v) == stringOneOfType:
		desc := v.Description(context.Background())
		list, ok := strings.CutPrefix(desc, "value must be one of: [")
		list, closed := strings.CutSuffix(list, "]")
		if !ok || !closed {
			return nil, false, fmt.Sprintf("cannot read the values of %q", desc)
		}
		for list = strings.TrimSpace(list); list != ""; list = strings.TrimSpace(list) {
			quoted, err := strconv.QuotedPrefix(list)
			if err != nil {
				return nil, false, fmt.Sprintf("cannot read the values of %q", desc)
			}
			value, _ := strconv.Unquote(quoted)
			values = append(values, value)
			list = list[len(quoted):]
		}
	default:
		return nil, false, ""
	}
	for _, x := range values {
		if !validatorAccepts(v, x) {
			return nil, false, fmt.Sprintf("its validator refuses %q, which it names", x)
		}
	}
	return values, true, ""
}

// validatorAccepts reports whether v accepts value.
func validatorAccepts(v validator.String, value string) bool {
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("probe"), ConfigValue: types.StringValue(value)}, resp)
	return !resp.Diagnostics.HasError()
}

// checkEnum compares the enum of a single-value property, or of the items of
// an array of single values, with what its attribute accepts. A fixture walk
// without the enum bookkeeping compares nothing.
func (w *specWalk) checkEnum(typeName, key string, prop specProperty, a attrInfo) {
	w.t.Helper()
	if w.enums == nil {
		return
	}
	enum := prop.enum
	if prop.array {
		enum = prop.itemEnum
	}
	if !enum.set || !a.configurable {
		// No enum, or an attribute the server sets: nothing is sent.
		return
	}
	if reason, listed := specEnumUnvalidated[key]; listed {
		w.enums["unvalidated:"+key] = true
		if a.accepted.set {
			w.t.Errorf("%s: %s is listed in specEnumUnvalidated (%s), but %q accepts %q; remove it from the list", typeName, key, reason, a.name, a.accepted.values)
		}
		return
	}
	if len(enum.values) == 0 {
		w.t.Errorf("%s: the enum keywords of %s allow no value in the spec (NetBird %s); list it in specEnumUnvalidated with what NetBird accepts", typeName, key, w.spec.version)
		return
	}
	if a.accepted.err != "" {
		w.t.Errorf("%s: cannot compare the enum of %s with %q: %s", typeName, key, a.name, a.accepted.err)
		return
	}
	if !a.accepted.set {
		w.t.Errorf("%s: %s allows only %q in the spec (NetBird %s), but %q has no OneOf validator; add one or list it in specEnumUnvalidated", typeName, key, enum.values, w.spec.version, a.name)
		return
	}
	for _, v := range enum.values {
		entry := key + "=" + v
		if _, listed := specEnumNotAccepted[entry]; listed {
			w.enums["notAccepted:"+entry] = true
			if slices.Contains(a.accepted.values, v) {
				w.t.Errorf("%s: specEnumNotAccepted lists %s, but %q accepts it; remove it from the list", typeName, entry, a.name)
			}
			continue
		}
		if !slices.Contains(a.accepted.values, v) {
			w.t.Errorf("%s: %s allows %q in the spec (NetBird %s), but %q does not accept it; accept it or list it in specEnumNotAccepted", typeName, key, v, w.spec.version, a.name)
		}
	}
	for _, v := range a.accepted.values {
		entry := key + "=" + v
		if _, listed := specEnumExtra[entry]; listed {
			w.enums["extra:"+entry] = true
			if slices.Contains(enum.values, v) {
				w.t.Errorf("%s: specEnumExtra lists %s, but the spec allows it; remove it from the list", typeName, entry)
			}
			continue
		}
		if !slices.Contains(enum.values, v) {
			w.t.Errorf("%s: %q accepts %q, which %s does not allow in the spec (NetBird %s); stop accepting it or list it in specEnumExtra", typeName, a.name, v, key, w.spec.version)
		}
	}
}

// staleEnumEntries reports entries of the enum lists without a reason or
// that no check applied.
func (w *specWalk) staleEnumEntries() {
	w.t.Helper()
	for _, list := range []struct {
		name, prefix string
		entries      map[string]string
	}{
		{"specEnumNotAccepted", "notAccepted:", specEnumNotAccepted},
		{"specEnumExtra", "extra:", specEnumExtra},
		{"specEnumUnvalidated", "unvalidated:", specEnumUnvalidated},
	} {
		for _, entry := range sortedKeys(list.entries) {
			if strings.TrimSpace(list.entries[entry]) == "" {
				w.t.Errorf("%s lists %s without a reason", list.name, entry)
			}
			if !w.enums[list.prefix+entry] {
				w.t.Errorf("%s lists %s, which no checked enum has any more; remove it", list.name, entry)
			}
		}
	}
}

// Test_specCheck_enums runs the enum comparison on fixture specs, with
// attributes as the provider's schemas declare them.
func Test_specCheck_enums(t *testing.T) {
	str := func(name string, computed bool, validators ...validator.String) attrInfo {
		a := rschema.StringAttribute{Optional: !computed, Computed: computed, Validators: validators}
		return schemaMembers(map[string]rschema.Attribute{name: a}, nil)[name]
	}
	list := func(name string) attrInfo {
		a := rschema.ListAttribute{ElementType: types.StringType, Optional: true}
		return schemaMembers(map[string]rschema.Attribute{name: a}, nil)[name]
	}
	const fixture = `
schemas:
  Kind: {type: string, enum: [a, b]}
  Request:
    type: object
    properties:
      kind: {$ref: '#/components/schemas/Kind'}
      narrowed:
        allOf:
          - $ref: '#/components/schemas/Kind'
          - {type: string, enum: [b, c]}
      contradiction:
        allOf:
          - $ref: '#/components/schemas/Kind'
          - {type: string, enum: [c]}
      kinds: {type: array, items: {$ref: '#/components/schemas/Kind'}}
      free: {type: string}
`
	run := func(attrs map[string]attrInfo, notAccepted, extra, unvalidated map[string]string) []string {
		t.Helper()
		saved := [3]map[string]string{specEnumNotAccepted, specEnumExtra, specEnumUnvalidated}
		specEnumNotAccepted, specEnumExtra, specEnumUnvalidated = notAccepted, extra, unvalidated
		defer func() { specEnumNotAccepted, specEnumExtra, specEnumUnvalidated = saved[0], saved[1], saved[2] }()
		var doc struct {
			Schemas map[string]schemaDoc `yaml:"schemas"`
		}
		if err := yaml.Unmarshal([]byte(fixture), &doc); err != nil {
			t.Fatal(err)
		}
		rec := &specRecorder{}
		walk := &specWalk{t: rec, spec: openAPISpec{version: "test", schemas: doc.Schemas}, seen: map[string]bool{}, checked: map[string]bool{},
			expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
		rm := specResource{typeName: "test", schemas: []specSchema{{schema: "Request"}}}
		walk.checkRequest(rm, rm.schemas[0], attrs, map[string]string{}, false)
		walk.staleEnumEntries()
		return rec.errs
	}
	base := func(kind attrInfo) map[string]attrInfo {
		return specFixtureAttrs(kind,
			str("narrowed", false, stringvalidator.OneOf("b")),
			str("contradiction", false),
			str("free", false, stringvalidator.OneOf("x")),
		)
	}
	unvalidated := map[string]string{"Request.kinds": "fixture", "Request.contradiction": "fixture"}
	withKinds := func(attrs map[string]attrInfo) map[string]attrInfo {
		attrs["kinds"] = list("kinds")
		return attrs
	}
	for name, tc := range map[string]struct {
		attrs                          map[string]attrInfo
		notAccepted, extra, unvalidate map[string]string
		want                           []string // substrings, one per finding, in order
	}{
		"equal values":               {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("b", "a")))), unvalidate: unvalidated},
		"the provider's quiet OneOf": {attrs: withKinds(base(str("kind", false, oneOfQuiet{"a", "b"}))), unvalidate: unvalidated},
		"a spec value not accepted": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a")))), unvalidate: unvalidated,
			want: []string{`Request.kind allows "b" in the spec (NetBird test), but "kind" does not accept it`}},
		"a value the spec does not have": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b", "z")))), unvalidate: unvalidated,
			want: []string{`"kind" accepts "z", which Request.kind does not allow`}},
		"two validators accept what both do": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b", "z"), oneOfQuiet{"a", "b"}))), unvalidate: unvalidated},
		"no validator": {attrs: withKinds(base(str("kind", false, stringvalidator.LengthAtLeast(1)))), unvalidate: unvalidated,
			want: []string{`Request.kind allows only ["a" "b"] in the spec (NetBird test), but "kind" has no OneOf validator`}},
		"a computed attribute sends nothing": {attrs: withKinds(base(str("kind", true))), unvalidate: unvalidated},
		"allow-listed differences": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "z")))), unvalidate: unvalidated,
			notAccepted: map[string]string{"Request.kind=b": "not yet, #1"}, extra: map[string]string{"Request.kind=z": "accepted by the server"}},
		"stale and empty entries": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			notAccepted: map[string]string{"Request.kind=b": "", "Request.kind=gone": "x"}, extra: map[string]string{"Request.kind=a": "x"},
			want: []string{
				`specEnumNotAccepted lists Request.kind=b, but "kind" accepts it`,
				`specEnumExtra lists Request.kind=a, but the spec allows it`,
				`specEnumNotAccepted lists Request.kind=b without a reason`,
				`specEnumNotAccepted lists Request.kind=gone, which no checked enum has any more`,
			}},
		"an empty intersection, and array items, need a listing": {attrs: func() map[string]attrInfo {
			attrs := withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b"))))
			attrs["contradiction"] = str("contradiction", false)
			return attrs
		}(), unvalidate: map[string]string{},
			want: []string{
				`the enum keywords of Request.contradiction allow no value in the spec`,
				`Request.kinds allows only ["a" "b"] in the spec (NetBird test), but "kinds" has no OneOf validator`,
			}},
		"a listing that a validator makes stale": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))),
			unvalidate: map[string]string{"Request.kinds": "fixture", "Request.contradiction": "fixture", "Request.kind": "x"},
			want:       []string{`Request.kind is listed in specEnumUnvalidated (x), but "kind" accepts ["a" "b"]`}},
	} {
		if tc.notAccepted == nil {
			tc.notAccepted = map[string]string{}
		}
		if tc.extra == nil {
			tc.extra = map[string]string{}
		}
		got := run(tc.attrs, tc.notAccepted, tc.extra, tc.unvalidate)
		if len(got) != len(tc.want) {
			t.Errorf("%s: expected %d findings %q, found %q", name, len(tc.want), tc.want, got)
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: finding %d: expected %q in %q", name, i, w, got[i])
			}
		}
	}
}

// Test_oneOfValues reads the values of stringvalidator.OneOf, quoted as its
// description writes them, and those of oneOfQuiet.
func Test_oneOfValues(t *testing.T) {
	for _, want := range [][]string{{"a"}, {"a b", `c"d`, `e\f`, "ü"}, {}} {
		got, ok, err := oneOfValues(stringvalidator.OneOf(want...))
		if !ok || err != "" || !slices.Equal(got, want) {
			t.Errorf("OneOf(%q): read %q (%t, %s)", want, got, ok, err)
		}
	}
	if got, ok, err := oneOfValues(oneOfQuiet{"x", "y"}); !ok || err != "" || !slices.Equal(got, []string{"x", "y"}) {
		t.Errorf("oneOfQuiet: read %q (%t, %s)", got, ok, err)
	}
	if _, ok, err := oneOfValues(stringvalidator.LengthAtLeast(1)); ok || err != "" {
		t.Errorf("LengthAtLeast is not a OneOf: %t, %s", ok, err)
	}
}
