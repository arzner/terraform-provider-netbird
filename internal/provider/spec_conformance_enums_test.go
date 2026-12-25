// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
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
//   - The check never tries spellings: what a validator accepts is read from
//     its OneOfs, exactly or, for case-insensitive ones only, in any case
//     (specEnumFoldCase, with the spelling the request sends). A
//     case-insensitive OneOf beside another validator fails, unless
//     specEnumFoldBeside lists it with a reason, and so does an attribute
//     checked through a plan rule (specEnumPlanChecked) with any validator.
//
// Keys are the property key of the walk; the value lists key "=" value. An
// entry no check applied fails as stale, like the other lists.

// specEnumNotAccepted lists spec enum values an attribute deliberately does
// not accept.
var specEnumNotAccepted = map[string]string{
	"Resource.type=exit_node": "exit nodes are new in NetBird v0.86.0 and come with #269; until then netbird_policy sends the type as configured and warns that it does not know it",
}

// specEnumExtra lists values an attribute accepts that the spec's enum does
// not have.
var specEnumExtra = map[string]string{
	"IdentityProviderRequest.type=authentik": "NetBird accepts it (IdentityProviderType.IsValid), but the spec's enum leaves it out; Test_identityProviderTypes checks the accepted types against the server source",
	"IdentityProviderRequest.type=keycloak":  "NetBird accepts it (IdentityProviderType.IsValid), but the spec's enum leaves it out; Test_identityProviderTypes checks the accepted types against the server source",
}

// specEnumUnvalidated lists configurable attributes for an enum property
// whose accepted values the check cannot read.
var specEnumUnvalidated = map[string]string{}

// specEnumAllOfUnion lists enum properties whose enum is an allOf of plain
// enums that allows no value as written, while NetBird means the values of
// any part; the check compares the union of the parts instead. Only that
// exact allOf is read so: parts are the values each part allows, in order.
// Any other enum constraint beside it (an enum next to the reference, another
// allOf around it) is intersected as usual, and a listed property whose enum
// is no longer that allOf, or whose keywords allow a value as written,
// fails, so the entry goes once the spec is fixed. NetBird v0.86.0 fixed
// ResourceType, so its entry is for older specs only (specScopes).
var specEnumAllOfUnion = map[string]allOfUnion{
	"Resource.type": {parts: [][]string{{"host", "subnet", "domain"}, {"peer"}},
		reason: "before v0.86.0 ResourceType is the allOf of NetworkResourceType (domain, host, subnet) and [peer]; NetBird's generated api.ResourceType and ResourceType.Valid take any of the four"},
}

// allOfUnion is an entry of specEnumAllOfUnion.
type allOfUnion struct {
	parts  [][]string
	reason string
}

// allOfUnionReasons are the reasons of specEnumAllOfUnion, for the stale
// check.
func allOfUnionReasons() map[string]string {
	out := map[string]string{}
	for k, v := range specEnumAllOfUnion {
		out[k] = v.reason
	}
	return out
}

// specEnumFoldCase lists enum properties whose attribute accepts the spec's
// values in any case because the request sends them in the spec's
// spelling; any other attribute that accepts another case fails.
var specEnumFoldCase = map[string]foldRule{
	"Nameserver.ns_type": {sent: nameserverTypeSent, reason: "NetBird reads the type in lower case (ParseNameServerURL) and the request sends it so (nameserverTypeSent); Test_nameserverGroup_nsTypeCase"},
}

// foldRule is how a request spells a value accepted in any case: sent is
// the function the request uses, so the check sees the spelling NetBird gets.
type foldRule struct {
	sent   func(string) string
	reason string
}

// foldReasons are the reasons of specEnumFoldCase, for the stale check.
func foldReasons() map[string]string {
	out := map[string]string{}
	for k, v := range specEnumFoldCase {
		out[k] = v.reason
	}
	return out
}

// planEnum is an enum rule a resource checks at the final plan rather
// than with a validator: rule is the table the resource itself uses.
type planEnum struct {
	rule   acceptedStrings
	reason string
}

// specEnumPlanChecked lists enum properties whose resource checks the values
// on the final plan rather than with a validator, where ignore_changes
// cannot break a configuration that worked (#225): it refuses another value
// before the write (ns_type), or only warns about it (Resource.type, which
// NetBird stores and routes by ID). The check compares the rule's own table
// with the spec. Such an attribute must have no validator: the check would
// not see what it refuses or lets through.
var specEnumPlanChecked = map[string]planEnum{
	"Nameserver.ns_type": {rule: nameserverTypes,
		reason: "netbird_nameserver_group checks the final plan (nameserverGroupPlanProblems), so a type under ignore_changes keeps working"},
	"Resource.type": {rule: policyResourceTypes,
		reason: "netbird_policy warns at the final plan about a destination of another type (policyResourceTypeWarnings), as NetBird stores and routes it by ID; Test_policyResourceTypes compares the table with NetBird's types"},
}

// specEnumFoldBeside lists enum properties whose attribute has a
// case-insensitive OneOf beside other value validators, with why those do
// not change which spellings are accepted. The check does not try spellings,
// so any other such attribute fails.
var specEnumFoldBeside = map[string]string{}

// planCheckedReasons are the reasons of specEnumPlanChecked, for the stale
// check.
func planCheckedReasons() map[string]string {
	out := map[string]string{}
	for k, v := range specEnumPlanChecked {
		out[k] = v.reason
	}
	return out
}

// specEnum is what enum keywords allow: set once any applies, values the
// ones every applying keyword allows.
type specEnum struct {
	set    bool
	values []string
	// parts are the values of each part when the enum is exactly an allOf
	// of plain enums, for specEnumAllOfUnion; any other constraint beside
	// it clears them.
	parts [][]string
	// nonString is set when a value is not a string, repeated when an enum
	// lists a value twice, which a comparison of the values alone would miss.
	nonString, repeated bool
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
	out := specEnum{set: true, values: []string{}, nonString: e.nonString || o.nonString, repeated: e.repeated || o.repeated}
	for _, v := range e.values {
		if slices.Contains(o.values, v) {
			out.values = append(out.values, v)
		}
	}
	return out
}

// ownEnum is a node's own enum as written, each value as its text. A value
// that is not a string is marked: an attribute holds strings as written,
// while a number or boolean would compare by a spelling the spec does not
// fix, so compareEnum refuses it.
func ownEnum(d schemaDoc) specEnum {
	m, _ := d.written.(map[string]any)
	raw, ok := m["enum"]
	if !ok {
		return specEnum{}
	}
	out := specEnum{set: true, values: []string{}}
	list, ok := raw.([]any)
	out.nonString = !ok
	for _, v := range list {
		sc, ok := v.(specScalar)
		if !ok || sc.Tag != "!!str" {
			out.nonString = true
		}
		out.values = append(out.values, fmt.Sprint(v))
		if ok {
			out.values[len(out.values)-1] = sc.Value
		}
		last := len(out.values) - 1
		out.repeated = out.repeated || slices.Contains(out.values[:last], out.values[last])
	}
	return out
}

// acceptedValues is what an attribute accepts, read without calling any
// validator but the OneOfs it names: set when a OneOf-style validator names
// the values. values are what all of its OneOfs accept: exactly, or, when
// foldCase is set (only case-insensitive OneOfs), in any case. others are
// the attribute's other validators, which compareEnum probes with single
// values only. err tells why the values could not be read.
type acceptedValues struct {
	set      bool
	foldCase bool
	values   []string
	others   []validator.String
	err      string
}

// attributeAccepts reads the OneOf-style validators of a string attribute.
// An exact OneOf beside a case-insensitive one accepts exactly its values
// that the other names in some case.
func attributeAccepts(a rschema.Attribute) acceptedValues {
	sa, ok := a.(interface{ StringValidators() []validator.String })
	if !ok {
		// A list or set: element validators are wrapped in
		// listvalidator.ValueStringsAre and the like, which do not show
		// what they wrap, so such an attribute needs specEnumUnvalidated.
		return acceptedValues{}
	}
	var out acceptedValues
	var exact, fold [][]string
	for _, v := range sa.StringValidators() {
		values, foldCase, ok, err := oneOfValues(v)
		switch {
		case err != "":
			out.err = err
		case ok && foldCase:
			fold = append(fold, values)
		case ok:
			exact = append(exact, values)
		default:
			out.others = append(out.others, v)
		}
	}
	if len(exact)+len(fold) == 0 {
		return out
	}
	out.set = true
	if len(exact) > 0 {
		out.values = exact[0]
		for _, e := range exact[1:] {
			out.values = slices.DeleteFunc(slices.Clone(out.values), func(x string) bool { return !slices.Contains(e, x) })
		}
	} else {
		out.foldCase = true
		out.values = fold[0]
	}
	for _, f := range fold {
		out.values = slices.DeleteFunc(slices.Clone(out.values), func(x string) bool {
			return !slices.ContainsFunc(f, func(y string) bool { return strings.EqualFold(x, y) })
		})
	}
	var unique []string
	for _, v := range out.values {
		if !slices.ContainsFunc(unique, func(u string) bool { return u == v || out.foldCase && strings.EqualFold(u, v) }) {
			unique = append(unique, v)
		}
	}
	out.values = unique
	return out
}

// contains reports whether the OneOfs accept v.
func (a acceptedValues) contains(v string) bool {
	if a.foldCase {
		return slices.ContainsFunc(a.values, func(x string) bool { return strings.EqualFold(x, v) })
	}
	return slices.Contains(a.values, v)
}

// configValidatorPackage is where the framework's validators that compare
// other attributes of the configuration live (AlsoRequires, ConflictsWith,
// ExactlyOneOf, AtLeastOneOf): they say nothing about which values the
// attribute accepts, and need the configuration to run, so the probes skip
// them.
const configValidatorPackage = "github.com/hashicorp/terraform-plugin-framework-validators/internal/schemavalidator"

// probe reports whether the OneOfs and every other validator accept value.
// A validator that needs more than the value is skipped
// (configValidatorPackage) or, when it fails without a configuration,
// reported in err instead of ending the test.
func (a acceptedValues) probe(name, value string) (accepted bool, err string) {
	if !a.contains(value) {
		return false, ""
	}
	for _, v := range a.others {
		if reflect.TypeOf(v).PkgPath() == configValidatorPackage {
			continue
		}
		ok, problem := probeValidator(v, name, value)
		if problem != "" {
			return false, problem
		}
		if !ok {
			return false, ""
		}
	}
	return true, ""
}

// probeValidator runs one value validator on value, with the attribute's
// path, and reports a panic as a problem.
func probeValidator(v validator.String, name, value string) (ok bool, problem string) {
	defer func() {
		if r := recover(); r != nil {
			ok, problem = false, fmt.Sprintf("its validator %T needs more than the value (without a configuration: %v)", v, r)
		}
	}()
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root(name), PathExpression: path.MatchRoot(name), ConfigValue: types.StringValue(value)}, resp)
	return !resp.Diagnostics.HasError(), ""
}

// stringOneOfType and stringOneOfFoldType are the types stringvalidator.OneOf
// and OneOfCaseInsensitive return.
var (
	stringOneOfType     = reflect.TypeOf(stringvalidator.OneOf())
	stringOneOfFoldType = reflect.TypeOf(stringvalidator.OneOfCaseInsensitive())
)

// oneOfValues reads the values a OneOf-style validator accepts, and whether
// it compares regardless of case: the provider's oneOfQuiet holds them,
// stringvalidator.OneOf and OneOfCaseInsensitive name them in their
// description, each quoted. Each value read is confirmed against the
// validator itself, so a description in another form fails the check
// rather than misleading it.
func oneOfValues(v validator.String) ([]string, bool, bool, string) {
	var values []string
	foldCase := false
	quiet, isQuiet := v.(oneOfQuiet)
	switch {
	case isQuiet:
		values = slices.Clone([]string(quiet))
	case reflect.TypeOf(v) == stringOneOfType, reflect.TypeOf(v) == stringOneOfFoldType:
		foldCase = reflect.TypeOf(v) == stringOneOfFoldType
		desc := v.Description(context.Background())
		list, ok := strings.CutPrefix(desc, "value must be one of: [")
		list, closed := strings.CutSuffix(list, "]")
		if !ok || !closed {
			return nil, false, false, fmt.Sprintf("cannot read the values of %q", desc)
		}
		for list = strings.TrimSpace(list); list != ""; list = strings.TrimSpace(list) {
			quoted, err := strconv.QuotedPrefix(list)
			if err != nil {
				return nil, false, false, fmt.Sprintf("cannot read the values of %q", desc)
			}
			value, _ := strconv.Unquote(quoted)
			values = append(values, value)
			list = list[len(quoted):]
		}
	default:
		return nil, false, false, ""
	}
	for _, x := range values {
		if !validatorAccepts(v, x) {
			return nil, false, false, fmt.Sprintf("its validator refuses %q, which it names", x)
		}
	}
	return values, foldCase, true, ""
}

// validatorAccepts reports whether a value validator accepts value.
func validatorAccepts(v validator.String, value string) bool {
	ok, problem := probeValidator(v, "probe", value)
	return ok && problem == ""
}

// enumComparable reports whether the enums of a property, before the walk
// branches into its members or items, are on what compareEnum compares: a
// single value held by a plain attribute, or the single values of an array
// or map held by a list, set or map of them. Any other enum (on an object,
// or on items or values that an attribute with members holds) is reported,
// as the check would pass it unseen, whatever the schema's type says.
func (w *specWalk) enumComparable(typeName, key string, prop specProperty, a attrInfo) bool {
	w.t.Helper()
	if w.enums == nil || !a.configurable || (!prop.enum.set && !prop.itemEnum.set) {
		return true
	}
	scalar := func(s valueShape) bool { return s.kind == shapeScalar || s.kind == shapeUnknown }
	ok := true
	if prop.enum.set {
		ok = !prop.array && scalar(a.shape)
	}
	if prop.itemEnum.set {
		ok = ok && prop.array && (a.shape.kind == shapeUnknown ||
			(a.shape.kind == shapeArray || a.shape.kind == shapeMap) && (a.shape.elem == nil || scalar(*a.shape.elem)))
	}
	if !ok {
		w.t.Errorf("%s: cannot follow %s: an enum on what %q holds as %s; only single values are compared", typeName, key, a.name, a.shape)
	}
	return ok
}

// checkEnum compares the enum of a single-value property, or of the items of
// an array of single values, with what its attribute accepts. A fixture walk
// without the enum bookkeeping compares nothing.
func (w *specWalk) checkEnum(typeName, key string, prop specProperty, a attrInfo) {
	w.t.Helper()
	enum := prop.enum
	if prop.array {
		enum = prop.itemEnum
	}
	w.compareEnum(typeName, key, enum, a)
}

// compareEnum compares an enum with what an attribute accepts.
func (w *specWalk) compareEnum(typeName, key string, enum specEnum, a attrInfo) {
	w.t.Helper()
	if w.enums == nil {
		return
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
	if enum.nonString {
		w.t.Errorf("%s: cannot compare the enum of %s (NetBird %s): a value is not a string", typeName, key, w.spec.version)
		return
	}
	if enum.repeated {
		w.t.Errorf("%s: the enum of %s lists a value twice (NetBird %s); read what the spec means by it", typeName, key, w.spec.version)
	}
	if rule, listed := specEnumAllOfUnion[key]; listed {
		w.enums["union:"+key] = true
		switch {
		case enum.parts == nil:
			w.t.Errorf("%s: %s is listed in specEnumAllOfUnion (%s), but its enum is not an allOf of plain enums alone (NetBird %s): another constraint applies beside it, which is compared as written; update the listing", typeName, key, rule.reason, w.spec.version)
			return
		case !sameEnumParts(enum.parts, rule.parts):
			w.t.Errorf("%s: %s is listed in specEnumAllOfUnion with the parts %q, but the parts of its allOf allow %q (NetBird %s); update the listing", typeName, key, rule.parts, enum.parts, w.spec.version)
			return
		case len(enum.values) > 0:
			w.t.Errorf("%s: %s is listed in specEnumAllOfUnion (%s), but its enum keywords allow %q as written (NetBird %s); remove it from the list", typeName, key, rule.reason, enum.values, w.spec.version)
			return
		}
		var union []string
		for _, p := range enum.parts {
			for _, v := range p {
				if !slices.Contains(union, v) {
					union = append(union, v)
				}
			}
		}
		enum.values = union
	}
	if len(enum.values) == 0 {
		w.t.Errorf("%s: the enum keywords of %s allow no value in the spec (NetBird %s); list it in specEnumUnvalidated with what NetBird accepts", typeName, key, w.spec.version)
		return
	}
	accepted := a.accepted
	if rule, listed := specEnumPlanChecked[key]; listed {
		w.enums["plan:"+key] = true
		if accepted.set || len(accepted.others) > 0 || accepted.err != "" {
			w.t.Errorf("%s: cannot follow %s: it is listed in specEnumPlanChecked, but %q has validators too, which the rule's table does not show; remove them or the listing", typeName, key, a.name)
			return
		}
		accepted = acceptedValues{set: true, foldCase: rule.rule.foldCase, values: rule.rule.values}
	}
	if accepted.err != "" {
		w.t.Errorf("%s: cannot compare the enum of %s with %q: %s", typeName, key, a.name, accepted.err)
		return
	}
	if !accepted.set {
		w.t.Errorf("%s: %s allows only %q in the spec (NetBird %s), but %q has no OneOf validator; add one or list it in specEnumUnvalidated", typeName, key, enum.values, w.spec.version, a.name)
		return
	}
	if accepted.foldCase && len(accepted.others) > 0 {
		if _, listed := specEnumFoldBeside[key]; !listed {
			names := make([]string, 0, len(accepted.others))
			for _, v := range accepted.others {
				names = append(names, fmt.Sprintf("%T", v))
			}
			w.t.Errorf("%s: cannot follow %s: %q compares regardless of case beside other validators (%s), and the check does not try spellings; drop them, or list the key in specEnumFoldBeside with why they do not change what is accepted", typeName, key, a.name, strings.Join(names, ", "))
			return
		}
		w.enums["foldBeside:"+key] = true
	}
	accepts := func(v string) (bool, bool) {
		ok, problem := accepted.probe(a.name, v)
		if problem != "" {
			w.t.Errorf("%s: cannot compare the enum of %s with %q: %s", typeName, key, a.name, problem)
			return false, false
		}
		return ok, true
	}
	for _, v := range enum.values {
		ok, probed := accepts(v)
		if !probed {
			return
		}
		entry := key + "=" + v
		if _, listed := specEnumNotAccepted[entry]; listed {
			w.enums["notAccepted:"+entry] = true
			if ok {
				w.t.Errorf("%s: specEnumNotAccepted lists %s, but %q accepts it; remove it from the list", typeName, entry, a.name)
			}
			continue
		}
		if !ok {
			w.t.Errorf("%s: %s allows %q in the spec (NetBird %s), but %q does not accept it; accept it or list it in specEnumNotAccepted", typeName, key, v, w.spec.version, a.name)
		}
	}
	// What the attribute accepts beyond the spec: a value its OneOfs name
	// that the spec does not have, and, for a OneOf that compares
	// regardless of case, the other spellings of the spec's values.
	fold, foldListed := specEnumFoldCase[key]
	if foldListed {
		w.enums["fold:"+key] = true
	}
	folded := false
	for _, v := range accepted.values {
		if accepted.foldCase && strings.ToLower(v) != strings.ToUpper(v) {
			if slices.ContainsFunc(enum.values, func(e string) bool { return strings.EqualFold(e, v) }) {
				if !foldListed {
					w.t.Errorf("%s: %q accepts %q in any case, which %s allows only as spelled in the spec (NetBird %s); send the spec's spelling and list it in specEnumFoldCase, or compare by case", typeName, a.name, v, key, w.spec.version)
					continue
				}
				folded = true
				for _, spelling := range []string{v, strings.ToLower(v), strings.ToUpper(v)} {
					if sent := fold.sent(spelling); !slices.Contains(enum.values, sent) {
						w.t.Errorf("%s: %q accepts %q, which the request sends as %q, but %s allows only %q (NetBird %s); send the spec's spelling", typeName, a.name, spelling, sent, key, enum.values, w.spec.version)
					}
				}
				continue
			}
		} else if slices.Contains(enum.values, v) {
			continue
		}
		ok, probed := accepts(v)
		if !probed {
			return
		}
		if !ok {
			// Another validator refuses it.
			continue
		}
		entry := key + "=" + v
		if _, listed := specEnumExtra[entry]; listed {
			w.enums["extra:"+entry] = true
			continue
		}
		w.t.Errorf("%s: %q accepts %q, which %s does not allow in the spec (NetBird %s); stop accepting it or list it in specEnumExtra", typeName, a.name, v, key, w.spec.version)
	}
	for _, v := range enum.values {
		entry := key + "=" + v
		if _, listed := specEnumExtra[entry]; listed {
			w.enums["extra:"+entry] = true
			w.t.Errorf("%s: specEnumExtra lists %s, but the spec allows it; remove it from the list", typeName, entry)
		}
		if foldListed && fold.sent(v) != v {
			w.t.Errorf("%s: the request sends %s's value %q as %q, which the spec does not allow (NetBird %s); send the spec's spelling", typeName, key, v, fold.sent(v), w.spec.version)
		}
	}
	if foldListed && !folded {
		w.t.Errorf("%s: %s is listed in specEnumFoldCase, but %q accepts only the spec's spelling; remove it from the list", typeName, key, a.name)
	}
}

// sameEnumParts reports whether two lists of parts allow the same values,
// part by part.
func sameEnumParts(a, b [][]string) bool {
	return slices.EqualFunc(a, b, func(x, y []string) bool {
		x, y = slices.Clone(x), slices.Clone(y)
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(x, y)
	})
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
		{"specEnumFoldCase", "fold:", foldReasons()},
		{"specEnumPlanChecked", "plan:", planCheckedReasons()},
		{"specEnumFoldBeside", "foldBeside:", specEnumFoldBeside},
		{"specEnumAllOfUnion", "union:", allOfUnionReasons()},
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

// groupEntryTypes are the types NetBird takes for an entry of a group's
// resources, read from the server's ResourceType.Valid
// (shared/management/types/resource.go, v0.86.0 and v0.85.2), which the groups
// handler asks. The generated api.ResourceType is no substitute: it has
// exit_node on top.
var groupEntryTypes = []string{"peer", "domain", "host", "subnet"}

// checkNetworkResourceTypes compares the types NetBird answers a network
// resource with (NetworkResource.type). No request has them as a property of
// its own, so the walk does not reach them, but the provider depends on them
// twice: netbird_network_resources filters by them, and netbird_group sends the
// type a network resource has as the type of the group's entry
// (addNetworkResourceTypes), which NetBird refuses unless it is one of
// groupEntryTypes. The schema is resolved like a request, so a keyword or an
// enum on it as a whole is refused.
func checkNetworkResourceTypes(t specReporter, spec openAPISpec) {
	t.Helper()
	const key = "NetworkResource.type"
	props, err := spec.request("NetworkResource", false)
	if err != nil {
		t.Errorf("%s does not resolve (NetBird %s): %v", key, spec.version, err)
		return
	}
	enum := props["type"].enum
	if !enum.set || enum.nonString || len(enum.values) == 0 {
		t.Errorf("%s has no enum of strings in the spec (NetBird %s), so its values cannot be compared", key, spec.version)
		return
	}
	if enum.repeated {
		t.Errorf("%s lists a value twice in the spec (NetBird %s); read what the spec means by it", key, spec.version)
	}
	var sch datasource.SchemaResponse
	NewNetworkResourcesDataSource().Schema(context.Background(), datasource.SchemaRequest{}, &sch)
	filter, ok := sch.Schema.Attributes["type"].(interface{ StringValidators() []validator.String })
	if !ok || len(filter.StringValidators()) != 1 {
		t.Errorf("cannot compare %s: the type filter of netbird_network_resources has no single validator", key)
		return
	}
	accepted, foldCase, ok, problem := oneOfValues(filter.StringValidators()[0])
	if !ok || foldCase {
		t.Errorf("cannot compare %s: the type filter of netbird_network_resources has no exact OneOf validator %s", key, problem)
		return
	}
	for _, v := range enum.values {
		if !slices.Contains(accepted, v) {
			t.Errorf("%s allows %q in the spec (NetBird %s), but the type filter of netbird_network_resources does not accept it", key, v, spec.version)
		}
		if !slices.Contains(groupEntryTypes, v) {
			t.Errorf("%s allows %q in the spec (NetBird %s), but groupEntryTypes lacks it: netbird_group would send it, so check that ResourceType.Valid of the server takes it", key, v, spec.version)
		}
	}
	for _, v := range accepted {
		if !slices.Contains(enum.values, v) {
			t.Errorf("the type filter of netbird_network_resources accepts %q, which %s does not allow in the spec (NetBird %s)", v, key, spec.version)
		}
	}
}

// Test_SpecConformance_networkResourceTypes changes the network resource types
// of the real spec: each change must be noticed.
func Test_SpecConformance_networkResourceTypes(t *testing.T) {
	s := loadSpec(t)
	for _, tc := range []struct {
		name, raw string
		want      []string // what the findings name, in order
		component string   // NetworkResourceType when empty
	}{
		{"unchanged", `{type: string, enum: [host, subnet, domain]}`, nil, ""},
		{"another order", `{type: string, enum: [domain, host, subnet]}`, nil, ""},
		{"an added type", `{type: string, enum: [host, subnet, domain, cluster]}`, []string{`does not accept it`, `groupEntryTypes lacks it`}, ""},
		{"a removed type", `{type: string, enum: [host, domain]}`, []string{`accepts "subnet"`}, ""},
		{"another spelling", `{type: string, enum: [Host, subnet, domain]}`, []string{`allows "Host"`, `groupEntryTypes lacks it`, `accepts "host"`}, ""},
		{"no enum", `{type: string}`, []string{`has no enum`}, ""},
		{"no value", `{type: string, enum: []}`, []string{`has no enum`}, ""},
		{"a value that is no string", `{type: string, enum: [host, subnet, domain, 1]}`, []string{`has no enum of strings`}, ""},
		{"a repeated type", `{type: string, enum: [host, subnet, domain, host]}`, []string{`lists a value twice`}, ""},
		{"a keyword beside a reference on the resource", `{$ref: '#/components/schemas/RenamedResource', not: {properties: {type: {enum: [subnet]}}}}`, []string{`the keyword "not"`}, "NetworkResource"},
		{"an enum on the resource", `{$ref: '#/components/schemas/RenamedResource', enum: [{}]}`, []string{`does not resolve`}, "NetworkResource"},
		{"a reference alone on the resource", `{$ref: '#/components/schemas/RenamedResource'}`, nil, "NetworkResource"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d schemaDoc
			if err := yaml.Unmarshal([]byte(tc.raw), &d); err != nil {
				t.Fatal(err)
			}
			component := tc.component
			if component == "" {
				component = "NetworkResourceType"
			}
			prev := s.schemas[component]
			s.schemas["RenamedResource"] = prev
			s.schemas[component] = d
			defer func() {
				s.schemas[component] = prev
				delete(s.schemas, "RenamedResource")
			}()
			rec := &specRecorder{}
			checkNetworkResourceTypes(rec, s)
			if len(rec.errs) != len(tc.want) {
				t.Fatalf("expected %q, found %q", tc.want, rec.errs)
			}
			for i, want := range tc.want {
				if !strings.Contains(rec.errs[i], want) {
					t.Errorf("expected %q, found %q", want, rec.errs[i])
				}
			}
		})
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
	run := func(attrs map[string]attrInfo, notAccepted, extra, unvalidated, foldBeside map[string]string, union map[string]allOfUnion, fold map[string]foldRule, plan map[string]planEnum) []string {
		t.Helper()
		saved := [4]map[string]string{specEnumNotAccepted, specEnumExtra, specEnumUnvalidated, specEnumFoldBeside}
		savedUnion := specEnumAllOfUnion
		savedFold, savedPlan := specEnumFoldCase, specEnumPlanChecked
		specEnumNotAccepted, specEnumExtra, specEnumUnvalidated, specEnumFoldBeside, specEnumFoldCase, specEnumPlanChecked = notAccepted, extra, unvalidated, foldBeside, fold, plan
		specEnumAllOfUnion = union
		defer func() {
			specEnumNotAccepted, specEnumExtra, specEnumUnvalidated, specEnumFoldBeside = saved[0], saved[1], saved[2], saved[3]
			specEnumAllOfUnion = savedUnion
			specEnumFoldCase, specEnumPlanChecked = savedFold, savedPlan
		}()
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
		foldBeside                     map[string]string
		union                          map[string]allOfUnion
		fold                           map[string]foldRule
		plan                           map[string]planEnum
		want                           []string // substrings, one per finding, in order
	}{
		"equal values":               {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("b", "a")))), unvalidate: unvalidated},
		"the provider's quiet OneOf": {attrs: withKinds(base(str("kind", false, oneOfQuiet{"a", "b"}))), unvalidate: unvalidated},
		"a spec value not accepted": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a")))), unvalidate: unvalidated,
			want: []string{`Request.kind allows "b" in the spec (NetBird test), but "kind" does not accept it`}},
		"a value the spec does not have": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b", "z")))), unvalidate: unvalidated,
			want: []string{`"kind" accepts "z", which Request.kind does not allow`}},
		// The resource sends the spec's spelling of a value it accepts in any case.
		"a case-insensitive validator, listed": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("A", "b")))), unvalidate: unvalidated,
			fold: map[string]foldRule{"Request.kind": {sent: strings.ToLower, reason: "the request sends lower case"}}},
		"a case-insensitive validator, not listed": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b")))), unvalidate: unvalidated,
			want: []string{
				`"kind" accepts "a" in any case, which Request.kind allows only as spelled in the spec`,
				`"kind" accepts "b" in any case, which Request.kind allows only as spelled in the spec`,
			}},
		"a case-insensitive validator with a value the spec does not have": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b", "Z")))), unvalidate: unvalidated,
			fold: map[string]foldRule{"Request.kind": {sent: strings.ToLower, reason: "the request sends lower case"}},
			want: []string{`"kind" accepts "Z", which Request.kind does not allow`}},
		// The check does not try spellings, so it cannot tell what NoneOf,
		// a regular expression or the like let through in another case.
		"a case-insensitive validator beside NoneOf": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b", "c"), stringvalidator.NoneOf("c")))), unvalidate: unvalidated,
			want: []string{`cannot follow Request.kind: "kind" compares regardless of case beside other validators (stringvalidator.noneOfValidator)`}},
		"a case-insensitive validator beside a regular expression": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b"), stringvalidator.RegexMatches(regexp.MustCompile(`^[a-z]`), "x")))), unvalidate: unvalidated,
			want: []string{`cannot follow Request.kind: "kind" compares regardless of case beside other validators (stringvalidator.regexMatchesValidator)`}},
		"a case-insensitive validator beside others, listed": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b"), stringvalidator.LengthAtLeast(1)))), unvalidate: unvalidated,
			fold:       map[string]foldRule{"Request.kind": {sent: strings.ToLower, reason: "the request sends lower case"}},
			foldBeside: map[string]string{"Request.kind": "a length limit every spelling meets"}},
		"a listing of a case-insensitive validator beside others that is not needed": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			foldBeside: map[string]string{"Request.kind": "x"},
			want:       []string{`specEnumFoldBeside lists Request.kind, which no checked enum has any more`}},
		// The exact OneOf decides the spelling: only "a" and "b" as written.
		"a case-insensitive validator narrowed by an exact one": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("A", "B", "C"), stringvalidator.OneOf("a", "b", "z")))), unvalidate: unvalidated},
		"an exact validator narrowed by a case-insensitive one to nothing the spec has": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("A"), stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			want: []string{`Request.kind allows "b" in the spec (NetBird test), but "kind" does not accept it`}},
		"a request that sends another spelling than the spec's": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOfCaseInsensitive("a", "b")))), unvalidate: unvalidated,
			fold: map[string]foldRule{"Request.kind": {sent: strings.ToUpper, reason: "x"}},
			want: []string{
				`"kind" accepts "a", which the request sends as "A", but Request.kind allows only ["a" "b"]`,
				`"kind" accepts "a", which the request sends as "A"`,
				`"kind" accepts "A", which the request sends as "A"`,
				`"kind" accepts "b", which the request sends as "B", but Request.kind allows only ["a" "b"]`,
				`"kind" accepts "b", which the request sends as "B"`,
				`"kind" accepts "B", which the request sends as "B"`,
				`the request sends Request.kind's value "a" as "A"`,
				`the request sends Request.kind's value "b" as "B"`,
			}},
		"a fold listing without another case": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			fold: map[string]foldRule{"Request.kind": {sent: strings.ToLower, reason: "x"}},
			want: []string{`Request.kind is listed in specEnumFoldCase, but "kind" accepts only the spec's spelling`}},
		"a rule checked at the final plan": {attrs: withKinds(base(str("kind", false))), unvalidate: unvalidated,
			fold: map[string]foldRule{"Request.kind": {sent: strings.ToLower, reason: "x"}},
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a", "b"}, foldCase: true}, reason: "x"}}},
		"a rule checked at the final plan in any case, not listed": {attrs: withKinds(base(str("kind", false))), unvalidate: unvalidated,
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a", "b"}, foldCase: true}, reason: "x"}},
			want: []string{`"kind" accepts "a" in any case`, `"kind" accepts "b" in any case`}},
		"a rule checked at the final plan that misses a value": {attrs: withKinds(base(str("kind", false))), unvalidate: unvalidated,
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a"}}, reason: "x"}},
			want: []string{`Request.kind allows "b" in the spec (NetBird test), but "kind" does not accept it`}},
		"a rule checked at the final plan beside a OneOf": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a", "b"}}, reason: "x"}},
			want: []string{`cannot follow Request.kind: it is listed in specEnumPlanChecked, but "kind" has validators too`}},
		"a rule checked at the final plan beside another validator": {attrs: withKinds(base(str("kind", false, stringvalidator.NoneOf("a")))), unvalidate: unvalidated,
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a", "b"}}, reason: "x"}},
			want: []string{`cannot follow Request.kind: it is listed in specEnumPlanChecked, but "kind" has validators too`}},
		"a rule checked at the final plan beside a config validator": {attrs: withKinds(base(str("kind", false, stringvalidator.AlsoRequires(path.MatchRoot("free"))))), unvalidate: unvalidated,
			plan: map[string]planEnum{"Request.kind": {rule: acceptedStrings{values: []string{"a", "b"}}, reason: "x"}},
			want: []string{`cannot follow Request.kind: it is listed in specEnumPlanChecked, but "kind" has validators too`}},
		// Only the values OneOf names are tried, and NoneOf refuses z.
		"a value beyond the spec another validator refuses": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b", "z"), stringvalidator.NoneOf("z")))), unvalidate: unvalidated},
		// An allOf whose parts allow no common value, read as either part.
		"an empty allOf read as the union of its parts": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))),
			unvalidate: map[string]string{"Request.kinds": "fixture"},
			union:      map[string]allOfUnion{"Request.contradiction": {parts: [][]string{{"a", "b"}, {"c"}}, reason: "fixture"}},
			want:       []string{`Request.contradiction allows only ["a" "b" "c"] in the spec (NetBird test), but "contradiction" has no OneOf validator`}},
		"an allOf read as a union that allows a value as written": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			union: map[string]allOfUnion{"Request.narrowed": {parts: [][]string{{"a", "b"}, {"b", "c"}}, reason: "fixture"}},
			want:  []string{`Request.narrowed is listed in specEnumAllOfUnion (fixture), but its enum keywords allow ["b"] as written`}},
		"an allOf read as a union with other parts": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))),
			unvalidate: map[string]string{"Request.kinds": "fixture"},
			union:      map[string]allOfUnion{"Request.contradiction": {parts: [][]string{{"a", "b"}, {"d"}}, reason: "fixture"}},
			want:       []string{`Request.contradiction is listed in specEnumAllOfUnion with the parts [["a" "b"] ["d"]], but the parts of its allOf allow [["a" "b"] ["c"]]`}},
		"a union listing of an enum that is not an allOf": {attrs: withKinds(base(str("kind", false, stringvalidator.OneOf("a", "b")))), unvalidate: unvalidated,
			union: map[string]allOfUnion{"Request.kind": {parts: [][]string{{"a", "b"}}, reason: "fixture"}},
			want:  []string{`Request.kind is listed in specEnumAllOfUnion (fixture), but its enum is not an allOf of plain enums alone`}},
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
		if tc.fold == nil {
			tc.fold = map[string]foldRule{}
		}
		got := run(tc.attrs, tc.notAccepted, tc.extra, tc.unvalidate, tc.foldBeside, tc.union, tc.fold, tc.plan)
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
		got, _, ok, err := oneOfValues(stringvalidator.OneOf(want...))
		if !ok || err != "" || !slices.Equal(got, want) {
			t.Errorf("OneOf(%q): read %q (%t, %s)", want, got, ok, err)
		}
	}
	if got, _, ok, err := oneOfValues(oneOfQuiet{"x", "y"}); !ok || err != "" || !slices.Equal(got, []string{"x", "y"}) {
		t.Errorf("oneOfQuiet: read %q (%t, %s)", got, ok, err)
	}
	if got, fold, ok, err := oneOfValues(stringvalidator.OneOfCaseInsensitive("udp")); !ok || !fold || err != "" || !slices.Equal(got, []string{"udp"}) {
		t.Errorf("OneOfCaseInsensitive: read %q (fold %t, %t, %s)", got, fold, ok, err)
	}
	if _, fold, _, _ := oneOfValues(stringvalidator.OneOf("udp")); fold {
		t.Error("OneOf compares regardless of case")
	}
	if _, _, ok, err := oneOfValues(stringvalidator.LengthAtLeast(1)); ok || err != "" {
		t.Errorf("LengthAtLeast is not a OneOf: %t, %s", ok, err)
	}
}

// Test_specCheck_enumShapes are the enum shapes of the #236 review: each
// enum reaches the comparison, or the check refuses its shape.
func Test_specCheck_enumShapes(t *testing.T) {
	type testcase struct {
		name, root string
		attr       rschema.Attribute
		want       string
	}
	opt := func(v ...validator.String) rschema.StringAttribute {
		return rschema.StringAttribute{Optional: true, Computed: true, Validators: v}
	}
	a := opt(stringvalidator.OneOf("a"))
	onlyAB := opt(stringvalidator.OneOf("a", "b"))
	list := rschema.ListAttribute{Optional: true, ElementType: types.StringType}
	open := rschema.MapAttribute{Optional: true, ElementType: types.StringType}
	nested := rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: map[string]rschema.Attribute{"name": a}}}
	obj := rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{"name": a}}
	pair := func(x, y string) string {
		return "{allOf: [{properties: {x: " + x + "}}, {properties: {x: " + y + "}}]}"
	}
	prop := func(x string) string { return "{type: object, properties: {x: " + x + "}}" }
	const annotation = "{description: label}"
	const ref = "{$ref: '#/components/schemas/Kind'}"
	const refList = "{type: array, items: " + ref + "}"
	const missesB = `allows "b"`
	const noOneOf = "has no OneOf validator"
	const nestedItems = "an enum on the items of a collection's items"
	const wholeValue = "an enum on an array, a map or an object"
	for _, tc := range []testcase{
		{"optional+computed", prop(ref), a, missesB},
		{"computed", prop(ref), rschema.StringAttribute{Computed: true}, ""},
		{"allOf-parts", prop("{allOf: [" + ref + ", {enum: [b, c]}]}"), a, missesB},
		{"allOf-ref-annotation", pair(ref, annotation), a, missesB},
		{"allOf-annotation-ref", pair(annotation, ref), a, missesB},
		{"allOf-list-annotation", pair(refList, annotation), list, noOneOf},
		{"allOf-annotation-list", pair(annotation, refList), list, noOneOf},
		{"oneOf", prop("{oneOf: [" + ref + "]}"), a, missesB},
		{"anyOf", prop("{anyOf: [" + ref + "]}"), a, missesB},
		{"multi-oneOf", prop("{oneOf: [" + ref + ", {enum: [c]}]}"), a, "cannot follow"},
		{"multi-anyOf", prop("{anyOf: [" + ref + ", {enum: [c]}]}"), a, "cannot follow"},
		{"named-array-inline-composed", prop("{type: array, items: {allOf: [{$ref: '#/components/schemas/Item'}, {description: more}]}}"), nested, missesB},
		{"map-elements", prop("{type: object, additionalProperties: " + ref + "}"), open, noOneOf},
		{"list-elements", prop(refList), list, noOneOf},
		{"map-of-lists", prop("{type: object, additionalProperties: " + refList + "}"), rschema.MapAttribute{Optional: true, ElementType: types.ListType{ElemType: types.StringType}}, nestedItems},
		{"list-of-lists", prop("{type: array, items: " + refList + "}"), rschema.ListAttribute{Optional: true, ElementType: types.ListType{ElemType: types.StringType}}, nestedItems},
		{"whole-list", prop("{type: array, enum: [[a],[b]], items: {type: string}}"), list, wholeValue},
		{"whole-object", prop("{type: object, enum: [{name: a}], properties: {name: {type: string}}}"), obj, wholeValue},
		{"whole-array-item", prop("{type: array, items: {type: object, enum: [{name: a}], properties: {name: {type: string}}}}"), nested, wholeValue},
		{"other-string-constraint", prop(ref), opt(stringvalidator.OneOf("a", "b"), stringvalidator.LengthAtLeast(2)), `does not accept`},
		{"two-OneOfs", prop(ref), opt(stringvalidator.OneOf("a", "b"), oneOfQuiet{"a"}), missesB},
		{"empty-intersection", prop("{allOf: [" + ref + ", {enum: [c]}]}"), onlyAB, "allow no value"},
		{"typed-intersection", prop(`{allOf: [{enum: [1]}, {enum: ["1"]}]}`), opt(stringvalidator.OneOf("1")), "not a string"},
		{"spec-non-string", prop(`{type: integer, enum: [1]}`), opt(stringvalidator.OneOf("1")), "not a string"},
		{"string-true", prop(`{type: string, enum: ["true"]}`), opt(stringvalidator.OneOf("true")), ""},
		{"enum-only", prop("{enum: [a,b]}"), a, missesB},
		{"map-keys", prop("{type: object, propertyNames: " + ref + ", additionalProperties: {type: string}}"), open, "an enum on a map's names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc struct {
				Schemas map[string]schemaDoc `yaml:"schemas"`
			}
			raw := "schemas:\n  Kind: {type: string, enum: [a,b]}\n  Item: {type: object, properties: {name: " + ref + "}}\n  Request: " + tc.root
			if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatal(err)
			}
			rec := &specRecorder{}
			w := specWalk{t: rec, spec: openAPISpec{version: "test", schemas: doc.Schemas}, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
			attrs := schemaMembers(map[string]rschema.Attribute{"x": tc.attr}, nil)
			w.checkRequest(specResource{typeName: "test"}, specSchema{schema: "Request"}, attrs, map[string]string{}, false)
			out := strings.Join(rec.errs, " | ")
			t.Logf("walk findings: %s", out)
			if tc.want == "" && out != "" || !strings.Contains(out, tc.want) {
				t.Errorf("want %q, got %q", tc.want, out)
			}
		})
	}
}

// Test_SpecConformance_enumMutations changes one enum of the real spec at a
// time (from the #236 review): the check must notice every change.
func Test_SpecConformance_enumMutations(t *testing.T) {
	s := loadSpec(t)
	type item struct{ name, component, prop, raw, resource, root string }
	for _, tc := range []item{
		{"projected-version", "MinKernelVersionCheck", "min_kernel_version", `{type: string, enum: ["5.3.3"]}`, "netbird_posture_check", "Checks"},
		{"projected-resource-id", "Resource", "id", `{type: string, enum: ["some-id"]}`, "netbird_group", "GroupRequest"},
		{"map-of-list", "PolicyRuleMinimum", "authorized_groups", `{type: object, additionalProperties: {type: array, items: {type: string, enum: ["root","admin"]}}}`, "netbird_policy", "PolicyUpdate"},
		{"missing-udp", "Nameserver", "ns_type", `{type: string, enum: [udp,tcp]}`, "netbird_nameserver_group", "NameserverGroupRequest"},
		{"nested-rewrite", "ServiceTargetOptions", "path_rewrite", `{type: string, enum: [preserve,replace]}`, "netbird_reverse_proxy_service", "ServiceRequest"},
		{"quiet", "GeoLocationCheck", "action", `{type: string, enum: [allow,deny,review]}`, "netbird_posture_check", "Checks"},
		{"annotation-on-inherited-protocol", "PolicyRuleUpdate", "", `{allOf: [{$ref: '#/components/schemas/PolicyRuleMinimum'}, {type: object, properties: {protocol: {description: extra}}}]}`, "netbird_policy", "PolicyUpdate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d schemaDoc
			if err := yaml.Unmarshal([]byte(tc.raw), &d); err != nil {
				t.Fatal(err)
			}
			if tc.prop != "" {
				prev := s.schemas[tc.component].Properties[tc.prop]
				s.schemas[tc.component].Properties[tc.prop] = d
				defer func() { s.schemas[tc.component].Properties[tc.prop] = prev }()
			} else {
				prev := s.schemas[tc.component]
				// Add only a description to the second branch, preserving other declarations.
				prev.AllOf[1].Properties["protocol"] = d.AllOf[1].Properties["protocol"]
				var extended schemaDoc
				if err := yaml.Unmarshal([]byte("{type: string, enum: [all,tcp,udp,icmp,netbird-ssh,review]}"), &extended); err != nil {
					t.Fatal(err)
				}
				p := s.schemas["PolicyRuleMinimum"].Properties["protocol"]
				s.schemas["PolicyRuleMinimum"].Properties["protocol"] = extended
				defer func() {
					delete(prev.AllOf[1].Properties, "protocol")
					s.schemas["PolicyRuleMinimum"].Properties["protocol"] = p
				}()
			}
			for _, rm := range specResources {
				if rm.typeName != tc.resource {
					continue
				}
				for _, sm := range rm.schemas {
					if sm.schema != tc.root {
						continue
					}
					rec := &specRecorder{}
					w := specWalk{t: rec, spec: s, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
					w.checkRequest(rm, sm, resourceAttributes(t, rm.resource()), map[string]string{}, false)
					t.Logf("checked %d properties, findings: %v", len(w.checked), rec.errs)
					if len(rec.errs) == 0 {
						t.Errorf("%s enum mutation went undetected", tc.name)
					}
					return
				}
			}
			t.Fatalf("resource or request missing: %s", tc.resource)
		})
	}
}

// enumFixtureWalk compares a fixture property x with the attribute x.
func enumFixtureWalk(t *testing.T, raw string, x rschema.Attribute) []string {
	t.Helper()
	var doc struct {
		Schemas map[string]schemaDoc `yaml:"schemas"`
	}
	if err := yaml.Unmarshal([]byte("schemas:\n  Options: {enum: [{enabled: true}]}\n  Request: {type: object, properties: {x: "+raw+"}}"), &doc); err != nil {
		t.Fatal(err)
	}
	r := &specRecorder{}
	w := specWalk{t: r, spec: openAPISpec{version: "test", schemas: doc.Schemas}, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
	w.checkRequest(specResource{typeName: "test"}, specSchema{schema: "Request"}, schemaMembers(map[string]rschema.Attribute{"x": x}, nil), map[string]string{}, false)
	return r.errs
}

// Test_specCheck_untypedEnums (#236 review, round 2): an enum on an object,
// or on items an attribute with members holds, is refused whatever the
// schema's type says.
func Test_specCheck_untypedEnums(t *testing.T) {
	fields := map[string]rschema.Attribute{"enabled": rschema.BoolAttribute{Optional: true}}
	obj := rschema.SingleNestedAttribute{Optional: true, Attributes: fields}
	list := rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: fields}}
	dict := rschema.MapNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: fields}}
	for _, tc := range []struct {
		name, raw string
		attr      rschema.Attribute
	}{
		{"typed-control", "{type: object, enum: [{enabled: true}]}", obj},
		{"untyped-object", "{enum: [{enabled: true}]}", obj},
		{"ref", "{$ref: '#/components/schemas/Options'}", obj},
		{"array", "{enum: [[{enabled: true}]]}", list},
		{"items", "{type: array, items: {enum: [{enabled: true}]}}", list},
		{"empty", "{type: array, items: {enum: []}}", list},
		{"intersection", "{type: array, items: {allOf: [{enum: [a]}, {enum: [b]}]}}", list},
		{"map-values", "{type: object, additionalProperties: {enum: [{enabled: true}]}}", dict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := enumFixtureWalk(t, tc.raw, tc.attr); len(got) == 0 {
				t.Errorf("uncompared enum passed silently for %s", tc.raw)
			} else {
				t.Log(got)
			}
		})
	}
}

// Test_specCheck_foldedExtra (#236 review, round 2): a value accepted only in
// another case fails where the request does not send the spec's spelling,
// also beside another validator that lets a case variant through.
func Test_specCheck_foldedExtra(t *testing.T) {
	for _, tc := range []struct {
		name, raw, extra string
		validators       []validator.String
	}{
		{"exact-control", "{type: string, enum: [accept,drop]}", "ACCEPT", []validator.String{stringvalidator.OneOf("accept", "drop", "ACCEPT")}},
		{"folded", "{type: string, enum: [accept,drop]}", "ACCEPT", []validator.String{stringvalidator.OneOfCaseInsensitive("accept", "drop")}},
		{"folded-plus-noneof", "{type: string, enum: [udp]}", "TCP", []validator.String{stringvalidator.OneOfCaseInsensitive("udp", "tcp"), stringvalidator.NoneOf("tcp")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range tc.validators {
				if !validatorAccepts(v, tc.extra) {
					t.Fatal("bad fixture")
				}
			}
			x := rschema.StringAttribute{Optional: true, Validators: tc.validators}
			if got := enumFixtureWalk(t, tc.raw, x); len(got) == 0 {
				t.Errorf("unlisted value %q was accepted for a field with no normalization", tc.extra)
			} else {
				t.Log(got)
			}
		})
	}
}

// Test_specCheck_configValidators (#236 review, round 2): a validator that
// compares other attributes says nothing about the accepted values, and
// neither fails the comparison nor ends the test.
func Test_specCheck_configValidators(t *testing.T) {
	x := rschema.StringAttribute{Optional: true, Validators: []validator.String{stringvalidator.OneOf("accept", "drop"), stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("name"))}}
	obj := rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{"name": rschema.StringAttribute{Required: true}, "action": x}}
	got := enumFixtureWalk(t, "{type: object, properties: {name: {type: string}, action: {type: string, enum: [accept,drop]}}}", obj)
	if len(got) != 0 {
		t.Errorf("a validator that needs the configuration was probed: %v", got)
	}
}

// panickyString panics on any value, like a validator that reads a
// configuration the probe does not give.
type panickyString struct{}

func (panickyString) Description(context.Context) string         { return "panics" }
func (panickyString) MarkdownDescription(context.Context) string { return "panics" }
func (panickyString) ValidateString(context.Context, validator.StringRequest, *validator.StringResponse) {
	panic("no configuration")
}

// Test_specCheck_panickingValidator: a validator that panics without a
// configuration is reported, and does not end the test.
func Test_specCheck_panickingValidator(t *testing.T) {
	x := rschema.StringAttribute{Optional: true, Validators: []validator.String{stringvalidator.OneOf("accept", "drop"), panickyString{}}}
	obj := rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{"action": x}}
	got := strings.Join(enumFixtureWalk(t, "{type: object, properties: {action: {type: string, enum: [accept,drop]}}}", obj), " | ")
	if !strings.Contains(got, "needs more than the value") {
		t.Errorf("expected the panic to be reported, found %q", got)
	}
}

// Test_specCheck_configValidatorsWithoutEnum: reading an attribute's
// validators calls none that needs the configuration.
func Test_specCheck_configValidatorsWithoutEnum(t *testing.T) {
	x := rschema.StringAttribute{Optional: true, Validators: []validator.String{stringvalidator.OneOf("admin", "user"), stringvalidator.AlsoRequires(path.MatchRoot("name"))}}
	fields := map[string]rschema.Attribute{"x": x, "name": rschema.StringAttribute{Required: true}}
	if got := schemaMembers(fields, nil)["x"].accepted; !got.set {
		t.Errorf("expected the OneOf values to be read, found %+v", got)
	}
}

// Test_SpecConformance_enumShapeMutations (#236 review, round 2) changes one
// property or component of the real spec at a time into an enum the check
// does not compare, or one the request would not send as spelled: each must
// fail the check.
func Test_SpecConformance_enumShapeMutations(t *testing.T) {
	s := loadSpec(t)
	for _, tc := range []struct {
		name, component, prop, raw, resource string
		add                                  map[string]string // components added for the case
	}{
		{"untyped object enum", "ServiceTarget", "options", `{enum: [{skip_tls_verify: true}]}`, "netbird_reverse_proxy_service", nil},
		{"reference to an untyped object enum", "ServiceTarget", "options", `{$ref: '#/components/schemas/ReviewOptions'}`, "netbird_reverse_proxy_service",
			map[string]string{"ReviewOptions": `{enum: [{skip_tls_verify: true}]}`}},
		{"empty enum on object items", "PolicyRuleMinimum", "port_ranges", `{type: array, items: {enum: []}}`, "netbird_policy", nil},
		{"empty intersection on object items", "PolicyRuleMinimum", "port_ranges", `{type: array, items: {allOf: [{enum: [a]}, {enum: [b]}]}}`, "netbird_policy", nil},
		{"untyped enum of arrays", "NameserverGroupRequest", "nameservers", `{enum: [[{ip: 1.1.1.1, ns_type: udp, port: 53}]]}`, "netbird_nameserver_group", nil},
		{"enum on map values", "PolicyRuleMinimum", "authorized_groups", `{type: object, additionalProperties: {enum: [[root]]}}`, "netbird_policy", nil},
		{"untyped enum on a flattened object", "AccountSettings", "extra", `{enum: [{}]}`, "netbird_account_settings", nil},
		{"enum beside a reference on a flattened object", "AccountSettings", "extra", `{$ref: "#/components/schemas/AccountExtraSettings", enum: [{}]}`, "netbird_account_settings", nil},
		{"untyped enum on a request", "NetworkRequest", "", `{enum: []}`, "netbird_network", nil},
		{"a spelling the request does not send", "Nameserver", "ns_type", `{type: string, enum: [UDP]}`, "netbird_nameserver_group", nil},
		// ResourceType is a plain enum since NetBird v0.86.0. Before, it is
		// read as the union of its parts only while it is exactly that allOf
		// (#246 review). On both specs any constraint beside it narrows it as
		// usual, and a type the provider does not know is noticed.
		{"an enum beside the reference to ResourceType", "Resource", "type", `{$ref: '#/components/schemas/ResourceType', enum: [peer]}`, "netbird_policy", nil},
		{"an empty enum beside the reference to ResourceType", "Resource", "type", `{$ref: '#/components/schemas/ResourceType', enum: []}`, "netbird_policy", nil},
		{"an allOf around ResourceType", "Resource", "type", `{allOf: [{$ref: '#/components/schemas/ResourceType'}, {enum: [peer]}]}`, "netbird_policy", nil},
		{"another part in ResourceType", "ResourceType", "", `{allOf: [{$ref: '#/components/schemas/NetworkResourceType'}, {type: string, enum: [peer]}, {enum: [host]}]}`, "netbird_policy", nil},
		{"an enum beside the allOf of ResourceType", "ResourceType", "", `{allOf: [{$ref: '#/components/schemas/NetworkResourceType'}, {type: string, enum: [peer]}], enum: [peer]}`, "netbird_policy", nil},
		{"a changed part in ResourceType", "ResourceType", "", `{allOf: [{$ref: '#/components/schemas/NetworkResourceType'}, {type: string, enum: [peer, cluster]}]}`, "netbird_policy", nil},
		{"another type in ResourceType", "ResourceType", "", `{type: string, enum: [host, subnet, domain, peer, exit_node, cluster]}`, "netbird_policy", nil},
		{"a repeated type in ResourceType", "ResourceType", "", `{type: string, enum: [host, subnet, domain, peer, exit_node, peer]}`, "netbird_policy", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parse := func(raw string) schemaDoc {
				var d schemaDoc
				if err := yaml.Unmarshal([]byte(raw), &d); err != nil {
					t.Fatal(err)
				}
				return d
			}
			for name, raw := range tc.add {
				s.schemas[name] = parse(raw)
				defer delete(s.schemas, name)
			}
			if tc.prop == "" {
				prev := s.schemas[tc.component]
				s.schemas[tc.component] = parse(tc.raw)
				defer func() { s.schemas[tc.component] = prev }()
			} else {
				props := s.schemas[tc.component].Properties
				prev, ok := props[tc.prop]
				if !ok {
					t.Fatalf("%s has no %s", tc.component, tc.prop)
				}
				props[tc.prop] = parse(tc.raw)
				defer func() { props[tc.prop] = prev }()
			}
			var findings []string
			for _, rm := range specResources {
				if rm.typeName != tc.resource {
					continue
				}
				attrs := resourceAttributes(t, rm.resource())
				rec := &specRecorder{}
				w := specWalk{t: rec, spec: s, seen: map[string]bool{}, checked: map[string]bool{}, expanded: map[string]bool{}, projected: map[string]bool{}, enums: map[string]bool{}}
				for _, sm := range rm.schemas {
					w.checkRequest(rm, sm, attrs, map[string]string{}, false)
				}
				findings = rec.errs
			}
			if len(findings) == 0 {
				t.Errorf("the mutation went unnoticed")
			}
			t.Log(findings)
		})
	}
}

// Test_specCheck_caseSpellings (#236 review, round 3): the check does not
// try spellings, so a case-insensitive OneOf beside a validator that tells
// spellings apart, or one whose spec spells a value several ways, fails;
// an exact OneOf beside it decides the spelling and passes.
func Test_specCheck_caseSpellings(t *testing.T) {
	fold := stringvalidator.OneOfCaseInsensitive("accept", "drop")
	for _, tc := range []struct {
		name, raw, extra string
		validators       []validator.String
	}{
		{"first letter lower case", "{type: string, enum: [accept,drop]}", "aCCEPT", []validator.String{fold, stringvalidator.RegexMatches(regexp.MustCompile("^[a-z][a-zA-Z]*$"), "must start with a lower-case letter")}},
		{"some spellings refused", "{type: string, enum: [accept,drop]}", "acCept", []validator.String{fold, stringvalidator.NoneOf("ACCEPT", "Accept", "DROP", "Drop")}},
		{"spec with several spellings", "{type: string, enum: [udp,UDP,Udp]}", "uDp", []validator.String{stringvalidator.OneOfCaseInsensitive("udp")}},
		{"exact control", "{type: string, enum: [accept,drop]}", "", []validator.String{fold, stringvalidator.OneOf("accept", "drop")}},
		// Values without letters have one spelling only.
		{"values without case", "{type: string, enum: ['1', '2']}", "", []validator.String{stringvalidator.OneOfCaseInsensitive("1", "2")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.extra != "" {
				for _, v := range tc.validators {
					if !validatorAccepts(v, tc.extra) {
						t.Fatal("bad fixture")
					}
				}
			}
			got := enumFixtureWalk(t, tc.raw, rschema.StringAttribute{Optional: true, Computed: true, Validators: tc.validators})
			if tc.extra != "" && len(got) == 0 {
				t.Errorf("%q, accepted outside the spec's spellings, went unnoticed", tc.extra)
			}
			if tc.extra == "" && len(got) != 0 {
				t.Errorf("the exact OneOf decides the spelling, but the check failed: %v", got)
			}
		})
	}
}

// Test_specCheck_planRuleBesideValidator (#236 review, round 3): an
// attribute checked through a plan rule with a validator of its own fails,
// as the rule's table does not show what the validator refuses.
func Test_specCheck_planRuleBesideValidator(t *testing.T) {
	a := rschema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{stringvalidator.NoneOf("udp")}}
	attr := schemaMembers(map[string]rschema.Attribute{"ns_type": a}, nil)["ns_type"]
	rec := &specRecorder{}
	w := specWalk{t: rec, spec: openAPISpec{version: "test"}, enums: map[string]bool{}}
	w.compareEnum("netbird_nameserver_group", "Nameserver.ns_type", specEnum{set: true, values: []string{"udp"}}, attr)
	if got := strings.Join(rec.errs, " | "); !strings.Contains(got, "is listed in specEnumPlanChecked, but \"ns_type\" has validators too") {
		t.Errorf("expected the validator beside the plan rule to be refused, found %q", got)
	}
}
