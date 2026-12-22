// Copyright (c) HashiCorp, Inc.

package provider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

func boolDefault(a types.Bool, b bool) bool {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	return a.ValueBool()
}

func boolDefaultPointer(a types.Bool, b *bool) *bool {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	return a.ValueBoolPointer()
}

func stringDefaultPointer(a types.String, b *string) *string {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	return a.ValueStringPointer()
}

func stringListDefault(ctx context.Context, a types.List, b []string) []string {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	var ret []string
	a.ElementsAs(ctx, &ret, false)
	return ret
}

func stringSetDefault(ctx context.Context, a types.Set, b []string) []string {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	var ret []string
	a.ElementsAs(ctx, &ret, false)
	return ret
}

func int32Default(a types.Int32, b int32) int32 {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	return a.ValueInt32()
}

// stringListPointer is the request value of a string list: nil while it is null or
// unknown. A list that does not convert, with a null element, is an error rather than
// a request without its elements.
func stringListPointer(ctx context.Context, a types.List, at path.Path) (*[]string, diag.Diagnostics) {
	if a.IsUnknown() || a.IsNull() {
		return nil, nil
	}
	var ret []string
	if d := a.ElementsAs(ctx, &ret, false); d.HasError() {
		var diags diag.Diagnostics
		diags.AddAttributeError(at, "Invalid list", "The list has an element that is null or not known, which the request cannot carry.")
		return nil, diags
	}
	return &ret, nil
}

func stringListDefaultPointer(ctx context.Context, a types.List, b *[]string) *[]string {
	if a.IsUnknown() || a.IsNull() {
		return b
	}
	var ret []string
	a.ElementsAs(ctx, &ret, false)
	return &ret
}

func matchString(a string, b types.String) int {
	if b.IsNull() || b.IsUnknown() {
		return 0
	}
	if b.ValueString() == a {
		return 1
	}
	return -1000
}

// matchName is matchString for names, emails and domains, compared in Unicode
// normal form C: Terraform normalizes configured strings to it, while
// NetBird keeps the spelling the API or the identity provider supplied, so
// "Cafe\u0301" from the server must match the configured "Café".
func matchName(a string, b types.String) int {
	if b.IsNull() || b.IsUnknown() {
		return 0
	}
	if sameText(b.ValueString(), a) {
		return 1
	}
	return -1000
}

func matchBool(a bool, b types.Bool) int {
	if b.IsNull() || b.IsUnknown() {
		return 0
	}
	if b.ValueBool() == a {
		return 1
	}
	return -1000
}

func matchInt32(a int32, b types.Int32) int {
	if b.IsNull() || b.IsUnknown() {
		return 0
	}
	if b.ValueInt32() == a {
		return 1
	}
	return -1000
}

func matchListString(ctx context.Context, a []string, b types.List) (int, diag.Diagnostics) {
	if b.IsNull() || b.IsUnknown() {
		return 0, nil
	}
	var ba []string
	d := b.ElementsAs(ctx, &ba, false)
	if d.HasError() {
		return 0, d
	}
	for _, i := range ba {
		if !slices.Contains(a, i) {
			return -1000, d
		}
	}

	return 1, d
}

// sortedStringList builds a list from values with the semantics of sortedList.
func sortedStringList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	l, d := types.ListValueFrom(ctx, types.StringType, values)
	if d.HasError() {
		return l, d
	}
	return sortedList(ctx, prior, l)
}

// sortedStringListPointer is sortedStringList for optional API slices; a nil pointer maps
// the same way types.ListValueFrom maps it.
func sortedStringListPointer(ctx context.Context, prior types.List, values *[]string) (types.List, diag.Diagnostics) {
	if values == nil {
		return types.ListValueFrom(ctx, types.StringType, values)
	}
	return sortedStringList(ctx, prior, *values)
}

// apiOrderStringList maps a list the server stores and returns in the order
// it was given, such as a route's groups: when prior holds the same elements
// in any order it keeps prior's order (inPriorOrder), which keeps a state
// written before (sorted, by older versions) or a configured order, and it
// takes the server's order otherwise. An import, which has no prior list,
// then reads the order the list was written in, and a configuration in that
// order plans nothing.
func apiOrderStringList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	l, d := types.ListValueFrom(ctx, types.StringType, values)
	if d.HasError() {
		return l, d
	}
	return apiOrderList(ctx, prior, l)
}

// apiOrderList is apiOrderStringList for a list of any element type: prior's
// order when prior holds the same elements (inPriorOrder), current, in the
// server's order, otherwise. The order the server holds is what the
// changed-after-plan check compares (idListsChangedAfterPlan), not this
// list, which may keep prior's.
func apiOrderList(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics) {
	if current.IsNull() || current.IsUnknown() {
		return current, nil
	}
	if ordered, ok := inPriorOrder(ctx, prior, current); ok {
		return ordered, nil
	}
	return current, nil
}

// apiOrderStringListPointer is apiOrderStringList for optional API slices; a
// nil pointer maps the same way types.ListValueFrom maps it.
func apiOrderStringListPointer(ctx context.Context, prior types.List, values *[]string) (types.List, diag.Diagnostics) {
	if values == nil {
		return types.ListValueFrom(ctx, types.StringType, values)
	}
	return apiOrderStringList(ctx, prior, *values)
}

// serverOrderList is current exactly as the server returns it, for a list
// the server stores in the order it was given and whose index has to name
// the element the server holds there, such as a posture check's processes
// (#237): no prior order is kept, so a reorder on the server is a change.
func serverOrderList(_ context.Context, _, current types.List) (types.List, diag.Diagnostics) {
	return current, nil
}

// keepSorted sorts each list in place against its prior value, as
// sortedList does. Data sources read through the resources' mappings, which
// take the server's order for some lists (apiOrderStringList); a data source
// has no prior order to keep, and an index into its lists has to keep its
// meaning, so they stay sorted.
func keepSorted(ctx context.Context, lists map[*types.List]types.List) diag.Diagnostics {
	var ret diag.Diagnostics
	for l, prior := range lists {
		sorted, d := sortedList(ctx, prior, *l)
		ret.Append(d...)
		*l = sorted
	}
	return ret
}

// keepSortedIn is keepSorted for the lists inside v, with no prior order:
// each step names an object attribute, a list of objects takes the remaining
// steps in each element, and the list the steps end at is sorted.
func keepSortedIn[T attr.Value](ctx context.Context, v T, steps ...string) (T, diag.Diagnostics) {
	got, d := sortedValueIn(ctx, v, steps)
	if t, ok := got.(T); ok && !d.HasError() {
		return t, d
	}
	return v, d
}

func sortedValueIn(ctx context.Context, v attr.Value, steps []string) (attr.Value, diag.Diagnostics) {
	if v == nil || v.IsNull() || v.IsUnknown() {
		return v, nil
	}
	switch tv := v.(type) {
	case types.List:
		if len(steps) == 0 {
			return sortedList(ctx, types.ListNull(tv.ElementType(ctx)), tv)
		}
		var ret diag.Diagnostics
		elems := make([]attr.Value, len(tv.Elements()))
		for i, e := range tv.Elements() {
			var d diag.Diagnostics
			elems[i], d = sortedValueIn(ctx, e, steps)
			ret.Append(d...)
		}
		l, d := types.ListValue(tv.ElementType(ctx), elems)
		ret.Append(d...)
		return l, ret
	case types.Object:
		if len(steps) == 0 {
			return v, nil
		}
		attrs := maps.Clone(tv.Attributes())
		a, ok := attrs[steps[0]]
		if !ok {
			return v, nil
		}
		var ret diag.Diagnostics
		attrs[steps[0]], ret = sortedValueIn(ctx, a, steps[1:])
		o, d := types.ObjectValue(tv.AttributeTypes(ctx), attrs)
		ret.Append(d...)
		return o, ret
	}
	return v, nil
}

// sortedList returns current with its elements sorted, so that the order the API happens to
// return does not leak into state. When prior holds the same elements in any order current
// keeps prior's order (inPriorOrder), which keeps a configured order stable and avoids
// inconsistent results.
func sortedList(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics) {
	if current.IsNull() || current.IsUnknown() {
		return current, nil
	}
	if ordered, ok := inPriorOrder(ctx, prior, current); ok {
		return ordered, nil
	}
	elems := slices.Clone(current.Elements())
	slices.SortStableFunc(elems, compareAttrValues)
	return types.ListValue(current.ElementType(ctx), elems)
}

// inPriorOrder reports whether prior and current hold the same elements in
// any order and, if so, returns current's elements in prior's order. Strings
// compare in Unicode normal form C (sameText), to which Terraform normalizes
// configured strings while NetBird keeps the spelling it was given: a list
// NetBird holds in another form keeps the configured order, so a plan shows
// only the spelling, and the list keeps the server's spelling, so the plan
// does show it. An element matches one with the same bytes before one that
// only shares its normal form.
func inPriorOrder(ctx context.Context, prior, current types.List) (types.List, bool) {
	if prior.IsNull() || prior.IsUnknown() || current.IsNull() || current.IsUnknown() {
		return current, false
	}
	pe, ce := prior.Elements(), current.Elements()
	if len(pe) != len(ce) {
		return current, false
	}
	used := make([]bool, len(ce))
	match := make([]int, len(pe))
	for i, p := range pe {
		match[i] = -1
		for j, c := range ce {
			if !used[j] && p.Equal(c) {
				match[i], used[j] = j, true
				break
			}
		}
	}
	ordered := make([]attr.Value, len(pe))
	for i, p := range pe {
		if match[i] < 0 {
			for j, c := range ce {
				if !used[j] && sameElement(p, c) {
					match[i], used[j] = j, true
					break
				}
			}
		}
		if match[i] < 0 {
			return current, false
		}
		ordered[i] = ce[match[i]]
	}
	l, d := types.ListValue(current.ElementType(ctx), ordered)
	if d.HasError() {
		return current, false
	}
	return l, true
}

// sameElement is attr.Value.Equal, with known strings compared by sameText.
func sameElement(a, b attr.Value) bool {
	as, aok := a.(types.String)
	bs, bok := b.(types.String)
	if aok && bok && !as.IsNull() && !as.IsUnknown() && !bs.IsNull() && !bs.IsUnknown() {
		return sameText(as.ValueString(), bs.ValueString())
	}
	return a.Equal(b)
}

// apiOrderSubsetList is apiOrderStringList for a list the server may store with some of
// the planned or stored elements left out, such as a policy rule's groups once a group is
// deleted: when every element it reports is one of prior's (by sameText, a byte-equal one
// first), the list keeps prior's order without the others and the server's spelling, so a
// configuration that drops them plans no change of order. Otherwise, and on import, it
// takes the server's order.
func apiOrderSubsetList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	if values == nil || prior.IsNull() || prior.IsUnknown() {
		return apiOrderStringList(ctx, prior, values)
	}
	used := make([]bool, len(values))
	take := func(s string, same func(a, b string) bool) (string, bool) {
		for j, v := range values {
			if !used[j] && same(s, v) {
				used[j] = true
				return v, true
			}
		}
		return "", false
	}
	exact := func(a, b string) bool { return a == b }
	var priorStrings []string
	for _, e := range prior.Elements() {
		if s, ok := e.(types.String); ok && !s.IsNull() && !s.IsUnknown() {
			priorStrings = append(priorStrings, s.ValueString())
		}
	}
	found := make([]string, len(priorStrings))
	matched := make([]bool, len(priorStrings))
	for i, s := range priorStrings {
		found[i], matched[i] = take(s, exact)
	}
	kept := make([]attr.Value, 0, len(values))
	for i, s := range priorStrings {
		if !matched[i] {
			found[i], matched[i] = take(s, sameText)
		}
		if matched[i] {
			kept = append(kept, types.StringValue(found[i]))
		}
	}
	if len(kept) != len(values) {
		return apiOrderStringList(ctx, prior, values)
	}
	return types.ListValue(types.StringType, kept)
}

func sameElements(a, b types.List) bool {
	if a.IsNull() || a.IsUnknown() || b.IsNull() || b.IsUnknown() {
		return false
	}
	if len(a.Elements()) != len(b.Elements()) {
		return false
	}
	ae, be := slices.Clone(a.Elements()), slices.Clone(b.Elements())
	slices.SortFunc(ae, compareAttrValues)
	slices.SortFunc(be, compareAttrValues)
	return slices.EqualFunc(ae, be, attr.Value.Equal)
}

// compareAttrValues orders attribute values of the same type, nulls first. Objects compare
// attribute by attribute in name order.
func compareAttrValues(a, b attr.Value) int {
	if a.IsNull() || b.IsNull() {
		return cmp.Compare(boolRank(!a.IsNull()), boolRank(!b.IsNull()))
	}
	switch av := a.(type) {
	case types.String:
		if bv, ok := b.(types.String); ok {
			return strings.Compare(av.ValueString(), bv.ValueString())
		}
	case types.Int32:
		if bv, ok := b.(types.Int32); ok {
			return cmp.Compare(av.ValueInt32(), bv.ValueInt32())
		}
	case types.Int64:
		if bv, ok := b.(types.Int64); ok {
			return cmp.Compare(av.ValueInt64(), bv.ValueInt64())
		}
	case types.Float64:
		if bv, ok := b.(types.Float64); ok {
			return cmp.Compare(av.ValueFloat64(), bv.ValueFloat64())
		}
	case types.Bool:
		if bv, ok := b.(types.Bool); ok {
			return cmp.Compare(boolRank(av.ValueBool()), boolRank(bv.ValueBool()))
		}
	case types.Object:
		if bv, ok := b.(types.Object); ok {
			return compareObjects(av, bv)
		}
	}
	return strings.Compare(a.String(), b.String())
}

func compareObjects(a, b types.Object) int {
	aa, ba := a.Attributes(), b.Attributes()
	names := slices.Sorted(maps.Keys(aa))
	for _, name := range names {
		bv, ok := ba[name]
		if !ok {
			continue
		}
		if c := compareAttrValues(aa[name], bv); c != 0 {
			return c
		}
	}
	return 0
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// objectListAttr walks nested object attributes by name and returns the list found at the
// end of the path, or a null list when any step is missing, null or unknown.
func objectListAttr(obj types.Object, names ...string) types.List {
	null := types.ListNull(types.StringType)
	var cur attr.Value = obj
	for _, name := range names {
		o, ok := cur.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			return null
		}
		if cur, ok = o.Attributes()[name]; !ok {
			return null
		}
	}
	if l, ok := cur.(types.List); ok {
		return l
	}
	return null
}

// listElementObject returns the i-th element of l as an object, or a null object when l is
// not known or shorter than i.
func listElementObject(l types.List, i int) types.Object {
	null := types.ObjectNull(map[string]attr.Type{})
	if l.IsNull() || l.IsUnknown() || i >= len(l.Elements()) {
		return null
	}
	if o, ok := l.Elements()[i].(types.Object); ok {
		return o
	}
	return null
}

func knownCount(vals ...attr.Value) int {
	ret := 0
	for _, v := range vals {
		if !v.IsNull() && !v.IsUnknown() {
			ret++
		}
	}
	return ret
}

// nullUnconfigured returns plan with every attribute that is null in config
// set to that null value, except id. Optional+Computed attributes with
// UseStateForUnknown carry the prior state into the plan; sending that value
// would write back a setting someone changed between plan and apply. With
// the configured attributes only, an update leaves the rest to the server.
func nullUnconfigured[T any](plan, config T) T {
	out := plan
	pv := reflect.ValueOf(&out).Elem()
	cv := reflect.ValueOf(config)
	for i := 0; i < pv.NumField(); i++ {
		if pv.Type().Field(i).Name == "Id" {
			continue
		}
		c, ok := cv.Field(i).Interface().(attr.Value)
		if !ok || !pv.Field(i).CanSet() {
			continue
		}
		if c.IsNull() {
			pv.Field(i).Set(cv.Field(i))
			continue
		}
		// Within a configured object, members the configuration leaves out are
		// adopted as well and must not be sent from the plan either.
		if co, isObj := c.(types.Object); isObj && !co.IsUnknown() {
			if po, ok := pv.Field(i).Interface().(types.Object); ok && !po.IsNull() && !po.IsUnknown() {
				members := po.Attributes()
				changed := false
				for name, member := range co.Attributes() {
					if member.IsNull() {
						members[name] = member
						changed = true
					}
				}
				if changed {
					if v, d := types.ObjectValue(po.AttributeTypes(context.Background()), members); !d.HasError() {
						pv.Field(i).Set(reflect.ValueOf(v))
					}
				}
			}
		}
	}
	return out
}

// compareIDs orders IDs as Terraform shows them: by Unicode normal form C,
// which Terraform gives every string, then by the stored ID for two that
// normalize alike.
func compareIDs(a, b string) int {
	if c := strings.Compare(norm.NFC.String(a), norm.NFC.String(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// emptyAsPrior maps a string the server may report as "" when none was set:
// the server does not tell "" from absent, so an empty value keeps the prior
// spelling (planned or stored "" stays "", otherwise null), and any other
// value is taken as it is.
func emptyAsPrior(prior types.String, v *string) types.String {
	if v != nil && *v != "" {
		return types.StringValue(*v)
	}
	if !prior.IsNull() && !prior.IsUnknown() && prior.ValueString() == "" {
		return types.StringValue("")
	}
	return types.StringNull()
}

// objectStringAttr returns a string attribute of an object, or null.
func objectStringAttr(obj types.Object, name string) types.String {
	if obj.IsNull() || obj.IsUnknown() {
		return types.StringNull()
	}
	if v, ok := obj.Attributes()[name].(types.String); ok {
		return v
	}
	return types.StringNull()
}

// emptyListAsPrior maps a list the server reports empty or leaves out, as
// emptyAsPrior maps a string: a planned or stored empty list stays empty,
// otherwise the list is null.
func emptyListAsPrior(prior types.List, elemType attr.Type) types.List {
	if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
		return types.ListValueMust(elemType, []attr.Value{})
	}
	return types.ListNull(elemType)
}

// errorSummary describes a failed Management API request without its message:
// the server's answer can quote the credential (a revoked token's hash, a
// gateway echoing the request), so a read that goes on without the value
// reports only the HTTP status, or that the request failed.
func errorSummary(err error) string {
	var apiErr *netbird.APIError
	switch {
	case errors.As(err, &apiErr):
		return fmt.Sprintf("NetBird answered HTTP %d", apiErr.StatusCode)
	case errors.Is(err, context.DeadlineExceeded):
		return "the request timed out"
	default:
		return "the request failed"
	}
}

// sameText reports whether a configured or planned string and one the server
// returned are the same: in Unicode normal form C, to which Terraform
// normalizes configured strings, while NetBird keeps the spelling it was
// given.
func sameText(a, b string) bool {
	return norm.NFC.String(a) == norm.NFC.String(b)
}

// sameCanonical is sameText for any value: both are put in the canonical form
// the changed-after-plan guard compares (canonical), then compared.
func sameCanonical(ctx context.Context, a, b attr.Value) bool {
	ca, _ := canonical(ctx, "", path.Empty(), a, nil)
	cb, _ := canonical(ctx, "", path.Empty(), b, nil)
	return sameValue(ctx, ca, cb)
}

// idListOrder is an ID list a request sends or NetBird stores, at the
// attribute path it maps to.
type idListOrder struct {
	at  path.Path
	ids []string
}

// reorderedIDLists returns the lists stored holds at the paths at which sent
// holds the same IDs, the same number of times each, in another order.
func reorderedIDLists(sent, stored []idListOrder) []idListOrder {
	var previous []idListOrder
	for _, s := range sent {
		for _, st := range stored {
			if !s.at.Equal(st.at) {
				continue
			}
			if !slices.Equal(s.ids, st.ids) && sameStrings(s.ids, st.ids) {
				previous = append(previous, st)
			}
			break
		}
	}
	return previous
}

// keptPreviousOrder returns the paths of previous, the lists an update
// reordered as NetBird held them before it, at which NetBird still holds that
// order after the update. A list the update did not reorder, or one another
// client changed in between, is none of them.
func keptPreviousOrder(previous, stored []idListOrder) []path.Path {
	var paths []path.Path
	for _, p := range previous {
		for _, st := range stored {
			if p.at.Equal(st.at) {
				if slices.Equal(p.ids, st.ids) {
					paths = append(paths, p.at)
				}
				break
			}
		}
	}
	return paths
}

// orderNotStored warns once, without a path, that NetBird kept the previous
// order of the lists at paths, and lists them. NetBird compares a group's ID
// lists and a policy's ID lists, ports and port ranges ignoring their order
// and skips a write that changes nothing else, answering with the request (Group.Equal, Policy.Equal;
// v0.85.2 and v0.84.1), so only a read after the write shows it. The state
// keeps the planned order, which the plan promised; the warning says why an
// import reads another. It has no path, so Terraform prints no configuration
// line, which would quote the IDs. Terraform merges warnings with one summary
// across resources, so the summary names the resource type and the paths.
func orderNotStored(diags *diag.Diagnostics, paths []path.Path, typeName, object, advice string) {
	if len(paths) == 0 {
		return
	}
	names := make([]string, len(paths))
	lines := make([]string, len(paths))
	for i, at := range paths {
		names[i] = at.String()
		lines[i] = "  - " + at.String()
	}
	diags.AddWarning(fmt.Sprintf("Order not stored: %s %s", typeName, strings.Join(names, ", ")),
		fmt.Sprintf("NetBird does not store a change of the order of a %[1]s's lists alone, so it keeps the "+
			"previous order of:\n%[2]s\nThe state holds the configured order and plans nothing; an import reads "+
			"NetBird's order. %[3]s", object, strings.Join(lines, "\n"), advice))
}

// atPriorIndex maps a list of IDs the server keeps as a set and returns in an
// order of its own, such as a group's peers (#243). The list has as many
// indexes as the server holds IDs. An ID the prior list holds keeps its
// index there when that index still exists; the other indexes take, sorted,
// the IDs new to the prior list and those whose prior index is past the
// end. So a removal outside Terraform moves no ID that keeps its index, and
// ignore_changes on that index still names the ID the server holds there,
// instead of a neighbour shifted into it. Without a prior list (an import, a
// data source) the IDs are sorted.
func atPriorIndex(ctx context.Context, prior types.List, ids []string) (types.List, diag.Diagnostics) {
	if prior.IsNull() || prior.IsUnknown() {
		return sortedStringList(ctx, prior, ids)
	}
	before := make([]*string, len(prior.Elements()))
	for i, e := range prior.Elements() {
		if s, ok := e.(types.String); ok && !s.IsNull() && !s.IsUnknown() {
			v := s.ValueString()
			before[i] = &v
		}
	}
	return types.ListValueFrom(ctx, types.StringType, stringsAtPriorIndex(before, ids))
}

// stringsAtPriorIndex is the rule of atPriorIndex on strings: each of ids
// that before holds, byte for byte, at an index that still exists keeps
// that index, and the other indexes take, sorted by their bytes, the rest.
// A nil element of before holds nothing.
func stringsAtPriorIndex(before []*string, ids []string) []string {
	left := map[string]int{}
	for _, id := range ids {
		left[id]++
	}
	slots := make([]*string, len(ids))
	for i := range min(len(before), len(ids)) {
		if before[i] == nil || left[*before[i]] == 0 {
			continue
		}
		v := *before[i]
		left[v]--
		slots[i] = &v
	}
	var rest []string
	for _, id := range ids {
		if left[id] > 0 {
			left[id]--
			rest = append(rest, id)
		}
	}
	slices.Sort(rest)
	out := make([]string, len(ids))
	for i, slot := range slots {
		if slot != nil {
			out[i] = *slot
			continue
		}
		out[i], rest = rest[0], rest[1:]
	}
	return out
}
