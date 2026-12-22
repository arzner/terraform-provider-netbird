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
// it was given, such as a route's groups: prior when it holds the same
// elements in any order, which keeps a state written before (sorted, by
// older versions) or a configured order, and the server's order otherwise.
// An import, which has no prior list, then reads the order the list was
// written in, and a configuration in that order plans nothing.
func apiOrderStringList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	l, d := types.ListValueFrom(ctx, types.StringType, values)
	if d.HasError() || l.IsNull() {
		return l, d
	}
	if sameElements(prior, l) {
		return prior, nil
	}
	return l, nil
}

// apiOrderStringListPointer is apiOrderStringList for optional API slices; a
// nil pointer maps the same way types.ListValueFrom maps it.
func apiOrderStringListPointer(ctx context.Context, prior types.List, values *[]string) (types.List, diag.Diagnostics) {
	if values == nil {
		return types.ListValueFrom(ctx, types.StringType, values)
	}
	return apiOrderStringList(ctx, prior, *values)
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

// sortedList returns current with its elements sorted, so that the order the API happens to
// return does not leak into state. When prior holds the same elements in any order it is
// returned unchanged, which keeps a configured order stable and avoids inconsistent results.
func sortedList(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics) {
	if current.IsNull() || current.IsUnknown() {
		return current, nil
	}
	if sameElements(prior, current) {
		return prior, nil
	}
	elems := slices.Clone(current.Elements())
	slices.SortStableFunc(elems, compareAttrValues)
	return types.ListValue(current.ElementType(ctx), elems)
}

// alignedList is sortedList for a list the server stores and returns in the
// order it was given, where an index into the list keeps its meaning, such as
// a posture check's processes (#237): ignore_changes on one element keeps
// that element by index. Without a prior list the elements are sorted, as
// sortedList does. Otherwise each element the server reports stays at the
// index of an equal prior element (so the same elements keep prior's order), and the elements that changed take the indexes left
// free in the order the server reports them, then follow at the end. A read
// after one element changed outside Terraform then moves no other element.
func alignedList(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics) {
	if current.IsNull() || current.IsUnknown() || prior.IsNull() || prior.IsUnknown() {
		return sortedList(ctx, prior, current)
	}
	priorElems := prior.Elements()
	slots := make([]attr.Value, len(priorElems))
	used := make([]bool, len(priorElems))
	var changed []attr.Value
	for _, e := range current.Elements() {
		j := slices.IndexFunc(priorElems, func(p attr.Value) bool { return p.Equal(e) })
		for j >= 0 && used[j] {
			next := slices.IndexFunc(priorElems[j+1:], func(p attr.Value) bool { return p.Equal(e) })
			if next < 0 {
				j = -1
				break
			}
			j += 1 + next
		}
		if j < 0 {
			changed = append(changed, e)
			continue
		}
		used[j] = true
		slots[j] = e
	}
	out := make([]attr.Value, 0, len(current.Elements()))
	for j := range slots {
		switch {
		case used[j]:
			out = append(out, slots[j])
		case len(changed) > 0:
			out = append(out, changed[0])
			changed = changed[1:]
		}
	}
	out = append(out, changed...)
	return types.ListValue(current.ElementType(ctx), out)
}

// alignedStringList builds a list from values with the semantics of
// alignedList.
func alignedStringList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	l, d := types.ListValueFrom(ctx, types.StringType, values)
	if d.HasError() {
		return l, d
	}
	return alignedList(ctx, prior, l)
}

// sortedSubsetList is sortedStringList for a list the server may store with some of the
// planned or stored elements left out: when every element it reports is one of prior's, the
// list keeps prior's order without the others, so a configuration that drops them plans no
// change of order.
func sortedSubsetList(ctx context.Context, prior types.List, values []string) (types.List, diag.Diagnostics) {
	if values == nil || prior.IsNull() || prior.IsUnknown() {
		return sortedStringList(ctx, prior, values)
	}
	left := map[string]int{}
	for _, v := range values {
		left[v]++
	}
	kept := make([]attr.Value, 0, len(values))
	for _, e := range prior.Elements() {
		s, ok := e.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() || left[s.ValueString()] == 0 {
			continue
		}
		left[s.ValueString()]--
		kept = append(kept, s)
	}
	if len(kept) != len(values) {
		return sortedStringList(ctx, prior, values)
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
