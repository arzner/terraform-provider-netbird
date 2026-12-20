// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The NetBird API has no conditional updates, so an update that writes the
// planned values overwrites whatever changed on the server after the plan was
// made: a configured attribute is reverted without the plan having shown it,
// and one the configuration leaves out (planned from the state) ends the apply
// with a result that contradicts the plan, after the write. changedAfterPlan
// is the guard against a stale plan: before the first write, an update reads
// the object, maps it with the mapping its Read uses (from a copy of the prior
// state, as a refresh does, so sorting, the stored order and normalization
// compare alike), and stops when a settable attribute the plan keeps has
// changed. A change made while the apply writes, after this read, is not
// caught.

// staleAttribute is a leaf, by its path, that changed on the server after
// the plan.
type staleAttribute struct {
	path string
}

// changedAfterPlanOptions adjusts the comparison for a resource.
type changedAfterPlanOptions struct {
	// typeName is the resource's type name, which idAttributes keys its IDs
	// by: they are compared on their bytes (rawIDChanges).
	typeName string
	// skip names top-level attributes the resource leaves out of the
	// comparison.
	skip []string
	// unreported names top-level attributes the server may leave out of
	// its answer: a null live value there is not a change.
	unreported []string
	// ordered names top-level lists of objects whose order the server keeps
	// and uses (an agent network provider's models: the first model per id
	// wins): they are compared by index, every element, ids or not.
	ordered []string
	// normalize maps the values of a top-level attribute, by its name, to
	// the form the resource and the server compare them in (a duration by
	// its length, a legacy spelling as what it stands for), after the
	// canonical form and before any comparison.
	normalize map[string]func(attr.Value) attr.Value
	// pair matches the elements of a top-level list, by its name, for one
	// whose elements the server identifies in its own way: it returns which
	// prior, planned and live elements belong together, each pair then
	// compared leaf by leaf as any other value, and stale paths it finds
	// itself (such as an order that matters). fits reports whether a
	// candidate pair holds no stale leaf, for a search among candidates.
	pair map[string]func(ctx context.Context, before, planned, now attr.Value, fits func(before, planned, now attr.Value) bool) ([]elementPair, []string)
}

// changedAfterPlan lists the settable leaves whose value on the server is
// neither the one in the state the plan was made from nor the planned one. It walks each
// settable top-level attribute and block down to its leaves: objects and maps
// it has one (policy rules, models; of elements sharing an id, the first), and by index
// it has one and no two elements share it (policy rules), and by index
// otherwise; sets, lists of primitives and maps are leaves compared whole, so
// a map is reported without its keys. This holds for leaves the plan
// keeps and ones it changes alike (isStale). An unknown planned value is the
// server's to decide, a computed-only leaf is not written, and a server that
// already holds the planned value loses nothing to the write. A null prior value is a
// baseline like any other. Strings compare after NFC normalization.
func changedAfterPlan(ctx context.Context, prior tfsdk.State, plan tfsdk.Plan, config tfsdk.Config, live tfsdk.State, opts changedAfterPlanOptions) ([]staleAttribute, diag.Diagnostics) {
	var diags diag.Diagnostics
	var names []string
	for name, a := range prior.Schema.GetAttributes() {
		// A write-only attribute is null in every plan and state, so the
		// server's value cannot be compared with it (writeOnlySecret).
		if !slices.Contains(opts.skip, name) && (a.IsRequired() || a.IsOptional()) && !a.IsWriteOnly() {
			names = append(names, name)
		}
	}
	for name := range prior.Schema.GetBlocks() {
		if !slices.Contains(opts.skip, name) {
			names = append(names, name)
		}
	}
	w := leafWalker{ctx: ctx, schema: prior, ordered: opts.ordered}
	for _, name := range names {
		p := path.Root(name)
		var before, planned, configured, now attr.Value
		diags.Append(prior.GetAttribute(ctx, p, &before)...)
		diags.Append(plan.GetAttribute(ctx, p, &planned)...)
		diags.Append(config.GetAttribute(ctx, p, &configured)...)
		diags.Append(live.GetAttribute(ctx, p, &now)...)
		if diags.HasError() {
			return nil, diags
		}
		// An ID in another Unicode form names another object for NetBird,
		// so IDs are compared on their bytes before anything is normalized.
		for _, stale := range rawIDChanges(ctx, opts.typeName, name, before, planned, now) {
			w.stale = append(w.stale, staleAttribute{path: stale})
		}
		// Everything below compares canonical values only.
		var ambiguous []string
		before, ambiguous = canonical(ctx, p, before, ambiguous)
		planned, ambiguous = canonical(ctx, p, planned, ambiguous)
		configured, ambiguous = canonical(ctx, p, configured, ambiguous)
		now, ambiguous = canonical(ctx, p, now, ambiguous)
		if len(ambiguous) > 0 {
			slices.Sort(ambiguous)
			diags.AddError("Cannot compare with the plan",
				"Cannot compare "+strings.Join(slices.Compact(ambiguous), ", ")+" with the plan: two entries differ only in "+
					"Unicode form, so they cannot be told apart as the provider compares names. Nothing was changed. Give the "+
					"entries names that differ in more than their Unicode form.")
			return nil, diags
		}
		if isNullOrMissing(now) && slices.Contains(opts.unreported, name) {
			continue
		}
		if f := opts.normalize[name]; f != nil {
			before, planned, configured, now = normalized(f, before), normalized(f, planned), normalized(f, configured), normalized(f, now)
		}
		if f := opts.pair[name]; f != nil {
			if planned != nil && planned.IsUnknown() {
				continue
			}
			fits := func(b, pl, n attr.Value) bool {
				probe := leafWalker{ctx: ctx, schema: prior, ordered: opts.ordered}
				probe.walk(p.AtListIndex(0), b, pl, nil, n)
				return len(probe.stale) == 0
			}
			pairs, stale := f(ctx, before, planned, now, fits)
			for _, s := range stale {
				w.stale = append(w.stale, staleAttribute{path: s})
			}
			for _, e := range pairs {
				w.walk(p.AtListIndex(e.index), e.before, e.planned, nil, e.now)
			}
			continue
		}
		w.walk(p, before, planned, configured, now)
	}
	sort.Slice(w.stale, func(i, j int) bool { return w.stale[i].path < w.stale[j].path })
	return w.stale, diags
}

type leafWalker struct {
	ctx     context.Context
	schema  tfsdk.State
	stale   []staleAttribute
	ordered []string
}

// walk compares the values at p; a nil value stands for a missing element.
func (w *leafWalker) walk(p path.Path, before, planned, configured, now attr.Value) {
	if planned != nil && planned.IsUnknown() {
		return
	}
	switch firstValue(planned, before, now).(type) {
	case types.Map, types.Object, types.List:
		// Whether the value is there at all is a leaf of its own, compared
		// before its members: an object that appears with every member null,
		// or a map or list of objects that appears empty, holds members the
		// walk below would find equal to absent ones.
		if w.settable(p) && presenceStale(before, planned, now) {
			w.stale = append(w.stale, staleAttribute{path: p.String()})
			return
		}
	}
	switch v := firstValue(planned, before, now).(type) {
	case types.Map:
		if w.mapChanged(before, planned, now) {
			w.stale = append(w.stale, staleAttribute{path: p.String()})
		}
		return
	case types.Object:
		for name := range v.AttributeTypes(w.ctx) {
			w.walk(p.AtName(name), member(before, name), member(planned, name), member(configured, name), member(now, name))
		}
		return
	case types.List:
		if et, ok := v.ElementType(w.ctx).(types.ObjectType); ok {
			w.walkObjectList(p, et, before, planned, configured, now)
			return
		}
	}
	if !w.settable(p) {
		return
	}
	if isStale(w.ctx, before, planned, configured, now) {
		w.stale = append(w.stale, staleAttribute{path: p.String()})
	}
}

// settable reports whether the value at p is one the configuration sets: a
// computed-only attribute is not written. A path that names no attribute
// (a block, an element) is settable.
func (w *leafWalker) settable(p path.Path) bool {
	attribute, d := w.schema.Schema.AttributeAtPath(w.ctx, p)
	return d.HasError() || attribute.IsRequired() || attribute.IsOptional()
}

// presenceStale reports whether a value appeared or went away after the
// plan: it is there on the server, or not, unlike both in the state the plan
// was made from and in the plan. A missing value (nil) counts as absent.
func presenceStale(before, planned, now attr.Value) bool {
	if before != nil && before.IsUnknown() {
		return false
	}
	there := !isNullOrMissing(now)
	return there != !isNullOrMissing(before) && there != !isNullOrMissing(planned)
}

// walkObjectList matches list elements by their id when the element type has
// one, by index otherwise. Of elements sharing an id only the first is
// compared: it is the effective one (NetBird uses the first model with an id
// and ignores the others), and the later ones are matched to nothing. A planned element whose id is unknown is the prior
// element at its index; one beyond the prior elements is new, and is the
// plan's to write. Elements are reported at their index in the plan,
// or where they are found.
func (w *leafWalker) walkObjectList(p path.Path, et types.ObjectType, before, planned, configured, now attr.Value) {
	_, keyed := et.AttrTypes["id"]
	if len(p.Steps()) == 1 && slices.Contains(w.ordered, p.String()) {
		keyed = false
	}
	type slot struct {
		index                            int
		before, planned, configured, now attr.Value
	}
	var order []string
	slots := map[string]*slot{}
	at := func(key string, index int) *slot {
		s, ok := slots[key]
		if !ok {
			s = &slot{index: index}
			slots[key] = s
			order = append(order, key)
		}
		return s
	}
	key := func(e attr.Value, i int) (string, bool) {
		if !keyed {
			return fmt.Sprint(i), true
		}
		id, _ := member(e, "id").(types.String)
		if id.IsNull() || id.IsUnknown() {
			return "", false
		}
		return "id:" + id.ValueString(), true
	}
	configuredElems := elements(configured)
	beforeElems := elements(before)
	for i, e := range elements(planned) {
		k, ok := key(e, i)
		if !ok && i < len(beforeElems) {
			// A computed id the plan leaves unknown (the element changes)
			// is the id of the prior element at its index.
			k, ok = key(beforeElems[i], i)
		}
		if !ok {
			continue
		}
		s := at(k, i)
		if s.planned != nil {
			continue // a later element sharing the id has no effect
		}
		s.planned = e
		if i < len(configuredElems) {
			s.configured = configuredElems[i]
		}
	}
	for i, e := range elements(before) {
		if k, ok := key(e, i); ok && at(k, i).before == nil {
			at(k, i).before = e
		}
	}
	for i, e := range elements(now) {
		if k, ok := key(e, i); ok && at(k, i).now == nil {
			at(k, i).now = e
		}
	}
	plannedKnown := planned != nil && !planned.IsNull()
	for _, k := range order {
		s := slots[k]
		configuredElem := s.configured
		if s.planned == nil && plannedKnown {
			// Not in the plan: the update drops it.
			configuredElem = nil
		}
		w.walk(p.AtListIndex(s.index), s.before, s.planned, configuredElem, s.now)
	}
}

// elements returns the elements of a list, none for anything else.
func elements(v attr.Value) []attr.Value {
	if l, ok := v.(types.List); ok {
		return l.Elements()
	}
	return nil
}

// mapChanged compares a map key by key: each key, absent counting as a value,
// must hold the prior or the planned value; a planned value that is unknown
// is the server's.
func (w *leafWalker) mapChanged(before, planned, now attr.Value) bool {
	entries := func(v attr.Value) map[string]attr.Value {
		if m, ok := v.(types.Map); ok && !m.IsNull() && !m.IsUnknown() {
			return m.Elements()
		}
		return map[string]attr.Value{}
	}
	b, pl, n := entries(before), entries(planned), entries(now)
	keys := map[string]bool{}
	for _, m := range []map[string]attr.Value{b, pl, n} {
		for k := range m {
			keys[k] = true
		}
	}
	for k := range keys {
		if isStale(w.ctx, b[k], pl[k], nil, n[k]) {
			return true
		}
	}
	return false
}

// canonical returns v in the form the guard compares: every string, also in
// lists, sets and maps and as a map key, in NFC. Two entries that the
// normalization would merge (two map keys, two set elements, two list
// elements with ids in different forms) are reported in ambiguous by path
// and kept apart.
func canonical(ctx context.Context, p path.Path, v attr.Value, ambiguous []string) (attr.Value, []string) {
	if v == nil || v.IsNull() || v.IsUnknown() {
		return v, ambiguous
	}
	switch tv := v.(type) {
	case types.String:
		return types.StringValue(norm.NFC.String(tv.ValueString())), ambiguous
	case types.Object:
		attrs := map[string]attr.Value{}
		for name, a := range tv.Attributes() {
			attrs[name], ambiguous = canonical(ctx, p.AtName(name), a, ambiguous)
		}
		obj, d := types.ObjectValue(tv.AttributeTypes(ctx), attrs)
		if d.HasError() {
			return v, ambiguous
		}
		return obj, ambiguous
	case types.List:
		elems := make([]attr.Value, 0, len(tv.Elements()))
		ids := map[string]string{}
		for _, e := range tv.Elements() {
			if id, ok := member(e, "id").(types.String); ok && !id.IsNull() && !id.IsUnknown() {
				c := norm.NFC.String(id.ValueString())
				if raw, seen := ids[c]; seen && raw != id.ValueString() {
					ambiguous = append(ambiguous, p.String())
				}
				ids[c] = id.ValueString()
			}
			var ce attr.Value
			ce, ambiguous = canonical(ctx, p, e, ambiguous)
			elems = append(elems, ce)
		}
		l, d := types.ListValue(tv.ElementType(ctx), elems)
		if d.HasError() {
			return v, ambiguous
		}
		return l, ambiguous
	case types.Set:
		elems := make([]attr.Value, 0, len(tv.Elements()))
		for _, e := range tv.Elements() {
			var ce attr.Value
			ce, ambiguous = canonical(ctx, p, e, ambiguous)
			for _, prev := range elems {
				if prev.Equal(ce) {
					ambiguous = append(ambiguous, p.String())
				}
			}
			elems = append(elems, ce)
		}
		set, d := types.SetValue(tv.ElementType(ctx), elems)
		if d.HasError() {
			return v, ambiguous
		}
		return set, ambiguous
	case types.Map:
		elems := map[string]attr.Value{}
		for k, e := range tv.Elements() {
			c := norm.NFC.String(k)
			if _, seen := elems[c]; seen {
				ambiguous = append(ambiguous, p.String())
			}
			elems[c], ambiguous = canonical(ctx, p, e, ambiguous)
		}
		m, d := types.MapValue(tv.ElementType(ctx), elems)
		if d.HasError() {
			return v, ambiguous
		}
		return m, ambiguous
	}
	return v, ambiguous
}

func firstValue(values ...attr.Value) attr.Value {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

func member(v attr.Value, name string) attr.Value {
	if o, ok := v.(types.Object); ok && !o.IsNull() && !o.IsUnknown() {
		return o.Attributes()[name]
	}
	return nil
}

// isStale is the rule for one leaf: the server holds neither the value the
// plan was made from nor the planned one. That holds for a leaf the plan
// keeps and for one it changes alike: writing the planned value would discard
// a change the plan never showed. A server that already holds the planned
// value loses nothing to the write, and an unknown planned value is the
// server's to decide. configured is not needed for the rule; it is kept so the
// callers pass what the plan was made from.
func isStale(ctx context.Context, before, planned, configured, now attr.Value) bool {
	_ = configured
	if planned != nil && planned.IsUnknown() || before != nil && before.IsUnknown() {
		return false
	}
	return !sameValue(ctx, now, before) && !sameValue(ctx, now, planned)
}

// sameValue reports whether two canonical values (canonical) are equal:
// floats at float64 precision, string lists and sets in any order, a missing
// value as null.
func sameValue(ctx context.Context, a, b attr.Value) bool {
	if isNullOrMissing(a) || isNullOrMissing(b) {
		return isNullOrMissing(a) && isNullOrMissing(b)
	}
	if a.IsUnknown() || b.IsUnknown() {
		return a.IsUnknown() && b.IsUnknown()
	}
	switch va := a.(type) {
	case types.String:
		vb, ok := b.(types.String)
		return ok && va.ValueString() == vb.ValueString()
	case types.Float64:
		// A number Terraform holds exactly (0.00015 from the configuration)
		// is the float64 the API returns for it: the attribute holds no more.
		vb, ok := b.(types.Float64)
		return ok && va.ValueFloat64() == vb.ValueFloat64()
	case types.List:
		vb, ok := b.(types.List)
		if !ok {
			return false
		}
		if va.ElementType(ctx).Equal(types.StringType) {
			return sameMultiset(ctx, va.Elements(), vb.Elements())
		}
		return sameInOrder(ctx, va.Elements(), vb.Elements())
	case types.Set:
		vb, ok := b.(types.Set)
		return ok && sameMultiset(ctx, va.Elements(), vb.Elements())
	case types.Map:
		vb, ok := b.(types.Map)
		if !ok || len(va.Elements()) != len(vb.Elements()) {
			return false
		}
		other := vb.Elements()
		for k, v := range va.Elements() {
			w, ok := other[k]
			if !ok || !sameValue(ctx, v, w) {
				return false
			}
		}
		return true
	case types.Object:
		vb, ok := b.(types.Object)
		if !ok {
			return false
		}
		attrsB := vb.Attributes()
		for k, v := range va.Attributes() {
			if !sameValue(ctx, v, attrsB[k]) {
				return false
			}
		}
		return len(va.Attributes()) == len(attrsB)
	}
	return a.Equal(b)
}

func sameInOrder(ctx context.Context, a, b []attr.Value) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameValue(ctx, a[i], b[i]) {
			return false
		}
	}
	return true
}

// sameMultiset reports whether two collections hold the same elements, as
// sameValue compares them, in any order.
func sameMultiset(ctx context.Context, a, b []attr.Value) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, x := range a {
		found := false
		for j, y := range b {
			if !used[j] && sameValue(ctx, x, y) {
				used[j], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func isNullOrMissing(v attr.Value) bool {
	return v == nil || v.IsNull()
}

// changedAfterPlanDetail explains the stale leaves by their paths. Values are
// never shown: a configuration can mark any value sensitive with sensitive().
func changedAfterPlanDetail(noun string, stale []staleAttribute) string {
	lines := make([]string, 0, len(stale))
	for _, s := range stale {
		lines = append(lines, "- "+s.path)
	}
	return changedAfterPlanText(noun, lines)
}

// changedAfterPlanText is the detail of the error for the rendered lines;
// noun names the object, as in "peer" or "DNS record".
func changedAfterPlanText(noun string, lines []string) string {
	return "The " + noun + " changed after this plan was made, outside Terraform or on the server as a result of another " +
		"change in this apply, so applying the plan would overwrite that change or record values it did not plan:\n\n" +
		strings.Join(lines, "\n") + "\n\nNothing was changed. " + changedAfterPlanHint
}

// changedAfterPlanHint says where such a change can come from and what to do.
const changedAfterPlanHint = "The change can also come from another resource in the same apply, such as a " +
	"network range change in netbird_account_settings, which moves peers to new addresses: run plan and apply " +
	"again, and the new plan starts from the object as it is now."

// guardChangedAfterPlan runs changedAfterPlan for an update, with live the
// resource's model of the object as its Read maps it from a copy of the prior
// state, and adds the error; noun names the object ("group", "DNS record").
// It reports whether the update must stop.
func guardChangedAfterPlan(ctx context.Context, typeName, noun string, req resource.UpdateRequest, live any, diags *diag.Diagnostics, opts changedAfterPlanOptions) bool {
	opts.typeName = typeName
	liveState := tfsdk.State{Schema: req.State.Schema, Raw: req.State.Raw.Copy()}
	if d := liveState.Set(ctx, live); d.HasError() {
		diags.Append(d...)
		return true
	}
	stale, d := changedAfterPlan(ctx, req.State, req.Plan, req.Config, liveState, opts)
	diags.Append(d...)
	if d.HasError() {
		return true
	}
	if len(stale) == 0 {
		return false
	}
	diags.AddError(changedAfterPlanSummary(noun), changedAfterPlanDetail(noun, stale))
	return true
}

// staleNames lists the paths of stale leaves.
func staleNames(stale []staleAttribute) []string {
	names := make([]string, 0, len(stale))
	for _, s := range stale {
		names = append(names, s.path)
	}
	return names
}

// changedAfterPlanSummary is the summary of the error: "Peer changed after the
// plan" for "peer".
func changedAfterPlanSummary(noun string) string {
	return strings.ToUpper(noun[:1]) + noun[1:] + " changed after the plan"
}

// guardFromRead reads the object for an update the way the resource's Read
// does, onto a copy of the prior state, and runs guardChangedAfterPlan; read
// fetches the object and maps it onto live. It reports whether the update
// must stop.
func guardFromRead[M any](ctx context.Context, typeName, noun string, req resource.UpdateRequest, diags *diag.Diagnostics, opts changedAfterPlanOptions, read func(live *M) (diag.Diagnostics, error)) bool {
	var live M
	diags.Append(req.State.Get(ctx, &live)...)
	if diags.HasError() {
		return true
	}
	d, err := read(&live)
	if err != nil {
		addAPIError(diags, "Error reading the "+noun+" before the update", err)
		return true
	}
	diags.Append(d...)
	if diags.HasError() {
		return true
	}
	return guardChangedAfterPlan(ctx, typeName, noun, req, &live, diags, opts)
}

// diagSummaries joins the summaries and details of the error diagnostics.
func diagSummaries(diags diag.Diagnostics) string {
	parts := make([]string, 0, len(diags))
	for _, d := range diags.Errors() {
		parts = append(parts, d.Summary()+": "+d.Detail())
	}
	return strings.Join(parts, "; ")
}

// normalized applies f to a value that is there.
func normalized(f func(attr.Value) attr.Value, v attr.Value) attr.Value {
	if v == nil {
		return nil
	}
	return f(v)
}

// elementPair is a prior, a planned and a live element that belong
// together (nil where one is not there), reported at index.
type elementPair struct {
	index                int
	before, planned, now attr.Value
}

// rawIDChanges lists the IDs of a top-level attribute, by their declaration
// in idAttributes, whose live bytes are neither the prior nor the planned
// ones while they read the same in NFC: the comparison after normalization
// would take them for the same, though NetBird keeps IDs as they come and
// one in another form names another object. IDs compare as a multiset per
// declared attribute; one the plan leaves unknown is the server's.
func rawIDChanges(ctx context.Context, typeName, name string, before, planned, now attr.Value) []string {
	if typeName == "" {
		return nil
	}
	collect := func(v attr.Value) (map[string][]string, map[string]bool) {
		ids, unknown := map[string][]string{}, map[string]bool{}
		if v == nil {
			return ids, unknown
		}
		tv, err := v.ToTerraformValue(ctx)
		if err != nil {
			return ids, unknown
		}
		_ = tftypes.Walk(tv, func(rel *tftypes.AttributePath, x tftypes.Value) (bool, error) {
			steps := append([]tftypes.AttributePathStep{tftypes.AttributeName(name)}, rel.Steps()...)
			last := -1
			for i, step := range steps {
				if _, ok := step.(tftypes.AttributeName); ok {
					last = i
				}
			}
			key := strings.TrimPrefix(schemaPath(typeName, steps[:last+1]), typeName+".")
			if _, declared := idAttributes[typeName+"."+key]; declared && !x.IsKnown() {
				unknown[key] = true
				return true, nil
			}
			if id, _, ok := idAt(typeName, tftypes.NewAttributePathWithSteps(steps), x); ok {
				ids[key] = append(ids[key], id)
			}
			return true, nil
		})
		return ids, unknown
	}
	b, _ := collect(before)
	p, unknown := collect(planned)
	n, _ := collect(now)
	same := func(a, b []string, f func(string) string) bool {
		x, y := make([]string, len(a)), make([]string, len(b))
		for i, s := range a {
			x[i] = f(s)
		}
		for i, s := range b {
			y[i] = f(s)
		}
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(x, y)
	}
	raw := func(s string) string { return s }
	var stale []string
	for _, key := range unionKeys(b, p, n) {
		if unknown[key] {
			continue
		}
		if same(n[key], b[key], raw) || same(n[key], p[key], raw) {
			continue
		}
		// A change in NFC too is the walk's to report.
		if same(n[key], b[key], norm.NFC.String) || same(n[key], p[key], norm.NFC.String) {
			stale = append(stale, key)
		}
	}
	return stale
}
