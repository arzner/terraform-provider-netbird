// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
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

// staleAttribute is an attribute that changed on the server after the plan.
type staleAttribute struct {
	name       string
	prior, now attr.Value
	// show reports whether the values can be shown: not for a sensitive
	// attribute, and not for collections, whose rendering says little.
	show bool
}

// changedAfterPlanOptions adjusts the comparison for a resource.
type changedAfterPlanOptions struct {
	// skipNullPrior leaves out an attribute whose prior value is null: a
	// state written before the attribute existed has no baseline for it.
	skipNullPrior bool
	// skip names attributes the resource checks itself, with rules of its
	// own (policy rules).
	skip []string
}

// changedAfterPlan lists the settable attributes (and blocks) the plan keeps
// whose value on the server differs from the state the plan was made from.
// An attribute the plan changes to its configured value is not listed: the
// plan shows the new value, and that is what the update writes. A planned
// value that is not the configured one (ignore_changes keeping part of a
// list) counts as kept. An unknown planned value is the server's to decide,
// and a server that already holds the planned value loses nothing to the
// write. String lists are compared as sets, so an order only the server
// changed is no change.
func changedAfterPlan(ctx context.Context, prior tfsdk.State, plan tfsdk.Plan, config tfsdk.Config, live tfsdk.State, opts changedAfterPlanOptions) ([]staleAttribute, diag.Diagnostics) {
	var diags diag.Diagnostics
	var stale []staleAttribute
	type settable struct {
		name      string
		sensitive bool
	}
	var names []settable
	for name, a := range prior.Schema.GetAttributes() {
		if slices.Contains(opts.skip, name) {
			continue
		}
		if a.IsRequired() || a.IsOptional() {
			names = append(names, settable{name, a.IsSensitive()})
		}
	}
	for name := range prior.Schema.GetBlocks() {
		if !slices.Contains(opts.skip, name) {
			names = append(names, settable{name: name})
		}
	}
	sort.Slice(names, func(i, j int) bool { return names[i].name < names[j].name })
	for _, n := range names {
		p := path.Root(n.name)
		var before, planned, configured, now attr.Value
		diags.Append(prior.GetAttribute(ctx, p, &before)...)
		diags.Append(plan.GetAttribute(ctx, p, &planned)...)
		diags.Append(config.GetAttribute(ctx, p, &configured)...)
		diags.Append(live.GetAttribute(ctx, p, &now)...)
		if diags.HasError() {
			return nil, diags
		}
		if isStale(ctx, before, planned, configured, now, opts) {
			stale = append(stale, staleAttribute{name: n.name, prior: before, now: now, show: !n.sensitive && isScalar(before)})
		}
	}
	return stale, diags
}

// isStale is the rule for one attribute: the plan keeps it (an unknown
// planned value is the server's, and a planned value other than the
// configured one counts as kept), and the server holds neither the prior nor
// the planned value.
func isStale(ctx context.Context, before, planned, configured, now attr.Value, opts changedAfterPlanOptions) bool {
	changedByPlan := !sameValue(ctx, planned, before) && planned.Equal(configured)
	if planned.IsUnknown() || changedByPlan || before.IsUnknown() || opts.skipNullPrior && before.IsNull() {
		return false
	}
	return !sameValue(ctx, now, before) && !sameValue(ctx, now, planned)
}

// sameValue reports whether two values are equal, string lists in any order.
func sameValue(ctx context.Context, a, b attr.Value) bool {
	if a.Equal(b) {
		return true
	}
	la, okA := a.(types.List)
	lb, okB := b.(types.List)
	if !okA || !okB || !la.ElementType(ctx).Equal(types.StringType) {
		return false
	}
	return sameStringSet(ctx, la, lb)
}

func isScalar(v attr.Value) bool {
	switch v.(type) {
	case types.String, types.Bool, types.Int64, types.Int32, types.Float64, types.Number:
		return true
	}
	return false
}

// shortValue renders a scalar for a diagnostic, cut to a readable length.
func shortValue(v attr.Value) string {
	s := v.String()
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return s
}

// changedAfterPlanDetail explains the stale attributes; values are shown only
// where they can be (staleAttribute.show).
func changedAfterPlanDetail(noun string, stale []staleAttribute) string {
	lines := make([]string, 0, len(stale))
	for _, s := range stale {
		lines = append(lines, changedAfterPlanLine(s))
	}
	return changedAfterPlanText(noun, lines)
}

// changedAfterPlanLine renders one stale attribute.
func changedAfterPlanLine(s staleAttribute) string {
	if !s.show {
		return "- " + s.name
	}
	return fmt.Sprintf("- %s: %s when planned, now %s", s.name, shortValue(s.prior), shortValue(s.now))
}

// changedAfterPlanText is the detail of the error for the rendered lines;
// noun names the object, as in "peer" or "DNS record".
func changedAfterPlanText(noun string, lines []string) string {
	return "The " + noun + " changed after this plan was made, outside Terraform or on the server as a result of another " +
		"change in this apply, so applying the plan would overwrite that change or record values it did not plan:\n\n" +
		strings.Join(lines, "\n") + "\n\nNothing was changed. Run plan again."
}

// guardChangedAfterPlan runs changedAfterPlan for an update, with live the
// resource's model of the object as its Read maps it from a copy of the prior
// state, and adds the error; noun names the object ("group", "DNS record").
// It reports whether the update must stop.
func guardChangedAfterPlan(ctx context.Context, noun string, req resource.UpdateRequest, live any, diags *diag.Diagnostics, opts changedAfterPlanOptions) bool {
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

// staleNames lists the names of stale attributes, for tests.
func staleNames(stale []staleAttribute) []string {
	names := make([]string, 0, len(stale))
	for _, s := range stale {
		names = append(names, s.name)
	}
	return slices.Clip(names)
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
func guardFromRead[M any](ctx context.Context, noun string, req resource.UpdateRequest, diags *diag.Diagnostics, opts changedAfterPlanOptions, read func(live *M) (diag.Diagnostics, error)) bool {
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
	return guardChangedAfterPlan(ctx, noun, req, &live, diags, opts)
}

// diagSummaries joins the summaries and details of the error diagnostics.
func diagSummaries(diags diag.Diagnostics) string {
	parts := make([]string, 0, len(diags))
	for _, d := range diags.Errors() {
		parts = append(parts, d.Summary()+": "+d.Detail())
	}
	return strings.Join(parts, "; ")
}
