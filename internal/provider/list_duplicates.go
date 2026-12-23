// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// A list NetBird keeps in the order given stores a value listed twice as
// given. Since a refresh reads such a list in NetBird's order (#254),
// ignore_changes on one index keeps the value NetBird holds there, and when
// the configuration lists that value at another index too, the final plan
// of an update repeats it in place of the value it replaces: the apply would
// store the repeat, the replaced value would be gone, and the next plan
// would be empty. Update therefore refuses a repeat the final plan
// introduces, before any API call (duplicatesIntroduced), and ModifyPlan
// warns about it at plan time (warnDuplicatesIntroduced). A repeat the prior
// state already holds as often passes, so a list imported or read with a
// repeat does not block unrelated updates. Create refuses nothing: Terraform
// creates from the configuration, without ignore_changes, so a repeat there
// is the configuration's own, and a replacement destroys the current object
// before the create, which a refusal would then lose. The plan of a create
// only warns about such a repeat. The diagnostics are resource-level and
// name indexes only: Terraform would print the configuration line, with its
// values, for a diagnostic tied to the attribute.

// duplicateList is one string list the check covers, by its path.
type duplicateList struct {
	at path.Path
}

// attributeGetter is tfsdk.Plan or tfsdk.State.
type attributeGetter interface {
	GetAttribute(ctx context.Context, p path.Path, target interface{}) diag.Diagnostics
}

// duplicateListedTwice is the summary of the diagnostics.
const duplicateListedTwice = "Value listed twice"

// listRepeat is an element at index of the list at at that repeats the one
// at first.
type listRepeat struct {
	at           path.Path
	index, first int
}

// repeatsIntroduced are the elements of the lists in plan that repeat an
// earlier one, unless prior (nil for none, as for a create) holds that
// value at least as many times.
func repeatsIntroduced(ctx context.Context, plan, prior attributeGetter, lists []duplicateList) []listRepeat {
	var repeats []listRepeat
	for _, l := range lists {
		planned, ok := duplicateKeys(ctx, plan, l)
		if !ok {
			continue
		}
		held := map[string]int{}
		if prior != nil {
			if keys, ok := duplicateKeys(ctx, prior, l); ok {
				for _, k := range keys {
					if k.known {
						held[k.key]++
					}
				}
			}
		}
		first := map[string]int{}
		seen := map[string]int{}
		for i, k := range planned {
			if !k.known {
				continue
			}
			seen[k.key]++
			j, repeat := first[k.key]
			if !repeat {
				first[k.key] = i
				continue
			}
			if seen[k.key] <= held[k.key] {
				continue
			}
			repeats = append(repeats, listRepeat{l.at, i, j})
		}
	}
	return repeats
}

// introducedText is the detail about a repeat an update introduces.
func introducedText(r listRepeat) string {
	return fmt.Sprintf("%[1]s[%[2]d] repeats %[1]s[%[3]d]. NetBird would store the value twice, and the value the plan "+
		"replaces at %[1]s[%[2]d] would be gone. This usually comes from ignore_changes on an index of "+
		"%[1]s after NetBird's order of it changed: the ignored index keeps the value NetBird holds "+
		"there, which the configuration also lists at another index. Put the list in NetBird's order in "+
		"the configuration, or drop the index from ignore_changes.", r.at, r.index, r.first)
}

// duplicatesIntroduced is an error for each repeat the plan of an update
// introduces against prior, the state it updates (repeatsIntroduced).
func duplicatesIntroduced(ctx context.Context, plan, prior attributeGetter, lists []duplicateList) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, r := range repeatsIntroduced(ctx, plan, prior, lists) {
		diags.AddError(duplicateListedTwice, introducedText(r))
	}
	return diags
}

// warnDuplicatesIntroduced warns, for ModifyPlan, about the repeats of
// repeatsIntroduced: for an update, as duplicatesIntroduced, which the plan
// does not fail on, as a replacement is planned first as an update the
// provider cannot tell from a real one; for a create (prior nil), that the
// configuration lists a value twice, which NetBird stores as given.
func warnDuplicatesIntroduced(ctx context.Context, plan, prior attributeGetter, lists []duplicateList) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, r := range repeatsIntroduced(ctx, plan, prior, lists) {
		if prior == nil {
			diags.AddWarning(duplicateListedTwice, fmt.Sprintf("%[1]s[%[2]d] repeats %[1]s[%[3]d]: the configuration lists "+
				"a value twice, and NetBird stores it as given.", r.at, r.index, r.first))
			continue
		}
		diags.AddWarning(duplicateListedTwice, introducedText(r)+" An update stops before writing; a replacement "+
			"creates the object as configured.")
	}
	return diags
}

type duplicateKey struct {
	key   string
	known bool
}

// duplicateKeys are the keys of the elements of the list l in g; false for
// a null or unknown list, or one that cannot be read.
func duplicateKeys(ctx context.Context, g attributeGetter, l duplicateList) ([]duplicateKey, bool) {
	var list types.List
	if d := g.GetAttribute(ctx, l.at, &list); d.HasError() || list.IsNull() || list.IsUnknown() {
		return nil, false
	}
	keys := make([]duplicateKey, len(list.Elements()))
	for i, e := range list.Elements() {
		if e.IsNull() || e.IsUnknown() {
			continue
		}
		if s, ok := e.(types.String); ok {
			keys[i] = duplicateKey{s.ValueString(), true}
		}
	}
	return keys, true
}

// stringLists are duplicateLists of string lists at the root attributes
// names.
func stringLists(names ...string) []duplicateList {
	lists := make([]duplicateList, len(names))
	for i, n := range names {
		lists[i] = duplicateList{at: path.Root(n)}
	}
	return lists
}

// priorState is state as the prior of duplicatesIntroduced: nil when there
// is none, as in the plan of a create.
func priorState(state tfsdk.State) attributeGetter {
	if state.Raw.IsNull() {
		return nil
	}
	return state
}
