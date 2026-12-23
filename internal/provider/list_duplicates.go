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
// repeats it in place of the value it replaces: the apply would store the
// repeat, the replaced value would be gone, and the next plan would be
// empty. The provider therefore refuses a repeat the final plan introduces,
// before any API call (duplicatesIntroduced), and ModifyPlan warns about it
// at plan time (warnDuplicatesIntroduced). A repeat the prior state already
// holds as often passes, so a list imported or read with a repeat does not
// block unrelated updates. The diagnostics are resource-level and name
// indexes only: Terraform would print the configuration line, with its
// values, for a diagnostic tied to the attribute.

// duplicateList is one string list the check covers, by its path.
type duplicateList struct {
	at path.Path
}

// attributeGetter is tfsdk.Plan or tfsdk.State.
type attributeGetter interface {
	GetAttribute(ctx context.Context, p path.Path, target interface{}) diag.Diagnostics
}

// duplicateListedTwice is the summary of the diagnostic.
const duplicateListedTwice = "Value listed twice"

// duplicatesIntroduced is an error for each element of a list in plan that
// repeats an earlier one, unless prior (nil for none, as for a create)
// holds that value at least as many times.
func duplicatesIntroduced(ctx context.Context, plan, prior attributeGetter, lists []duplicateList) diag.Diagnostics {
	var diags diag.Diagnostics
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
			diags.AddError(duplicateListedTwice, fmt.Sprintf(
				"%[1]s[%[2]d] repeats %[1]s[%[3]d]. NetBird would store the value twice, and the value the plan "+
					"replaces at %[1]s[%[2]d] would be gone. This usually comes from ignore_changes on an index of "+
					"%[1]s after NetBird's order of it changed: the ignored index keeps the value NetBird holds "+
					"there, which the configuration also lists at another index. Put the list in NetBird's order in "+
					"the configuration, or drop the index from ignore_changes.", l.at, i, j))
		}
	}
	return diags
}

// warnDuplicatesIntroduced is duplicatesIntroduced as warnings, for
// ModifyPlan: the plan does not fail on it, as a replacement is planned
// first as an update the provider cannot tell from a real one.
func warnDuplicatesIntroduced(ctx context.Context, plan, prior attributeGetter, lists []duplicateList) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, d := range duplicatesIntroduced(ctx, plan, prior, lists) {
		diags.AddWarning(d.Summary(), d.Detail()+" The provider stops the apply before writing.")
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
