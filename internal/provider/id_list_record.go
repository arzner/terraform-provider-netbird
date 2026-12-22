// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The ID lists NetBird keeps in the order given (apiOrderStringList) are read
// in prior's order when they hold the same elements, so the state cannot tell
// whether NetBird reordered one after the plan, and the shared
// changed-after-plan check, which compares such lists as their elements,
// cannot either. An update that kept an index (ignore_changes on one
// element) would then overwrite the element another client put there. Each
// refresh, create and verified write therefore records a digest of every
// such list in NetBird's order, by attribute path, in the private state, and
// an update compares NetBird's order before the write with the record, by
// position (idListsChangedAfterPlan), as the reverse proxy service does with
// its service_read record (#205).

// idListOrderKey is the private state key of the record: a digest of each
// ID list, in NetBird's order, by attribute path. Only digests are recorded.
const idListOrderKey = "id_list_order"

// idListDigest is a digest of ids in their order.
func idListDigest(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	raw, _ := json.Marshal(ids)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// idListRecord is the digest of each list, by its path.
func idListRecord(lists []idListOrder) map[string]string {
	record := make(map[string]string, len(lists))
	for _, l := range lists {
		record[l.at.String()] = idListDigest(l.ids)
	}
	return record
}

// saveIDListOrder records lists, as NetBird holds them, in the private state;
// without lists (nil: a read back that failed or answered something else than
// the write) it removes the record, and the next update without a refresh
// compares NetBird's order with the state instead.
func saveIDListOrder(ctx context.Context, private privateSetter, lists []idListOrder) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if lists != nil {
		var err error
		if raw, err = json.Marshal(idListRecord(lists)); err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the ID lists in the private state"))
			return diags
		}
	}
	return private.SetKey(ctx, idListOrderKey, raw)
}

// idListOrderOf is the record of the private state, nil when it holds none or
// one it cannot read.
func idListOrderOf(ctx context.Context, private privateGetter) (map[string]string, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, idListOrderKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	var record map[string]string
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, diags
	}
	return record, diags
}

// idListsChangedAfterPlan compares the ID lists NetBird holds before an
// update, live, in its order, with the record of the refresh the plan was
// made from, by position, and adds the changed-after-plan error for each list
// that differs or that only one of them has. Without a record, as in a state
// written by an older provider version, it compares live with the lists the
// state holds, prior, by position (in NFC, as Terraform holds them), and asks
// for a refresh when they differ: the order the plan was made from is not
// known, and an update must not overwrite one another client set. It reports
// whether the update must stop.
func idListsChangedAfterPlan(ctx context.Context, private privateGetter, noun string, live, prior []idListOrder, diags *diag.Diagnostics) bool {
	record, d := idListOrderOf(ctx, private)
	diags.Append(d...)
	if diags.HasError() {
		return true
	}
	var stale []string
	if record != nil {
		seen := map[string]bool{}
		for _, l := range live {
			at := l.at.String()
			seen[at] = true
			if record[at] != idListDigest(l.ids) {
				stale = append(stale, at)
			}
		}
		for at := range record {
			if !seen[at] {
				stale = append(stale, at)
			}
		}
		if len(stale) == 0 {
			return false
		}
		diags.AddError(changedAfterPlanSummary(noun), changedAfterPlanText(noun, idListLines(stale)))
		return true
	}
	for _, l := range live {
		var stored []string
		for _, p := range prior {
			if p.at.Equal(l.at) {
				stored = p.ids
				break
			}
		}
		if !slices.EqualFunc(l.ids, stored, sameText) {
			stale = append(stale, l.at.String())
		}
	}
	if len(stale) == 0 {
		return false
	}
	summary := strings.ToUpper(noun[:1]) + noun[1:] + " not recorded"
	diags.AddError(summary,
		fmt.Sprintf("The state holds no record of the order in which NetBird held the lists of the %[1]s at the last "+
			"refresh, which a state written by an older provider version lacks, and NetBird holds them in another order "+
			"than the state at:\n\n%[2]s\n\nso the update cannot check whether they changed after the plan. Nothing was "+
			"changed. Run plan again with refresh (without -refresh=false): the refresh records them.",
			noun, strings.Join(idListLines(stale), "\n")))
	return true
}

// idListLines are the paths as the lines of a diagnostic, sorted.
func idListLines(paths []string) []string {
	sort.Strings(paths)
	lines := make([]string, len(paths))
	for i, p := range paths {
		lines[i] = "- " + p
	}
	return lines
}

// writtenIDLists are the lists NetBird holds after an update, stored, when
// they are what the write stores: at each path the sent list, or, where the
// update only reordered a list (previous, from reorderedIDLists), the
// previous order, which NetBird keeps (orderNotStored). Anything else, or no
// stored lists, is nil: a change by someone else between the write and the
// read, which the record must not take for the provider's.
func writtenIDLists(sent, previous, stored []idListOrder) []idListOrder {
	for _, st := range stored {
		var s, p *idListOrder
		for i := range sent {
			if sent[i].at.Equal(st.at) {
				s = &sent[i]
			}
		}
		for i := range previous {
			if previous[i].at.Equal(st.at) {
				p = &previous[i]
			}
		}
		if (s == nil && len(st.ids) == 0) || (s != nil && slices.Equal(s.ids, st.ids)) || (p != nil && slices.Equal(p.ids, st.ids)) {
			continue
		}
		return nil
	}
	return stored
}

// listIDs are the strings of a list in the state, nil for a null or unknown
// list.
func listIDs(ctx context.Context, l types.List) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var ids []string
	_ = l.ElementsAs(ctx, &ids, false)
	return ids
}

// idListsInNetBirdOrder is the paths of live, the ID lists a refresh finds
// in NetBird, whose order the read must take from NetBird instead of the
// state (#243): those the record of the last refresh or verified write does
// not back, because NetBird's order differs from the recorded one, or there
// is no record (a state written by an older version). Another client may
// have reordered such a list, and the state's order of the same elements
// would put a foreign ID at an index ignore_changes keeps. A list whose
// order matches the record keeps the state's order: that is the order the
// state was written with, or a reorder NetBird did not store ("Order not
// stored", #242). An empty list has no order and is left out.
func idListsInNetBirdOrder(ctx context.Context, private privateGetter, live []idListOrder) (map[string]bool, diag.Diagnostics) {
	record, diags := idListOrderOf(ctx, private)
	out := map[string]bool{}
	for _, l := range live {
		if len(l.ids) == 0 {
			continue
		}
		if digest, ok := record[l.at.String()]; !ok || digest != idListDigest(l.ids) {
			out[l.at.String()] = true
		}
	}
	return out, diags
}

// readInNetBirdOrder clears the prior value of each list in lists, keyed by
// its attribute path, that idListsInNetBirdOrder names, so that the mapping
// (apiOrderStringList), finding no prior order, takes NetBird's.
func readInNetBirdOrder(ctx context.Context, private privateGetter, live []idListOrder, lists map[string]*types.List) diag.Diagnostics {
	inOrder, diags := idListsInNetBirdOrder(ctx, private, live)
	for at, l := range lists {
		if inOrder[at] && l != nil {
			*l = types.ListNull(l.ElementType(ctx))
		}
	}
	return diags
}

// idsOf is the IDs of an optional API list, nil for none.
func idsOf(ids *[]string) []string {
	if ids == nil {
		return nil
	}
	return *ids
}
