// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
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
//
// The record of each list is bound to the order the state was written with
// (#254): Terraform keeps private state keys an older provider version does
// not know through that version's refreshes and updates, so after a
// downgrade and an upgrade the record may describe a list the state no
// longer holds in that order. An entry is only bound to the state while its
// digest of the state's list matches the state the call starts from
// (idListOrderFor), and never when it records another order than the
// state's, as after an update NetBird did not store ("Order not stored"):
// nothing the provider can record tells such a pair from one an older
// version left behind. A refresh trusts only a bound entry; an update stops
// when NetBird's order differs from any entry, bound or not, and, for a list
// without a bound entry, when it differs from the state's
// (idListsChangedAfterRecord). A record of another format, which only
// unreleased builds wrote, is treated as none.

// idListOrderKey is the private state key of the record: by attribute path,
// a digest of each ID list in NetBird's order and of it as the state holds
// it. Only digests are recorded.
const idListOrderKey = "id_list_order"

// idListEntry is the record of one list: digests of it in NetBird's order
// and of it as the state holds it, of its bytes and in NFC (stateListNFC),
// and whether the two orders differ, which no state binds.
type idListEntry struct {
	NetBird  string `json:"netbird"`
	StateRaw string `json:"state_raw"`
	StateNFC string `json:"state_nfc"`
	Diverged bool   `json:"diverged,omitempty"`
}

// idListMark is an entry of the record as an update or a refresh reads it:
// the digest of NetBird's order, and whether the entry is bound to the
// state the call starts from.
type idListMark struct {
	netbird string
	bound   bool
}

// idListDigest is a digest of ids in their order, of their bytes: each with
// its length first, so neither a byte nor a boundary can move.
func idListDigest(ids []string) string {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(ids)))
	h.Write(n[:])
	for _, id := range ids {
		binary.BigEndian.PutUint64(n[:], uint64(len(id)))
		h.Write(n[:])
		h.Write([]byte(id))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stateListNFC is idListDigest of a list in NFC by the provider's Unicode
// tables. Terraform may hold a string it got from the provider in its own
// NFC, so a state list whose bytes differ from the recorded ones is still
// bound when they agree in NFC; a provider build with other tables may not
// agree, and then the entry is not bound, which only costs a refresh.
func stateListNFC(ids []string) string {
	nfc := make([]string, len(ids))
	for i, id := range ids {
		nfc[i] = norm.NFC.String(id)
	}
	return idListDigest(nfc)
}

// idsAt is the IDs of the list at at in lists, nil when lists has none.
func idsAt(lists []idListOrder, at path.Path) []string {
	for _, l := range lists {
		if l.at.Equal(at) {
			return l.ids
		}
	}
	return nil
}

// idListRecord is the record of each list, by its path, with the list state
// holds at that path.
func idListRecord(lists, state []idListOrder) map[string]idListEntry {
	record := make(map[string]idListEntry, len(lists))
	for _, l := range lists {
		inState := idsAt(state, l.at)
		record[l.at.String()] = idListEntry{
			NetBird: idListDigest(l.ids), StateRaw: idListDigest(inState), StateNFC: stateListNFC(inState),
			Diverged: !slices.EqualFunc(l.ids, inState, sameText),
		}
	}
	return record
}

// saveIDListOrder records lists, as NetBird holds them, in the private state,
// with state, the lists as the state the call writes holds them; a list the
// state holds in another order is recorded as such, so it never counts as
// bound, and the next refresh reads NetBird's order. Without lists (nil: a
// read back that failed or answered something else than the write) it
// removes the record, and the next update without a refresh compares
// NetBird's order with the state instead.
func saveIDListOrder(ctx context.Context, private privateSetter, lists, state []idListOrder) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if lists != nil {
		var err error
		if raw, err = json.Marshal(idListRecord(lists, state)); err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the ID lists in the private state"))
			return diags
		}
	}
	return private.SetKey(ctx, idListOrderKey, raw)
}

// idListOrderFor is the record of the private state, by the path of each
// list, with whether each entry is bound to the state the call starts from,
// whose lists are prior: an entry of the state's order, recorded for the
// bytes prior holds or, second, for them in NFC. Any other entry describes a
// state an older provider version has since written, or one NetBird does
// not hold. It is nil when the private state holds no record or one it
// cannot read, such as one of an unreleased build of another format.
func idListOrderFor(ctx context.Context, private privateGetter, prior []idListOrder) (map[string]idListMark, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, idListOrderKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	var record map[string]idListEntry
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, diags
	}
	out := make(map[string]idListMark, len(record))
	for at, e := range record {
		if e.NetBird == "" || e.StateRaw == "" || e.StateNFC == "" {
			return nil, diags
		}
		out[at] = idListMark{netbird: e.NetBird}
	}
	for _, l := range prior {
		at := l.at.String()
		if e, ok := record[at]; ok && !e.Diverged && (e.StateRaw == idListDigest(l.ids) || e.StateNFC == stateListNFC(l.ids)) {
			out[at] = idListMark{netbird: e.NetBird, bound: true}
		}
	}
	return out, diags
}

// idListsChangedAfterPlan compares the ID lists NetBird holds before an
// update, live, in its order, with the record of the refresh the plan was
// made from, by position, and adds the changed-after-plan error for each list
// that differs or that only one of them has. For a list without a record
// bound to the state (idListOrderFor: prior, the lists the state holds), as
// in a state written by an older provider version or after "Order not
// stored", it asks for a refresh when NetBird's order differs from the
// recorded one, if any, or from prior by position (in NFC, as Terraform
// holds them): the order the plan was made from is not known, and an update
// must not overwrite one another client set. The record's order is compared
// byte by byte, so this also holds where the CLI's Unicode tables, by which
// Terraform holds the state, differ from the provider's and no entry can be
// bound. It reports whether the update must stop.
func idListsChangedAfterPlan(ctx context.Context, private privateGetter, noun string, live, prior []idListOrder, diags *diag.Diagnostics) bool {
	record, d := idListOrderFor(ctx, private, prior)
	diags.Append(d...)
	if diags.HasError() {
		return true
	}
	return idListsChangedAfterRecord(record, noun, live, prior, diags)
}

// idListsChangedAfterRecord is idListsChangedAfterPlan with the record,
// record, already read (nil for none).
func idListsChangedAfterRecord(record map[string]idListMark, noun string, live, prior []idListOrder, diags *diag.Diagnostics) bool {
	var stale, unrecorded []string
	seen := map[string]bool{}
	for _, l := range live {
		at := l.at.String()
		seen[at] = true
		m, ok := record[at]
		switch {
		case ok && m.bound:
			if m.netbird != idListDigest(l.ids) {
				stale = append(stale, at)
			}
		case ok && m.netbird != idListDigest(l.ids), !slices.EqualFunc(l.ids, idsAt(prior, l.at), sameText):
			unrecorded = append(unrecorded, at)
		}
	}
	for at, m := range record {
		if !seen[at] && m.bound {
			stale = append(stale, at)
		}
	}
	if len(stale) > 0 {
		diags.AddError(changedAfterPlanSummary(noun), changedAfterPlanText(noun, idListLines(stale)))
	}
	if len(unrecorded) > 0 {
		summary := strings.ToUpper(noun[:1]) + noun[1:] + " not recorded"
		diags.AddError(summary,
			fmt.Sprintf("The state holds no record of the order in which NetBird held the lists of the %[1]s that "+
				"matches this state: NetBird kept another order than the state, as after an update that changed only "+
				"the order (\"Order not stored\"), or a state written or refreshed by an older provider version left "+
				"the record behind. NetBird holds them in another order than the state or that record at:\n\n%[2]s\n\nso the update cannot "+
				"check whether they changed after the plan. Nothing was changed. Run plan again with refresh (without "+
				"-refresh=false): the refresh records them.",
				noun, strings.Join(idListLines(unrecorded), "\n")))
	}
	return len(stale) > 0 || len(unrecorded) > 0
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
// state, prior (#243): those the record of the last refresh or verified write
// does not back, because NetBird's order differs from the recorded one, or
// there is no record bound to the state's order (idListOrderFor: a state
// written by an older version). Another client may have reordered such a
// list, and the state's order of the same elements would put a foreign ID at
// an index ignore_changes keeps. A list whose order matches the record keeps
// the state's order: that is the order the state was written with, or a
// reorder NetBird did not store ("Order not stored", #242). An empty list has
// no order and is left out.
func idListsInNetBirdOrder(ctx context.Context, private privateGetter, live, prior []idListOrder) (map[string]bool, diag.Diagnostics) {
	record, diags := idListOrderFor(ctx, private, prior)
	return idListsOutsideRecord(record, live), diags
}

// idListsOutsideRecord is idListsInNetBirdOrder with the record, record,
// already read (nil for none).
func idListsOutsideRecord(record map[string]idListMark, live []idListOrder) map[string]bool {
	out := map[string]bool{}
	for _, l := range live {
		if len(l.ids) == 0 {
			continue
		}
		if m, ok := record[l.at.String()]; !ok || !m.bound || m.netbird != idListDigest(l.ids) {
			out[l.at.String()] = true
		}
	}
	return out
}

// readInNetBirdOrder clears the prior value of each list in lists, keyed by
// its attribute path, that idListsInNetBirdOrder names, so that the mapping
// (apiOrderStringList), finding no prior order, takes NetBird's.
func readInNetBirdOrder(ctx context.Context, private privateGetter, live []idListOrder, lists map[string]*types.List) diag.Diagnostics {
	var prior []idListOrder
	for _, l := range live {
		if p := lists[l.at.String()]; p != nil {
			prior = append(prior, idListOrder{l.at, listIDs(ctx, *p)})
		}
	}
	inOrder, diags := idListsInNetBirdOrder(ctx, private, live, prior)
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
