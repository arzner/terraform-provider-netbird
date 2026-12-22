// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
)

// Test_idListsChangedAfterPlan: an update compares NetBird's order of each
// ID list with the record of the refresh by position, so a reorder after the
// plan stops it, also one the state cannot show (the state keeps its order
// for a list with the same elements). Without a record, or with one written
// for another order of the state than prior (as an older provider version
// leaves it after it wrote the state, #254), it compares with the state and
// asks for a refresh on a difference. The diagnostics name paths, never IDs.
func Test_idListsChangedAfterPlan(t *testing.T) {
	ctx := context.Background()
	a, b := path.Root("auto_groups"), path.Root("rule").AtListIndex(1).AtName("sources")
	lists := func(at path.Path, ids ...string) []idListOrder { return []idListOrder{{at, ids}} }
	for name, tc := range map[string]struct {
		recorded    []idListOrder // nil: no record
		state       []idListOrder // the state recorded with it, prior when nil
		live, prior []idListOrder
		want        string // "" lets the update through
	}{
		"recorded, unchanged":       {recorded: lists(a, "g2", "g1"), live: lists(a, "g2", "g1"), prior: lists(a, "g1", "g2")},
		"recorded, reordered":       {recorded: lists(a, "g2", "g1"), live: lists(a, "g1", "g2"), prior: lists(a, "g2", "g1"), want: "Setup key changed after the plan"},
		"recorded, member replaced": {recorded: lists(a, "g2", "g1"), live: lists(a, "g2", "g3"), prior: lists(a, "g2", "g1"), want: "Setup key changed after the plan"},
		"recorded, nil and empty":   {recorded: lists(a), live: []idListOrder{{a, []string{}}}},
		"recorded, list gone":       {recorded: append(lists(a, "g1"), lists(b, "g1")...), live: lists(a, "g1"), prior: append(lists(a, "g1"), lists(b, "g1")...), want: "Setup key changed after the plan"},
		"recorded, list added":      {recorded: lists(a, "g1"), live: append(lists(a, "g1"), lists(b, "g1")...), prior: lists(a, "g1"), want: "Setup key not recorded"},
		"recorded, state in NFC":    {recorded: lists(a, "g\u0301"), state: lists(a, "g\u0301"), live: lists(a, "g\u0301"), prior: lists(a, "\u01f5")},
		// The state was written in another order since the record (an
		// older provider version), so the record is not trusted: with the
		// state in NetBird's order the update goes ahead, otherwise it asks
		// for a refresh, even where NetBird's order matches the record.
		"other state, in order":          {recorded: lists(a, "g1", "g2"), state: lists(a, "g1", "g2"), live: lists(a, "g2", "g1"), prior: lists(a, "g2", "g1")},
		"other state, recorded":          {recorded: lists(a, "g1", "g2"), state: lists(a, "g1", "g2"), live: lists(a, "g1", "g2"), prior: lists(a, "g2", "g1"), want: "Setup key not recorded"},
		"other state, one list":          {recorded: append(lists(a, "g1", "g2"), lists(b, "g3")...), state: append(lists(a, "g1", "g2"), lists(b, "g3")...), live: append(lists(a, "g1", "g2"), lists(b, "g4")...), prior: append(lists(a, "g2", "g1"), lists(b, "g3")...), want: "Setup key not recorded"},
		"not recorded, state in order":   {live: lists(a, "g2", "g1"), prior: lists(a, "g2", "g1")},
		"not recorded, state in NFC":     {live: lists(a, "g\u0301"), prior: lists(a, "\u01f5")},
		"not recorded, state sorted":     {live: lists(a, "g2", "g1"), prior: lists(a, "g1", "g2"), want: "Setup key not recorded"},
		"not recorded, state left out":   {live: lists(a), prior: nil},
		"not recorded, member replaced":  {live: lists(a, "g3"), prior: lists(a, "g1"), want: "Setup key not recorded"},
		"not recorded, null and nonnull": {live: lists(a, "g1"), prior: lists(a), want: "Setup key not recorded"},
	} {
		t.Run(name, func(t *testing.T) {
			private := fakePrivate{}
			if tc.recorded != nil {
				state := tc.state
				if state == nil {
					state = tc.prior
				}
				if d := saveIDListOrder(ctx, private, tc.recorded, state); d.HasError() {
					t.Fatal(d)
				}
			}
			var diags diag.Diagnostics
			stop := idListsChangedAfterPlan(ctx, private, "setup key", tc.live, tc.prior, &diags)
			if stop != (tc.want != "") {
				t.Fatalf("expected a stop %v, found %v", tc.want != "", diags)
			}
			if tc.want == "" {
				return
			}
			if name == "other state, one list" {
				// b is recorded for the state and changed: both errors.
				if len(diags) != 2 || diags[0].Summary() != "Setup key changed after the plan" || diags[1].Summary() != tc.want {
					t.Fatalf("expected both errors, found %v", diags)
				}
				return
			}
			if len(diags) != 1 || diags[0].Summary() != tc.want {
				t.Fatalf("expected %q, found %v", tc.want, diags)
			}
			if _, ok := diags[0].(diag.DiagnosticWithPath); ok {
				t.Error("expected no attribute path")
			}
			if strings.Contains(diags[0].Detail(), "g1") || strings.Contains(diags[0].Detail(), "g2") || strings.Contains(diags[0].Detail(), "g3") {
				t.Errorf("the diagnostic shows an ID: %s", diags[0].Detail())
			}
			if !strings.Contains(diags[0].Detail(), "- "+tc.live[0].at.String()) && !strings.Contains(diags[0].Detail(), "- "+b.String()) {
				t.Errorf("the diagnostic names no path: %s", diags[0].Detail())
			}
		})
	}
	// Only digests are recorded.
	private := fakePrivate{}
	saveIDListOrder(ctx, private, lists(a, "secret-group"), lists(a, "secret-group"))
	if strings.Contains(string(private[idListOrderKey]), "secret-group") {
		t.Error("the record holds an ID")
	}
	// A record an unreleased build wrote, without the state's order, is
	// not trusted.
	private[idListOrderKey] = []byte(`{"auto_groups":"` + idListDigest([]string{"g1", "g2"}) + `"}`)
	if record, d := idListOrderFor(ctx, private, lists(a, "g1", "g2")); d.HasError() || record != nil {
		t.Errorf("expected no record, found %v %v", record, d)
	}
	var diags diag.Diagnostics
	if !idListsChangedAfterPlan(ctx, private, "setup key", lists(a, "g2", "g1"), lists(a, "g1", "g2"), &diags) || diags[0].Summary() != "Setup key not recorded" {
		t.Errorf("expected the update without a record to stop, found %v", diags)
	}
	// A nil list removes the record.
	saveIDListOrder(ctx, private, nil, nil)
	if _, ok := private[idListOrderKey]; ok {
		t.Error("the record was kept")
	}
}

// Test_writtenIDLists: the lists read back after a write are recorded only
// when they are what the write stores: the sent list, or the previous order
// NetBird keeps for a list the update only reordered.
func Test_writtenIDLists(t *testing.T) {
	a, b := path.Root("a"), path.Root("b")
	l := func(at path.Path, ids ...string) idListOrder { return idListOrder{at, ids} }
	for name, tc := range map[string]struct {
		sent, previous, stored []idListOrder
		want                   bool
	}{
		"as sent":             {sent: []idListOrder{l(a, "2", "1")}, stored: []idListOrder{l(a, "2", "1")}, want: true},
		"previous order kept": {sent: []idListOrder{l(a, "2", "1")}, previous: []idListOrder{l(a, "1", "2")}, stored: []idListOrder{l(a, "1", "2")}, want: true},
		"third order":         {sent: []idListOrder{l(a, "3", "2", "1")}, previous: []idListOrder{l(a, "1", "2", "3")}, stored: []idListOrder{l(a, "2", "3", "1")}},
		"changed by another":  {sent: []idListOrder{l(a, "2", "1")}, stored: []idListOrder{l(a, "2", "4")}},
		"not sent, empty":     {sent: []idListOrder{l(a, "1")}, stored: []idListOrder{l(a, "1"), l(b)}, want: true},
		"not sent, nonempty":  {sent: []idListOrder{l(a, "1")}, stored: []idListOrder{l(a, "1"), l(b, "1")}},
		"read failed":         {sent: []idListOrder{l(a, "1")}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := writtenIDLists(tc.sent, tc.previous, tc.stored); (got != nil) != tc.want {
				t.Errorf("expected recorded %v, found %v", tc.want, got)
			}
		})
	}
}
