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
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// jwt_allow_groups holds group names, which NetBird matches against a user's
// JWT group claim by their bytes (userHasAllowedGroup in
// management/server/auth/manager.go, v0.85.2, uses ==) and keeps as they were
// given. Terraform and OpenTofu keep every string in Unicode normal form C
// (NFC), by the Unicode tables of the CLI, which may not be the provider's. A
// name NetBird holds in another form, such as "cafe\u0301", shows in the
// state as "caf\u00e9", and an update that sent the state would rewrite it,
// so that NetBird no longer matched the claim (#257).
//
// The provider therefore records, in the private state, a digest of the list
// as NetBird last returned it and which of its names each index of the state
// stands for (jwtGroupsRecord). An update sends a planned name that is a
// name of the state as the NetBird name that index stands for, byte for
// byte: an unchanged name, and one ignore_changes keeps, whether one index or
// the whole list (jwtGroupsRequest). It compares the list NetBird holds with
// the record by its bytes, instead of the state, which the CLI may hold in
// another form, so a name NetBird holds in another form than the CLI's is no
// change. The diagnostics are resource-level and name indexes, never names:
// Terraform would print the configuration's line.

// accountJWTGroupsReadKey is the private state key of the record.
const accountJWTGroupsReadKey = "account_jwt_allow_groups_read"

// jwtGroupsRecord is a digest of jwt_allow_groups as NetBird last returned
// them, and, for each index of the state, the index of the NetBird name it
// stands for. Only the digest and indexes are recorded.
type jwtGroupsRecord struct {
	Digest string `json:"digest"`
	Order  []int  `json:"order"`
}

// jwtGroupsDigest is a digest of names, by their bytes, in their order.
func jwtGroupsDigest(names []string) string {
	if names == nil {
		names = []string{}
	}
	raw, _ := json.Marshal(names)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// liveJWTGroups is the account's jwt_allow_groups as NetBird holds them.
func liveJWTGroups(account *api.Account) []string {
	if account == nil || account.Settings.JwtAllowGroups == nil {
		return nil
	}
	return *account.Settings.JwtAllowGroups
}

// listStringsKnown is the strings of l, and false when l, or one of its
// elements, is null or unknown.
func listStringsKnown(l types.List) ([]string, bool) {
	if l.IsNull() || l.IsUnknown() {
		return nil, false
	}
	out := make([]string, 0, len(l.Elements()))
	for _, e := range l.Elements() {
		s, ok := e.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() {
			return nil, false
		}
		out = append(out, s.ValueString())
	}
	return out, true
}

// newJWTGroupsRecord is the record of live, the names NetBird returned, for
// a state that holds names, each one of live by its bytes: the state as the
// provider wrote it, before the CLI normalized it. It is nil when a name of
// names is not one of live.
func newJWTGroupsRecord(names, live []string) *jwtGroupsRecord {
	used := make([]bool, len(live))
	order := make([]int, len(names))
	for i, n := range names {
		order[i] = -1
		for j, l := range live {
			if !used[j] && l == n {
				order[i], used[j] = j, true
				break
			}
		}
		if order[i] < 0 {
			return nil
		}
	}
	return &jwtGroupsRecord{Digest: jwtGroupsDigest(live), Order: order}
}

// holds reports whether NetBird still holds the list r was recorded from, by
// its bytes, for a state of n names.
func (r *jwtGroupsRecord) holds(live []string, n int) bool {
	if r == nil || r.Digest != jwtGroupsDigest(live) || len(r.Order) != n {
		return false
	}
	for _, j := range r.Order {
		if j < 0 || j >= len(live) {
			return false
		}
	}
	return true
}

// saveJWTGroupsRecord stores r in the private state, or removes the record
// when r is nil: the next update then refuses a list NetBird holds in another
// form than the CLI may, until a refresh records it again.
func saveJWTGroupsRecord(ctx context.Context, private privateSetter, r *jwtGroupsRecord) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if r != nil {
		var err error
		if raw, err = json.Marshal(r); err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record jwt_allow_groups in the private state"))
			return diags
		}
	}
	return private.SetKey(ctx, accountJWTGroupsReadKey, raw)
}

// jwtGroupsReadOf is the record of the private state, nil when it holds none
// or one it cannot read.
func jwtGroupsReadOf(ctx context.Context, private privateGetter) (*jwtGroupsRecord, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, accountJWTGroupsReadKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	var r jwtGroupsRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, diags
	}
	return &r, diags
}

// readJWTGroups maps the jwt_allow_groups NetBird returned onto data, which
// holds the prior state, and records them. While NetBird holds the list the
// record was made from, the state keeps the prior list as the CLI holds it,
// and the record stays: the bytes NetBird holds are the record's. Otherwise
// data holds the list accountAPIToTerraform read, NetBird's bytes, and the
// record is made from it.
func readJWTGroups(ctx context.Context, private privateSetter, prior types.List, record *jwtGroupsRecord, account *api.Account, data *AccountSettingsModel) diag.Diagnostics {
	live := liveJWTGroups(account)
	if priorNames, ok := listStringsKnown(prior); ok && record.holds(live, len(priorNames)) {
		data.JwtAllowGroups = prior
		return nil
	}
	names, _ := listStringsKnown(data.JwtAllowGroups)
	return saveJWTGroupsRecord(ctx, private, newJWTGroupsRecord(names, live))
}

// jwtGroupsRefusal is an update of jwt_allow_groups refused before the
// write. Its text names indexes, never names.
type jwtGroupsRefusal struct {
	summary, detail string
}

func (e *jwtGroupsRefusal) Error() string { return e.summary + ": " + e.detail }

// jwtGroupsRequest is the jwt_allow_groups the update sends for planned,
// the planned list, against prior, the state the plan was made from, the
// record of that state, and live, the list NetBird holds now. A planned name
// that is a name of the state is sent as the NetBird name the record says
// that index stands for; one that is no name of the state, a name the
// configuration adds, is sent as planned. It is nil when planned is not
// known, so the request keeps NetBird's list, and when keepLive tells that the
// request sends NetBird's list anyway (jwt_allow_groups left out of the
// configuration), which only the first check below applies to. It refuses:
//   - a list NetBird changed, by its bytes, after the plan was made, unless
//     NetBird already holds the planned list;
//   - a planned name that stands for more than one NetBird name: NetBird
//     holds names the CLI takes for one;
//   - without a record (a state from an older provider version, or a list
//     NetBird changed since it was recorded), a list NetBird holds with a
//     name the CLI may hold with other bytes (vouchedString).
func jwtGroupsRequest(planned, prior types.List, record *jwtGroupsRecord, live []string, keepLive bool) ([]string, error) {
	plannedNames, ok := listStringsKnown(planned)
	if !ok {
		return nil, nil
	}
	if record != nil && record.Digest != jwtGroupsDigest(live) {
		if sameNames(plannedNames, live) {
			return plannedNames, nil
		}
		return nil, &jwtGroupsRefusal{"Account settings changed after the plan",
			"The account's jwt_allow_groups changed on the server after the plan was made, compared by their bytes, " +
				"as NetBird matches them. Nothing was changed. Run plan again."}
	}
	if keepLive {
		return nil, nil
	}
	priorNames, priorKnown := listStringsKnown(prior)
	if !priorKnown || !record.holds(live, len(priorNames)) {
		if slices.ContainsFunc(live, func(n string) bool { return !vouchedString(n) }) {
			return nil, &jwtGroupsRefusal{"Account settings not recorded",
				"NetBird holds a name in jwt_allow_groups in another Unicode form than NFC (normal form C), or one whose " +
					"normal form depends on the Unicode version, and the state holds no record of the list as NetBird " +
					"last returned it, which a state written by an older provider version lacks. Terraform keeps every " +
					"string in NFC by its own Unicode tables, so the state may show the name with other bytes, and the " +
					"update could rewrite it. Nothing was changed. Run plan again with refresh (without -refresh=false): " +
					"the refresh records the list."}
		}
		// Every name NetBird holds is one the CLI holds with its bytes.
		return plannedNames, nil
	}
	sent := make([]string, len(plannedNames))
	var ambiguous []string
	for i, p := range plannedNames {
		var candidates []string
		for j, s := range priorNames {
			if n := live[record.Order[j]]; s == p && !slices.Contains(candidates, n) {
				candidates = append(candidates, n)
			}
		}
		switch len(candidates) {
		case 0:
			sent[i] = p
		case 1:
			sent[i] = candidates[0]
		default:
			ambiguous = append(ambiguous, fmt.Sprintf("jwt_allow_groups[%d]", i))
		}
	}
	if len(ambiguous) > 0 {
		return nil, &jwtGroupsRefusal{"Ambiguous jwt_allow_groups name",
			strings.Join(ambiguous, ", ") + " in the plan stands for more than one group name NetBird holds: NetBird holds " +
				"names that Terraform, in Unicode normal form C (NFC), shows as one, and matches JWT group claims by their " +
				"bytes, so the provider cannot tell which one to send. Nothing was changed. Rename or remove one of these " +
				"names in NetBird, then run plan again."}
	}
	return sent, nil
}

// sameNames reports whether a and b hold the same names, by their bytes, in
// any order.
func sameNames(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
