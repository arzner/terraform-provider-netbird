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
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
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
// A write of a name is authorized only by an exact match. The provider writes
// the list into the state exactly as NetBird returns it, names and order, and
// records in the private state a digest of those bytes (jwtGroupsRecord). The
// record stands for the prior state only while NetBird still holds those
// bytes and each index of the prior state holds the name written there, by
// its bytes or by their NFC under the provider's tables (jwtGroupsTrusted):
// another provider version, such as v0.2.0, keeps the record but may write
// another list. Then a refresh keeps the state, and an update that keeps the
// list sends NetBird's. Without a trusted record a refresh reads NetBird's
// names and order, and an update without a refresh writes only when NetBird
// holds exactly the prior or the planned list, by bytes and positions, and
// refuses otherwise (jwtGroupsRequest). Planned names are matched to
// NetBird's by one rule for an update and a create (matchJWTGroups), which
// tells table-independent names, normalized alike by every Unicode version
// from 15.0 on, from table-dependent ones (tableIndependent). A refusal or a
// recurring diff is the price of doubt; a rewritten name is not. The
// diagnostics are resource-level and name indexes, never names: Terraform
// would print the configuration's line.

// accountJWTGroupsReadKey is the private state key of the record.
const accountJWTGroupsReadKey = "account_jwt_allow_groups_read"

// jwtGroupsRecord is a digest of jwt_allow_groups, by their bytes and in
// their order, as the provider last wrote them into the state: NetBird's
// answer. Only the digest is recorded.
type jwtGroupsRecord struct {
	Digest string `json:"digest"`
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

// jwtGroupsTrusted reports whether record stands for prior, the list of the
// prior state: NetBird holds live, the bytes the provider wrote, and each
// index of prior holds the name written there, by its bytes or by their NFC
// under the provider's tables, which is how the CLI may hold it. The prior
// value is compared as it is, never normalized.
func jwtGroupsTrusted(record *jwtGroupsRecord, prior []string, priorKnown bool, live []string) bool {
	if record == nil || !priorKnown || record.Digest != jwtGroupsDigest(live) || len(prior) != len(live) {
		return false
	}
	for i, p := range prior {
		if p != live[i] && p != norm.NFC.String(live[i]) {
			return false
		}
	}
	return true
}

// saveJWTGroupsRecord records names, the list just written into the state,
// in the private state.
func saveJWTGroupsRecord(ctx context.Context, private privateSetter, names []string) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	raw, err := json.Marshal(jwtGroupsRecord{Digest: jwtGroupsDigest(names)})
	if err != nil {
		var diags diag.Diagnostics
		addAPIError(&diags, "Provider error", providerError("cannot record jwt_allow_groups in the private state"))
		return diags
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
	if err := json.Unmarshal(raw, &r); err != nil || r.Digest == "" {
		return nil, diags
	}
	return &r, diags
}

// readJWTGroups sets data's jwt_allow_groups from account, NetBird's answer
// to a read or a write. With a record that stands for prior, the state keeps
// prior as the CLI holds it. Otherwise it takes NetBird's names and order
// exactly, so a refresh shows any difference, and records them.
func readJWTGroups(ctx context.Context, private privateSetter, prior types.List, record *jwtGroupsRecord, account *api.Account, data *AccountSettingsModel) diag.Diagnostics {
	live := liveJWTGroups(account)
	priorNames, priorKnown := listStringsKnown(prior)
	if jwtGroupsTrusted(record, priorNames, priorKnown, live) {
		data.JwtAllowGroups = prior
		return nil
	}
	var diags diag.Diagnostics
	if account != nil && account.Settings.JwtAllowGroups != nil {
		var d diag.Diagnostics
		data.JwtAllowGroups, d = types.ListValueFrom(ctx, types.StringType, live)
		diags.Append(d...)
	}
	diags.Append(saveJWTGroupsRecord(ctx, private, live)...)
	return diags
}

// jwtGroupsRefusal is a write of jwt_allow_groups refused before the PUT. Its
// text names indexes, never names.
type jwtGroupsRefusal struct {
	summary, detail string
}

func (e *jwtGroupsRefusal) Error() string { return e.summary + ": " + e.detail }

// jwtGroupsRequest is the jwt_allow_groups an update sends for planned, the
// planned list, against prior, the state the plan was made from, record, its
// record, and live, the list NetBird holds now. keepLive tells that the
// request sends NetBird's list (jwt_allow_groups left out of the
// configuration). It is nil when the request sends NetBird's list.
//
// With a record that stands for prior (jwtGroupsTrusted), a plan that keeps
// the prior list sends NetBird's list unchanged, and any other one is matched
// to NetBird's names (matchJWTGroups). Without one, NetBird must hold exactly the planned list, or,
// unless a record shows NetBird changed since, exactly the prior list, by
// bytes and positions: the planned list is then sent as it is. Anything else
// is refused, as changed after the plan when a record shows NetBird changed,
// and as not recorded otherwise.
func jwtGroupsRequest(planned, prior types.List, record *jwtGroupsRecord, live []string, keepLive bool) ([]string, error) {
	plannedNames, plannedKnown := listStringsKnown(planned)
	priorNames, priorKnown := listStringsKnown(prior)
	if jwtGroupsTrusted(record, priorNames, priorKnown, live) {
		switch {
		case keepLive || !plannedKnown:
			return nil, nil
		case slices.Equal(plannedNames, priorNames):
			// Step 1: the plan keeps the list the record stands for.
			return slices.Clone(live), nil
		}
		return matchJWTGroups(plannedNames, live, dependentNames(priorNames), true)
	}
	// NetBird changed since the record: the list the plan was made from is
	// the recorded one, so only a NetBird that already holds the planned
	// list loses nothing to the write.
	changed := record != nil && record.Digest != jwtGroupsDigest(live)
	asPlanned := plannedKnown && slices.Equal(live, plannedNames)
	// A state without the list stands for NetBird holding none.
	asPrior := !changed && (priorKnown && slices.Equal(live, priorNames) || prior.IsNull() && len(live) == 0)
	switch {
	case asPrior || asPlanned:
		if keepLive || !plannedKnown {
			// The request sends NetBird's list, which the plan holds.
			return nil, nil
		}
		// NetBird holds the known list; the names are matched all the same.
		return matchJWTGroups(plannedNames, live, nil, false)
	case changed:
		return nil, jwtGroupsChanged()
	default:
		// Also with the list left out: NetBird's list would be sent, and
		// the state could not stand for it.
		return nil, &jwtGroupsRefusal{"Account settings not recorded",
			"The state holds no record of jwt_allow_groups as this provider version last read them from NetBird, which " +
				"a state written by another provider version, or a list NetBird changed since the refresh, lacks, and " +
				"NetBird holds another list than the state, by bytes or positions. Terraform keeps every string in " +
				"Unicode normal form C (NFC) by its own Unicode tables, so the update could rewrite a name NetBird " +
				"matches by its bytes. Nothing was changed. Run plan again with refresh (without -refresh=false); a CLI " +
				"whose Unicode tables differ from the provider's may keep refusing a name whose normal form they " +
				"disagree on."}
	}
}

// tableIndependent reports whether every Unicode version from 15.0 on
// normalizes s the same way, so that every CLI and every provider build holds
// the same NFC of it: each rune was assigned in Unicode 15.0, whose
// normalization later versions keep, and no run of non-starters is long
// enough for the stream-safe format to break it up differently. It does not
// depend on the provider's own tables: a rune assigned later, such as U+105C9
// of Unicode 16, is table-dependent for every build.
func tableIndependent(s string) bool {
	for _, r := range s {
		if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) ||
			unicode.Is(assignedAfterUnicode15, r) {
			return false
		}
	}
	return !longNonStarterRun(s)
}

// jwtGroupClass is the class of equivalent names name belongs to: a
// table-independent name's NFC, which every CLI holds it as, and one class
// for all table-dependent names, which a CLI may hold in any of their
// spellings.
func jwtGroupClass(name string) string {
	if tableIndependent(name) {
		return "=" + norm.NFC.String(name)
	}
	return "~"
}

// dependentNames are the table-dependent names of names, in their order.
func dependentNames(names []string) []string {
	var out []string
	for _, n := range names {
		if !tableIndependent(n) {
			out = append(out, n)
		}
	}
	return out
}

// matchJWTGroups is the jwt_allow_groups a write sends for planned, the
// planned names as the CLI holds them, against live, NetBird's names. It
// decides per class of equivalent names (jwtGroupClass), never by index, as
// an index does not say which of two equivalent names the configuration
// keeps (#259 review round 4). For each class, with NetBird's names of it
// and the planned ones in list order:
//  1. No planned name: NetBird's names of the class are removed. No NetBird
//     name: the planned names are new, sent as planned.
//  2. A table-independent class: NetBird's names in one spelling are sent
//     in that spelling for each planned name, when the plan lists no more of
//     them than NetBird holds or the spelling is the planned bytes, and
//     refused otherwise; in several spellings, they are sent in NetBird's
//     order when the plan lists as many, and refused otherwise.
//  3. The table-dependent class: the planned names are sent when they are
//     NetBird's, byte for byte and in order; with a trusted record
//     (trusted, an update), NetBird's are sent when the planned names are
//     the table-dependent names of the prior state, in order, so that
//     OpenTofu keeps a name it holds in another spelling while other names
//     change; anything else is refused.
//
// The names take the positions the plan gives them. A plan that keeps the
// list a trusted record stands for sends NetBird's list before it comes
// here.
func matchJWTGroups(planned, live, priorDependent []string, trusted bool) ([]string, error) {
	sent := slices.Clone(planned)
	liveOf := map[string][]string{}
	for _, l := range live {
		liveOf[jwtGroupClass(l)] = append(liveOf[jwtGroupClass(l)], l)
	}
	var order []string
	plannedOf := map[string][]int{}
	for i, p := range planned {
		c := jwtGroupClass(p)
		if _, seen := plannedOf[c]; !seen {
			order = append(order, c)
		}
		plannedOf[c] = append(plannedOf[c], i)
	}
	var dependent, ambiguous []string
	refuse := func(to *[]string, idx []int) {
		for _, i := range idx {
			*to = append(*to, fmt.Sprintf("jwt_allow_groups[%d]", i))
		}
	}
	for _, c := range order {
		idx, names := plannedOf[c], liveOf[c]
		if len(names) == 0 {
			continue // new, as planned
		}
		names2 := make([]string, len(idx))
		for k, i := range idx {
			names2[k] = planned[i]
		}
		if c == "~" {
			switch {
			case slices.Equal(names2, names):
			case trusted && slices.Equal(names2, priorDependent) && len(names) == len(idx):
				for k, i := range idx {
					sent[i] = names[k]
				}
			default:
				refuse(&dependent, idx)
			}
			continue
		}
		var spellings []string
		for _, l := range names {
			if !slices.Contains(spellings, l) {
				spellings = append(spellings, l)
			}
		}
		switch {
		case len(spellings) == 1 && (len(idx) <= len(names) || !slices.ContainsFunc(names2, func(p string) bool { return p != spellings[0] })):
			for _, i := range idx {
				sent[i] = spellings[0]
			}
		case len(spellings) > 1 && len(idx) == len(names):
			for k, i := range idx {
				sent[i] = names[k]
			}
		default:
			refuse(&ambiguous, idx)
		}
	}
	if len(dependent) > 0 {
		return nil, &jwtGroupsRefusal{"jwt_allow_groups name depends on the Unicode version",
			strings.Join(dependent, ", ") + " in the plan are names whose Unicode normal form (NFC) depends on the Unicode " +
				"version, and they are not the ones NetBird holds. NetBird matches JWT group claims by their bytes, and " +
				"Terraform keeps every string in NFC by the Unicode tables of the CLI, so the provider cannot tell which " +
				"NetBird name a planned one keeps and which is new. Nothing was changed. Rename or remove one of these " +
				"names in NetBird first, or keep them as they are."}
	}
	if len(ambiguous) > 0 {
		return nil, ambiguousJWTGroups(ambiguous)
	}
	return sent, nil
}

// jwtGroupsCreateRequest is the jwt_allow_groups a create sends for planned
// against live, the list NetBird holds: the account settings are a
// singleton, so a create, as for a replacement, writes over them, matching
// the planned names to NetBird's (matchJWTGroups). It is nil when planned is
// not known.
func jwtGroupsCreateRequest(planned types.List, live []string) ([]string, error) {
	plannedNames, ok := listStringsKnown(planned)
	if !ok {
		return nil, nil
	}
	return matchJWTGroups(plannedNames, live, nil, false)
}

// jwtGroupsChanged refuses a list NetBird changed after the plan.
func jwtGroupsChanged() error {
	return &jwtGroupsRefusal{"Account settings changed after the plan",
		"The account's jwt_allow_groups changed on the server after the plan was made, compared by their bytes and " +
			"positions, as NetBird matches them. Nothing was changed. Run plan again."}
}

// ambiguousJWTGroups refuses planned names, at indexes, whose NetBird
// counterparts the provider cannot tell.
func ambiguousJWTGroups(indexes []string) error {
	return &jwtGroupsRefusal{"Ambiguous jwt_allow_groups name",
		strings.Join(indexes, ", ") + " in the plan stand for group names NetBird holds in spellings that Terraform, in " +
			"Unicode normal form C (NFC), shows as one, and NetBird matches JWT group claims by their bytes, so the " +
			"provider cannot tell which of them the plan keeps. Nothing was changed. Rename or remove one of these " +
			"names in NetBird, then run plan again."}
}
