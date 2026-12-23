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
// another list. Then an update sends a planned name that is a name of the
// state as the NetBird name at that index, byte for byte, and a refresh keeps
// the state. Without a trusted record a refresh reads NetBird's names and
// order, and an update writes only when NetBird holds exactly the prior or
// the planned list, by bytes and positions, and refuses otherwise
// (jwtGroupsRequest). A refusal or a recurring diff is the price of doubt; a
// rewritten name is not. The diagnostics are resource-level and name
// indexes, never names: Terraform would print the configuration's line.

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
// With a record that stands for prior (jwtGroupsTrusted), a planned name
// that is a name of the state is sent as the NetBird name at that index, and
// one that is no name of the state, a name the configuration adds, as
// planned; a planned name that stands for more than one NetBird name is
// refused. Without one, NetBird must hold exactly the planned list, or,
// unless a record shows NetBird changed since, exactly the prior list, by
// bytes and positions: the planned list is then sent as it is. Anything else
// is refused, as changed after the plan when a record shows NetBird changed,
// and as not recorded otherwise.
func jwtGroupsRequest(planned, prior types.List, record *jwtGroupsRecord, live []string, keepLive bool) ([]string, error) {
	plannedNames, plannedKnown := listStringsKnown(planned)
	priorNames, priorKnown := listStringsKnown(prior)
	if jwtGroupsTrusted(record, priorNames, priorKnown, live) {
		if keepLive || !plannedKnown {
			return nil, nil
		}
		return jwtGroupsFromState(plannedNames, priorNames, live)
	}
	// NetBird changed since the record: the list the plan was made from is
	// the recorded one, so only a NetBird that already holds the planned
	// list loses nothing to the write.
	changed := record != nil && record.Digest != jwtGroupsDigest(live)
	asPlanned := plannedKnown && slices.Equal(live, plannedNames)
	// A state without the list stands for NetBird holding none.
	asPrior := !changed && (priorKnown && slices.Equal(live, priorNames) || prior.IsNull() && len(live) == 0)
	switch {
	case keepLive || !plannedKnown:
		// The request sends NetBird's list, which rewrites no name; a
		// change after the plan is refused, here or by the shared
		// comparison.
		if changed && !asPlanned {
			return nil, jwtGroupsChanged()
		}
		return nil, nil
	case asPrior || asPlanned:
		return plannedNames, nil
	case changed:
		return nil, jwtGroupsChanged()
	default:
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

// jwtGroupsFromState maps planned names to NetBird's bytes through the state
// a trusted record stands for: prior[j] stands for live[j].
func jwtGroupsFromState(planned, prior, live []string) ([]string, error) {
	sent := make([]string, len(planned))
	var ambiguous []string
	for i, p := range planned {
		var candidates []string
		for j, s := range prior {
			if s == p && !slices.Contains(candidates, live[j]) {
				candidates = append(candidates, live[j])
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
		return nil, ambiguousJWTGroups(ambiguous)
	}
	return sent, nil
}

// jwtGroupsCreateRequest is the jwt_allow_groups a create sends for planned
// against live, the list NetBird holds: the account settings are a
// singleton, so a create, as for a replacement, writes over them. A planned
// name equal to exactly one NetBird name, by its bytes or by their NFC under
// the provider's tables, is sent with NetBird's bytes; one equal to several
// is refused. It is nil when planned is not known.
func jwtGroupsCreateRequest(planned types.List, live []string) ([]string, error) {
	plannedNames, ok := listStringsKnown(planned)
	if !ok {
		return nil, nil
	}
	sent := make([]string, len(plannedNames))
	var ambiguous []string
	for i, p := range plannedNames {
		var candidates []string
		for _, l := range live {
			if (l == p || norm.NFC.String(l) == norm.NFC.String(p)) && !slices.Contains(candidates, l) {
				candidates = append(candidates, l)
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
		return nil, ambiguousJWTGroups(ambiguous)
	}
	return sent, nil
}

// jwtGroupsChanged refuses a list NetBird changed after the plan.
func jwtGroupsChanged() error {
	return &jwtGroupsRefusal{"Account settings changed after the plan",
		"The account's jwt_allow_groups changed on the server after the plan was made, compared by their bytes and " +
			"positions, as NetBird matches them. Nothing was changed. Run plan again."}
}

// ambiguousJWTGroups refuses planned names, at indexes, that stand for more
// than one name NetBird holds.
func ambiguousJWTGroups(indexes []string) error {
	return &jwtGroupsRefusal{"Ambiguous jwt_allow_groups name",
		strings.Join(indexes, ", ") + " in the plan stands for more than one group name NetBird holds: NetBird holds " +
			"names that Terraform, in Unicode normal form C (NFC), shows as one, and matches JWT group claims by their " +
			"bytes, so the provider cannot tell which one to send. Nothing was changed. Rename or remove one of these " +
			"names in NetBird, then run plan again."}
}
