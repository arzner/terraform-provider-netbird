// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// The local user names of a netbird-ssh rule's authorized_groups are the
// only strings of a policy that NetBird matches by their bytes (against the
// peer's local accounts) and that are not IDs; the map's keys are group IDs.
// NetBird keeps both as they were given; Terraform keeps every string in
// Unicode normal form C (NFC), by the Unicode tables of the CLI, which may not
// be the provider's. A name set outside Terraform in another form, such as
// "\u212Aate" with a KELVIN SIGN, shows in the state as "Kate", and an update
// that sent the state would send "Kate", so that NetBird matched another
// account (#232).
//
// The provider therefore never sends a map derived from the state in place of
// NetBird's. An update that keeps a rule's map (the plan holds the stored
// value, as with the map left out or ignored) sends the map NetBird holds,
// byte for byte, once the record of the refresh shows NetBird still holds it
// (localUsersChangedAfterPlan). An update that changes the map sends the
// planned one, which holds the names as the state shows them; it is refused
// unless the provider can vouch that the CLI holds every key and name of the
// live map with NetBird's bytes (vouchedString).
//
// The diagnostics are not attached to the attribute: Terraform would print
// the configuration's line with the names, also sensitive ones. They name
// the rule and the attribute in their text and never show a name.

// localUserNameWarnings warns about each rule whose authorized_groups NetBird
// holds with a key or a local user name the provider cannot vouch the CLI
// holds with the same bytes.
func localUserNameWarnings(policy *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, r := range policy.Rules {
		if !vouchedAuthorizedGroups(r.AuthorizedGroups) {
			diags.AddWarning("Local user name not in Unicode normal form C",
				fmt.Sprintf("NetBird holds a group key or a local user name in rule[%d].authorized_groups in another Unicode "+
					"form than NFC (normal form C), or one whose normal form depends on the Unicode version, and matches local "+
					"accounts by its bytes. Terraform keeps every string in NFC, which its own Unicode tables decide, so the "+
					"state may show it with other bytes. An update that keeps the map sends it as NetBird holds it; one that "+
					"changes the map stops, unless it removes the whole map. Correct the spelling in NetBird.", i))
		}
	}
	return diags
}

// localUsersAmbiguousKeys refuses each rule whose map the plan keeps while
// NetBird holds keys the CLI merged into one (mergedKeys): the state cannot
// stand for the map NetBird keeps, and the result of the write would take
// one of them at random.
func localUsersAmbiguousKeys(prior, planned PolicyModel, live *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i := range planned.Rules.Elements() {
		plannedGroups, _ := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if plannedGroups.IsUnknown() || !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if liveRule != nil && mergedKeys(plannedGroups, liveRule.AuthorizedGroups) {
			diags.AddError("Ambiguous authorized_groups keys in NetBird",
				fmt.Sprintf("NetBird holds group keys in rule[%d].authorized_groups that Terraform, by its own Unicode "+
					"tables, takes for one key, so the state holds fewer of them than NetBird and cannot stand for the map "+
					"NetBird keeps. Nothing was changed. Rename or remove one of these keys in NetBird, then run plan "+
					"again.", i))
		}
	}
	return diags
}

// localUsersNotVouched refuses, before an update, each rule whose
// authorized_groups the plan changes while the live map (the rule with the
// stored rule ID) holds a key or a name the provider cannot vouch for: the
// state may show it with other bytes, and the planned map, which holds it as
// the state shows it, would rewrite it. A plan that removes the whole map
// sends no name and is not refused. A rule whose map the plan keeps is sent
// as NetBird holds it (sendLiveAuthorizedGroups), unless the CLI merged
// keys NetBird holds (localUsersAmbiguousKeys). One the plan leaves unknown
// is the server's (keepLiveAuthorizedGroups).
func localUsersNotVouched(prior, planned PolicyModel, live *api.Policy) diag.Diagnostics {
	diags := localUsersAmbiguousKeys(prior, planned, live)
	for i := range planned.Rules.Elements() {
		plannedGroups, _ := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if plannedGroups.IsUnknown() || authorizedGroupsKept(prior, planned, i) {
			continue
		}
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if len(plannedGroups.Elements()) == 0 || liveRule == nil || vouchedAuthorizedGroups(liveRule.AuthorizedGroups) {
			continue
		}
		diags.AddError("Local user name not representable",
			fmt.Sprintf("NetBird holds a group key or a local user name in rule[%d].authorized_groups in another Unicode form "+
				"than NFC (normal form C), or one whose normal form depends on the Unicode version. Terraform keeps every "+
				"string in NFC by its own Unicode tables, so the state may show it with other bytes, and the planned map "+
				"would write those. Nothing was changed. Correct the spelling in NetBird, then run plan again. "+
				"authorized_groups = {} removes the whole map, but an enabled rule without a map lets every active NetBird "+
				"user log in as any local user. To set a new map that way, disable the rule (enabled = false) in the same "+
				"apply that sets {}, and enable it again in the apply that sets the new map.", i))
	}
	return diags
}

// mergedKeys reports whether the CLI merged keys of live, NetBird's map, in
// planned, a map the plan keeps as the state holds it: NetBird holds more
// keys than the state, and one the state lacks is not a vouched string. The
// CLI holds a vouched key with its bytes, so it would show in the state; a
// key of another number of names, or one NetBird added since, does not tell
// a merge.
func mergedKeys(planned types.Map, live *map[string][]string) bool {
	if live == nil || len(*live) <= len(planned.Elements()) {
		return false
	}
	for key := range *live {
		if _, ok := planned.Elements()[key]; !ok && !vouchedString(key) {
			return true
		}
	}
	return false
}

// plannedKeyProblems refuses, before a write, a key of a rule's
// authorized_groups in the request that is not in NFC by the provider's
// tables. NetBird would store it, and the check of the result (nfc_ids.go),
// as every refresh after it, would then fail. Two keys that are one string
// in NFC are refused with it: only one of them can be in NFC. fromNetBird
// tells the rules whose map the request sends as NetBird holds it (kept, or
// unknown in the plan), for which the key must be corrected in NetBird.
func plannedKeyProblems(rules []api.PolicyRuleUpdate, fromNetBird func(i int) bool) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, r := range rules {
		if r.AuthorizedGroups == nil {
			continue
		}
		for k := range *r.AuthorizedGroups {
			if norm.NFC.IsNormalString(k) {
				continue
			}
			if fromNetBird(i) {
				diags.AddError("ID not in Unicode normal form C",
					fmt.Sprintf("NetBird holds a key of rule[%d].authorized_groups, which this update sends as NetBird holds it, "+
						"that is a group ID not in Unicode normal form C (NFC) by the provider's Unicode tables, so the provider "+
						"could not read the result back. Nothing was changed. Correct the key in NetBird, or set the map in the "+
						"configuration, then run plan again.", i))
			} else {
				diags.AddError("ID not in Unicode normal form C",
					fmt.Sprintf("A planned key of rule[%d].authorized_groups is a group ID that is not in Unicode normal form C "+
						"(NFC) by the provider's Unicode tables. NetBird would store it, and the provider could not read it "+
						"back. The provider did not send this policy to NetBird. Use the group's ID as NetBird issues it.", i))
			}
			break
		}
	}
	return diags
}

// keyNotNFCWarning warns, at plan time, about a known key of rule i's
// planned authorized_groups that is not in NFC by the provider's tables:
// create and update stop before writing it (plannedKeyProblems), so a
// replacement deletes the current policy first unless create_before_destroy
// is set. It names the rule, not the key.
func keyNotNFCWarning(groups types.Map, i int) diag.Diagnostics {
	var diags diag.Diagnostics
	for k := range groups.Elements() {
		if !norm.NFC.IsNormalString(k) {
			diags.AddWarning("ID not in Unicode normal form C",
				fmt.Sprintf("A planned key of rule[%d].authorized_groups is a group ID that is not in Unicode normal form C "+
					"(NFC) by the provider's Unicode tables. NetBird would store it, and the provider could not read it back, "+
					"so the apply stops before writing it. A replacement (-replace, replace_triggered_by) deletes the current "+
					"policy before the create of the new one is refused, unless lifecycle { create_before_destroy = true } is "+
					"set. Use the group's ID as NetBird issues it.", i))
			break
		}
	}
	return diags
}

// keepPlannedAuthorizedGroups is result, the rules NetBird answered an
// update with, with the planned authorized_groups of each rule whose map the
// plan kept, when NetBird answered with the map the request sent (by rule ID
// and bytes). The request sent NetBird's bytes, which Terraform may hold in
// another form: a CLI with other Unicode tables than the one that wrote the
// state can plan a name the provider sorts elsewhere, and only the planned
// value is consistent with the plan. A refresh reads NetBird's bytes again.
// The rules are matched by the prior state's rule ID: the plan may leave it
// unknown.
func keepPlannedAuthorizedGroups(ctx context.Context, result types.List, sent []api.PolicyRuleUpdate, prior, planned PolicyModel, answer *api.Policy) (types.List, diag.Diagnostics) {
	byID := map[string]attr.Value{}
	for i := range sent {
		if !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		id := objectStringAttr(listElementObject(prior.Rules, i), "id")
		rule := liveRuleByID(answer, id)
		// The names, in any order: the planned value is kept for their
		// bytes, and its order is the plan's.
		if rule == nil || localUsersSetDigest(rule.AuthorizedGroups) != localUsersSetDigest(sent[i].AuthorizedGroups) {
			continue
		}
		byID[id.ValueString()] = listElementObject(planned.Rules, i).Attributes()["authorized_groups"]
	}
	return withAuthorizedGroupsByID(ctx, result, byID)
}

// authorizedGroupsKept reports whether the plan holds the stored
// authorized_groups of rule i: Terraform intends no change of them, as with
// the map left out of the configuration or ignored.
func authorizedGroupsKept(prior, planned PolicyModel, i int) bool {
	plannedGroups, ok := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
	priorGroups, okPrior := listElementObject(prior.Rules, i).Attributes()["authorized_groups"].(types.Map)
	return ok && okPrior && !plannedGroups.IsUnknown() && !priorGroups.IsUnknown() && plannedGroups.Equal(priorGroups)
}

// sendLiveAuthorizedGroups sends the authorized_groups of each rule whose map
// the plan keeps as NetBird holds it, keys and names byte for byte, never the
// state's, which Terraform keeps in its own NFC. The record of the refresh
// has been checked (localUsersChangedAfterPlan): NetBird still holds the map
// the plan was made with. The names go in NetBird's order: a record backs a
// state only while it holds NetBird's order, and a rule the record does not
// cover is sent only when the state holds NetBird's map in its order
// (localUsersChangedAfterPlan).
func sendLiveAuthorizedGroups(rules []api.PolicyRuleUpdate, prior, planned PolicyModel, live *api.Policy) {
	for i := range rules {
		if !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if liveRule == nil || liveRule.AuthorizedGroups == nil || len(*liveRule.AuthorizedGroups) == 0 {
			continue
		}
		kept := make(map[string][]string, len(*liveRule.AuthorizedGroups))
		for g, users := range *liveRule.AuthorizedGroups {
			kept[g] = slices.Clone(users)
		}
		rules[i].AuthorizedGroups = &kept
	}
}

// The CLI and the provider may normalize with different Unicode tables: x/text
// selects them by the Go version a binary is built with (Unicode 15 with Go
// 1.26, 17 with Go 1.27). Unicode 16 added compositions such as U+105D2
// U+0307 to U+105C9, and gave U+0897 a combining class. Normalization is
// stable for the characters a version assigns, except for the stream-safe
// format: x/text inserts U+034F after 30 non-starters in a row, which two
// tables count differently when they disagree about a character of the run.
// A string in NFC by the provider's tables, with only characters they assign
// and no such run, is in NFC by any later table too, so the CLI holds its
// bytes.

// maxSafeNonStarters is the longest run of non-starters a vouched string may
// hold: x/text's stream-safe format (maxNonStarters) inserts U+034F after 30.
const maxSafeNonStarters = 29

// unknownToTables reports whether s holds a character the provider's
// Unicode tables do not assign, whose normalization a CLI built with newer
// tables may differ on.
func unknownToTables(s string) bool {
	for _, r := range s {
		if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) {
			return true
		}
	}
	return false
}

// longNonStarterRun reports whether s, decomposed, holds more than
// maxSafeNonStarters non-starters in a row.
func longNonStarterRun(s string) bool {
	run := 0
	for _, r := range norm.NFD.String(s) {
		if norm.NFD.PropertiesString(string(r)).CCC() == 0 {
			run = 0
			continue
		}
		if run++; run > maxSafeNonStarters {
			return true
		}
	}
	return false
}

// vouchedString reports whether the CLI holds s with its bytes, whichever
// Unicode tables it normalizes with: s is in NFC by the provider's tables,
// assigned by them, and without a run of non-starters the stream-safe format
// could break up.
func vouchedString(s string) bool {
	return norm.NFC.IsNormalString(s) && !unknownToTables(s) && !longNonStarterRun(s)
}

// vouchedAuthorizedGroups reports whether every key and local user name of
// a rule's authorized_groups is a vouched string.
func vouchedAuthorizedGroups(groups *map[string][]string) bool {
	if groups == nil {
		return true
	}
	for g, users := range *groups {
		if !vouchedString(g) || slices.ContainsFunc(users, func(u string) bool { return !vouchedString(u) }) {
			return false
		}
	}
	return true
}

// policyLocalUsersRecordKey is the private state key of the record of each
// rule's authorized_groups (localUsersPrivateRecord), by rule ID: a digest
// of the map as NetBird last returned it, recorded by Read and, after a
// write, from the read back, and the binding of that digest to the state it
// was written with. Terraform keeps the names in its own NFC, which may not
// be the provider's, so the state cannot stand for the bytes; the update
// compares the live bytes with the record instead
// (localUsersChangedAfterPlan). Only digests are recorded. Both parts are in
// one versioned record, so they always come from one writer: Terraform keeps
// the private state across provider versions, and a key another version
// writes differently (as the earlier policy_local_users_read, with the names
// sorted) would otherwise validate with a binding it did not write. The
// earlier keys are never read, and each save clears them.
const policyLocalUsersRecordKey = "policy_local_users_record"

// localUsersRecordVersion is the version of localUsersPrivateRecord; a
// record of another version counts as absent.
const localUsersRecordVersion = 1

// legacyLocalUsersKeys are the private state keys earlier builds recorded
// the local users under (#234, #243), which a save clears.
var legacyLocalUsersKeys = []string{"policy_local_users_read", "policy_local_users_order", "policy_local_users_state"}

// localUsersPrivateRecord is the record under policyLocalUsersRecordKey.
type localUsersPrivateRecord struct {
	Version int                             `json:"version"`
	Rules   map[string]localUsersRuleRecord `json:"rules"`
}

// localUsersRuleRecord is a rule's record: the digest of NetBird's map
// (localUsersDigest) and, when bound, the digests of the map as written to
// the state (localUsersStateDigests); an unbound rule has none, and no
// digest is empty, so it matches no state.
type localUsersRuleRecord struct {
	Read string `json:"read"`
	localUsersStateDigests
}

// loadLocalUsersRecord is the record of the private state by rule ID, nil
// when there is none, or one of another version or format.
func loadLocalUsersRecord(ctx context.Context, private privateGetter) (map[string]localUsersRuleRecord, diag.Diagnostics) {
	raw, diags := private.GetKey(ctx, policyLocalUsersRecordKey)
	var record localUsersPrivateRecord
	if diags.HasError() || len(raw) == 0 || json.Unmarshal(raw, &record) != nil || record.Version != localUsersRecordVersion {
		return nil, diags
	}
	return record.Rules, diags
}

// localUsersDigest is a digest of a rule's authorized_groups: the bytes of
// each name, by group, in NetBird's order, which it keeps as given (#243), so
// a reorder by another client after the plan stops the update.
func localUsersDigest(groups *map[string][]string) string {
	return localUsersDigestOf(groups, false)
}

// localUsersSetDigest is localUsersDigest with each group's names in any
// order.
func localUsersSetDigest(groups *map[string][]string) string {
	return localUsersDigestOf(groups, true)
}

func localUsersDigestOf(groups *map[string][]string, anyOrder bool) string {
	canonical := map[string][]string{}
	if groups != nil {
		for g, users := range *groups {
			names := slices.Clone(users)
			if anyOrder {
				slices.Sort(names)
			}
			if names == nil {
				names = []string{}
			}
			canonical[g] = names
		}
	}
	raw, _ := json.Marshal(canonical) // map keys marshal sorted
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// localUsersRecord is the digest of each rule of p, by rule ID.
func localUsersRecord(p *api.Policy) map[string]string {
	return localUsersRecordBy(p, localUsersDigest)
}

func localUsersRecordBy(p *api.Policy, digest func(*map[string][]string) string) map[string]string {
	record := map[string]string{}
	for _, r := range p.Rules {
		if r.Id != nil {
			record[*r.Id] = digest(r.AuthorizedGroups)
		}
	}
	return record
}

// sortedLocalUsers sorts the local user names of each rule's
// authorized_groups by their bytes, as the data source reports them.
func sortedLocalUsers(ctx context.Context, rules types.List) (types.List, diag.Diagnostics) {
	if rules.IsNull() || rules.IsUnknown() {
		return rules, nil
	}
	var diags diag.Diagnostics
	out := slices.Clone(rules.Elements())
	for i := range out {
		rule := listElementObject(rules, i)
		groups, ok := rule.Attributes()["authorized_groups"].(types.Map)
		if !ok || groups.IsNull() || groups.IsUnknown() {
			continue
		}
		entries := map[string]attr.Value{}
		for k, v := range groups.Elements() {
			list, ok := v.(types.List)
			var names []string
			if !ok || list.IsNull() || list.IsUnknown() || list.ElementsAs(ctx, &names, false).HasError() {
				entries[k] = v
				continue
			}
			slices.Sort(names)
			sorted, d := types.ListValueFrom(ctx, types.StringType, names)
			diags.Append(d...)
			entries[k] = sorted
		}
		m, d := types.MapValue(groups.ElementType(ctx), entries)
		diags.Append(d...)
		attrs := maps.Clone(rule.Attributes())
		attrs["authorized_groups"] = m
		obj, d := types.ObjectValue(rule.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		out[i] = obj
	}
	l, d := types.ListValue(rules.ElementType(ctx), out)
	diags.Append(d...)
	if diags.HasError() {
		return rules, diags
	}
	return l, diags
}

// saveLocalUsersRead records p, as a GET answered it, in the private state,
// bound to the rules written to the state with it (localUsersStateDigests)
// whose map there is p's, in its order (localUsersStateIs); without p (a read
// back that failed or answered something else than the write) it removes the
// record, and the next update refuses until a refresh records it again. A
// rule whose state holds another order than NetBird's, as after an update
// NetBird did not store as only a reorder ("Order not stored"), is recorded
// unbound: no record may back an order NetBird does not hold, so the next
// refresh reads NetBird's, and an update without one refuses (#243).
func saveLocalUsersRead(ctx context.Context, private privateSetter, p *api.Policy, state types.List) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if p != nil {
		states := localUsersStateRecord(ctx, state)
		for i := range len(state.Elements()) {
			rule := listElementObject(state, i)
			id := objectStringAttr(rule, "id")
			groups, ok := stateAuthorizedGroups(ctx, rule.Attributes()["authorized_groups"])
			if l := liveRuleByID(p, id); !ok || l == nil || !localUsersStateIs(groups, l.AuthorizedGroups) {
				delete(states, id.ValueString())
			}
		}
		rules := map[string]localUsersRuleRecord{}
		for id, read := range localUsersRecord(p) {
			rules[id] = localUsersRuleRecord{Read: read, localUsersStateDigests: states[id]}
		}
		var err error
		if raw, err = json.Marshal(localUsersPrivateRecord{Version: localUsersRecordVersion, Rules: rules}); err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the policy in the private state"))
			return diags
		}
	}
	diags := private.SetKey(ctx, policyLocalUsersRecordKey, raw)
	for _, key := range legacyLocalUsersKeys {
		diags.Append(private.SetKey(ctx, key, nil)...)
	}
	return diags
}

// The binding of the record (localUsersStateDigests) holds digests of each
// rule's authorized_groups as written to the state with it, by their bytes
// and their exact NFC. Terraform keeps the private state of a resource
// across a provider version that does not know these keys, which may change
// the state, as a downgrade to v0.2.0 does: the records then describe
// another state than the prior one, and a record would back an order the
// state no longer holds, or pass an update whose plan another state made.
// The records of a rule count only while the prior state holds the map they
// were written with (localUsersBound); otherwise the rule is not recorded: a
// refresh reads NetBird's order, and an update without a refresh that
// changes the map refuses ("Policy not recorded").

// localUsersStateDigests is the record of a rule's map as written to the
// state: the digest of its bytes, and of their exact NFC by the provider's
// tables, the form Terraform may keep instead.
type localUsersStateDigests struct {
	Bytes string `json:"bytes,omitempty"`
	NFC   string `json:"nfc,omitempty"`
}

// localUsersStateRecord is the record of each rule's authorized_groups in
// rules, by rule ID; a rule whose map is not known has none.
func localUsersStateRecord(ctx context.Context, rules types.List) map[string]localUsersStateDigests {
	record := map[string]localUsersStateDigests{}
	if rules.IsNull() || rules.IsUnknown() {
		return record
	}
	for i := range rules.Elements() {
		rule := listElementObject(rules, i)
		id := objectStringAttr(rule, "id")
		groups, ok := stateAuthorizedGroups(ctx, rule.Attributes()["authorized_groups"])
		if id.IsNull() || id.IsUnknown() || !ok {
			continue
		}
		digests := localUsersStateDigests{Bytes: localUsersStateDigest(groups)}
		if nfc, ok := localUsersNFC(groups); ok {
			digests.NFC = localUsersStateDigest(nfc)
		}
		record[id.ValueString()] = digests
	}
	return record
}

// localUsersNFC is groups with each key and name in NFC by the provider's
// tables. It reports false when two keys have one NFC: no state holds both,
// so such a map has no exact NFC, and its record binds only its bytes (an
// empty NFC digest, which no digest equals).
func localUsersNFC(groups *map[string][]string) (*map[string][]string, bool) {
	if groups == nil {
		return nil, true
	}
	out := make(map[string][]string, len(*groups))
	for key, names := range *groups {
		nfc := make([]string, len(names))
		for i, name := range names {
			nfc[i] = norm.NFC.String(name)
		}
		k := norm.NFC.String(key)
		if _, merged := out[k]; merged {
			return nil, false
		}
		out[k] = nfc
	}
	return &out, true
}

// stateAuthorizedGroups is the map v holds, nil for a null map; it reports
// false for a value not known.
func stateAuthorizedGroups(ctx context.Context, v attr.Value) (*map[string][]string, bool) {
	groups, ok := v.(types.Map)
	if !ok || groups.IsUnknown() {
		return nil, false
	}
	if groups.IsNull() {
		return nil, true
	}
	out := map[string][]string{}
	for key, value := range groups.Elements() {
		list, ok := value.(types.List)
		var names []string
		if !ok || list.IsUnknown() || list.ElementsAs(ctx, &names, false).HasError() {
			return nil, false
		}
		out[key] = names
	}
	return &out, true
}

// localUsersStateDigest is localUsersDigest, which tells a null map from {}.
func localUsersStateDigest(groups *map[string][]string) string {
	if groups == nil {
		return "null"
	}
	return localUsersDigest(groups)
}

// localUsersAsWritten is prior, the map in the state, with each key and name
// that is NFC by the provider's tables of the one NetBird holds at its place
// in live replaced by NetBird's bytes: Terraform keeps each string in NFC by
// its own tables, so a state written with NetBird's bytes may hold another
// form of them. Only these exact forms count; a state that holds anything
// else does not match the record, which is safe: the rule counts as not
// recorded.
func localUsersAsWritten(prior, live *map[string][]string) *map[string][]string {
	if prior == nil || live == nil {
		return prior
	}
	out := make(map[string][]string, len(*prior))
	for key, names := range *prior {
		liveKey := key
		if _, ok := (*live)[key]; !ok {
			var forms []string
			for k := range *live {
				if norm.NFC.String(k) == key {
					forms = append(forms, k)
				}
			}
			// A form the state also holds as a key of its own would
			// merge two keys: keep the state's.
			if len(forms) == 1 {
				if _, held := (*prior)[forms[0]]; !held {
					liveKey = forms[0]
				}
			}
		}
		liveNames := (*live)[liveKey]
		written := slices.Clone(names)
		for i, name := range names {
			if i < len(liveNames) && liveNames[i] != name && norm.NFC.String(liveNames[i]) == name {
				written[i] = liveNames[i]
			}
		}
		out[liveKey] = written
	}
	return &out
}

// localUsersStateHoldsLive reports whether state, a rule's map in the
// state, holds live, NetBird's, key by key and name by name, byte for byte
// or as the exact NFC of NetBird's bytes by the provider's tables.
func localUsersStateHoldsLive(state types.Map, live *map[string][]string) bool {
	groups, ok := stateAuthorizedGroups(context.Background(), state)
	if !ok || groups == nil || live == nil {
		return false
	}
	return localUsersStateIs(groups, live)
}

// localUsersStateIs reports whether groups, a rule's map in the state, is
// live, NetBird's, key by key and name by name in NetBird's order, byte for
// byte or as the exact NFC of NetBird's bytes by the provider's tables; an
// empty or null map is any other empty one (NetBird leaves an empty map out).
func localUsersStateIs(groups, live *map[string][]string) bool {
	if groups == nil || len(*groups) == 0 || live == nil || len(*live) == 0 {
		return (groups == nil || len(*groups) == 0) && (live == nil || len(*live) == 0)
	}
	return localUsersDigest(localUsersAsWritten(groups, live)) == localUsersDigest(live)
}

// localUsersBound is the IDs of the rules whose map in prior is the one the
// records were written with (localUsersStateDigests): byte for byte, as
// the exact NFC of those bytes by the tables of the provider that wrote
// them, or as the exact NFC by this provider's tables of the bytes live,
// NetBird's policy, holds there, when those are the bytes written
// (localUsersAsWritten); none without that record, as a build before it
// wrote. The prior state is never normalized.
func localUsersBound(ctx context.Context, private privateGetter, prior types.List, live *api.Policy) (map[string]bool, diag.Diagnostics) {
	record, diags := loadLocalUsersRecord(ctx, private)
	if record == nil {
		return nil, diags
	}
	bound := map[string]bool{}
	if prior.IsNull() || prior.IsUnknown() {
		return bound, diags
	}
	for i := range prior.Elements() {
		rule := listElementObject(prior, i)
		id := objectStringAttr(rule, "id")
		groups, ok := stateAuthorizedGroups(ctx, rule.Attributes()["authorized_groups"])
		recorded, okRecord := record[id.ValueString()]
		if id.IsNull() || id.IsUnknown() || !ok || !okRecord {
			continue
		}
		// The bytes written, or their NFC by the writer's tables, or the
		// NFC by this build's tables of NetBird's bytes in their place.
		var held *map[string][]string
		if l := liveRuleByID(live, id); l != nil {
			held = l.AuthorizedGroups
		}
		if localUsersStateDigest(groups) == recorded.NFC ||
			localUsersStateDigest(localUsersAsWritten(groups, held)) == recorded.Bytes {
			bound[id.ValueString()] = true
		}
	}
	return bound, diags
}

// localUsersReadOf is the record of the private state for the rules prior
// holds as it was written with (localUsersBound), nil when it holds none or
// one it cannot read.
func localUsersReadOf(ctx context.Context, private privateGetter, prior types.List, live *api.Policy) (map[string]string, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	rules, diags := loadLocalUsersRecord(ctx, private)
	if rules == nil {
		return nil, diags
	}
	bound, d := localUsersBound(ctx, private, prior, live)
	diags.Append(d...)
	record := map[string]string{}
	for id, r := range rules {
		if bound[id] {
			record[id] = r.Read
		}
	}
	return record, diags
}

// localUsersChangedAfterPlan compares the authorized_groups of each stored
// rule NetBird holds with the record, by their bytes, and adds the error:
// "changed after the plan" for the rules that differ, unless the request
// sends what NetBird already holds, or "not recorded" when there is no record
// for a rule that has, or had, a map. A rule without a record whose map the
// plan keeps while the state holds NetBird's map (localUsersStateHoldsLive)
// is not refused: it is sent exactly as NetBird holds it
// (sendLiveAuthorizedGroups), and the result matches the plan, so it cannot
// drop a user or pin another order. A netbird-ssh rule whose map the plan
// leaves unknown is the server's: keepLiveAuthorizedGroups sends it as
// NetBird holds it, or refuses. It reports whether the update must stop.
func localUsersChangedAfterPlan(record map[string]string, rules []api.PolicyRuleUpdate, prior, planned PolicyModel, live *api.Policy, diags *diag.Diagnostics) bool {
	var stale []string
	for i := range prior.Rules.Elements() {
		if plannedGroups, ok := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map); ok && plannedGroups.IsUnknown() &&
			i < len(rules) && rules[i].Protocol == api.PolicyRuleUpdateProtocolNetbirdSsh {
			continue
		}
		priorRule := listElementObject(prior.Rules, i)
		id := objectStringAttr(priorRule, "id")
		liveRule := liveRuleByID(live, id)
		if liveRule == nil {
			continue // the shared guard reports a rule gone
		}
		digest, recorded := record[id.ValueString()]
		if !recorded {
			priorGroups, _ := priorRule.Attributes()["authorized_groups"].(types.Map)
			liveHasMap := liveRule.AuthorizedGroups != nil && len(*liveRule.AuthorizedGroups) > 0
			if !liveHasMap && (priorGroups.IsNull() || priorGroups.IsUnknown() || len(priorGroups.Elements()) == 0) {
				continue
			}
			// Keys the CLI merged are refused as such (localUsersNotVouched).
			if liveHasMap && authorizedGroupsKept(prior, planned, i) &&
				(localUsersStateHoldsLive(priorGroups, liveRule.AuthorizedGroups) || mergedKeys(priorGroups, liveRule.AuthorizedGroups)) {
				continue
			}
			diags.AddError("Policy not recorded",
				fmt.Sprintf("The state holds no record of rule[%d].authorized_groups as NetBird last returned them, which a "+
					"state written by an older provider version lacks, or one for another state, as after an apply by "+
					"such a version, so the update cannot check whether they changed "+
					"after the plan. Nothing was changed. Run plan again with refresh (without -refresh=false): the "+
					"refresh records them.", i))
			return true
		}
		now := localUsersDigest(liveRule.AuthorizedGroups)
		if digest != now && (i >= len(rules) || localUsersDigest(rules[i].AuthorizedGroups) != now) {
			stale = append(stale, fmt.Sprintf("- rule[%d].authorized_groups", i))
		}
	}
	if len(stale) == 0 {
		return false
	}
	diags.AddError(changedAfterPlanSummary("policy"), changedAfterPlanText("policy", stale))
	return true
}

// localUsersReorder is a group's local users that an update only reorders:
// the rule's index in the request, its ID, the group, and the order NetBird
// held before.
type localUsersReorder struct {
	rule     int
	id, key  string
	previous []string
}

// reorderedLocalUsers lists the groups whose local users the request sends
// as the same names as NetBird holds, in another order. NetBird does not
// store such a change alone (Policy.Equal), and keptLocalUsersOrder warns
// about the ones it kept. The request carries no rule ID (the plan leaves it unknown), so the
// rules are taken by their IDs in the prior state, ids, by index.
func reorderedLocalUsers(sent []api.PolicyRuleUpdate, ids []string, live *api.Policy) []localUsersReorder {
	var out []localUsersReorder
	for i, r := range sent {
		if i >= len(ids) || ids[i] == "" || r.AuthorizedGroups == nil {
			continue
		}
		l := liveRuleByID(live, types.StringValue(ids[i]))
		if l == nil || l.AuthorizedGroups == nil {
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(*r.AuthorizedGroups)) {
			names := (*r.AuthorizedGroups)[key]
			before, ok := (*l.AuthorizedGroups)[key]
			if ok && !slices.Equal(names, before) && sameStrings(names, before) {
				out = append(out, localUsersReorder{rule: i, id: ids[i], key: key, previous: slices.Clone(before)})
			}
		}
	}
	return out
}

// localUsersOrderNotStored warns once, without a path (which would quote
// the group IDs), that NetBird kept the previous order of the local users at
// paths. Unlike an ID list's, that order is not kept in the state past the
// next refresh, so the plan shows the reorder again until it is stored.
func localUsersOrderNotStored(diags *diag.Diagnostics, paths []path.Path) {
	if len(paths) == 0 {
		return
	}
	names := make([]string, len(paths))
	lines := make([]string, len(paths))
	for i, at := range paths {
		names[i] = at.String()
		lines[i] = "  - " + at.String()
	}
	diags.AddWarning("Order not stored: netbird_policy "+strings.Join(names, ", "),
		"NetBird ignores a change of only the order of a rule's authorized_groups local users, so it keeps the "+
			"previous order of:\n"+strings.Join(lines, "\n")+"\nThe next refresh reads NetBird's order, and the plan "+
			"shows the reorder again. To clear the difference, change the order together with another attribute of "+
			"the policy, such as its description, in the same apply, or use NetBird's order in the configuration.")
}

// keptLocalUsersOrder is the authorized_groups path of each rule whose
// reordered local users NetBird still holds in the previous order, once per
// rule. The path names no group: a key is a group ID.
func keptLocalUsersOrder(reordered []localUsersReorder, stored *api.Policy) []path.Path {
	var paths []path.Path
	seen := map[int]bool{}
	for _, r := range reordered {
		l := liveRuleByID(stored, types.StringValue(r.id))
		if l == nil || l.AuthorizedGroups == nil || seen[r.rule] || !slices.Equal((*l.AuthorizedGroups)[r.key], r.previous) {
			continue
		}
		seen[r.rule] = true
		paths = append(paths, path.Root("rule").AtListIndex(r.rule).AtName("authorized_groups"))
	}
	return paths
}
