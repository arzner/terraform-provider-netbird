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
// the state holds fewer keys, or other numbers of names per key, than
// NetBird: the CLI merged keys its Unicode tables take for one. With only
// unchanged, if not nil, it checks just the rules NetBird holds as recorded
// whose binding to the state fails, as such a state cannot match it: the
// update reports that before "Policy not recorded", as its advice helps.
func localUsersAmbiguousKeys(prior, planned PolicyModel, live *api.Policy, unchanged map[string]bool) diag.Diagnostics {
	var diags diag.Diagnostics
	for i := range planned.Rules.Elements() {
		plannedGroups, _ := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if plannedGroups.IsUnknown() || !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		id := objectStringAttr(listElementObject(prior.Rules, i), "id")
		if unchanged != nil && !unchanged[id.ValueString()] {
			continue
		}
		liveRule := liveRuleByID(live, id)
		if liveRule != nil && !sameShape(plannedGroups, liveRule.AuthorizedGroups) {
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
// as NetBird holds it (sendLiveAuthorizedGroups), unless the state holds
// fewer keys, or other numbers of names per key, than NetBird: the CLI has
// merged keys its Unicode tables take for one, so the state could not hold
// what NetBird keeps, and the result of the write would take one of them at
// random. One the plan leaves unknown is the server's
// (keepLiveAuthorizedGroups).
func localUsersNotVouched(prior, planned PolicyModel, live *api.Policy) diag.Diagnostics {
	diags := localUsersAmbiguousKeys(prior, planned, live, nil)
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

// sameShape reports whether planned, a map the plan keeps as the state holds
// it, has as many keys as live, NetBird's, and the same numbers of names per
// key: the CLI's normal form can merge two keys, never split one.
func sameShape(planned types.Map, live *map[string][]string) bool {
	var counts, liveCounts []int
	for _, v := range planned.Elements() {
		l, ok := v.(types.List)
		if !ok || l.IsUnknown() {
			return true // not known, nothing to compare
		}
		counts = append(counts, len(l.Elements()))
	}
	if live != nil {
		for _, users := range *live {
			liveCounts = append(liveCounts, len(users))
		}
	}
	slices.Sort(counts)
	slices.Sort(liveCounts)
	return slices.Equal(counts, liveCounts)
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
// the plan was made with. The names go in the state's order when it holds
// NetBird's names byte for byte, which after an update NetBird did not store
// as only a reorder ("Order not stored") is the configured order, so a change
// of another attribute stores it; otherwise in NetBird's.
func sendLiveAuthorizedGroups(rules []api.PolicyRuleUpdate, prior, planned PolicyModel, live *api.Policy) {
	for i := range rules {
		if !authorizedGroupsKept(prior, planned, i) {
			continue
		}
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if liveRule == nil || liveRule.AuthorizedGroups == nil || len(*liveRule.AuthorizedGroups) == 0 {
			continue
		}
		var stored map[string][]string
		if rules[i].AuthorizedGroups != nil {
			stored = *rules[i].AuthorizedGroups
		}
		kept := make(map[string][]string, len(*liveRule.AuthorizedGroups))
		for g, users := range *liveRule.AuthorizedGroups {
			kept[g] = localUsersInPriorOrder(stored[g], users)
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

// localUsersInPriorOrder is the local user names NetBird holds: in prior's
// order when prior holds the same names byte for byte, and in NetBird's
// order otherwise. NetBird keeps the names in the order given and answers
// with it, read after read, so an index names the user NetBird holds there
// (#243). The resource's refresh passes prior only while the record of the
// last refresh or write backs it (policyLocalUsersReadInNetBirdOrder), so a
// reorder by another client is read as NetBird holds it. Matching is by the
// bytes, never in the provider's NFC, which would take names Terraform
// tells apart for one (#234). The names are always NetBird's bytes, never
// prior's. The data source sorts them by their bytes (sortedLocalUsers).
func localUsersInPriorOrder(prior []string, live []string) []string {
	if len(prior) == len(live) {
		p, l := slices.Clone(prior), slices.Clone(live)
		slices.Sort(p)
		slices.Sort(l)
		if slices.Equal(p, l) {
			return append([]string{}, prior...)
		}
	}
	return append([]string{}, live...)
}

// policyLocalUsersReadKey is the private state key of a digest of each
// rule's authorized_groups as NetBird last returned them, by rule ID,
// recorded by Read and, after a write, from the read back. Terraform keeps
// the names in its own NFC, which may not be the provider's, so the state
// cannot stand for the bytes; the update compares the live bytes with the
// record instead (localUsersChangedAfterPlan). Only digests are recorded.
const policyLocalUsersReadKey = "policy_local_users_read"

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

// policyLocalUsersReadInNetBirdOrder removes, before a refresh maps policy
// into data, each group of a rule's prior authorized_groups whose names the
// order record does not back: NetBird holds them in another order or with
// other names than at the last refresh or verified write, or there is no
// record (a state an older version wrote, an import). Their names are then
// read exactly as NetBird holds them (localUsersInPriorOrder), not kept in
// the state's order, which may put another user at an index ignore_changes
// keeps (#243). A group whose order the record backs keeps the state's
// order, as after an update that only reordered it, which NetBird does not
// store. A rule NetBird holds no map for keeps its prior value, which keeps
// a stored {}. Rules are matched by their index, as the mapping matches
// prior rules, and recorded by their ID.
func policyLocalUsersReadInNetBirdOrder(ctx context.Context, private privateGetter, policy *api.Policy, data *PolicyModel) diag.Diagnostics {
	if data.Rules.IsNull() || data.Rules.IsUnknown() {
		return nil
	}
	record, diags := localUsersOrderOf(ctx, private, data.Rules)
	rules := slices.Clone(data.Rules.Elements())
	changed := false
	for i := range min(len(rules), len(policy.Rules)) {
		live := policy.Rules[i]
		if live.AuthorizedGroups == nil || len(*live.AuthorizedGroups) == 0 {
			continue
		}
		rule := listElementObject(data.Rules, i)
		groups, ok := rule.Attributes()["authorized_groups"].(types.Map)
		if !ok || groups.IsNull() || groups.IsUnknown() {
			continue
		}
		recorded := record[stringOrEmpty(live.Id)]
		entries := maps.Clone(groups.Elements())
		for key := range entries {
			names, onServer := (*live.AuthorizedGroups)[key]
			if digest, ok := recorded[localUsersNamesDigest([]string{key})]; live.Id != nil && ok && onServer && digest == localUsersNamesDigest(names) {
				continue
			}
			delete(entries, key)
		}
		if len(entries) == len(groups.Elements()) {
			continue
		}
		m, d := types.MapValue(groups.ElementType(ctx), entries)
		diags.Append(d...)
		attrs := maps.Clone(rule.Attributes())
		attrs["authorized_groups"] = m
		obj, d := types.ObjectValue(rule.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		rules[i], changed = obj, true
	}
	if !changed {
		return diags
	}
	l, d := types.ListValue(data.Rules.ElementType(ctx), rules)
	diags.Append(d...)
	if !d.HasError() {
		data.Rules = l
	}
	return diags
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
// bound to the rules written to the state with it (policyLocalUsersStateKey);
// without p (a read back that failed or answered something else than the
// write) it removes the record, and the next update refuses until a refresh
// records it again.
func saveLocalUsersRead(ctx context.Context, private privateSetter, p *api.Policy, state types.List) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw, order, bound []byte
	if p != nil {
		var err, orderErr, boundErr error
		raw, err = json.Marshal(localUsersRecord(p))
		order, orderErr = json.Marshal(localUsersOrderRecord(p))
		bound, boundErr = json.Marshal(localUsersStateRecord(ctx, state))
		if err != nil || orderErr != nil || boundErr != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the policy in the private state"))
			return diags
		}
	}
	diags := private.SetKey(ctx, policyLocalUsersReadKey, raw)
	diags.Append(private.SetKey(ctx, policyLocalUsersOrderKey, order)...)
	diags.Append(private.SetKey(ctx, policyLocalUsersStateKey, bound)...)
	return diags
}

// policyLocalUsersStateKey is the private state key of a digest of each
// rule's authorized_groups as written to the state with the records, by
// rule ID. Terraform keeps the private state of a resource across a provider
// version that does not know these keys, which may change the state, as a
// downgrade to v0.2.0 does: the records then describe another state than
// the prior one, and a record would back an order the state no longer
// holds, or pass an update whose plan another state made. Each record of a
// rule counts only while the prior state holds the map it was written with;
// otherwise the rule is not recorded: a refresh reads NetBird's order, and
// an update without a refresh refuses ("Policy not recorded").
const policyLocalUsersStateKey = "policy_local_users_state"

// localUsersTables names the Unicode tables the provider normalizes with,
// which localUsersStateString depends on.
var localUsersTables = norm.Version + "/" + unicode.Version

// localUsersStateBinding is the record of policyLocalUsersStateKey: by rule
// ID, the digest of the map in the state by the provider's tables (NFC) and
// one that does not depend on them (Skeleton), which a provider build with
// other tables compares instead.
type localUsersStateBinding struct {
	Tables string                         `json:"tables"`
	Rules  map[string]localUsersStateRule `json:"rules"`
}

type localUsersStateRule struct {
	NFC      string `json:"nfc"`
	Skeleton string `json:"skeleton"`
}

// localUsersStateRecord is the binding of each rule of rules with an ID.
func localUsersStateRecord(ctx context.Context, rules types.List) localUsersStateBinding {
	record := localUsersStateBinding{Tables: localUsersTables, Rules: map[string]localUsersStateRule{}}
	if rules.IsNull() || rules.IsUnknown() {
		return record
	}
	for i := range rules.Elements() {
		rule := listElementObject(rules, i)
		id := objectStringAttr(rule, "id")
		if id.IsNull() || id.IsUnknown() {
			continue
		}
		groups := rule.Attributes()["authorized_groups"]
		nfc, ok := localUsersStateDigest(ctx, groups, localUsersStateString)
		skeleton, okSkeleton := localUsersStateDigest(ctx, groups, localUsersSkeleton)
		if ok && okSkeleton {
			record.Rules[id.ValueString()] = localUsersStateRule{NFC: nfc, Skeleton: skeleton}
		}
	}
	return record
}

// localUsersStateDigest is a digest of a rule's authorized_groups in the
// state, each key with its names in order, every string as canon takes it:
// Terraform keeps each string in NFC by its own tables, so the state the
// next call gets may hold another form of the bytes written. It reports
// false for a value not known.
func localUsersStateDigest(ctx context.Context, v attr.Value, canon func(string) string) (string, bool) {
	groups, ok := v.(types.Map)
	if !ok || groups.IsUnknown() {
		return "", false
	}
	if groups.IsNull() {
		return "null", true
	}
	// Two keys may take one form, so the pairs are sorted, not mapped.
	var pairs [][]string
	for key, value := range groups.Elements() {
		list, ok := value.(types.List)
		var names []string
		if !ok || list.IsUnknown() || list.ElementsAs(ctx, &names, false).HasError() {
			return "", false
		}
		pair := []string{canon(key)}
		for _, name := range names {
			pair = append(pair, canon(name))
		}
		pairs = append(pairs, pair)
	}
	slices.SortFunc(pairs, slices.Compare)
	raw, _ := json.Marshal(pairs)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), true
}

// localUsersStateString is s in NFC by the provider's tables, which the
// forms Terraform may hold share; a string the CLI may change otherwise
// (characters the provider's tables do not assign, a run of non-starters
// the stream-safe format breaks up) counts only as such a string, by its
// position.
func localUsersStateString(s string) string {
	if unknownToTables(s) || longNonStarterRun(s) {
		return "\x00"
	}
	return norm.NFC.String(s)
}

// localUsersSkeleton is s decomposed with each run of characters outside
// ASCII as one mark: canonical decompositions of assigned characters do not
// change between Unicode versions, and those of characters that differ
// between two tables lie outside ASCII, so two provider builds agree on it.
// It still tells a KELVIN SIGN, which decomposes to K, from another letter.
func localUsersSkeleton(s string) string {
	out := []rune{}
	for _, r := range norm.NFD.String(s) {
		if r >= 0x80 {
			if len(out) > 0 && out[len(out)-1] == 0 {
				continue
			}
			r = 0
		}
		out = append(out, r)
	}
	return string(out)
}

// localUsersBound is the IDs of the rules whose map in prior is the one the
// records were written with (policyLocalUsersStateKey), compared by the
// provider's tables when they wrote the record and by the skeleton
// otherwise; none without that record, as a build before it wrote.
func localUsersBound(ctx context.Context, private privateGetter, prior types.List) (map[string]bool, diag.Diagnostics) {
	raw, diags := private.GetKey(ctx, policyLocalUsersStateKey)
	var record localUsersStateBinding
	if diags.HasError() || len(raw) == 0 || json.Unmarshal(raw, &record) != nil {
		return nil, diags
	}
	bound := map[string]bool{}
	for id, now := range localUsersStateRecord(ctx, prior).Rules {
		recorded, ok := record.Rules[id]
		if ok && (record.Tables == localUsersTables && recorded.NFC == now.NFC || record.Tables != localUsersTables && recorded.Skeleton == now.Skeleton) {
			bound[id] = true
		}
	}
	return bound, diags
}

// policyLocalUsersOrderKey is the private state key of a digest of each
// group's local users in the order NetBird returned them, by rule ID and
// group, recorded with policyLocalUsersReadKey. A refresh keeps the state's
// order of a group's names only while it matches (#243).
const policyLocalUsersOrderKey = "policy_local_users_order"

// localUsersOrderRecord is the digest of each group's names of each rule of
// p, in NetBird's order, by rule ID and a digest of the group: the record
// holds no name and no group.
func localUsersOrderRecord(p *api.Policy) map[string]map[string]string {
	record := map[string]map[string]string{}
	for _, r := range p.Rules {
		if r.Id == nil || r.AuthorizedGroups == nil {
			continue
		}
		groups := map[string]string{}
		for key, names := range *r.AuthorizedGroups {
			groups[localUsersNamesDigest([]string{key})] = localUsersNamesDigest(names)
		}
		record[*r.Id] = groups
	}
	return record
}

// localUsersNamesDigest is a digest of names, by their bytes, in order.
func localUsersNamesDigest(names []string) string {
	if names == nil {
		names = []string{}
	}
	raw, _ := json.Marshal(names)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// localUsersOrderOf is the order record of the private state for the rules
// prior holds as it was written with (localUsersBound), nil when it holds
// none or one it cannot read.
func localUsersOrderOf(ctx context.Context, private privateGetter, prior types.List) (map[string]map[string]string, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, policyLocalUsersOrderKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	var record map[string]map[string]string
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, diags
	}
	bound, d := localUsersBound(ctx, private, prior)
	diags.Append(d...)
	maps.DeleteFunc(record, func(id string, _ map[string]string) bool { return !bound[id] })
	return record, diags
}

// localUsersReadOf is the record of the private state for the rules prior
// holds as it was written with (localUsersBound), nil when it holds none or
// one it cannot read, and the IDs of the other recorded rules whose map
// NetBird still holds as recorded.
func localUsersReadOf(ctx context.Context, private privateGetter, prior types.List, live *api.Policy) (map[string]string, map[string]bool, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil, nil
	}
	raw, diags := private.GetKey(ctx, policyLocalUsersReadKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, nil, diags
	}
	var record map[string]string
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, nil, diags
	}
	bound, d := localUsersBound(ctx, private, prior)
	diags.Append(d...)
	unbound := map[string]bool{}
	for id, digest := range record {
		if bound[id] {
			continue
		}
		if l := liveRuleByID(live, types.StringValue(id)); l != nil && localUsersDigest(l.AuthorizedGroups) == digest {
			unbound[id] = true
		}
		delete(record, id)
	}
	return record, unbound, diags
}

// localUsersChangedAfterPlan compares the authorized_groups of each stored
// rule NetBird holds with the record, by their bytes, and adds the error:
// "changed after the plan" for the rules that differ, unless the request
// sends what NetBird already holds, or "not recorded" when there is no record
// for a rule that has, or had, a map. A netbird-ssh rule whose map the plan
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
			if (liveRule.AuthorizedGroups == nil || len(*liveRule.AuthorizedGroups) == 0) &&
				(priorGroups.IsNull() || priorGroups.IsUnknown() || len(priorGroups.Elements()) == 0) {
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
// store such a change alone (Policy.Equal); keptLocalUsersOrder then finds
// the ones it kept.
func reorderedLocalUsers(sent []api.PolicyRuleUpdate, live *api.Policy) []localUsersReorder {
	var out []localUsersReorder
	for i, r := range sent {
		if r.Id == nil || r.AuthorizedGroups == nil {
			continue
		}
		l := liveRuleByID(live, types.StringValue(*r.Id))
		if l == nil || l.AuthorizedGroups == nil {
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(*r.AuthorizedGroups)) {
			names := (*r.AuthorizedGroups)[key]
			before, ok := (*l.AuthorizedGroups)[key]
			if ok && !slices.Equal(names, before) && sameStrings(names, before) {
				out = append(out, localUsersReorder{rule: i, id: *r.Id, key: key, previous: slices.Clone(before)})
			}
		}
	}
	return out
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
