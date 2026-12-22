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
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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
	var diags diag.Diagnostics
	for i := range planned.Rules.Elements() {
		plannedGroups, _ := listElementObject(planned.Rules, i).Attributes()["authorized_groups"].(types.Map)
		if plannedGroups.IsUnknown() {
			continue
		}
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if authorizedGroupsKept(prior, planned, i) {
			if liveRule != nil && !sameShape(plannedGroups, liveRule.AuthorizedGroups) {
				diags.AddError("Ambiguous authorized_groups keys in NetBird",
					fmt.Sprintf("NetBird holds group keys in rule[%d].authorized_groups that Terraform, by its own Unicode "+
						"tables, takes for one key, so the state holds fewer of them than NetBird and cannot stand for the map "+
						"NetBird keeps. Nothing was changed. Rename or remove one of these keys in NetBird, then run plan "+
						"again.", i))
			}
			continue
		}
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
		if rule == nil || localUsersDigest(rule.AuthorizedGroups) != localUsersDigest(sent[i].AuthorizedGroups) {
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
// the plan was made with.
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

// localUsersInPriorOrder is the local user names NetBird holds, placed by
// the rule of a group's peers (atPriorIndex, #243): NetBird keeps them as a
// set and answers in an order of its own, so a name prior holds byte for
// byte keeps its index there while that index exists, and the other indexes
// take, sorted by their bytes, the names new to prior and those whose index
// is past the end. Without prior (an import, a data source) the names are
// sorted by their bytes. A change outside Terraform thus moves no name that
// stays, and ignore_changes on an index keeps naming the user NetBird holds
// there, instead of a neighbour sorted into it, which the next update would
// write twice and so drop the user it replaced. Matching is by bytes, never
// in the provider's NFC: that would take names Terraform tells apart for
// one (#234). The names are always NetBird's bytes, never prior's.
func localUsersInPriorOrder(prior []string, live []string) []string {
	before := make([]*string, len(prior))
	for i := range prior {
		before[i] = &prior[i]
	}
	return stringsAtPriorIndex(before, live)
}

// policyLocalUsersReadKey is the private state key of a digest of each
// rule's authorized_groups as NetBird last returned them, by rule ID,
// recorded by Read and, after a write, from the read back. Terraform keeps
// the names in its own NFC, which may not be the provider's, so the state
// cannot stand for the bytes; the update compares the live bytes with the
// record instead (localUsersChangedAfterPlan). Only digests are recorded.
const policyLocalUsersReadKey = "policy_local_users_read"

// localUsersDigest is a digest of a rule's authorized_groups: the bytes of
// each name, by group, in any order.
func localUsersDigest(groups *map[string][]string) string {
	canonical := map[string][]string{}
	if groups != nil {
		for g, users := range *groups {
			sorted := slices.Clone(users)
			slices.Sort(sorted)
			if sorted == nil {
				sorted = []string{}
			}
			canonical[g] = sorted
		}
	}
	raw, _ := json.Marshal(canonical) // map keys marshal sorted
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// localUsersRecord is the digest of each rule of p, by rule ID.
func localUsersRecord(p *api.Policy) map[string]string {
	record := map[string]string{}
	for _, r := range p.Rules {
		if r.Id != nil {
			record[*r.Id] = localUsersDigest(r.AuthorizedGroups)
		}
	}
	return record
}

// saveLocalUsersRead records p, as a GET answered it, in the private state;
// without p (a read back that failed or answered something else than the
// write) it removes the record, and the next update refuses until a refresh
// records it again.
func saveLocalUsersRead(ctx context.Context, private privateSetter, p *api.Policy) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if p != nil {
		var err error
		if raw, err = json.Marshal(localUsersRecord(p)); err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the policy in the private state"))
			return diags
		}
	}
	return private.SetKey(ctx, policyLocalUsersReadKey, raw)
}

// localUsersReadOf is the record of the private state, nil when it holds
// none or one it cannot read.
func localUsersReadOf(ctx context.Context, private privateGetter) (map[string]string, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, policyLocalUsersReadKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	var record map[string]string
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, diags
	}
	return record, diags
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
					"state written by an older provider version lacks, so the update cannot check whether they changed "+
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
