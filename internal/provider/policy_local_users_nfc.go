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
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// The local user names of a netbird-ssh rule's authorized_groups are the
// only strings of a policy that NetBird matches by their bytes (against the
// peer's local accounts) and that are not IDs, which the provider checks
// separately (nfc_ids.go). NetBird keeps a name as it was given; Terraform
// keeps every string in Unicode normal form C (NFC). A name set outside
// Terraform in another form, such as "\u212Aate" with a KELVIN SIGN, shows in
// the state as "Kate", and an update would send "Kate", so that NetBird
// matched another account (#232). The provider never sends such bytes: an
// update that would rewrite them stops, and the name has to be corrected in
// NetBird.
//
// The diagnostics are not attached to the attribute: Terraform would print
// the configuration's line with the names, also sensitive ones. They name
// the rule and the attribute in their text and never show a name.

// localUserNameWarnings warns about each rule whose authorized_groups NetBird
// holds with a local user name in another Unicode form than NFC.
func localUserNameWarnings(policy *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, r := range policy.Rules {
		if r.AuthorizedGroups == nil {
			continue
		}
		for _, users := range *r.AuthorizedGroups {
			if slices.ContainsFunc(users, uncertainLocalUser) {
				diags.AddWarning("Local user name not in Unicode normal form C",
					fmt.Sprintf("NetBird holds a local user name in rule[%d].authorized_groups in another Unicode form than NFC "+
						"(normal form C), or with characters newer than this provider's Unicode tables, and matches local "+
						"accounts by its bytes. Terraform keeps every string in NFC, which its own tables decide, so the state "+
						"may show the name with other bytes, and an update that keeps the name could rewrite them; such an "+
						"update stops. Correct the spelling in NetBird.", i))
				break
			}
		}
	}
	return diags
}

// localUserRewriteProblems refuses, before an update, a rule whose live
// authorized_groups (the rule with the stored rule ID) the update would
// rewrite: under a group, a live local user name not in NFC whose NFC form
// the request sends, or two live names that differ only in their Unicode
// form, which the state cannot tell apart. The live map is checked as the
// server has it, whatever the plan or the state hold. A name the request
// does not send any more is not rewritten.
func localUserRewriteProblems(rules []api.PolicyRuleUpdate, prior PolicyModel, live *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i := range rules {
		liveRule := liveRuleByID(live, objectStringAttr(listElementObject(prior.Rules, i), "id"))
		if liveRule == nil || liveRule.AuthorizedGroups == nil {
			continue
		}
		var sent map[string][]string
		if rules[i].AuthorizedGroups != nil {
			sent = *rules[i].AuthorizedGroups
		}
		groups := make([]string, 0, len(*liveRule.AuthorizedGroups))
		for g := range *liveRule.AuthorizedGroups {
			groups = append(groups, g)
		}
		sort.Strings(groups)
		var colliding, rewritten bool
		for _, g := range groups {
			names := (*liveRule.AuthorizedGroups)[g]
			for j, l := range names {
				if slices.ContainsFunc(names[j+1:], func(o string) bool { return mayBeEquivalent(l, o) }) {
					colliding = true
				}
				// Compared both ways: a sent name in NFC by the provider's
				// tables may not be the CLI's, and a live name in NFC may
				// stand for one the CLI sends with other bytes.
				if slices.ContainsFunc(sent[g], func(r string) bool { return mayBeEquivalent(r, l) && !slices.Contains(names, r) }) {
					rewritten = true
				}
			}
		}
		switch {
		case colliding:
			diags.AddError("Local user name not representable",
				fmt.Sprintf("NetBird holds local user names in rule[%d].authorized_groups that differ only in their Unicode form, "+
					"under one group. Terraform keeps every string in NFC (normal form C), so the state cannot tell them apart, and "+
					"the update could rewrite them. Nothing was changed. Rename or remove one of them in NetBird, then run plan "+
					"again.", i))
		case rewritten:
			diags.AddError("Local user name not in NFC",
				fmt.Sprintf("NetBird holds a local user name in rule[%d].authorized_groups in another Unicode form than NFC "+
					"(normal form C) and matches local accounts by its bytes. The update would send it in NFC, which can match "+
					"another account. Nothing was changed. Correct the spelling in NetBird, then run plan again.", i))
		}
	}
	return diags
}

// The CLI and the provider may normalize with different Unicode tables: x/text
// selects them by the Go version a binary is built with (Unicode 15 with Go
// 1.26, 17 with Go 1.27), and Unicode 16 added compositions such as U+105D2
// U+0307 to U+105C9. Normalization is stable for characters a version
// assigns, so two tables can only disagree about a string with a character
// one of them does not know. The checks below treat such a string as one the
// provider cannot be sure about, and refuse rather than write.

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

// nameSkeleton is s decomposed, without combining marks and characters the
// tables do not know: what two names equivalent under any Unicode version
// still share, up to what those characters decompose to.
func nameSkeleton(s string) []rune {
	var out []rune
	for _, r := range norm.NFD.String(s) {
		if unknownToTables(string(r)) || norm.NFD.PropertiesString(string(r)).CCC() != 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}

// isSubsequence reports whether a is b with some runes left out.
func isSubsequence(a, b []rune) bool {
	i := 0
	for _, r := range b {
		if i < len(a) && a[i] == r {
			i++
		}
	}
	return i == len(a)
}

// mayBeEquivalent reports whether two different local user names may be the
// same string to the CLI: canonically equivalent with the provider's tables,
// or, where one holds a character the tables do not know, alike enough that a
// newer table could make them so. A character such a table adds may
// decompose into known ones, so their skeletons need only be contained in
// one another.
func mayBeEquivalent(a, b string) bool {
	if a == b {
		return false
	}
	if norm.NFC.String(a) == norm.NFC.String(b) {
		return true
	}
	if !unknownToTables(a) && !unknownToTables(b) {
		return false
	}
	sa, sb := nameSkeleton(a), nameSkeleton(b)
	return isSubsequence(sa, sb) || isSubsequence(sb, sa)
}

// uncertainLocalUser reports whether the CLI may hold a local user name with
// other bytes than NetBird: one not in NFC, or one with a character the
// provider's tables do not know.
func uncertainLocalUser(u string) bool {
	return !norm.NFC.IsNormalString(u) || unknownToTables(u)
}

// localUsersInPriorOrder is the local user names NetBird holds, in prior's
// order when prior holds the same names compared in NFC (a byte-equal one
// first), and sorted by their bytes otherwise (an import, a data source, a
// change). The names are always NetBird's bytes, never prior's: Terraform
// normalizes them with its own tables, so a name changed on the server to
// another spelling shows wherever the CLI tells the two apart.
func localUsersInPriorOrder(prior []string, live []string) []string {
	if len(prior) == len(live) {
		used := make([]bool, len(live))
		ordered := make([]string, len(prior))
		matched := make([]bool, len(prior))
		for pass := 0; pass < 2; pass++ {
			for i, p := range prior {
				if matched[i] {
					continue
				}
				for j, l := range live {
					if !used[j] && (p == l || pass == 1 && sameText(p, l)) {
						ordered[i], used[j], matched[i] = l, true, true
						break
					}
				}
			}
		}
		if !slices.Contains(matched, false) {
			return ordered
		}
	}
	sorted := slices.Clone(live)
	slices.Sort(sorted)
	return sorted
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
