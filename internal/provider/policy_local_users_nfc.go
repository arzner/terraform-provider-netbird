// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"slices"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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
			if slices.ContainsFunc(users, func(u string) bool { return !norm.NFC.IsNormalString(u) }) {
				diags.AddWarning("Local user name not in Unicode normal form C",
					fmt.Sprintf("NetBird holds a local user name in rule[%d].authorized_groups in another Unicode form than NFC "+
						"(normal form C) and matches local accounts by its bytes. Terraform keeps every string in NFC, so the state "+
						"shows the name in NFC, and an update that keeps the name would rewrite its bytes; such an update stops. "+
						"Correct the spelling in NetBird.", i))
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
			spellings := map[string]string{} // NFC form -> a live spelling
			for _, l := range (*liveRule.AuthorizedGroups)[g] {
				c := norm.NFC.String(l)
				if s, ok := spellings[c]; ok && s != l {
					colliding = true
				}
				spellings[c] = l
				if c != l && slices.ContainsFunc(sent[g], func(r string) bool { return r != l && norm.NFC.String(r) == c }) {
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
