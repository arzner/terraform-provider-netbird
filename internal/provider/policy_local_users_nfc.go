// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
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
// the state as "Kate", and an update that sent the state's spelling would
// make NetBird match another account (#232).

// localUserNameWarnings warns about each rule whose authorized_groups NetBird
// holds with a local user name in another Unicode form than NFC. The names
// are not shown: they name accounts on the peers.
func localUserNameWarnings(policy *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, r := range policy.Rules {
		if r.AuthorizedGroups == nil {
			continue
		}
		for _, users := range *r.AuthorizedGroups {
			if slices.ContainsFunc(users, func(u string) bool { return !norm.NFC.IsNormalString(u) }) {
				diags.AddAttributeWarning(path.Root("rule").AtListIndex(i).AtName("authorized_groups"), "Local user name not in Unicode normal form C",
					"NetBird holds a local user name of this rule in another Unicode form than NFC (normal form C) and matches "+
						"local accounts by its bytes. Terraform keeps every string in NFC, so the state shows the name in NFC. An "+
						"update that keeps the name sends it as NetBird holds it; one that changes it in the configuration sends "+
						"the configured spelling.")
				break
			}
		}
	}
	return diags
}

// keepLiveLocalUserNames sends each local user name the update keeps as
// NetBird holds it: a requested name that the state already had under the
// same group (so the configuration did not change it) and that the live rule
// with the stored rule ID holds in another Unicode form. A name the state
// did not have is sent as configured. When the live rule holds more than one
// spelling of the name, the state's one entry cannot say which it stands for,
// and the update stops.
func keepLiveLocalUserNames(rules []api.PolicyRuleUpdate, prior PolicyModel, live *api.Policy) diag.Diagnostics {
	var diags diag.Diagnostics
	for i := range rules {
		if rules[i].AuthorizedGroups == nil {
			continue
		}
		priorRule := listElementObject(prior.Rules, i)
		liveRule := liveRuleByID(live, objectStringAttr(priorRule, "id"))
		if liveRule == nil || liveRule.AuthorizedGroups == nil {
			continue
		}
		priorGroups, _ := priorRule.Attributes()["authorized_groups"].(types.Map)
		if priorGroups.IsNull() || priorGroups.IsUnknown() {
			continue
		}
		at := path.Root("rule").AtListIndex(i).AtName("authorized_groups")
		sent := map[string][]string{}
		for group, users := range *rules[i].AuthorizedGroups {
			priorUsers := stringElements(priorGroups.Elements()[group])
			liveUsers := (*liveRule.AuthorizedGroups)[group]
			out := slices.Clone(users)
			for j, u := range users {
				if !slices.ContainsFunc(priorUsers, func(p string) bool { return sameText(p, u) }) {
					continue
				}
				var spellings []string
				for _, l := range liveUsers {
					if sameText(l, u) && !slices.Contains(spellings, l) {
						spellings = append(spellings, l)
					}
				}
				switch {
				case len(spellings) == 1:
					out[j] = spellings[0]
				case len(spellings) > 1:
					diags.AddAttributeError(at, "Local user name not representable",
						fmt.Sprintf("NetBird holds %d local user names under one group of this rule that differ only in their "+
							"Unicode form. Terraform keeps every string in NFC, so the state cannot tell them apart, and the update "+
							"would rewrite them. Nothing was changed. Rename or remove one of them in NetBird, then run plan again.", len(spellings)))
				}
			}
			sent[group] = out
		}
		rules[i].AuthorizedGroups = &sent
	}
	return diags
}

// stringElements are the known string elements of a list value.
func stringElements(v any) []string {
	l, ok := v.(types.List)
	if !ok || l.IsNull() || l.IsUnknown() {
		return nil
	}
	var out []string
	for _, e := range l.Elements() {
		if s, ok := e.(types.String); ok && !s.IsNull() && !s.IsUnknown() {
			out = append(out, s.ValueString())
		}
	}
	return out
}
