// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// policyIDsAt are the IDs a request sends for one attribute.
type policyIDsAt struct {
	at  path.Path
	ids []string
}

// restrictionLookup is one kind of object a policy restricts access with.
type restrictionLookup struct {
	kind   string // "posture check"
	sent   []policyIDsAt
	held   []string // IDs the policy already holds on the server
	list   func(context.Context) ([]string, error)
	effect string // what NetBird would store instead
}

// refuseMissingRestrictions stops a policy before the write when it names a
// posture check, or a group of a drop rule, that does not exist. NetBird
// stores a policy without such an ID (validatePolicy, v0.86.0 and v0.85.2),
// and without these two it lets more through than configured, until somebody
// reacts to missingPolicyIDs, which runs after the write. Without a group an
// accept rule only reaches less, and an authorized_groups key of no group is
// stored and authorizes nobody, so those are left to missingPolicyIDs.
//
// live is the policy an update found, nil for a create. What it holds exists,
// as NetBird refuses to delete a posture check or group a policy uses, so
// only other IDs need a lookup: one list per kind.
func refuseMissingRestrictions(ctx context.Context, client *netbird.Client, rules []api.PolicyRuleUpdate, postureChecks *[]string, live *api.Policy) diag.Diagnostics {
	checks := restrictionLookup{
		kind:   "posture check",
		sent:   []policyIDsAt{{path.Root("source_posture_checks"), listOrNil(postureChecks)}},
		list:   listedIDs(client.PostureChecks.List, func(c api.PostureCheck) string { return c.Id }),
		effect: "NetBird would store the policy without the posture check, and it would allow more than configured.",
	}
	groups := restrictionLookup{
		kind:   "group",
		list:   listedIDs(client.Groups.List, func(g api.Group) string { return g.Id }),
		effect: "NetBird would store the drop rule without the group, and it would block less than configured.",
	}
	for i, rule := range rules {
		if rule.Action != api.PolicyRuleUpdateActionDrop {
			continue
		}
		at := path.Root("rule").AtListIndex(i)
		groups.sent = append(groups.sent, policyIDsAt{at.AtName("sources"), listOrNil(rule.Sources)},
			policyIDsAt{at.AtName("destinations"), listOrNil(rule.Destinations)})
	}
	if live != nil {
		checks.held = live.SourcePostureChecks
		for _, rule := range live.Rules {
			groups.held = slices.Concat(groups.held, groupMinimumIDs(rule.Sources), groupMinimumIDs(rule.Destinations))
		}
	}
	diags := checks.refuseMissing(ctx)
	if !diags.HasError() {
		diags.Append(groups.refuseMissing(ctx)...)
	}
	return diags
}

// refuseMissing reports the IDs NetBird's list does not hold. Only a list that
// was read proves an ID missing. NetBird's denial is a warning: a token that
// may write policies but not read the list could write this one before, and
// missingPolicyIDs still checks the result. Any other failure stops the
// write, since nothing is lost by applying again.
func (l restrictionLookup) refuseMissing(ctx context.Context) diag.Diagnostics {
	var diags diag.Diagnostics
	unproven := func(s policyIDsAt) bool { return len(idsNotIn(s.ids, l.held)) > 0 }
	if !slices.ContainsFunc(l.sent, unproven) {
		return diags
	}
	summary := strings.ToUpper(l.kind[:1]) + l.kind[1:]
	existing, err := l.list(ctx)
	var denial netbirdDenial
	if isOutermost(err, &denial) {
		diags.AddWarning(summary+"s not checked before the write",
			fmt.Sprintf("The token may not read %ss, so the provider could not check that those of the policy exist. "+
				"If one does not, the apply fails only after the write. %s", l.kind, l.effect))
		return diags
	}
	if err != nil {
		addAPIError(&diags, summary+"s not checked",
			withPrefix(fmt.Sprintf("reading NetBird's list of %ss, to check that those of the policy exist, failed, and the policy was not written", l.kind), err))
		return diags
	}
	known := slices.Concat(existing, l.held)
	for _, s := range l.sent {
		if missing := idsNotIn(s.ids, known); len(missing) > 0 {
			diags.AddAttributeError(s.at, summary+" not found",
				fmt.Sprintf("%s, so the policy was not written: %s %s", noObjectWithID(l.kind, missing), l.effect, missingIDsRemedy))
		}
	}
	return diags
}

// missingIDsRemedy tells what to do about IDs that name no object.
const missingIDsRemedy = "Remove the IDs that name no object from the configuration or create the objects, then apply again."

// noObjectWithID says that the server has no object of this kind with the IDs.
func noObjectWithID(kind string, missing []string) string {
	if len(missing) == 1 {
		return fmt.Sprintf("The server has no %s with the ID %s", kind, missing[0])
	}
	return fmt.Sprintf("The server has no %ss with the IDs %s", kind, strings.Join(missing, ", "))
}

// idsNotIn returns each of ids that held lacks, once, in order.
func idsNotIn(ids, held []string) []string {
	var missing []string
	for _, id := range ids {
		if !slices.Contains(held, id) && !slices.Contains(missing, id) {
			missing = append(missing, id)
		}
	}
	return missing
}

// listedIDs reads the IDs of a list. NetBird answers [] for an empty one, so
// null, or an entry without an ID, is no list of NetBird's and proves nothing.
func listedIDs[T any](list func(context.Context) ([]T, error), id func(T) string) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		objects, err := list(ctx)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(objects))
		for _, o := range objects {
			ids = append(ids, id(o))
		}
		if objects == nil || slices.Contains(ids, "") {
			return nil, providerError("the management API answered without a list of them")
		}
		return ids, nil
	}
}

// listOrNil is the list an optional API field points to, nil without one.
func listOrNil[T any](list *[]T) []T {
	if list == nil {
		return nil
	}
	return *list
}

func groupMinimumIDs(groups *[]api.GroupMinimum) []string {
	var ids []string
	for _, g := range listOrNil(groups) {
		ids = append(ids, g.Id)
	}
	return ids
}
