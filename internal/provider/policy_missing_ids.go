// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
	kind string // "posture check"
	sent []policyIDsAt
	held []string // IDs the policy on the server proves to exist
	list func(context.Context) ([]string, error)
	// unchecked says what NetBird does with a missing ID.
	unchecked missingIDEffect
}

// missingIDEffect is what follows from a missing ID: refused in the error that
// stops the write, unread in the warning when the lookup is denied.
type missingIDEffect struct{ refused, unread string }

// NetBird leaves a missing posture check or group out of the policy, and
// stores the ID of a missing peer or network resource as given.
var (
	idLeftOut = missingIDEffect{
		refused: "NetBird would store something other than configured, which can allow more than configured",
		unread:  "NetBird does not refuse a policy with a missing one; if the policy is written without it, the apply reports that",
	}
	idKept = missingIDEffect{
		refused: "NetBird would store the ID unchecked, and the drop rule would block nothing",
		unread:  "NetBird does not check it either: it stores a wrong ID, and the drop rule then blocks nothing",
	}
)

// refuseMissingRestrictions stops a policy before the write when it names a
// posture check, or a group, peer or network resource of a drop rule, that
// does not exist. NetBird stores a policy without a missing posture check or
// group (validatePolicy, v0.86.0 and v0.85.2), which can let more through than
// configured until somebody reacts to missingPolicyIDs, which runs after the
// write; nothing reports a missing peer or resource. An accept rule only
// reaches less without a group, so its groups are left to missingPolicyIDs.
// NetBird stores the keys of authorized_groups as given, also one of a deleted
// group, which still authorizes the users that carry its ID in auto_groups:
// the policy is stored as configured, and neither check looks at them.
//
// live is the policy an update found, nil for a create. NetBird refuses to
// delete a posture check or group a policy uses, so a policy that gets no
// other IDs than it holds needs no lookup; otherwise one list per kind.
//
// The ID of a peer or network resource is stored as given, so holding it
// proves nothing and every write looks it up. NetBird deletes the policies of
// a deleted peer, but keeps those of a deleted network resource
// (deletePeers, DeleteResourceInTransaction). It uses a source resource only
// as a peer, and matches a destination of any type but peer against the
// network resources; checkExitNodeDestination covers exit nodes.
func refuseMissingRestrictions(ctx context.Context, client *netbird.Client, rules []api.PolicyRuleUpdate, postureChecks *[]string, live *api.Policy) diag.Diagnostics {
	checks := restrictionLookup{
		kind: "posture check",
		sent: []policyIDsAt{{path.Root("source_posture_checks"), listOrNil(postureChecks)}},
		list: listedIDs(client.PostureChecks.List, func(c api.PostureCheck) string { return c.Id }),

		unchecked: idLeftOut,
	}
	groups := restrictionLookup{
		kind: "group",
		list: listedIDs(client.Groups.List, func(g api.Group) string { return g.Id }),

		unchecked: idLeftOut,
	}
	peers := restrictionLookup{kind: "peer", unchecked: idKept}
	resources := restrictionLookup{
		kind: "network resource",
		list: listedIDs(func(ctx context.Context) ([]api.NetworkResource, error) { return allNetworkResources(ctx, client) },
			func(r api.NetworkResource) string { return r.Id }),
		unchecked: idKept,
	}
	for i, rule := range rules {
		if rule.Action != api.PolicyRuleUpdateActionDrop {
			continue
		}
		at := path.Root("rule").AtListIndex(i)
		groups.sent = append(groups.sent, policyIDsAt{at.AtName("sources"), listOrNil(rule.Sources)},
			policyIDsAt{at.AtName("destinations"), listOrNil(rule.Destinations)})
		if src := rule.SourceResource; src != nil && src.Type == api.ResourceTypePeer {
			peers.sent = append(peers.sent, policyIDsAt{at.AtName("source_resource"), []string{src.Id}})
		}
		if dest := rule.DestinationResource; dest != nil && dest.Type != api.ResourceTypeExitNode {
			kind := &resources
			if dest.Type == api.ResourceTypePeer {
				kind = &peers
			}
			kind.sent = append(kind.sent, policyIDsAt{at.AtName("destination_resource"), []string{dest.Id}})
		}
	}
	peers.list = existingPeers(client, peers.sent)
	if live != nil {
		checks.held = live.SourcePostureChecks
		for _, rule := range live.Rules {
			groups.held = slices.Concat(groups.held, groupMinimumIDs(rule.Sources), groupMinimumIDs(rule.Destinations))
		}
	}
	var diags diag.Diagnostics
	for _, lookup := range []restrictionLookup{checks, groups, peers, resources} {
		if diags.Append(lookup.refuseMissing(ctx)...); diags.HasError() {
			break
		}
	}
	return diags
}

// refuseMissing reports the IDs NetBird's list does not hold. Only a list that
// was read proves an ID missing, and then it alone counts, also for an ID the
// policy holds. A token without the permission to read the list gets a warning:
// it could write this policy before, and missingPolicyIDs still checks the
// result. Any other failure, a failed permission check included, stops the
// write, since nothing is lost by applying again.
func (l restrictionLookup) refuseMissing(ctx context.Context) diag.Diagnostics {
	var diags diag.Diagnostics
	unproven := func(s policyIDsAt) bool { return len(idsNotIn(s.ids, l.held)) > 0 }
	if !slices.ContainsFunc(l.sent, unproven) {
		return diags
	}
	summary := strings.ToUpper(l.kind[:1]) + l.kind[1:]
	existing, err := l.list(ctx)
	if lacksPermission(err) {
		diags.AddWarning(summary+"s not checked before the write",
			fmt.Sprintf("The token may not read %ss, so the provider could not check that those of the policy exist. "+
				"%s.", l.kind, l.unchecked.unread))
		return diags
	}
	if err != nil {
		addAPIError(&diags, summary+"s not checked",
			withPrefix(fmt.Sprintf("checking that the %ss of the policy exist failed, and the policy was not written", l.kind), err))
		return diags
	}
	for _, s := range l.sent {
		if missing := idsNotIn(s.ids, existing); len(missing) > 0 {
			diags.AddAttributeError(s.at, summary+" not found",
				fmt.Sprintf("%s, so the policy was not written: %s. %s",
					noObjectWithID(l.kind, missing), l.unchecked.refused, missingIDsRemedy))
		}
	}
	return diags
}

// missingIDsRemedy tells what to do about IDs that name no object.
const missingIDsRemedy = "Remove the IDs that name no object from the configuration or create the objects, then apply again."

// noObjectWithID says that the server has no object of this kind with the IDs.
func noObjectWithID(kind string, missing []string) string {
	if len(missing) == 1 {
		if missing[0] == "" {
			return fmt.Sprintf("The server has no %s with an empty ID", kind)
		}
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

// existingPeers looks up which of the peers exist. NetBird's list of peers
// proves none missing: without the permission to read peers it holds only the
// user's own, with status 200 (GetPeers, v0.86.0 and v0.85.2). The lookup of
// one peer finds it before it checks the permission (GetPeer), so NetBird's
// message for a missing peer proves it. Another 404 does not: a revoked token
// (#122) or a proxy gets one too.
func existingPeers(client *netbird.Client, sent []policyIDsAt) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		var existing, asked []string
		for _, s := range sent {
			for _, id := range idsNotIn(s.ids, asked) {
				asked = append(asked, id)
				if id == "" {
					continue
				}
				peer, err := client.Peers.Get(ctx, url.PathEscape(id))
				var apiErr *netbird.APIError
				switch {
				case netbird.IsNotFound(err) && errors.As(err, &apiErr) && apiErr.Message == "peer not found: "+id:
				case err != nil:
					return nil, err
				case peer.Id != id:
					return nil, providerError("the management API answered without the peer asked for")
				default:
					existing = append(existing, id)
				}
			}
		}
		return existing, nil
	}
}

// allNetworkResources lists the network resources of every network, for which
// NetBird's client library has no method (v0.86.0).
func allNetworkResources(ctx context.Context, client *netbird.Client) ([]api.NetworkResource, error) {
	resp, err := client.NewRequest(ctx, http.MethodGet, "/api/networks/resources", nil, nil)
	if err != nil {
		return nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, err
	}
	var resources []api.NetworkResource
	if err := json.Unmarshal(raw, &resources); err != nil {
		return nil, err
	}
	return resources, nil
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
