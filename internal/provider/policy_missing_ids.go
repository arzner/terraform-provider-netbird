// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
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
	// list returns the IDs that exist. With a denied permission it also returns
	// those it could not check, or nil when it could check none.
	list func(context.Context) ([]string, error)
	// unchecked says what NetBird does with a missing ID.
	unchecked missingIDEffect
}

// missingIDEffect is what follows from a missing ID, and what to do about it:
// refused and remedy in the error that stops the write, unread in the warning
// when the lookup is denied.
type missingIDEffect struct{ refused, remedy, unread string }

// NetBird leaves a missing posture check or group out of the policy, and
// stores the ID of a missing peer or network resource as given.
var (
	idLeftOut = missingIDEffect{
		refused: "NetBird would store something other than configured, which can allow more than configured",
		remedy:  missingIDsRemedy,
		unread:  "NetBird does not refuse a policy with a missing one; if the policy is written without it, the apply reports that",
	}
	idKept = missingIDEffect{
		refused: "NetBird would store the ID unchecked, and the drop rule could block nothing",
		remedy:  "Set the ID and the type of an object that exists, or select groups instead, then apply again.",
		unread:  "NetBird does not check it either: it stores a wrong ID, and the drop rule can then block nothing",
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
// as a peer. A destination of type exit_node is left to
// checkExitNodeDestination. NetBird matches the ID of every destination, also
// one of type peer, against network resources and exit nodes; one of type peer
// must be a peer here all the same, as the type says.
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
	resources := restrictionLookup{kind: "network resource", unchecked: idKept}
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
	resources.list = existingResources(client, resources.sent)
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
		if existing == nil {
			return diags
		}
	} else if err != nil {
		addAPIError(&diags, summary+"s not checked",
			withPrefix(fmt.Sprintf("checking that the %ss of the policy exist failed, and the policy was not written", l.kind), err))
		return diags
	}
	for _, s := range l.sent {
		if missing := idsNotIn(s.ids, existing); len(missing) > 0 {
			diags.AddAttributeError(s.at, summary+" not found",
				fmt.Sprintf("%s, so the policy was not written: %s. %s",
					noObjectWithID(l.kind, missing), l.unchecked.refused, l.unchecked.remedy))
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
// user's own, with status 200 (GetPeers, v0.86.0 and v0.85.2).
func existingPeers(client *netbird.Client, sent []policyIDsAt) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		var existing, asked []string
		var denied error
		for _, s := range sent {
			for _, id := range idsNotIn(s.ids, asked) {
				asked = append(asked, id)
				exists, err := peerExists(ctx, client, id)
				if lacksPermission(err) {
					exists, denied = true, err
				} else if err != nil {
					return nil, err
				}
				if exists {
					existing = append(existing, id)
				}
			}
		}
		return existing, denied
	}
}

// peerExists looks one peer up. NetBird finds the peer before it checks
// whether the token may read it (getPeer and GetPeer, v0.86.0 and v0.85.2), so
// its message for a missing peer proves it missing, and its two refusals to
// show a peer prove that it exists. Another 404 proves nothing: a revoked
// token (#122) or a proxy gets one too. NetBird sends messages in lower case.
func peerExists(ctx context.Context, client *netbird.Client, id string) (bool, error) {
	if !possibleID(id) {
		return false, nil
	}
	peer, err := client.Peers.Get(ctx, url.PathEscape(id))
	var apiErr *netbird.APIError
	if errors.As(err, &apiErr) {
		msg, lowerID := strings.ToLower(apiErr.Message), strings.ToLower(id)
		switch {
		case apiErr.StatusCode == http.StatusNotFound && msg == "peer not found: "+lowerID:
			return false, nil
		case apiErr.StatusCode == http.StatusUnprocessableEntity && msg == "not allowed to read peer", // a reverse proxy's peer
			apiErr.StatusCode == http.StatusInternalServerError && peerOfAnother(lowerID).MatchString(msg):
			return true, nil
		}
	}
	if err != nil {
		return false, err
	}
	if peer.Id != id {
		return false, providerError("the management API answered without the peer asked for")
	}
	return true, nil
}

// peerOfAnother matches NetBird's whole message for a peer of another user.
func peerOfAnother(lowerID string) *regexp.Regexp {
	return regexp.MustCompile(`^user \S+ has no access to peer ` + regexp.QuoteMeta(lowerID) + ` under account \S+$`)
}

// possibleID reports whether NetBird can have given an object this ID (it
// generates an xid). Its router would read any other as the path of another
// request, whose answer says nothing about the object.
func possibleID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.Contains(id, "/")
}

// existingResources looks up which of the IDs name a network resource, or an
// exit node, which NetBird matches like a resource whatever type the rule
// gives it (exitNodeNetworkObjects, v0.86.0). Exit nodes are asked only for an
// ID that is no network resource. A server without exit nodes answers 404 for
// all of them, as v0.85.2 does; if something else is behind that answer, the
// write still stops, and it stays true that no network resource has the ID.
func existingResources(client *netbird.Client, sent []policyIDsAt) func(context.Context) ([]string, error) {
	list := listedIDs(func(ctx context.Context) ([]api.NetworkResource, error) { return allNetworkResources(ctx, client) },
		func(r api.NetworkResource) string { return r.Id })
	return func(ctx context.Context) ([]string, error) {
		existing, denied := list(ctx)
		if denied != nil && !lacksPermission(denied) {
			return nil, denied
		}
		if denied != nil {
			existing = []string{} // an impossible ID is missing all the same
		}
		for _, s := range sent {
			for _, id := range idsNotIn(s.ids, existing) {
				if !possibleID(id) {
					continue
				}
				if denied != nil {
					existing = append(existing, id)
					continue
				}
				_, err := exitNodesAPI{client}.Get(ctx, id)
				switch {
				case errors.Is(err, errExitNodeGone), errors.Is(err, errNoExitNodes):
					continue
				case lacksPermission(err):
					denied = err
				case err != nil:
					return nil, err
				}
				existing = append(existing, id)
			}
		}
		return existing, denied
	}
}

// allNetworkResources lists the network resources of every network, for which
// NetBird's client library has no method (v0.86.0). The API client bounds the
// size of the answer.
func allNetworkResources(ctx context.Context, client *netbird.Client) ([]api.NetworkResource, error) {
	resp, err := client.NewRequest(ctx, http.MethodGet, "/api/networks/resources", nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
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
