// Copyright (c) HashiCorp, Inc.

package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Policy_refusesMissingRestrictions: create and update look the posture
// checks, and the groups of a drop rule, up before the write with one request
// per kind, and only for IDs the policy does not hold yet. The server is a
// stub that stores a policy without the IDs it does not know, as NetBird does.
// Every update also renames the policy, so its prior state never equals what
// the server holds after the write.
func Test_Policy_refusesMissingRestrictions(t *testing.T) {
	ctx := context.Background()
	const checksPath, groupsPath = "/api/posture-checks", "/api/groups"
	const denied = `{"message":"permission denied","code":403}`
	const checkFailed = `{"message":"failed to validate user permissions: issue getting user from store","code":403}`
	existing := map[string][]string{checksPath: {"c1", "c2"}, groupsPath: {"g1", "g2", "g3"}}
	type policy struct {
		name         string // set by the test: "old" before an update, else "new"
		checks       []string
		action       string // accept if empty
		sources      []string
		destinations []string
	}
	type answer struct {
		status int
		body   string
	}
	accept := policy{sources: []string{"g1"}, destinations: []string{"g2"}}
	withChecks := func(p policy, ids ...string) policy { p.checks = ids; return p }
	drop := policy{action: "drop", sources: []string{"g1"}, destinations: []string{"g2"}}
	missing := func(id string) string { return "with the ID " + id + ", so the policy was not written" }
	stored := func(id string) string { return "with the ID " + id + " and stored the policy without it" }
	const checksAt, sourcesAt, destinationsAt = "source_posture_checks", "rule[0].sources", "rule[0].destinations"
	const unavailable = `{"message":"unavailable","code":500}`
	for name, tc := range map[string]struct {
		prior   *policy // nil creates
		plan    policy
		list    map[string]answer // replaces the answer for a list
		lost    []string          // listed, but gone when the policy is written
		lookups []string
		written bool
		errors  []string // where the errors are, "" for one without a path
		want    []string // in the diagnostics
	}{
		"create without posture checks":    {plan: accept, written: true},
		"create with empty posture checks": {plan: withChecks(accept, []string{}...), written: true},
		"create with posture checks":       {plan: withChecks(accept, "c1", "c2"), lookups: []string{checksPath}, written: true},
		"create with a missing one": {plan: withChecks(accept, "c1", "gone"), lookups: []string{checksPath},
			errors: []string{checksAt}, want: []string{"Posture check not found", missing("gone")}},
		"create with two missing": {plan: withChecks(accept, "gone", "lost", "gone"), lookups: []string{checksPath},
			errors: []string{checksAt}, want: []string{"with the IDs gone, lost, so the policy was not written"}},
		"create, lost in the write": {plan: withChecks(accept, "c1", "c2"), lost: []string{"c2"}, lookups: []string{checksPath}, written: true,
			errors: []string{checksAt}, want: []string{stored("c2")}},
		"update without posture checks": {prior: &accept, plan: accept, written: true},
		"update keeps the attached":     {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1"), written: true},
		"update removes one":            {prior: ptr(withChecks(accept, "c1", "c2")), plan: withChecks(accept, "c2"), written: true},
		"update adds one": {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1", "c2"),
			lookups: []string{checksPath}, written: true},
		"update adds a missing one": {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1", "gone"),
			lookups: []string{checksPath}, errors: []string{checksAt}, want: []string{missing("gone")}},
		"update, lost in the write": {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c2", "c1"), lost: []string{"c2"},
			lookups: []string{checksPath}, written: true, errors: []string{checksAt}, want: []string{stored("c2")}},
		"update, the only one lost in the write": {prior: &accept, plan: withChecks(accept, "c1"), lost: []string{"c1"},
			lookups: []string{checksPath}, written: true, errors: []string{checksAt}, want: []string{stored("c1")}},
		// NetBird does not let this happen, but a list that was read counts.
		"update, held but not listed": {prior: ptr(withChecks(accept, "c9")), plan: withChecks(accept, "c9", "c1"),
			lookups: []string{checksPath}, errors: []string{checksAt}, want: []string{missing("c9")}},
		"drop rule, create":     {plan: drop, lookups: []string{groupsPath}, written: true},
		"drop rule, both kinds": {plan: withChecks(drop, "c1"), lookups: []string{checksPath, groupsPath}, written: true},
		"drop rule, missing source": {plan: policy{action: "drop", sources: []string{"g1", "gone"}, destinations: []string{"g2"}},
			lookups: []string{groupsPath}, errors: []string{sourcesAt}, want: []string{"Group not found", missing("gone")}},
		"drop rule, missing destination": {plan: policy{action: "drop", sources: []string{"g1"}, destinations: []string{"gone"}},
			lookups: []string{groupsPath}, errors: []string{destinationsAt}, want: []string{missing("gone")}},
		"drop rule, update keeps groups":   {prior: &drop, plan: drop, written: true},
		"accept becomes drop, same groups": {prior: &accept, plan: drop, written: true},
		"drop rule, update to a missing": {prior: &drop, plan: policy{action: "drop", sources: []string{"gone"}, destinations: []string{"g2"}},
			lookups: []string{groupsPath}, errors: []string{sourcesAt}, want: []string{missing("gone")}},
		"drop rule, update, lost in the write": {prior: &drop, plan: policy{action: "drop", sources: []string{"g1", "g3"}, destinations: []string{"g2"}},
			lost: []string{"g3"}, lookups: []string{groupsPath}, written: true, errors: []string{sourcesAt}, want: []string{stored("g3")}},
		"accept rule, missing group": {plan: policy{sources: []string{"g1", "gone"}, destinations: []string{"g2"}}, written: true,
			errors: []string{sourcesAt}, want: []string{stored("gone")}},
		"list denied": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {403, denied}},
			lookups: []string{checksPath}, written: true, want: []string{"Posture checks not checked before the write"}},
		"list denied, update": {prior: &accept, plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {403, denied}},
			lookups: []string{checksPath}, written: true, want: []string{"Posture checks not checked before the write"}},
		"list denied, missing one": {plan: withChecks(accept, "gone"), list: map[string]answer{checksPath: {403, denied}},
			lookups: []string{checksPath}, written: true, errors: []string{checksAt}, want: []string{"not checked before the write", stored("gone")}},
		"list denied for groups": {plan: drop, list: map[string]answer{groupsPath: {403, denied}},
			lookups: []string{groupsPath}, written: true, want: []string{"Groups not checked before the write"}},
		// NetBird answers so too when it could not read the user.
		"permission check failed": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {403, checkFailed}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"Posture checks not checked:", "issue getting user from store"}},
		"permission check failed for groups": {plan: drop, list: map[string]answer{groupsPath: {403, checkFailed}},
			lookups: []string{groupsPath}, errors: []string{""}, want: []string{"Groups not checked:"}},
		"user blocked": {plan: drop, list: map[string]answer{groupsPath: {403, `{"message":"user is blocked","code":403}`}},
			lookups: []string{groupsPath}, errors: []string{""}, want: []string{"Groups not checked:"}},
		"404 is not a missing check": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {404, `{"message":"not found","code":404}`}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"Posture checks not checked:", "the policy was not written"}},
		"list fails": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {500, unavailable}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"Posture checks not checked:"}},
		"list fails, groups not asked": {plan: withChecks(drop, "c1"), list: map[string]answer{checksPath: {500, unavailable}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"Posture checks not checked:"}},
		"null is not an empty list": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `null`}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"without a list of them"}},
		"entries without an ID are no list": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `[{}]`}},
			lookups: []string{checksPath}, errors: []string{""}, want: []string{"without a list of them"}},
		"empty list": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `[]`}},
			lookups: []string{checksPath}, errors: []string{checksAt}, want: []string{missing("c1")}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.plan.name = "new"
			if tc.prior != nil {
				prior := *tc.prior
				prior.name = "old"
				tc.prior = &prior
			}
			known := func(path string, ids []string) []string {
				return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !slices.Contains(existing[path], id) || slices.Contains(tc.lost, id) })
			}
			apiPolicy := func(p policy) api.Policy {
				groups := func(ids []string) *[]api.GroupMinimum {
					out := []api.GroupMinimum{}
					for _, id := range ids {
						out = append(out, api.GroupMinimum{Id: id})
					}
					return &out
				}
				return api.Policy{Id: ptr("p1"), Name: p.name, Enabled: true, SourcePostureChecks: p.checks, Rules: []api.PolicyRule{{
					Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleAction(cmp.Or(p.action, "accept")), Protocol: "tcp", Enabled: true,
					Sources: groups(p.sources), Destinations: groups(p.destinations),
				}}}
			}
			var requests []string
			written := false
			var held policy // what the server stored
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				requests = append(requests, r.Method+" "+r.URL.Path)
				if ids, ok := existing[r.URL.Path]; ok {
					if a, ok := tc.list[r.URL.Path]; ok {
						w.WriteHeader(a.status)
						_, _ = io.WriteString(w, a.body)
						return
					}
					list := []map[string]string{}
					for _, id := range ids {
						list = append(list, map[string]string{"id": id, "name": id})
					}
					_ = json.NewEncoder(w).Encode(list)
					return
				}
				if r.Method == http.MethodGet {
					_ = json.NewEncoder(w).Encode(apiPolicy(*tc.prior))
					return
				}
				written = true
				var body api.PolicyUpdate
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				rule := body.Rules[0]
				held = policy{
					name:   body.Name,
					checks: known(checksPath, listOrNil(body.SourcePostureChecks)), action: string(rule.Action),
					sources: known(groupsPath, *rule.Sources), destinations: known(groupsPath, *rule.Destinations),
				}
				_ = json.NewEncoder(w).Encode(apiPolicy(held))
			}))
			defer srv.Close()
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"),
				netbird.WithHttpClient(testAPIClient(http.DefaultClient, 5*time.Second, 0)))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			model := func(p policy) PolicyModel {
				m := testPolicyModel(p.name, testPolicyRule(t, func(r *PolicyRuleModel) {
					r.Action = types.StringValue(cmp.Or(p.action, "accept"))
					r.Protocol = types.StringValue("tcp")
					r.Sources, r.Destinations = testStringList(p.sources...), testStringList(p.destinations...)
					r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				}))
				if p.checks != nil {
					m.SourcePostureChecks = testStringList(p.checks...)
				}
				return m
			}
			plan := tfsdk.Plan{Schema: sch.Schema}
			if err := diagErr(plan.Set(ctx, model(tc.plan))); err != nil {
				t.Fatal(err)
			}
			state := tfsdk.State{Schema: sch.Schema}
			var diags diag.Diagnostics
			after := &state
			if tc.prior == nil {
				resp := resource.CreateResponse{State: state}
				r.Create(ctx, resource.CreateRequest{Plan: plan, Config: tfsdk.Config(plan)}, &resp)
				diags, after = resp.Diagnostics, &resp.State
			} else {
				if err := diagErr(state.Set(ctx, model(*tc.prior))); err != nil {
					t.Fatal(err)
				}
				resp := resource.UpdateResponse{State: state}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config(plan)}, &resp)
				diags, after = resp.Diagnostics, &resp.State
			}
			got := diagText(diags)
			// An update reads the policy, the lookups follow, the write is last.
			var wantRequests []string
			write := "POST /api/policies"
			if tc.prior != nil {
				wantRequests = append(wantRequests, "GET /api/policies/p1")
				write = "PUT /api/policies/p1"
			}
			for _, path := range tc.lookups {
				wantRequests = append(wantRequests, "GET "+path)
			}
			if tc.written {
				wantRequests = append(wantRequests, write)
			}
			if !slices.Equal(requests, wantRequests) {
				t.Errorf("expected the requests %q, found %q: %s", wantRequests, requests, got)
			}
			var errorsAt []string
			for _, d := range diags.Errors() {
				at := ""
				if withPath, ok := d.(diag.DiagnosticWithPath); ok {
					at = withPath.Path().String()
				}
				errorsAt = append(errorsAt, at)
			}
			if !slices.Equal(errorsAt, tc.errors) {
				t.Errorf("expected errors at %q, found %q: %s", tc.errors, errorsAt, got)
			}
			// The state holds what the server does: the answer to the write,
			// the prior policy without one, nothing after a refused create.
			if !written && tc.prior != nil {
				held = *tc.prior
			}
			if !written && tc.prior == nil {
				if !after.Raw.IsNull() {
					t.Errorf("expected no state after a refused create, found %v", after.Raw)
				}
			} else {
				var saved PolicyModel
				if err := diagErr(after.Get(ctx, &saved)); err != nil {
					t.Fatal(err)
				}
				// Compared as Terraform values, which tell null from [].
				want := model(held)
				rule, wantRule := listElementObject(saved.Rules, 0), listElementObject(want.Rules, 0)
				for what, v := range map[string][2]attr.Value{
					"name":         {saved.Name, want.Name},
					checksAt:       {saved.SourcePostureChecks, want.SourcePostureChecks},
					sourcesAt:      {objectListAttr(rule, "sources"), objectListAttr(wantRule, "sources")},
					destinationsAt: {objectListAttr(rule, "destinations"), objectListAttr(wantRule, "destinations")},
				} {
					if !v[0].Equal(v[1]) {
						t.Errorf("expected the state to hold %s %s, found %s", what, v[1], v[0])
					}
				}
			}
			if len(tc.want) == 0 && got != "" {
				t.Errorf("expected no diagnostics, found %s", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("expected %q in the diagnostics, found %s", w, got)
				}
			}
		})
	}
}

// Test_refuseMissingRestrictions_dropResources: the peer and network resource
// of a drop rule are looked up before every write, also when the policy holds
// the ID already, since NetBird stores an ID that names nothing. Only NetBird's
// own message for a missing peer, or lists of resources and exit nodes without
// the ID, prove one missing.
func Test_refuseMissingRestrictions_dropResources(t *testing.T) {
	const resourcesPath = "/api/networks/resources"
	res := func(id string, kind api.ResourceType) *api.Resource { return &api.Resource{Id: id, Type: kind} }
	peer := func(id string) *api.Resource { return res(id, api.ResourceTypePeer) }
	const denied = `{"message":"permission denied","code":403}`
	const refused = "the drop rule could block nothing"
	const sourceAt, destinationAt = "rule[0].source_resource", "rule[0].destination_resource"
	type answer struct {
		status int
		body   string
	}
	for name, tc := range map[string]struct {
		accept   bool
		src, dst *api.Resource
		answers  map[string]answer
		requests []string
		errors   []string // where the errors are, "" for one without a path
		want     []string
	}{
		"peers exist":           {src: peer("p1"), dst: peer("p2"), requests: []string{"/api/peers/p1", "/api/peers/p2"}},
		"one peer on two sides": {src: peer("p1"), dst: peer("p1"), requests: []string{"/api/peers/p1"}},
		"missing source": {src: peer("gone"), dst: peer("p1"), requests: []string{"/api/peers/gone", "/api/peers/p1"},
			errors: []string{sourceAt}, want: []string{"Peer not found", "no peer with the ID gone, so the policy was not written", refused}},
		"missing destination": {src: peer("p1"), dst: peer("gone"), requests: []string{"/api/peers/p1", "/api/peers/gone"},
			errors: []string{destinationAt}, want: []string{"Peer not found"}},
		"missing on both sides": {src: peer("gone"), dst: peer("gone"), requests: []string{"/api/peers/gone"},
			errors: []string{sourceAt, destinationAt}},
		"empty peer ID":              {src: peer(""), dst: peer("p1"), requests: []string{"/api/peers/p1"}, errors: []string{sourceAt}, want: []string{"an empty ID"}},
		"ID with a query":            {src: peer("p1?x"), dst: peer("p1"), requests: []string{"/api/peers/p1%3Fx", "/api/peers/p1"}, errors: []string{sourceAt}},
		"ID with a slash is no peer": {src: peer("gone/jobs"), dst: peer("p1"), requests: []string{"/api/peers/p1"}, errors: []string{sourceAt}},
		"missing in capitals, message in lower case": {src: peer("GoneABC"), requests: []string{"/api/peers/GoneABC"}, errors: []string{sourceAt},
			want: []string{"no peer with the ID GoneABC"}},
		"missing source, destination denied": {src: peer("gone"), dst: peer("p1"), answers: map[string]answer{"/api/peers/p1": {403, denied}},
			requests: []string{"/api/peers/gone", "/api/peers/p1"}, errors: []string{sourceAt}, want: []string{"Peer not found", "Peers not checked before the write"}},
		"source denied, missing destination": {src: peer("p1"), dst: peer("gone"), answers: map[string]answer{"/api/peers/p1": {403, denied}},
			requests: []string{"/api/peers/p1", "/api/peers/gone"}, errors: []string{destinationAt}},
		"a peer of another user exists": {src: peer("p1"), requests: []string{"/api/peers/p1"}, answers: map[string]answer{"/api/peers/p1": {500,
			`{"message":"user u1 has no access to peer p1 under account a1","code":500}`}}},
		"a reverse proxy's peer exists": {src: peer("p1"), requests: []string{"/api/peers/p1"}, answers: map[string]answer{"/api/peers/p1": {422,
			`{"message":"not allowed to read peer","code":422}`}}},
		"exit node as a subnet": {dst: res("x1", api.ResourceTypeSubnet), requests: []string{resourcesPath, "/api/exit-nodes/x1"},
			answers: map[string]answer{"/api/exit-nodes/x1": {200, `{"id":"x1"}`}}},
		"exit nodes denied": {dst: res("x1", api.ResourceTypeSubnet), requests: []string{resourcesPath, "/api/exit-nodes/x1"},
			answers: map[string]answer{"/api/exit-nodes/x1": {403, denied}}, want: []string{"Network resources not checked before the write"}},
		"exit node lookup fails": {dst: res("x1", api.ResourceTypeSubnet), requests: []string{resourcesPath, "/api/exit-nodes/x1"},
			answers: map[string]answer{"/api/exit-nodes/x1": {500, `{"message":"unavailable","code":500}`}}, errors: []string{""}},
		"server without exit nodes": {dst: res("gone", api.ResourceTypeSubnet), requests: []string{resourcesPath, "/api/exit-nodes/gone", "/api/exit-nodes"},
			answers: map[string]answer{"/api/exit-nodes": {404, `{"message":"not found","code":404}`}}, errors: []string{destinationAt}},
		"another 500 naming the peer": {src: peer("p1"), requests: []string{"/api/peers/p1"}, errors: []string{""}, answers: map[string]answer{"/api/peers/p1": {500,
			`{"message":"unknown whether user u1 has no access to peer p1 under account a1: database unavailable","code":500}`}}},
		"resource ID with a path": {dst: res("n1/../../peers", api.ResourceTypeHost), requests: []string{resourcesPath}, errors: []string{destinationAt}},
		"empty resource ID, resources denied": {dst: res("", api.ResourceTypeHost), answers: map[string]answer{resourcesPath: {403, denied}},
			requests: []string{resourcesPath}, errors: []string{destinationAt}, want: []string{"an empty ID"}},
		"more than a list": {dst: res("n1", api.ResourceTypeHost), answers: map[string]answer{resourcesPath: {200, `[]{"message":"unavailable"}`}},
			requests: []string{resourcesPath}, errors: []string{""}},
		"accept rule, not asked":                 {accept: true, src: peer("gone"), dst: res("gone", api.ResourceTypeHost)},
		"network resource":                       {src: peer("p1"), dst: res("n1", api.ResourceTypeSubnet), requests: []string{"/api/peers/p1", resourcesPath}},
		"unknown type matches network resources": {src: peer("p1"), dst: res("n1", "other"), requests: []string{"/api/peers/p1", resourcesPath}},
		"missing network resource": {src: peer("p1"), dst: res("gone", api.ResourceTypeDomain), requests: []string{"/api/peers/p1", resourcesPath, "/api/exit-nodes/gone", "/api/exit-nodes"},
			errors: []string{destinationAt}, want: []string{"Network resource not found", refused}},
		"peer as a host": {dst: res("p1", api.ResourceTypeHost), requests: []string{resourcesPath, "/api/exit-nodes/p1", "/api/exit-nodes"}, errors: []string{destinationAt}},
		// checkExitNodeDestination covers the one, the plan warns of the other.
		"exit node, and a source that is no peer": {src: res("gone", api.ResourceTypeHost), dst: res("gone", api.ResourceTypeExitNode)},
		"missing peer, resources not asked": {src: peer("gone"), dst: res("gone", api.ResourceTypeHost), requests: []string{"/api/peers/gone"},
			errors: []string{sourceAt}},
		"peer denied": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {403, denied}}, requests: []string{"/api/peers/p1"},
			want: []string{"Peers not checked before the write", "can then block nothing"}},
		"resources denied": {dst: res("n1", api.ResourceTypeHost), answers: map[string]answer{resourcesPath: {403, denied}}, requests: []string{resourcesPath},
			want: []string{"Network resources not checked before the write"}},
		"another 404 proves nothing": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {404, `{"message":"user not found","code":404}`}},
			requests: []string{"/api/peers/p1"}, errors: []string{""}, want: []string{"Peers not checked:", "the policy was not written"}},
		"404 for another peer": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {404, `{"message":"peer not found: p2","code":404}`}},
			requests: []string{"/api/peers/p1"}, errors: []string{""}},
		"a proxy's 404": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {404, `peer not found: p1`}},
			requests: []string{"/api/peers/p1"}, errors: []string{""}},
		"lookup fails": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {500, `{"message":"unavailable","code":500}`}},
			requests: []string{"/api/peers/p1"}, errors: []string{""}},
		"answer without a peer": {src: peer("p1"), answers: map[string]answer{"/api/peers/p1": {200, `{}`}},
			requests: []string{"/api/peers/p1"}, errors: []string{""}, want: []string{"without the peer asked for"}},
		"null is no list of resources": {dst: res("n1", api.ResourceTypeHost), answers: map[string]answer{resourcesPath: {200, `null`}},
			requests: []string{resourcesPath}, errors: []string{""}, want: []string{"without a list of them"}},
		"no resources at all": {dst: res("n1", api.ResourceTypeHost), answers: map[string]answer{resourcesPath: {200, `[]`}},
			requests: []string{resourcesPath, "/api/exit-nodes/n1", "/api/exit-nodes"}, errors: []string{destinationAt}},
	} {
		t.Run(name, func(t *testing.T) {
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				requests = append(requests, r.URL.EscapedPath())
				id := strings.TrimPrefix(r.URL.Path, "/api/peers/")
				a, ok := tc.answers[r.URL.Path]
				switch {
				case ok:
				case r.URL.Path == resourcesPath:
					a = answer{200, `[{"id":"n1"}]`}
				case id == "p1" || id == "p2":
					a = answer{200, `{"id":"` + id + `"}`}
				case r.URL.Path == "/api/exit-nodes":
					a = answer{200, `[]`}
				default:
					a = answer{404, `{"message":"peer not found: ` + strings.ToLower(id) + `","code":404}`}
				}
				w.WriteHeader(a.status)
				_, _ = io.WriteString(w, a.body)
			}))
			defer srv.Close()
			client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"),
				netbird.WithHttpClient(testAPIClient(http.DefaultClient, 5*time.Second, 0)))
			rule := api.PolicyRuleUpdate{Action: api.PolicyRuleUpdateActionDrop, SourceResource: tc.src, DestinationResource: tc.dst}
			live := &api.Policy{Rules: []api.PolicyRule{{Action: api.PolicyRuleActionDrop, SourceResource: tc.src, DestinationResource: tc.dst}}}
			if tc.accept {
				rule.Action = api.PolicyRuleUpdateActionAccept
			}
			for what, held := range map[string]*api.Policy{"create": nil, "update": live} {
				requests = nil
				diags := refuseMissingRestrictions(context.Background(), client, []api.PolicyRuleUpdate{rule}, nil, held)
				got := diagText(diags)
				if !slices.Equal(requests, tc.requests) {
					t.Errorf("%s: expected the requests %q, found %q: %s", what, tc.requests, requests, got)
				}
				var errorsAt []string
				for _, d := range diags.Errors() {
					at := ""
					if withPath, ok := d.(diag.DiagnosticWithPath); ok {
						at = withPath.Path().String()
					}
					errorsAt = append(errorsAt, at)
				}
				if !slices.Equal(errorsAt, tc.errors) {
					t.Errorf("%s: expected errors at %q, found %q: %s", what, tc.errors, errorsAt, got)
				}
				if len(tc.want) == 0 && len(tc.errors) == 0 && got != "" {
					t.Errorf("%s: expected no diagnostics, found %s", what, got)
				}
				for _, w := range tc.want {
					if !strings.Contains(got, w) {
						t.Errorf("%s: expected %q in the diagnostics, found %s", what, w, got)
					}
				}
			}
		})
	}
}
