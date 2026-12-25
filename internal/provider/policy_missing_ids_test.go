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
