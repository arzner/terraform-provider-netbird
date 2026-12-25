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
func Test_Policy_refusesMissingRestrictions(t *testing.T) {
	ctx := context.Background()
	const checksPath, groupsPath = "/api/posture-checks", "/api/groups"
	const denied = `{"message":"permission denied","code":403}`
	existing := map[string][]string{checksPath: {"c1", "c2"}, groupsPath: {"g1", "g2", "g3"}}
	type policy struct {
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
	for name, tc := range map[string]struct {
		prior   *policy // nil creates
		plan    policy
		list    map[string]answer // replaces the answer for a list
		lookups []string
		written bool
		want    []string // in the diagnostics
	}{
		"create without posture checks":     {plan: accept, written: true},
		"create with empty posture checks":  {plan: withChecks(accept, []string{}...), written: true},
		"create with posture checks":        {plan: withChecks(accept, "c1", "c2"), lookups: []string{checksPath}, written: true},
		"create with a missing one":         {plan: withChecks(accept, "c1", "gone"), lookups: []string{checksPath}, want: []string{"Posture check not found", "with the ID gone, so the policy was not written"}},
		"create with two missing":           {plan: withChecks(accept, "gone", "lost", "gone"), lookups: []string{checksPath}, want: []string{"with the IDs gone, lost, so the policy was not written"}},
		"update without posture checks":     {prior: &accept, plan: accept, written: true},
		"update keeps the attached":         {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1"), written: true},
		"update removes one":                {prior: ptr(withChecks(accept, "c1", "c2")), plan: withChecks(accept, "c2"), written: true},
		"update adds one":                   {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1", "c2"), lookups: []string{checksPath}, written: true},
		"update adds a missing one":         {prior: ptr(withChecks(accept, "c1")), plan: withChecks(accept, "c1", "gone"), lookups: []string{checksPath}, want: []string{"with the ID gone, so the policy was not written"}},
		"update keeps one the list lacks":   {prior: ptr(withChecks(accept, "c9")), plan: withChecks(accept, "c9", "c1"), lookups: []string{checksPath}, written: true, want: []string{"with the ID c9 and stored the policy without it"}},
		"drop rule, create":                 {plan: drop, lookups: []string{groupsPath}, written: true},
		"drop rule, both kinds":             {plan: withChecks(drop, "c1"), lookups: []string{checksPath, groupsPath}, written: true},
		"drop rule, missing source":         {plan: policy{action: "drop", sources: []string{"g1", "gone"}, destinations: []string{"g2"}}, lookups: []string{groupsPath}, want: []string{"Group not found", "with the ID gone, so the policy was not written", "block less"}},
		"drop rule, missing destination":    {plan: policy{action: "drop", sources: []string{"g1"}, destinations: []string{"gone"}}, lookups: []string{groupsPath}, want: []string{"with the ID gone, so the policy was not written"}},
		"drop rule, update keeps groups":    {prior: &drop, plan: drop, written: true},
		"accept becomes drop, same groups":  {prior: &accept, plan: drop, written: true},
		"drop rule, update to a missing":    {prior: &drop, plan: policy{action: "drop", sources: []string{"gone"}, destinations: []string{"g2"}}, lookups: []string{groupsPath}, want: []string{"with the ID gone, so the policy was not written"}},
		"accept rule, missing group":        {plan: policy{sources: []string{"g1", "gone"}, destinations: []string{"g2"}}, written: true, want: []string{"with the ID gone and stored the policy without it"}},
		"list denied":                       {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {403, denied}}, lookups: []string{checksPath}, written: true, want: []string{"Posture checks not checked before the write"}},
		"list denied, missing one":          {plan: withChecks(accept, "gone"), list: map[string]answer{checksPath: {403, denied}}, lookups: []string{checksPath}, written: true, want: []string{"not checked before the write", "with the ID gone and stored the policy without it"}},
		"list denied for groups":            {plan: drop, list: map[string]answer{groupsPath: {403, denied}}, lookups: []string{groupsPath}, written: true, want: []string{"Groups not checked before the write"}},
		"404 is not a missing check":        {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {404, `{"message":"not found","code":404}`}}, lookups: []string{checksPath}, want: []string{"Posture checks not checked:", "the policy was not written"}},
		"list fails":                        {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {500, `{"message":"unavailable","code":500}`}}, lookups: []string{checksPath}, want: []string{"Posture checks not checked:"}},
		"list fails, groups not asked":      {plan: withChecks(drop, "c1"), list: map[string]answer{checksPath: {500, `{"message":"unavailable","code":500}`}}, lookups: []string{checksPath}, want: []string{"Posture checks not checked:"}},
		"null is not an empty list":         {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `null`}}, lookups: []string{checksPath}, want: []string{"without a list of them"}},
		"entries without an ID are no list": {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `[{}]`}}, lookups: []string{checksPath}, want: []string{"without a list of them"}},
		"empty list":                        {plan: withChecks(accept, "c1"), list: map[string]answer{checksPath: {200, `[]`}}, lookups: []string{checksPath}, want: []string{"with the ID c1, so the policy was not written"}},
	} {
		t.Run(name, func(t *testing.T) {
			known := func(path string, ids []string) []string {
				return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !slices.Contains(existing[path], id) })
			}
			stored := func(p policy) api.Policy {
				groups := func(ids []string) *[]api.GroupMinimum {
					out := []api.GroupMinimum{}
					for _, id := range ids {
						out = append(out, api.GroupMinimum{Id: id})
					}
					return &out
				}
				return api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, SourcePostureChecks: p.checks, Rules: []api.PolicyRule{{
					Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleAction(cmp.Or(p.action, "accept")), Protocol: "tcp", Enabled: true,
					Sources: groups(p.sources), Destinations: groups(p.destinations),
				}}}
			}
			var lookups []string
			written := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if ids, ok := existing[r.URL.Path]; ok {
					lookups = append(lookups, r.URL.Path)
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
					_ = json.NewEncoder(w).Encode(stored(*tc.prior))
					return
				}
				written = true
				var body api.PolicyUpdate
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				rule := body.Rules[0]
				_ = json.NewEncoder(w).Encode(stored(policy{
					checks: known(checksPath, listOrNil(body.SourcePostureChecks)), action: string(rule.Action),
					sources: known(groupsPath, *rule.Sources), destinations: known(groupsPath, *rule.Destinations),
				}))
			}))
			defer srv.Close()
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"),
				netbird.WithHttpClient(testAPIClient(http.DefaultClient, 5*time.Second, 0)))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			model := func(p policy) PolicyModel {
				m := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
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
			var got string
			var failed bool
			if tc.prior == nil {
				resp := resource.CreateResponse{State: state}
				r.Create(ctx, resource.CreateRequest{Plan: plan, Config: tfsdk.Config(plan)}, &resp)
				got, failed = diagText(resp.Diagnostics), resp.Diagnostics.HasError()
			} else {
				if err := diagErr(state.Set(ctx, model(*tc.prior))); err != nil {
					t.Fatal(err)
				}
				resp := resource.UpdateResponse{State: state}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config(plan)}, &resp)
				got, failed = diagText(resp.Diagnostics), resp.Diagnostics.HasError()
			}
			if !slices.Equal(lookups, tc.lookups) {
				t.Errorf("expected the lookups %v, found %v", tc.lookups, lookups)
			}
			if written != tc.written {
				t.Errorf("expected a write %v, found %v: %s", tc.written, written, got)
			}
			if !written && !failed {
				t.Error("expected an error without a write")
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
