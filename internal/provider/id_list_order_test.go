package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_reorderedIDLists: only a list that holds the same IDs, as often each,
// in another order at the same path counts as reordered, and the list NetBird
// holds there is returned.
func Test_reorderedIDLists(t *testing.T) {
	a, b := path.Root("a"), path.Root("b")
	for name, tc := range map[string]struct {
		sent, stored []idListOrder
		want         []idListOrder
	}{
		"reordered":         {[]idListOrder{{a, []string{"2", "1"}}}, []idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{a, []string{"1", "2"}}}},
		"same order":        {[]idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{a, []string{"1", "2"}}}, nil},
		"other members":     {[]idListOrder{{a, []string{"2", "1"}}}, []idListOrder{{a, []string{"1", "3"}}}, nil},
		"other counts":      {[]idListOrder{{a, []string{"2", "1"}}}, []idListOrder{{a, []string{"1", "2", "2"}}}, nil},
		"other path":        {[]idListOrder{{a, []string{"2", "1"}}}, []idListOrder{{b, []string{"1", "2"}}}, nil},
		"stored left out":   {[]idListOrder{{a, []string{"2", "1"}}}, nil, nil},
		"each path checked": {[]idListOrder{{a, []string{"1", "2"}}, {b, []string{"2", "1"}}}, []idListOrder{{b, []string{"1", "2"}}, {a, []string{"1", "2"}}}, []idListOrder{{b, []string{"1", "2"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			got := reorderedIDLists(tc.sent, tc.stored)
			if !slices.EqualFunc(got, tc.want, func(x, y idListOrder) bool { return x.at.Equal(y.at) && slices.Equal(x.ids, y.ids) }) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_keptPreviousOrder: a path counts only when NetBird still holds the
// order it held before the update there, not a third one, and only for the
// paths the update reordered.
func Test_keptPreviousOrder(t *testing.T) {
	a, b := path.Root("a"), path.Root("b")
	for name, tc := range map[string]struct {
		previous, stored []idListOrder
		want             []path.Path
	}{
		"kept":           {[]idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{a, []string{"1", "2"}}}, []path.Path{a}},
		"stored":         {[]idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{a, []string{"2", "1"}}}, nil},
		"third order":    {[]idListOrder{{a, []string{"1", "2", "3"}}}, []idListOrder{{a, []string{"2", "3", "1"}}}, nil},
		"members gone":   {[]idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{a, []string{"1"}}}, nil},
		"path not kept":  {[]idListOrder{{a, []string{"1", "2"}}}, nil, nil},
		"untouched path": {[]idListOrder{{a, []string{"1", "2"}}}, []idListOrder{{b, []string{"4", "3"}}, {a, []string{"2", "1"}}}, nil},
		"each path":      {[]idListOrder{{a, []string{"1", "2"}}, {b, []string{"3", "4"}}}, []idListOrder{{a, []string{"2", "1"}}, {b, []string{"3", "4"}}}, []path.Path{b}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := keptPreviousOrder(tc.previous, tc.stored); !slices.EqualFunc(got, tc.want, path.Path.Equal) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// reorderServer is a NetBird stand-in for an update that may reorder a list:
// a GET before the write answers before, the PUT answers with the request, as
// NetBird does when it skips a write, and a GET after it answers after, or
// fails for nil.
func reorderServer(t *testing.T, before, after any, put func(body map[string]any) any) (*httptest.Server, *int) {
	t.Helper()
	reads, written := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var answer any
		switch r.Method {
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			answer, written = put(body), true
		case http.MethodGet:
			answer = before
			if written {
				reads++
				if after == nil {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
					return
				}
				answer = after
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		b, _ := json.Marshal(answer)
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, &reads
}

// orderWarnings returns the candidate paths the "Order not stored" warning
// lists. There is at most one, without a path, and it quotes no ID; its
// summary names typeName and the same paths, as Terraform merges warnings
// with one summary.
func orderWarnings(t *testing.T, diags diag.Diagnostics, typeName string, candidates []path.Path, ids ...string) []path.Path {
	t.Helper()
	var paths []path.Path
	n := 0
	for _, d := range diags.Warnings() {
		if !strings.HasPrefix(d.Summary(), "Order not stored") {
			continue
		}
		n++
		if !strings.HasPrefix(d.Summary(), "Order not stored: "+typeName+" ") {
			t.Errorf("the summary does not name %s: %q", typeName, d.Summary())
		}
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			t.Errorf("the warning has the path %s, want none", wp.Path())
		}
		for _, id := range ids {
			if strings.Contains(d.Detail(), id) {
				t.Errorf("the warning quotes an ID: %q", d.Detail())
			}
		}
		for _, at := range candidates {
			if strings.Contains(d.Detail(), "- "+at.String()+"\n") {
				paths = append(paths, at)
			}
			if listed := strings.Contains(d.Detail(), "- "+at.String()+"\n"); listed != slices.Contains(strings.Split(strings.TrimPrefix(d.Summary(), "Order not stored: "+typeName+" "), ", "), at.String()) {
				t.Errorf("the summary %q and the detail disagree about %s", d.Summary(), at)
			}
		}
	}
	if n > 1 {
		t.Errorf("expected at most one warning, found %d", n)
	}
	if n == 1 && len(paths) == 0 {
		t.Error("the warning lists no path")
	}
	return paths
}

func strList(v ...string) types.List {
	l, _ := types.ListValueFrom(context.Background(), types.StringType, v)
	return l
}

// Test_policy_reorderWarning: an update that sends a list of IDs NetBird
// holds in another order reads the policy back, and a warning names each list
// NetBird kept in its order; any other update reads nothing back. The state
// keeps the planned order.
func Test_policy_reorderWarning(t *testing.T) {
	ctx := context.Background()
	groups := func(ids ...string) []map[string]any {
		out := []map[string]any{}
		for _, id := range ids {
			out = append(out, map[string]any{"id": id, "name": id, "peers_count": 0})
		}
		return out
	}
	policy := func(checks []string, sources, destinations []string) map[string]any {
		return map[string]any{
			"id": "p1", "name": "p", "enabled": true, "source_posture_checks": checks,
			"rules": []map[string]any{{
				"id": "r1", "name": "r", "action": "accept", "protocol": "tcp", "enabled": true, "bidirectional": true,
				"sources": groups(sources...), "destinations": groups(destinations...),
			}},
		}
	}
	type lists struct{ checks, sources, destinations []string }
	for name, tc := range map[string]struct {
		state, plan lists
		stored      *lists // what a GET after the write answers; nil fails the read
		wantRead    bool
		want        []path.Path
	}{
		"sources not stored": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3"}},
			stored: &lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, wantRead: true,
			want: []path.Path{path.Root("rule").AtListIndex(0).AtName("sources")},
		},
		"all three not stored": {
			state: lists{[]string{"c1", "c2"}, []string{"g1", "g2"}, []string{"g3", "g4"}}, plan: lists{[]string{"c2", "c1"}, []string{"g2", "g1"}, []string{"g4", "g3"}},
			stored: &lists{[]string{"c1", "c2"}, []string{"g1", "g2"}, []string{"g3", "g4"}}, wantRead: true,
			want: []path.Path{
				path.Root("source_posture_checks"), path.Root("rule").AtListIndex(0).AtName("sources"),
				path.Root("rule").AtListIndex(0).AtName("destinations"),
			},
		},
		"third order": {
			state: lists{[]string{"c1"}, []string{"g1", "g2", "g4"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g4", "g2", "g1"}, []string{"g3"}},
			stored: &lists{[]string{"c1"}, []string{"g2", "g4", "g1"}, []string{"g3"}}, wantRead: true,
		},
		"untouched list reordered in between": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3", "g4"}}, plan: lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3", "g4"}},
			stored: &lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g4", "g3"}}, wantRead: true,
			want: []path.Path{path.Root("rule").AtListIndex(0).AtName("sources")},
		},
		"stored": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3"}},
			stored: &lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3"}}, wantRead: true,
		},
		"read fails": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3"}},
			wantRead: true,
		},
		"members changed": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g4", "g1"}, []string{"g3"}},
			stored: &lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}},
		},
		"order unchanged": {
			state: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}}, plan: lists{[]string{"c1"}, []string{"g1", "g2"}, []string{"g3"}},
			stored: &lists{[]string{"c1"}, []string{"g2", "g1"}, []string{"g3"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var after any
			if tc.stored != nil {
				after = policy(tc.stored.checks, tc.stored.sources, tc.stored.destinations)
			}
			srv, reads := reorderServer(t, policy(tc.state.checks, tc.state.sources, tc.state.destinations), after, func(body map[string]any) any {
				rules, _ := body["rules"].([]any)
				rule, _ := rules[0].(map[string]any)
				ids := func(v any) []string {
					var out []string
					list, _ := v.([]any)
					for _, e := range list {
						s, _ := e.(string)
						out = append(out, s)
					}
					return out
				}
				return policy(ids(body["source_posture_checks"]), ids(rule["sources"]), ids(rule["destinations"]))
			})
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			model := func(l lists) PolicyModel {
				rule := types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
					"id": types.StringValue("r1"), "name": types.StringValue("r"), "description": types.StringNull(),
					"action": types.StringValue("accept"), "protocol": types.StringValue("tcp"),
					"ports": types.ListNull(types.StringType), "port_ranges": types.ListNull(PolicyRulePortRangeModel{}.TFType()),
					"enabled": types.BoolValue(true), "bidirectional": types.BoolValue(true),
					"sources": strList(l.sources...), "source_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"destinations": strList(l.destinations...), "destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"authorized_groups": types.MapNull(types.ListType{ElemType: types.StringType}),
				})
				return PolicyModel{
					Id: types.StringValue("p1"), Name: types.StringValue("p"), Description: types.StringNull(), Enabled: types.BoolValue(true),
					SourcePostureChecks: strList(l.checks...), Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{rule}),
				}
			}
			plan := tfsdk.Plan{Schema: sch.Schema}
			state := tfsdk.State{Schema: sch.Schema}
			if d := plan.Set(ctx, model(tc.plan)); d.HasError() {
				t.Fatal(d)
			}
			if d := state.Set(ctx, model(tc.state)); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan.Raw}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update failed: %v", resp.Diagnostics)
			}
			if (*reads > 0) != tc.wantRead {
				t.Errorf("expected a read back %v, found %d reads", tc.wantRead, *reads)
			}
			if got := orderWarnings(t, resp.Diagnostics, "netbird_policy", []path.Path{
				path.Root("source_posture_checks"), path.Root("rule").AtListIndex(0).AtName("sources"),
				path.Root("rule").AtListIndex(0).AtName("destinations"),
			}, "g1", "g2", "g3", "g4", "c1", "c2"); !slices.EqualFunc(got, tc.want, path.Path.Equal) {
				t.Errorf("expected warnings at %v, found %v", tc.want, got)
			}
			var saved PolicyModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &saved)...)
			if !saved.Rules.Equal(model(tc.plan).Rules) || !saved.SourcePostureChecks.Equal(strList(tc.plan.checks...)) {
				t.Errorf("expected the state to keep the planned order, found %v and %v", saved.SourcePostureChecks, saved.Rules)
			}
		})
	}
}

// Test_group_reorderWarning: an update that sends the group's resources in
// another order than NetBird holds them reads the group back and warns when
// NetBird kept its order; the peers, which stay sorted, read nothing back.
func Test_group_reorderWarning(t *testing.T) {
	ctx := context.Background()
	group := func(peers, resources []string) map[string]any {
		ps, rs := []map[string]any{}, []map[string]any{}
		for _, p := range peers {
			ps = append(ps, map[string]any{"id": p, "name": p})
		}
		for _, r := range resources {
			rs = append(rs, map[string]any{"id": r, "type": "host"})
		}
		return map[string]any{"id": "g1", "name": "g", "peers": ps, "peers_count": len(ps), "resources": rs, "resources_count": len(rs)}
	}
	type lists struct{ peers, resources []string }
	for name, tc := range map[string]struct {
		state, plan lists
		stored      *lists
		wantRead    bool
		wantWarning bool
	}{
		"resources not stored": {state: lists{[]string{}, []string{"r1", "r2"}}, plan: lists{[]string{}, []string{"r2", "r1"}}, stored: &lists{[]string{}, []string{"r1", "r2"}}, wantRead: true, wantWarning: true},
		"third order":          {state: lists{[]string{}, []string{"r1", "r2", "r3"}}, plan: lists{[]string{}, []string{"r3", "r2", "r1"}}, stored: &lists{[]string{}, []string{"r2", "r3", "r1"}}, wantRead: true},
		"resources stored":     {state: lists{[]string{}, []string{"r1", "r2"}}, plan: lists{[]string{}, []string{"r2", "r1"}}, stored: &lists{[]string{}, []string{"r2", "r1"}}, wantRead: true},
		"read fails":           {state: lists{[]string{}, []string{"r1", "r2"}}, plan: lists{[]string{}, []string{"r2", "r1"}}, wantRead: true},
		"resources changed":    {state: lists{[]string{}, []string{"r1", "r2"}}, plan: lists{[]string{}, []string{"r1"}}, stored: &lists{[]string{}, []string{"r1", "r2"}}},
		"peers reordered":      {state: lists{[]string{"p1", "p2"}, []string{}}, plan: lists{[]string{"p2", "p1"}, []string{}}, stored: &lists{[]string{"p1", "p2"}, []string{}}},
	} {
		t.Run(name, func(t *testing.T) {
			var after any
			if tc.stored != nil {
				after = group(tc.stored.peers, tc.stored.resources)
			}
			srv, reads := reorderServer(t, group(tc.state.peers, tc.state.resources), after, func(body map[string]any) any {
				var peers, resources []string
				ps, _ := body["peers"].([]any)
				for _, p := range ps {
					s, _ := p.(string)
					peers = append(peers, s)
				}
				rs, _ := body["resources"].([]any)
				for _, r := range rs {
					m, _ := r.(map[string]any)
					s, _ := m["id"].(string)
					resources = append(resources, s)
				}
				return group(peers, resources)
			})
			r := &Group{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			model := func(l lists) GroupModel {
				return GroupModel{Id: types.StringValue("g1"), Name: types.StringValue("g"), Peers: strList(l.peers...), Resources: strList(l.resources...), Issued: types.StringNull()}
			}
			plan := tfsdk.Plan{Schema: sch.Schema}
			state := tfsdk.State{Schema: sch.Schema}
			if d := plan.Set(ctx, model(tc.plan)); d.HasError() {
				t.Fatal(d)
			}
			if d := state.Set(ctx, model(tc.state)); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan.Raw}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update failed: %v", resp.Diagnostics)
			}
			if (*reads > 0) != tc.wantRead {
				t.Errorf("expected a read back %v, found %d reads", tc.wantRead, *reads)
			}
			got := orderWarnings(t, resp.Diagnostics, "netbird_group", []path.Path{path.Root("resources"), path.Root("peers")}, "r1", "r2", "p1", "p2")
			if want := tc.wantWarning; (len(got) == 1 && got[0].Equal(path.Root("resources"))) != want || (!want && len(got) > 0) {
				t.Errorf("expected the warning %v, found %v", want, got)
			}
			var saved GroupModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &saved)...)
			if !saved.Resources.Equal(strList(tc.plan.resources...)) || !saved.Peers.Equal(strList(tc.plan.peers...)) {
				t.Errorf("expected the state to keep the planned order, found %v and %v", saved.Peers, saved.Resources)
			}
		})
	}
}
