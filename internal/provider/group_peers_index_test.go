package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_atPriorIndex: a group's peers keep their index in the prior list, a
// peer new to it takes, sorted, a free index or goes to the end, and an
// import sorts (#243).
func Test_atPriorIndex(t *testing.T) {
	for name, tc := range map[string]struct {
		prior  types.List
		server []string
		want   string
	}{
		"same peers, server order":        {strList("c", "a"), []string{"a", "c"}, "c a"},
		"index 0 changed (the review)":    {strList("c", "a"), []string{"a", "b"}, "b a"},
		"index 1 changed":                 {strList("c", "a"), []string{"b", "c"}, "c b"},
		"two changed, sorted into places": {strList("c", "x", "a"), []string{"a", "z", "b"}, "b z a"},
		"added at the end":                {strList("c", "a"), []string{"b", "a", "c"}, "c a b"},
		// Removed outside Terraform: an index that still exists keeps its
		// peer, and one past the end moves into a free index (#252
		// review).
		"index 0 removed, index 1 kept": {strList("c", "b", "a"), []string{"a", "b"}, "a b"},
		"index 1 removed":               {strList("c", "b", "a"), []string{"a", "c"}, "c a"},
		"last removed":                  {strList("c", "b", "a"), []string{"b", "c"}, "c b"},
		"removed, one added":            {strList("c", "b", "a"), []string{"d", "a"}, "a d"},
		"device removed at index 0":     {strList("d", "a", "b"), []string{"a", "b"}, "b a"},
		"all new":                       {strList("c", "a"), []string{"e", "d"}, "d e"},
		"none left":                     {strList("c", "a"), []string{}, ""},
		"empty prior":                   {types.ListValueMust(types.StringType, []attr.Value{}), []string{"b", "a"}, "a b"},
		"duplicate in the prior":        {strList("a", "a", "c"), []string{"a", "b", "c"}, "a b c"},
		"import":                        {types.ListNull(types.StringType), []string{"c", "a", "b"}, "a b c"},
		"unknown prior":                 {types.ListUnknown(types.StringType), []string{"c", "a"}, "a c"},
	} {
		t.Run(name, func(t *testing.T) {
			got, d := atPriorIndex(context.Background(), tc.prior, tc.server)
			if d.HasError() {
				t.Fatal(d)
			}
			if s := strings.Join(listStrings(got), " "); s != tc.want {
				t.Errorf("expected %q, found %q", tc.want, s)
			}
		})
	}
}

// Test_atPriorIndex_twoChanges: two changes outside Terraform with a refresh
// between them keep the peer at index 1 where it was each time.
func Test_atPriorIndex_twoChanges(t *testing.T) {
	ctx := context.Background()
	first, _ := atPriorIndex(ctx, strList("c", "b", "a"), []string{"a", "b"})
	second, _ := atPriorIndex(ctx, first, []string{"b", "c"})
	if got := strings.Join(listStrings(first), " ") + " | " + strings.Join(listStrings(second), " "); got != "a b | c b" {
		t.Errorf("expected %q, found %q", "a b | c b", got)
	}
}

// Test_groupAPIToTerraform_peersAtPriorIndex: the resource's read keeps a
// peer at its index in the state, the data source sorts.
func Test_groupAPIToTerraform_peersAtPriorIndex(t *testing.T) {
	ctx := context.Background()
	g := &api.Group{Id: "g", Name: "n", Peers: []api.PeerMinimum{{Id: "a"}, {Id: "b"}}}
	data := GroupModel{Peers: strList("c", "a"), Resources: types.ListNull(types.StringType)}
	if d := groupAPIToTerraform(ctx, g, &data); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(data.Peers), " "); got != "b a" {
		t.Errorf("resource: expected %q, found %q", "b a", got)
	}
	g.Peers = []api.PeerMinimum{{Id: "c"}, {Id: "a"}}
	var ds GroupModel
	if d := groupDataSourceAPIToTerraform(ctx, g, &ds); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(ds.Peers), " "); got != "a c" {
		t.Errorf("data source: expected %q, found %q", "a c", got)
	}
}

// Test_groupPlanProblems: a peer listed twice is refused at its later index,
// with a message that names indexes only (#243).
func Test_groupPlanProblems(t *testing.T) {
	data := GroupModel{Peers: strList("peer-a", "peer-b", "peer-a", "peer-b", "peer-a")}
	var found []string
	for _, d := range groupPlanProblems(data) {
		if d.Summary() != duplicatePeer {
			t.Errorf("unexpected %s", d.Summary())
		}
		if _, ok := d.(diag.DiagnosticWithPath); ok {
			t.Errorf("the diagnostic has a path, so Terraform would print the configuration line: %v", d)
		}
		if strings.Contains(d.Detail(), "peer-") {
			t.Errorf("the message names a peer: %s", d.Detail())
		}
		found = append(found, d.Detail()[:strings.Index(d.Detail(), ":")])
	}
	if got := strings.Join(found, "; "); got != "peers[2] is the peer at peers[0]; peers[3] is the peer at peers[1]; peers[4] is the peer at peers[0]" {
		t.Errorf("found %q", got)
	}
	for _, l := range []types.List{strList("a", "b"), strList(), types.ListNull(types.StringType), types.ListUnknown(types.StringType),
		types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringUnknown()})} {
		if d := groupPlanProblems(GroupModel{Peers: l}); d.HasError() {
			t.Errorf("%v: unexpected %v", l, d)
		}
	}
}

// Test_Group_ModifyPlan_duplicatePeer: a peer listed twice fails the plan of
// a create, which is also the plan Terraform makes for the new group of a
// replacement, so the current group is not destroyed first (#264). The plan
// of an update only warns, as ignore_changes on one index can repeat a peer
// there.
func Test_Group_ModifyPlan_duplicatePeer(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Group{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	value := func(id types.String, peers, resources types.List) tfsdk.Plan {
		p := tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
		if d := p.Set(ctx, &GroupModel{Id: id, Name: types.StringValue("n"), Peers: peers, Resources: resources, Issued: types.StringValue("api")}); d.HasError() {
			t.Fatal(d)
		}
		return p
	}
	null := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	none := types.ListValueMust(types.StringType, []attr.Value{})
	prior := tfsdk.State(value(types.StringValue("g"), strList("peer-a"), none))
	for name, tc := range map[string]struct {
		state            tfsdk.State
		peers, resources types.List
		errors, warnings int
	}{
		"create, repeat":    {null, strList("peer-a", "peer-a"), none, 1, 0},
		"create, each once": {null, strList("peer-a", "peer-b"), none, 0, 0},
		"create, unknown":   {null, types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringValue("peer-a")}), none, 0, 0},
		// The warning about a resource listed twice (#255) stays.
		"create, repeat, resource twice": {null, strList("peer-a", "peer-a"), strList("res-a", "res-a"), 1, 1},
		"update, repeat":                 {prior, strList("peer-a", "peer-a"), none, 0, 1},
		"update, each once":              {prior, strList("peer-a", "peer-b"), none, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			id := types.StringUnknown()
			if !tc.state.Raw.IsNull() {
				id = types.StringValue("g")
			}
			plan := value(id, tc.peers, tc.resources)
			resp := resource.ModifyPlanResponse{Plan: plan}
			(&Group{}).ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: plan, State: tc.state}, &resp)
			if resp.Diagnostics.ErrorsCount() != tc.errors || resp.Diagnostics.WarningsCount() != tc.warnings {
				t.Errorf("expected %d errors and %d warnings, found %v", tc.errors, tc.warnings, resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Detail(), "peer-") || strings.Contains(d.Detail(), "res-") {
					t.Errorf("the message names a peer: %s", d.Detail())
				}
			}
		})
	}
}
