// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func testPolicyState(t *testing.T, model PolicyModel) tfsdk.State {
	t.Helper()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(context.Background(), resource.SchemaRequest{}, &sch)
	state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(context.Background()), nil)}
	if d := state.Set(context.Background(), &model); d.HasError() {
		t.Fatal(d)
	}
	return state
}

// Test_Policy_planIDLeavingExitNode: the plan leaves the ID of a policy
// unknown when its exit node destination is not kept for certain, never forces
// a replacement, and looks nothing up unless the configuration leaves both
// destination selectors out.
func Test_Policy_planIDLeavingExitNode(t *testing.T) {
	ctx := context.Background()
	exitNode := policySelectorWithID(types.StringValue("e1"), "exit_node")
	model := func(rules types.List) PolicyModel {
		return PolicyModel{Id: types.StringValue("p1"), Name: types.StringValue("p"), Description: types.StringValue(""), Enabled: types.BoolValue(true),
			SourcePostureChecks: types.ListNull(types.StringType), Rules: rules}
	}
	for name, tc := range map[string]struct {
		prior, planned types.List
		configured     *types.List // when not the planned one
		gone           bool
		want           bool
		wantLookups    bool
	}{
		"kept":                          {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, exitNode)},
		"kept, gone":                    {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, exitNode), gone: true},
		"another exit node":             {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, policySelectorWithID(types.StringValue("e2"), "exit_node")), want: true},
		"an ID known at the apply":      {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, policySelectorWithID(types.StringUnknown(), "exit_node")), want: true},
		"a type known at the apply":     {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{"id": types.StringValue("e1"), "type": types.StringUnknown()})), want: true},
		"a resource known at the apply": {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes)), want: true},
		"rules known at the apply":      {prior: policyRulesWith(nil, exitNode), planned: types.ListUnknown(PolicyRuleModel{}.TFType()), want: true},
		"another type":                  {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, policySelectorWithID(types.StringValue("e1"), "host")), want: true},
		"groups":                        {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, nil), want: true},
		"from a host to an exit node":   {prior: policyRulesWith(nil, policySelectorWithID(types.StringValue("h1"), "host")), planned: policyRulesWith(nil, exitNode)},
		"from a host, unknown":          {prior: policyRulesWith(nil, policySelectorWithID(types.StringValue("h1"), "host")), planned: types.ListUnknown(PolicyRuleModel{}.TFType())},
		"left out":                      {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, exitNode), configured: ptr(policyRulesWith(nil, nil)), wantLookups: true},
		"left out, gone":                {prior: policyRulesWith(nil, exitNode), planned: policyRulesWith(nil, exitNode), configured: ptr(policyRulesWith(nil, nil)), gone: true, wantLookups: true, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			lookups := 0
			r := &Policy{client: testStubClient(t, func(w http.ResponseWriter, req *http.Request) {
				lookups++
				switch {
				case req.URL.Path == exitNodesPath:
					_, _ = io.WriteString(w, `[]`)
				case tc.gone:
					notFoundAnswer(w, "exit node e1 not found")
				default:
					_, _ = io.WriteString(w, `{"id":"e1"}`)
				}
			})}
			plan := testPolicyState(t, model(tc.planned))
			configured := tc.planned
			if tc.configured != nil {
				configured = *tc.configured
			}
			req := resource.ModifyPlanRequest{State: testPolicyState(t, model(tc.prior)), Plan: tfsdk.Plan(plan), Config: tfsdk.Config(testPolicyState(t, model(configured)))}
			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan(plan)}
			r.ModifyPlan(ctx, req, &resp)
			if resp.Diagnostics.HasError() || len(resp.RequiresReplace) != 0 {
				t.Fatalf("expected no error and no replacement, found %v and %v", resp.Diagnostics, resp.RequiresReplace)
			}
			var id types.String
			resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("id"), &id)...)
			if id.IsUnknown() != tc.want || !tc.want && id.ValueString() != "p1" {
				t.Errorf("expected an unknown ID %t, found %s", tc.want, id)
			}
			if (lookups > 0) != tc.wantLookups {
				t.Errorf("expected lookups %t, found %d", tc.wantLookups, lookups)
			}
		})
	}
}

// Test_Policy_createAgain: an update that leaves an exit node creates the
// policy again only when NetBird has neither the policy nor the exit node, and
// takes an authorized_groups map the plan leaves open from the state: without
// it every user could log in.
func Test_Policy_createAgain(t *testing.T) {
	ctx := context.Background()
	unknownMap := types.MapUnknown(types.ListType{ElemType: types.StringType})
	root := map[string][]string{"g1": {"root"}}
	for name, tc := range map[string]struct {
		policyGone  string // the request from which on the policy is gone: "GET" or "PUT"; "" keeps it
		nodeThere   bool
		listFails   bool
		planned     types.Map
		sources     []string
		read        map[string][]string // the recorded map, when not the state's
		wantCreated bool
		wantUpdated bool
		wantSent    map[string][]string
		wantError   string
	}{
		"both gone":                         {policyGone: "GET", planned: testAuthorizedGroups(root), wantCreated: true, wantSent: root},
		"both gone, the map left open":      {policyGone: "GET", planned: unknownMap, wantCreated: true, wantSent: root},
		"gone between the read and write":   {policyGone: "PUT", planned: unknownMap, wantCreated: true, wantSent: root},
		"a new map":                         {policyGone: "GET", planned: testAuthorizedGroups(map[string][]string{"g1": {"admin"}}), wantCreated: true, wantSent: map[string][]string{"g1": {"admin"}}},
		"a source the state's map lacks":    {policyGone: "GET", planned: unknownMap, sources: []string{"g1", "g3"}, wantError: "missing: g3"},
		"a name in another form":            {policyGone: "GET", planned: unknownMap, read: map[string][]string{"g1": {"\u212Aate"}}, wantError: "did not create the policy again"},
		"the exit node is there":            {policyGone: "GET", nodeThere: true, planned: testAuthorizedGroups(root), wantError: "policy: p1 not found"},
		"the exit node cannot be looked up": {policyGone: "GET", listFails: true, planned: testAuthorizedGroups(root), wantError: "checking whether its exit node is gone too failed"},
		"nothing gone":                      {planned: testAuthorizedGroups(root), wantUpdated: true, wantSent: root},
	} {
		t.Run(name, func(t *testing.T) {
			node := policySelectorWithID(types.StringValue("e1"), "exit_node").(types.Object) //nolint:forcetypeassert // the helper builds one
			prior := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Destinations, r.DestinationResource, r.AuthorizedGroups = types.ListNull(types.StringType), node, testAuthorizedGroups(root)
			}))
			prior.Id = types.StringValue("p1")
			planned := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Id, r.AuthorizedGroups = types.StringUnknown(), tc.planned
				if tc.sources != nil {
					r.Sources = testStringList(tc.sources...)
				}
			}))
			planned.Id = types.StringUnknown()
			var writes []string
			var sent api.PolicyUpdate
			groups := func(ids *[]string) *[]api.GroupMinimum {
				if ids == nil {
					return nil
				}
				out := []api.GroupMinimum{}
				for _, id := range *ids {
					out = append(out, api.GroupMinimum{Id: id})
				}
				return &out
			}
			r := &Policy{client: testStubClient(t, func(w http.ResponseWriter, req *http.Request) {
				answer := func(id string, rule api.PolicyRule) {
					_ = json.NewEncoder(w).Encode(api.Policy{Id: &id, Name: "p", Description: ptr(""), Enabled: true, Rules: []api.PolicyRule{rule}})
				}
				live := api.PolicyRule{Id: ptr("r1"), Name: "ssh", Description: ptr(""), Action: "accept", Protocol: "netbird-ssh", Enabled: true,
					Sources: groups(&[]string{"g1"}), DestinationResource: &api.Resource{Id: "e1", Type: "exit_node"}, AuthorizedGroups: &root}
				switch {
				case req.URL.Path == exitNodesPath && tc.listFails:
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `{"message":"x","code":500}`)
				case req.URL.Path == exitNodesPath:
					_, _ = io.WriteString(w, `[]`)
				case strings.HasPrefix(req.URL.Path, exitNodesPath) && tc.nodeThere:
					_, _ = io.WriteString(w, `{"id":"e1"}`)
				case strings.HasPrefix(req.URL.Path, exitNodesPath):
					notFoundAnswer(w, "exit node e1 not found")
				case req.Method == http.MethodGet && req.URL.Path == "/api/policies/p1" && tc.policyGone != "GET":
					answer("p1", live)
				case req.Method == http.MethodPost || req.Method == http.MethodPut:
					if req.Method == http.MethodPut && tc.policyGone == "PUT" {
						notFoundAnswer(w, "policy: p1 not found")
						return
					}
					writes = append(writes, req.Method)
					if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
						t.Error(err)
					}
					id := map[string]string{http.MethodPost: "p2", http.MethodPut: "p1"}[req.Method]
					s := sent.Rules[0]
					answer(id, api.PolicyRule{Id: &id, Name: s.Name, Description: s.Description, Action: "accept", Protocol: "netbird-ssh", Enabled: s.Enabled,
						Sources: groups(s.Sources), Destinations: groups(s.Destinations), AuthorizedGroups: s.AuthorizedGroups})
				default:
					notFoundAnswer(w, "policy: "+strings.TrimPrefix(req.URL.Path, "/api/policies/")+" not found")
				}
			})}
			private := fakePrivate{}
			read := root
			if tc.read != nil {
				read = tc.read
			}
			testRecordLocalUsers(t, private, &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &read}}}, prior.Rules)
			state, plan := testPolicyState(t, prior), testPolicyState(t, planned)
			resp := resource.UpdateResponse{State: state}
			r.update(ctx, resource.UpdateRequest{State: state, Plan: tfsdk.Plan(plan), Config: tfsdk.Config(plan)}, private, &resp)
			var id types.String
			_ = resp.State.GetAttribute(ctx, path.Root("id"), &id)
			if tc.wantError != "" {
				if !resp.Diagnostics.HasError() || !strings.Contains(diagErr(resp.Diagnostics).Error(), tc.wantError) {
					t.Errorf("expected an error with %q, found %v", tc.wantError, resp.Diagnostics)
				}
				if len(writes) != 0 || !resp.State.Raw.Equal(state.Raw) {
					t.Errorf("expected nothing written and the state as it was, found %v and the ID %s", writes, id)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			wantWrites, wantID := []string{http.MethodPut}, "p1"
			if tc.wantCreated {
				wantWrites, wantID = []string{http.MethodPost}, "p2"
			}
			if !slices.Equal(writes, wantWrites) || id.ValueString() != wantID {
				t.Errorf("expected %v and the ID %s, found %v and %s", wantWrites, wantID, writes, id)
			}
			if sent.Rules[0].AuthorizedGroups == nil || !reflect.DeepEqual(*sent.Rules[0].AuthorizedGroups, tc.wantSent) {
				t.Errorf("expected authorized_groups %v sent, found %v", tc.wantSent, sent.Rules[0].AuthorizedGroups)
			}
		})
	}
}
