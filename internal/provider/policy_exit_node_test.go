// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func testPolicyState(t *testing.T, rules types.List) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if d := state.Set(ctx, &PolicyModel{Id: types.StringValue("p1"), Name: types.StringValue("p"), Description: types.StringValue(""),
		Enabled: types.BoolValue(true), SourcePostureChecks: types.ListNull(types.StringType), Rules: rules}); d.HasError() {
		t.Fatal(d)
	}
	return state
}

// Test_Policy_planWithExitNode: the plan of a policy that targets an exit
// node keeps its ID, forces no replacement and sends no request, whatever
// becomes of the destination.
func Test_Policy_planWithExitNode(t *testing.T) {
	ctx := context.Background()
	exitNode := policyRulesWith(nil, policySelectorWithID(types.StringValue("e1"), "exit_node"))
	for name, planned := range map[string]types.List{
		"kept":                          exitNode,
		"another exit node":             policyRulesWith(nil, policySelectorWithID(types.StringValue("e2"), "exit_node")),
		"an ID known at the apply":      policyRulesWith(nil, policySelectorWithID(types.StringUnknown(), "exit_node")),
		"a resource known at the apply": policyRulesWith(nil, types.ObjectUnknown(PolicyRuleResourceModel{}.TFType().AttrTypes)),
		"rules known at the apply":      types.ListUnknown(PolicyRuleModel{}.TFType()),
		"left out":                      policyRulesWith(nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			r := &Policy{client: testStubClient(t, func(w http.ResponseWriter, req *http.Request) {
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				http.NotFound(w, req)
			})}
			plan := testPolicyState(t, planned)
			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan(plan)}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: testPolicyState(t, exitNode), Plan: tfsdk.Plan(plan), Config: tfsdk.Config(plan)}, &resp)
			if resp.Diagnostics.HasError() || len(resp.RequiresReplace) != 0 || !resp.Plan.Raw.Equal(plan.Raw) {
				t.Errorf("expected the plan as it was, found %v, %v and %v", resp.Diagnostics, resp.RequiresReplace, resp.Plan.Raw)
			}
		})
	}
}

// Test_Policy_updateGone: an update of a policy that is gone writes nothing,
// and explains it when NetBird has no longer the exit node the policy
// targeted.
func Test_Policy_updateGone(t *testing.T) {
	ctx := context.Background()
	exitNode := policySelectorWithID(types.StringValue("e1"), "exit_node")
	host := policySelectorWithID(types.StringValue("h1"), "host")
	const explained = "Policy deleted with its exit node"
	for name, tc := range map[string]struct {
		prior      types.List
		nodeThere  bool
		listStatus int
		want       string
		wantLookup bool
	}{
		"with its exit node":            {prior: policyRulesWith(nil, exitNode), listStatus: http.StatusOK, want: explained, wantLookup: true},
		"the exit node is there":        {prior: policyRulesWith(nil, exitNode), nodeThere: true, want: "policy: p1 not found", wantLookup: true},
		"the exit node is not known":    {prior: policyRulesWith(nil, exitNode), listStatus: http.StatusInternalServerError, want: "policy: p1 not found", wantLookup: true},
		"it targeted a host":            {prior: policyRulesWith(nil, host), listStatus: http.StatusOK, want: "policy: p1 not found"},
		"it targeted groups":            {prior: policyRulesWith(nil, nil), listStatus: http.StatusOK, want: "policy: p1 not found"},
		"the source is named exit node": {prior: policyRulesWith(exitNode, host), listStatus: http.StatusOK, want: "policy: p1 not found"},
	} {
		t.Run(name, func(t *testing.T) {
			lookups := 0
			r := &Policy{client: testStubClient(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					t.Errorf("unexpected write %s %s", req.Method, req.URL.Path)
				}
				switch {
				case req.URL.Path == exitNodesPath:
					w.WriteHeader(tc.listStatus)
					_, _ = io.WriteString(w, `[]`)
				case strings.HasPrefix(req.URL.Path, exitNodesPath):
					lookups++
					if tc.nodeThere {
						_, _ = io.WriteString(w, `{"id":"e1"}`)
						return
					}
					notFoundAnswer(w, "exit node e1 not found")
				default:
					notFoundAnswer(w, "policy: p1 not found")
				}
			})}
			state := testPolicyState(t, tc.prior)
			plan := testPolicyState(t, policyRulesWith(nil, host))
			if d := plan.SetAttribute(ctx, path.Root("name"), "new"); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{State: state, Plan: tfsdk.Plan(plan), Config: tfsdk.Config(plan)}, &resp)
			if resp.Diagnostics.ErrorsCount() != 1 || !strings.Contains(diagErr(resp.Diagnostics).Error(), tc.want) {
				t.Errorf("expected one error with %q, found %v", tc.want, resp.Diagnostics)
			}
			if !resp.State.Raw.Equal(state.Raw) || (lookups > 0) != tc.wantLookup {
				t.Errorf("expected the state as it was and a lookup %t, found %d lookups", tc.wantLookup, lookups)
			}
		})
	}
}
