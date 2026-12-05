// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// testPolicyRule is a netbird-ssh rule from g1 to g2; edit changes it before
// it becomes an object.
func testPolicyRule(t *testing.T, edit func(*PolicyRuleModel)) types.Object {
	t.Helper()
	rule := PolicyRuleModel{
		Id:                  types.StringValue("r1"),
		Name:                types.StringValue("ssh"),
		Description:         types.StringNull(),
		Action:              types.StringValue("accept"),
		Protocol:            types.StringValue("netbird-ssh"),
		Ports:               types.ListNull(types.StringType),
		PortRanges:          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
		Enabled:             types.BoolValue(true),
		Bidirectional:       types.BoolValue(false),
		Sources:             testStringList("g1"),
		SourceResource:      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
		Destinations:        testStringList("g2"),
		DestinationResource: types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
		AuthorizedGroups:    testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
	}
	if edit != nil {
		edit(&rule)
	}
	obj, d := types.ObjectValueFrom(context.Background(), PolicyRuleModel{}.TFType().AttrTypes, rule)
	if d.HasError() {
		t.Fatal(d)
	}
	return obj
}

func testStringList(values ...string) types.List {
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, elems)
}

func testAuthorizedGroups(groups map[string][]string) types.Map {
	elems := map[string]attr.Value{}
	for k, users := range groups {
		elems[k] = testStringList(users...)
	}
	return types.MapValueMust(types.ListType{ElemType: types.StringType}, elems)
}

func testPolicyModel(name string, rule types.Object) PolicyModel {
	return PolicyModel{
		Id:                  types.StringValue("p1"),
		Name:                types.StringValue(name),
		Description:         types.StringNull(),
		Enabled:             types.BoolValue(true),
		SourcePostureChecks: types.ListNull(types.StringType),
		Rules:               types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{rule}),
	}
}

// Test_Policy_planKeepsStoredAuthorizedGroups plans an update through the
// provider server: a netbird-ssh rule whose configuration leaves
// authorized_groups out keeps the stored map, because the update replaces the
// rule and a request without the map lifts the SSH restrictions.
func Test_Policy_planKeepsStoredAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ := sch.Schema.Type().TerraformType(ctx)
	dynamic := func(m PolicyModel) *tfprotov6.DynamicValue {
		state := tfsdk.State{Schema: sch.Schema}
		if d := state.Set(ctx, m); d.HasError() {
			t.Fatal(d)
		}
		v, err := tfprotov6.NewDynamicValue(typ, state.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	stored := testAuthorizedGroups(map[string][]string{"g1": {"root"}})
	for name, tc := range map[string]struct {
		config    func(*PolicyRuleModel)
		storedMap *types.Map // the map in the state, when not the default
		want      func(types.Map) bool
	}{
		"left out, renamed": {
			want: func(m types.Map) bool { return m.Equal(stored) },
		},
		"left out, nothing stored": {
			storedMap: ptr(types.MapNull(types.ListType{ElemType: types.StringType})),
			want:      types.Map.IsUnknown,
		},
		"set to {}": {
			config: func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(nil) },
			want:   func(m types.Map) bool { return !m.IsNull() && !m.IsUnknown() && len(m.Elements()) == 0 },
		},
		"protocol changed to tcp": {
			config: func(r *PolicyRuleModel) { r.Protocol = types.StringValue("tcp") },
			want:   types.Map.IsUnknown,
		},
		"protocol unknown": {
			config: func(r *PolicyRuleModel) { r.Protocol = types.StringUnknown() },
			want:   types.Map.IsUnknown,
		},
		// The update refuses it against the live map; a replacement, planned
		// first as this update, creates the rule without a map.
		"left out, source added": {
			config: func(r *PolicyRuleModel) { r.Sources = testStringList("g1", "g3") },
			want:   types.Map.IsUnknown,
		},
		// A source known only at apply could be one the map does not cover,
		// and a map planned known must stay known at the apply-time plan.
		"left out, a source unknown": {
			config: func(r *PolicyRuleModel) {
				r.Sources = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringUnknown()})
			},
			want: types.Map.IsUnknown,
		},
		"left out, sources unknown": {
			config: func(r *PolicyRuleModel) { r.Sources = types.ListUnknown(types.StringType) },
			want:   types.Map.IsUnknown,
		},
		// The server takes an empty key; one it has is kept, not refused.
		"left out, stored empty key": {
			storedMap: ptr(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "": {"admin"}})),
			want: func(m types.Map) bool {
				return m.Equal(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "": {"admin"}}))
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			prior := testPolicyModel("old", testPolicyRule(t, func(r *PolicyRuleModel) {
				if tc.storedMap != nil {
					r.AuthorizedGroups = *tc.storedMap
				}
			}))
			// The configuration: computed values null, authorized_groups left out.
			config := testPolicyModel("new", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Id = types.StringNull()
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.config != nil {
					tc.config(r)
				}
			}))
			config.Id = types.StringNull()
			// Terraform proposes the stored values for computed attributes the
			// configuration leaves null.
			proposed := testPolicyModel("new", testPolicyRule(t, func(r *PolicyRuleModel) {
				if tc.storedMap != nil {
					r.AuthorizedGroups = *tc.storedMap
				}
				if tc.config != nil {
					tc.config(r)
				}
			}))
			resp, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "netbird_policy",
				PriorState:       dynamic(prior),
				ProposedNewState: dynamic(proposed),
				Config:           dynamic(config),
			})
			if err != nil {
				t.Fatal(err)
			}
			var errs []string
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					errs = append(errs, d.Summary+": "+d.Detail)
				}
			}
			if len(errs) > 0 {
				t.Fatalf("plan: %v", errs)
			}
			raw, err := resp.PlannedState.Unmarshal(typ)
			if err != nil {
				t.Fatal(err)
			}
			planned := tfsdk.Plan{Schema: sch.Schema, Raw: raw}
			var plan PolicyModel
			if d := planned.Get(ctx, &plan); d.HasError() {
				t.Fatal(d)
			}
			got, _ := listElementObject(plan.Rules, 0).Attributes()["authorized_groups"].(types.Map)
			if !tc.want(got) {
				t.Errorf("planned authorized_groups: %s", got)
			}
		})
	}
}

// Test_Policy_Update_keepsLiveAuthorizedGroups drives Update for a netbird-ssh
// rule whose configuration leaves authorized_groups out. A map the plan leaves
// unknown is sent as the server has it; a planned map is sent only while the
// server still has it, and nothing is written without the stored rule.
func Test_Policy_Update_keepsLiveAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	unknown := types.MapUnknown(types.ListType{ElemType: types.StringType})
	for name, tc := range map[string]struct {
		protocol   string
		sources    []string
		planned    types.Map
		config     *types.Map // the map the configuration sets; nil leaves it out
		liveRuleID string
		live       map[string][]string
		wantGets   int
		wantSent   map[string][]string
		wantError  string
	}{
		"unknown, live map sent": {planned: unknown, live: map[string][]string{"g1": {"root"}, "g4": {}}, wantGets: 1,
			wantSent: map[string][]string{"g1": {"root"}, "g4": {}}},
		"unknown, no live map":  {planned: unknown, wantGets: 1},
		"unknown, protocol tcp": {protocol: "tcp", planned: unknown, live: map[string][]string{"g1": {"root"}}},
		"unknown, source not in live map": {planned: unknown, sources: []string{"g1", "g3"}, live: map[string][]string{"g1": {"root"}},
			wantGets: 1, wantError: "missing: g3"},
		"kept, live unchanged": {planned: testAuthorizedGroups(map[string][]string{"g1": {"admin", "root"}}),
			live: map[string][]string{"g1": {"root", "admin"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"admin", "root"}}},
		"kept {}, live restricted since the plan": {planned: testAuthorizedGroups(nil), live: map[string][]string{"g1": {"root"}},
			wantGets: 1, wantError: "changed on the server after this plan"},
		"kept, live changed since the plan": {planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			live: map[string][]string{"g1": {"root"}, "g4": {"admin"}}, wantGets: 1, wantError: "changed on the server after this plan"},
		"unknown, stored rule gone": {planned: unknown, liveRuleID: "other", live: map[string][]string{"g1": {"root"}},
			wantGets: 1, wantError: "no rule with the stored ID"},
		"kept, stored rule gone": {planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}), liveRuleID: "other",
			live: map[string][]string{"g1": {"root"}}, wantGets: 1, wantError: "no rule with the stored ID"},
		"configured": {planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}), config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"root"}})),
			live: map[string][]string{"g1": {"admin"}}, wantSent: map[string][]string{"g1": {"root"}}},
		// With ignore_changes on the map, the plan holds the stored map (or
		// unknown, with none stored) while the update gets the configured one.
		"ignored, unknown": {planned: unknown, config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})),
			live: map[string][]string{"g1": {"root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root"}}},
		"ignored, stored map, live unchanged": {planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})),
			live:   map[string][]string{"g1": {"root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root"}}},
		"ignored, stored map, live changed since the plan": {planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})),
			live:   map[string][]string{"g1": {"root"}, "g4": {"ops"}}, wantGets: 1, wantError: "changed on the server after this plan"},
	} {
		t.Run(name, func(t *testing.T) {
			var gets int
			var sent []api.PolicyUpdate
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				liveRuleID := tc.liveRuleID
				if liveRuleID == "" {
					liveRuleID = "r1"
				}
				liveRule := api.PolicyRule{
					Id: ptr(liveRuleID), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true,
					Protocol: api.PolicyRuleProtocolNetbirdSsh,
					Sources:  &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}},
				}
				if tc.live != nil {
					liveRule.AuthorizedGroups = &tc.live
				}
				live := api.Policy{Id: ptr("p1"), Name: "old", Enabled: true, Rules: []api.PolicyRule{liveRule}}
				if r.Method == http.MethodPut {
					var body api.PolicyUpdate
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					sent = append(sent, body)
					rule := body.Rules[0]
					groups := func(ids *[]string) *[]api.GroupMinimum {
						var out []api.GroupMinimum
						for _, id := range *ids {
							out = append(out, api.GroupMinimum{Id: id})
						}
						return &out
					}
					live = api.Policy{Id: ptr("p1"), Name: body.Name, Enabled: body.Enabled, Rules: []api.PolicyRule{{
						Id: ptr("p1"), Name: rule.Name, Action: api.PolicyRuleAction(rule.Action), Enabled: rule.Enabled,
						Bidirectional: rule.Bidirectional, Protocol: api.PolicyRuleProtocol(rule.Protocol),
						Sources: groups(rule.Sources), Destinations: groups(rule.Destinations), AuthorizedGroups: rule.AuthorizedGroups,
					}}}
				} else {
					gets++
				}
				if err := json.NewEncoder(w).Encode(live); err != nil {
					t.Error(err)
				}
			}))
			defer srv.Close()
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)

			protocol := tc.protocol
			if protocol == "" {
				protocol = "netbird-ssh"
			}
			sources := tc.sources
			if sources == nil {
				sources = []string{"g1"}
			}
			rule := func(r *PolicyRuleModel) {
				r.Id = types.StringUnknown()
				r.Protocol = types.StringValue(protocol)
				r.Sources = testStringList(sources...)
				r.AuthorizedGroups = tc.planned
			}
			state := tfsdk.State{Schema: sch.Schema}
			plan := tfsdk.Plan{Schema: sch.Schema}
			config := tfsdk.Config{Schema: sch.Schema}
			prior := testPolicyModel("old", testPolicyRule(t, nil))
			planned := testPolicyModel("new", testPolicyRule(t, rule))
			configured := testPolicyModel("new", testPolicyRule(t, func(r *PolicyRuleModel) {
				rule(r)
				r.Id = types.StringNull()
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.config != nil {
					r.AuthorizedGroups = *tc.config
				}
			}))
			configured.Id = types.StringNull()
			if err := diagErr(state.Set(ctx, prior)); err != nil {
				t.Fatal(err)
			}
			if err := diagErr(plan.Set(ctx, planned)); err != nil {
				t.Fatal(err)
			}
			state2 := tfsdk.State{Schema: sch.Schema}
			if err := diagErr(state2.Set(ctx, configured)); err != nil {
				t.Fatal(err)
			}
			config.Raw = state2.Raw
			resp := resource.UpdateResponse{State: state}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
			if gets != tc.wantGets {
				t.Errorf("expected %d reads before the write, found %d", tc.wantGets, gets)
			}
			if tc.wantError != "" {
				if !resp.Diagnostics.HasError() || !strings.Contains(diagErr(resp.Diagnostics).Error(), tc.wantError) {
					t.Fatalf("expected an error with %q, found %v", tc.wantError, resp.Diagnostics)
				}
				if len(sent) != 0 {
					t.Errorf("expected no write, found %v", sent)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			if len(sent) != 1 {
				t.Fatalf("expected one write, found %d", len(sent))
			}
			var got map[string][]string
			if g := sent[0].Rules[0].AuthorizedGroups; g != nil {
				got = *g
			}
			if !reflect.DeepEqual(got, tc.wantSent) {
				t.Errorf("sent authorized_groups %v, expected %v", got, tc.wantSent)
			}
		})
	}
}

// diagErr joins the error diagnostics into one error, or returns nil.
func diagErr(diags diag.Diagnostics) error {
	if !diags.HasError() {
		return nil
	}
	var msgs []string
	for _, d := range diags.Errors() {
		msgs = append(msgs, d.Summary()+": "+d.Detail())
	}
	return errors.New(strings.Join(msgs, "; "))
}
