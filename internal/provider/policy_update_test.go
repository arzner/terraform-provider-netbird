// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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
// server still has the stored one, and nothing is written without the stored
// rule.
func Test_Policy_Update_keepsLiveAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	unknown := types.MapUnknown(types.ListType{ElemType: types.StringType})
	root := map[string][]string{"g1": {"root"}}
	for name, tc := range map[string]struct {
		protocol   string
		sources    []string
		stored     map[string][]string // the map in the state; nil stores none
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
		"unknown, no live map": {planned: unknown, wantGets: 1},
		// A rule leaving netbird-ssh drops the map, so a map set on the
		// server after the plan would be lost: the update stops.
		"unknown, protocol tcp": {protocol: "tcp", planned: unknown, live: root, wantGets: 1,
			wantError: "rule[0].authorized_groups"},
		// The server already holds the rule as the plan sends it: tcp,
		// without a map.
		"unknown, protocol tcp, map already gone": {protocol: "tcp", planned: unknown, stored: root, wantGets: 1},
		"unknown, source not in live map": {planned: unknown, sources: []string{"g1", "g3"}, live: root,
			wantGets: 1, wantError: "missing: g3"},
		"unknown, stored rule gone": {planned: unknown, liveRuleID: "other", live: root,
			wantGets: 1, wantError: "changed after this plan"},
		"kept, live unchanged": {stored: map[string][]string{"g1": {"admin", "root"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"admin", "root"}}),
			live: map[string][]string{"g1": {"root", "admin"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"admin", "root"}}},
		"kept {}, live restricted since the plan": {stored: map[string][]string{}, planned: testAuthorizedGroups(nil), live: root,
			wantGets: 1, wantError: "changed after this plan"},
		"kept, live changed since the plan": {stored: root, planned: testAuthorizedGroups(root),
			live: map[string][]string{"g1": {"root"}, "g4": {"admin"}}, wantGets: 1, wantError: "changed after this plan"},
		"kept, stored rule gone": {stored: root, planned: testAuthorizedGroups(root), liveRuleID: "other",
			live: root, wantGets: 1, wantError: "changed after this plan"},
		// A map the plan changes is checked against the server too: one
		// the server changed to a third map since the plan stops the update.
		"configured, live unchanged": {stored: map[string][]string{"g1": {"admin"}}, planned: testAuthorizedGroups(root),
			config: ptr(testAuthorizedGroups(root)), live: map[string][]string{"g1": {"admin"}}, wantGets: 1, wantSent: root},
		"configured, live changed since the plan": {stored: map[string][]string{"g1": {"admin"}}, planned: testAuthorizedGroups(root),
			config: ptr(testAuthorizedGroups(root)), live: map[string][]string{"g1": {"ops"}}, wantGets: 1, wantError: "changed after this plan"},
		// With ignore_changes on the map, the plan holds the stored map (or
		// unknown, with none stored) while the update gets the configured one.
		"ignored, unknown": {planned: unknown, config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})),
			live: root, wantGets: 1, wantSent: root},
		"ignored, stored map, live unchanged": {stored: root, planned: testAuthorizedGroups(root),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})), live: root, wantGets: 1, wantSent: root},
		"ignored, stored map, live changed since the plan": {stored: root, planned: testAuthorizedGroups(root),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}})),
			live:   map[string][]string{"g1": {"root"}, "g4": {"ops"}}, wantGets: 1, wantError: "changed after this plan"},
		// The configuration equals the plan, both {} as stored, and the
		// server is restricted after the plan.
		"ignored {}, live restricted since the plan": {stored: map[string][]string{}, planned: testAuthorizedGroups(nil),
			config: ptr(testAuthorizedGroups(nil)), live: root, wantGets: 1, wantError: "changed after this plan"},
		// ignore_changes on g1, g4 changed: the plan keeps g1 and changes g4,
		// and the server still has the stored map.
		"one key ignored, another changed": {stored: map[string][]string{"g1": {"root"}, "g4": {"ops"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "g4": {"admin"}}),
			config:  ptr(testAuthorizedGroups(map[string][]string{"g1": {"other"}, "g4": {"admin"}})),
			live:    map[string][]string{"g1": {"root"}, "g4": {"ops"}}, wantGets: 1,
			wantSent: map[string][]string{"g1": {"root"}, "g4": {"admin"}}},
		// The same, with the ignored key changed on the server after the
		// plan: writing the planned map would drop that change.
		"one key ignored and changed on the server, another changed": {stored: map[string][]string{"g1": {"root"}, "g4": {"ops"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "g4": {"admin"}}),
			config:  ptr(testAuthorizedGroups(map[string][]string{"g1": {"other"}, "g4": {"admin"}})),
			live:    map[string][]string{"g1": {"ops"}, "g4": {"ops"}}, wantGets: 1, wantError: "changed after this plan"},
		// #232: NetBird holds a local user name in another Unicode form
		// (U+212A KELVIN SIGN for the K), which the state keeps in NFC. An
		// update that would send its NFC form stops before writing; one
		// whose configuration drops the name writes. Names in NFC appended
		// or reordered are written as planned.
		"kept, live name in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate"}}),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantError: "Local user name not in NFC"},
		"configured, name added next to one in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}), config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}})),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantError: "Local user name not in NFC"},
		"configured, name in another Unicode form replaced": {stored: map[string][]string{"g1": {"Kate"}},
			planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantSent: root},
		"configured, two live spellings of one name replaced": {stored: map[string][]string{"g1": {"Kate", "Kate"}},
			planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {"Kate", "\u212Aate"}}, wantGets: 1, wantError: "Local user name not representable"},
		"configured, names in NFC appended and reordered": {stored: map[string][]string{"g1": {"admin", "root"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root", "Kate", "admin"}}), config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"root", "Kate", "admin"}})),
			live: map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root", "Kate", "admin"}}},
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
			prior := testPolicyModel("old", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.stored != nil {
					r.AuthorizedGroups = testAuthorizedGroups(tc.stored)
				}
			}))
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

// Test_Policy_planRuleSides plans a new policy and an update through the
// provider server: the server refuses a rule without a source or a
// destination, so a create that leaves both selectors of a side out fails at
// plan, while an unknown or an empty selector, a resource, or an existing rule
// passes.
func Test_Policy_planRuleSides(t *testing.T) {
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
	resourceType := PolicyRuleResourceModel{}.TFType().AttrTypes
	networkResource := types.ObjectValueMust(resourceType, map[string]attr.Value{
		"id": types.StringValue("res1"), "type": types.StringValue("host"),
	})
	for name, tc := range map[string]struct {
		edit      func(*PolicyRuleModel)
		update    bool
		wantError string
	}{
		"both sides":       {},
		"sources left out": {edit: func(r *PolicyRuleModel) { r.Sources = types.ListNull(types.StringType) }, wantError: "Rule needs sources"},
		"destinations left out": {
			edit:      func(r *PolicyRuleModel) { r.Destinations = types.ListNull(types.StringType) },
			wantError: "Rule needs destinations",
		},
		"sources unknown": {edit: func(r *PolicyRuleModel) { r.Sources = types.ListUnknown(types.StringType) }},
		"sources empty":   {edit: func(r *PolicyRuleModel) { r.Sources = testStringList() }},
		"source_resource": {edit: func(r *PolicyRuleModel) {
			r.Sources = types.ListNull(types.StringType)
			r.SourceResource = networkResource
		}},
		"source_resource unknown": {edit: func(r *PolicyRuleModel) {
			r.Sources = types.ListNull(types.StringType)
			r.SourceResource = types.ObjectUnknown(resourceType)
		}},
		"sources left out of an existing rule": {
			edit:   func(r *PolicyRuleModel) { r.Sources = types.ListNull(types.StringType) },
			update: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The configuration: computed values null, authorized_groups left out.
			configRule := func(r *PolicyRuleModel) {
				r.Id = types.StringNull()
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.edit != nil {
					tc.edit(r)
				}
			}
			config := testPolicyModel("p", testPolicyRule(t, configRule))
			config.Id = types.StringNull()
			// A new policy has a null prior state.
			prior, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, nil))
			if err != nil {
				t.Fatal(err)
			}
			if tc.update {
				prior = *dynamic(testPolicyModel("p", testPolicyRule(t, nil)))
			}
			req := &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "netbird_policy",
				PriorState:       &prior,
				ProposedNewState: dynamic(config),
				Config:           dynamic(config),
			}
			resp, err := server.PlanResourceChange(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			var errs []string
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					errs = append(errs, d.Summary+": "+d.Detail)
				}
			}
			switch {
			case tc.wantError == "" && len(errs) > 0:
				t.Fatalf("plan: %v", errs)
			case tc.wantError != "" && (len(errs) != 1 || !strings.HasPrefix(errs[0], tc.wantError)):
				t.Fatalf("expected %q, found %v", tc.wantError, errs)
			}
		})
	}
}

// Test_localUserNameWarnings (#232): a Read warns about each rule whose
// local user names NetBird holds in another Unicode form than NFC. The
// warning names the rule in its text, not as an attribute path (Terraform
// would print the configuration's line with the names), and shows no name.
func Test_localUserNameWarnings(t *testing.T) {
	rule := func(groups map[string][]string) api.PolicyRule {
		r := api.PolicyRule{Protocol: api.PolicyRuleProtocolNetbirdSsh}
		if groups != nil {
			r.AuthorizedGroups = &groups
		}
		return r
	}
	policy := &api.Policy{Rules: []api.PolicyRule{
		rule(map[string][]string{"g1": {"Kate", "root"}}),
		rule(map[string][]string{"g1": {"root"}, "g2": {"\u212Aate", "Ka\u0301te"}}),
		rule(nil),
		rule(map[string][]string{"g1": {"Ka\u0301te"}}),
	}}
	diags := localUserNameWarnings(policy)
	if diags.HasError() || diags.WarningsCount() != 2 {
		t.Fatalf("expected two warnings, found %v", diags)
	}
	for i, want := range []int{1, 3} {
		if _, ok := diags[i].(diag.DiagnosticWithPath); ok {
			t.Errorf("warning %d: expected no attribute path, found %v", i, diags[i])
		}
		if !strings.Contains(diags[i].Detail(), fmt.Sprintf("rule[%d].authorized_groups", want)) {
			t.Errorf("warning %d: expected it to name rule[%d].authorized_groups, found %q", i, want, diags[i].Detail())
		}
		if testShowsLocalUser(diags[i].Detail()) {
			t.Errorf("warning %d shows the name: %s", i, diags[i].Detail())
		}
	}
}

// testShowsLocalUser reports whether s holds one of the test's local user
// names or a part of one.
func testShowsLocalUser(s string) bool {
	return strings.ContainsAny(s, "\u212A\u0301") || strings.Contains(s, "Kate") || strings.Contains(s, "Jos")
}

// Test_localUserRewriteProblems (#232): before an update, a rule whose live
// authorized_groups (the rule with the stored rule ID) the request would
// rewrite stops it: a live name not in NFC whose NFC form the request sends
// under the same group, or two live spellings of one name under a group,
// whatever the request sends. The diagnostic names the rule, not a path,
// and shows no name.
func Test_localUserRewriteProblems(t *testing.T) {
	const kelvin = "\u212Aate"
	for name, tc := range map[string]struct {
		live    map[string][]string
		liveID  string
		request map[string][]string // nil: the request sends no map
		want    string
	}{
		"in NFC, kept":                    {live: map[string][]string{"g1": {"Kate"}}, request: map[string][]string{"g1": {"Kate", "root"}}},
		"kelvin, NFC form sent":           {live: map[string][]string{"g1": {kelvin}}, request: map[string][]string{"g1": {"Kate"}}, want: "Local user name not in NFC"},
		"kelvin, NFC form appended to":    {live: map[string][]string{"g1": {kelvin}}, request: map[string][]string{"g1": {"Kate", "root"}}, want: "Local user name not in NFC"},
		"kelvin, NFC form sent twice":     {live: map[string][]string{"g1": {kelvin, "root"}}, request: map[string][]string{"g1": {"Kate", "Kate"}}, want: "Local user name not in NFC"},
		"decomposed, NFC form sent":       {live: map[string][]string{"g1": {"Jose\u0301"}}, request: map[string][]string{"g1": {"Jos\u00e9"}}, want: "Local user name not in NFC"},
		"kelvin, dropped":                 {live: map[string][]string{"g1": {kelvin}}, request: map[string][]string{"g1": {"root"}}},
		"kelvin, NFC form under another":  {live: map[string][]string{"g1": {kelvin}}, request: map[string][]string{"g2": {"Kate"}}},
		"kelvin, sent as it is":           {live: map[string][]string{"g1": {kelvin}}, request: map[string][]string{"g1": {kelvin}}},
		"kelvin, no map sent":             {live: map[string][]string{"g1": {kelvin}}},
		"two spellings, dropped":          {live: map[string][]string{"g1": {kelvin, "Kate"}}, request: map[string][]string{"g1": {"root"}}, want: "Local user name not representable"},
		"two spellings, no map sent":      {live: map[string][]string{"g1": {"Kate", kelvin}}, want: "Local user name not representable"},
		"one spelling twice":              {live: map[string][]string{"g1": {"Kate", "Kate"}}, request: map[string][]string{"g1": {"Kate"}}},
		"two spellings, under two groups": {live: map[string][]string{"g1": {kelvin}, "g2": {"Kate"}}, request: map[string][]string{"g2": {"Kate"}}},
		"stored rule gone":                {live: map[string][]string{"g1": {kelvin, "Kate"}}, liveID: "other", request: map[string][]string{"g1": {"Kate"}}},
	} {
		t.Run(name, func(t *testing.T) {
			liveID := tc.liveID
			if liveID == "" {
				liveID = "r1"
			}
			live := &api.Policy{Rules: []api.PolicyRule{{Id: ptr(liveID), AuthorizedGroups: &tc.live}}}
			prior := testPolicyModel("p", testPolicyRule(t, func(*PolicyRuleModel) {}))
			rules := []api.PolicyRuleUpdate{{}}
			if tc.request != nil {
				rules[0].AuthorizedGroups = &tc.request
			}
			d := localUserRewriteProblems(rules, prior, live)
			if tc.want == "" {
				if d.HasError() {
					t.Fatalf("expected no refusal, found %v", d)
				}
				return
			}
			if d.ErrorsCount() != 1 || d[0].Summary() != tc.want {
				t.Fatalf("expected %q, found %v", tc.want, d)
			}
			if _, ok := d[0].(diag.DiagnosticWithPath); ok || !strings.Contains(d[0].Detail(), "rule[0].authorized_groups") || testShowsLocalUser(d[0].Detail()) {
				t.Errorf("expected a diagnostic naming rule[0].authorized_groups without a path or a name, found %v", d[0])
			}
		})
	}
}

// Test_Policy_Read_warnsLocalUserNotNFC (#232): a refresh, also the one of
// an import, warns about a local user name NetBird holds in another Unicode
// form than NFC.
func Test_Policy_Read_warnsLocalUserNotNFC(t *testing.T) {
	ctx := context.Background()
	for name, user := range map[string]string{"in NFC": "Kate", "Kelvin sign": "\u212Aate"} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				groups := map[string][]string{"g1": {user}}
				_ = json.NewEncoder(w).Encode(api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
					Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
					Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
				}}})
			}))
			defer srv.Close()
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			state := tfsdk.State{Schema: sch.Schema}
			if err := diagErr(state.Set(ctx, testPolicyModel("p", testPolicyRule(t, func(*PolicyRuleModel) {})))); err != nil {
				t.Fatal(err)
			}
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			want := 0
			if user != "Kate" {
				want = 1
			}
			if got := resp.Diagnostics.WarningsCount(); got != want {
				t.Errorf("expected %d warnings, found %v", want, resp.Diagnostics)
			}
		})
	}
}

// Test_policyAPIToTerraform_localUsersInNFC (#232): the local user names
// of a refresh are compared with the stored ones in NFC, the form Terraform
// keeps them in, so a name NetBird holds in another form keeps the stored
// order, and the state holds it in NFC.
func Test_policyAPIToTerraform_localUsersInNFC(t *testing.T) {
	ctx := context.Background()
	stored := testAuthorizedGroups(map[string][]string{"g1": {"root", "Kate"}})
	data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = stored }))
	groups := map[string][]string{"g1": {"\u212Aate", "root"}}
	policy := &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
		Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
		Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
	}}}
	if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
		t.Fatal(d)
	}
	got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
	if !got.Equal(stored) {
		t.Errorf("expected the stored map %v, found %v", stored, got)
	}
}

// Test_policyAPIToTerraform_localUsersRaw (#234 review): NFC is only how the
// names are compared with the prior list. Otherwise the state takes the names
// as NetBird holds them, sorted by their bytes: a name the provider's Unicode
// tables would compose and Terraform's do not (as for U+105D2 U+0307, which
// Unicode 16 composes, between a provider built with Go 1.27 and a Terraform
// built with Go 1.26) stays as configured, and a data source, which has no
// prior list, lists the names in the order older versions did, so an index
// into it keeps naming the same user. A decomposed name stands in for the
// table difference, which no single Go version shows.
func Test_policyAPIToTerraform_localUsersRaw(t *testing.T) {
	ctx := context.Background()
	policy := func(users ...string) *api.Policy {
		groups := map[string][]string{"g1": users}
		return &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
			Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
		}}}
	}
	for name, tc := range map[string]struct {
		prior *map[string][]string
		live  []string
		want  []string
	}{
		"prior not composed by Terraform": {prior: &map[string][]string{"g1": {"zed", "Jose\u0301"}}, live: []string{"Jose\u0301", "zed"}, want: []string{"zed", "Jose\u0301"}},
		"no prior keeps the bytes sorted": {live: []string{"\u212Aate", "root"}, want: []string{"root", "\u212Aate"}},
		"no prior, one name":              {live: []string{"Jose\u0301"}, want: []string{"Jose\u0301"}},
		"prior with other names":          {prior: &map[string][]string{"g1": {"admin"}}, live: []string{"\u212Aate", "root"}, want: []string{"root", "\u212Aate"}},
	} {
		t.Run(name, func(t *testing.T) {
			data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.prior != nil {
					r.AuthorizedGroups = testAuthorizedGroups(*tc.prior)
				}
			}))
			if d := policyAPIToTerraform(ctx, policy(tc.live...), &data); d.HasError() {
				t.Fatal(d)
			}
			got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
			want := testAuthorizedGroups(map[string][]string{"g1": tc.want})
			if !got.Equal(want) {
				t.Errorf("expected %+q, found %v", tc.want, got)
			}
		})
	}
}
