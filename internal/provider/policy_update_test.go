// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// testRecordLocalUsers writes the records of p bound to state as it is,
// as a state the CLI changed since the provider wrote it holds them, which
// saveLocalUsersRead does not write for a state that is not p's.
func testRecordLocalUsers(t *testing.T, private fakePrivate, p *api.Policy, state types.List) {
	t.Helper()
	states := localUsersStateRecord(context.Background(), state)
	rules := map[string]localUsersRuleRecord{}
	for id, read := range localUsersRecord(p) {
		rules[id] = localUsersRuleRecord{Read: read, localUsersStateDigests: states[id]}
	}
	raw, err := json.Marshal(localUsersPrivateRecord{Version: localUsersRecordVersion, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	private[policyLocalUsersRecordKey] = raw
}

// testBinding is a record that binds each rule of states, with a digest of
// NetBird's map that matches none.
func testBinding(states map[string]localUsersStateDigests) ([]byte, error) {
	rules := map[string]localUsersRuleRecord{}
	for id, d := range states {
		rules[id] = localUsersRuleRecord{Read: "x", localUsersStateDigests: d}
	}
	return json.Marshal(localUsersPrivateRecord{Version: localUsersRecordVersion, Rules: rules})
}

// testUnbind removes the binding of every rule from the record.
func testUnbind(t *testing.T, private fakePrivate) {
	t.Helper()
	var record localUsersPrivateRecord
	if err := json.Unmarshal(private[policyLocalUsersRecordKey], &record); err != nil {
		t.Fatal(err)
	}
	for id, r := range record.Rules {
		record.Rules[id] = localUsersRuleRecord{Read: r.Read}
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	private[policyLocalUsersRecordKey] = raw
}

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
		stored     map[string][]string  // the map in the state; nil stores none
		read       *map[string][]string // the map the refresh recorded, if not stored
		boundTo    map[string][]string  // the state the record was written with, if not the stored one
		planned    types.Map
		config     *types.Map // the map the configuration sets; nil leaves it out
		liveRuleID string
		live       map[string][]string
		wantGets   int
		readsBack  bool // the update reads the policy back after the write
		wantSent   map[string][]string
		wantError  string
	}{
		"unknown, live map sent": {planned: unknown, live: map[string][]string{"g1": {"root"}, "g4": {}}, read: &map[string][]string{"g1": {"root"}, "g4": {}}, wantGets: 1,
			wantSent: map[string][]string{"g1": {"root"}, "g4": {}}},
		"unknown, no live map": {planned: unknown, wantGets: 1},
		// A rule leaving netbird-ssh drops the map, so a map set on the
		// server after the plan would be lost: the update stops.
		"unknown, protocol tcp": {protocol: "tcp", planned: unknown, live: root, wantGets: 1,
			wantError: "rule[0].authorized_groups"},
		// The server already holds the rule as the plan sends it: tcp,
		// without a map.
		"unknown, protocol tcp, map already gone": {protocol: "tcp", planned: unknown, stored: root, wantGets: 1},
		"unknown, source not in live map": {planned: unknown, sources: []string{"g1", "g3"}, live: root, read: &root,
			wantGets: 1, wantError: "missing: g3"},
		"unknown, stored rule gone": {planned: unknown, liveRuleID: "other", live: root,
			wantGets: 1, wantError: "changed after this plan"},
		"kept, live unchanged": {stored: map[string][]string{"g1": {"admin", "root"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"admin", "root"}}),
			live: map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"admin", "root"}}},
		// A reorder by another client since the plan is a change (#243).
		"kept, live reordered since the plan": {stored: map[string][]string{"g1": {"admin", "root"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"admin", "root"}}),
			live: map[string][]string{"g1": {"root", "admin"}}, wantGets: 1, wantError: "changed after this plan"},
		// A state in another order than NetBird's, as "Order not stored"
		// leaves it, is never backed (#243): a record of it, as an older
		// build of this change wrote, does not make the update send the
		// state's order; the names go in NetBird's, byte for byte.
		"kept, order not stored": {stored: map[string][]string{"g1": {"root", "admin"}}, read: &map[string][]string{"g1": {"admin", "root"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}}),
			live:    map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"admin", "root"}}},
		"kept, order not stored, name in another Unicode form": {stored: map[string][]string{"g1": {"Kate", "root"}}, read: &map[string][]string{"g1": {"root", "\u212Aate"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}),
			live:    map[string][]string{"g1": {"root", "\u212Aate"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root", "\u212Aate"}}},
		// The record was written with another state, as before a downgrade:
		// the update asks for a refresh, unless the state could not match
		// it anyway, as the CLI merged two keys NetBird holds.
		"kept, record of another state": {stored: map[string][]string{"g1": {"root", "admin"}}, read: &map[string][]string{"g1": {"admin", "root"}},
			boundTo: map[string][]string{"g1": {"admin", "root"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}}),
			live: map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantError: "Policy not recorded"},
		// NetBird holds a key the state lacks, which the CLI merged with
		// another (the KELVIN SIGN key is not in NFC).
		"kept, keys merged by the CLI": {sources: []string{"Kx"}, stored: map[string][]string{"Kx": {"root"}}, read: &map[string][]string{"Kx": {"root"}, "\u212Ax": {"ops"}},
			boundTo: map[string][]string{"Kx": {"root"}, "\u212Ax": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"Kx": {"root"}}),
			live: map[string][]string{"Kx": {"root"}, "\u212Ax": {"ops"}}, wantGets: 1, wantError: "Ambiguous authorized_groups keys in NetBird"},
		// A key NetBird added, or another number of names under one key,
		// does not tell a merge (#243): without a record that matches, the
		// update asks for a refresh.
		"kept, key added on the server": {stored: map[string][]string{"g1": {"root"}}, read: &map[string][]string{"g1": {"root"}, "g9": {"ops"}},
			boundTo: map[string][]string{"g1": {"root"}, "g9": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			live: map[string][]string{"g1": {"root"}, "g9": {"ops"}}, wantGets: 1, wantError: "Policy not recorded"},
		"kept, name added by another version": {stored: map[string][]string{"g1": {"alice", "bob", "carol"}}, read: &map[string][]string{"g1": {"alice", "bob"}},
			boundTo: map[string][]string{"g1": {"alice", "bob"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"alice", "bob", "carol"}}),
			live: map[string][]string{"g1": {"alice", "bob"}}, wantGets: 1, wantError: "Policy not recorded"},
		// Without a matching record, a map the plan keeps as NetBird holds
		// it is sent as NetBird holds it.
		"kept, record of another state, state holds NetBird's": {stored: map[string][]string{"g1": {"Kate", "root"}}, read: &map[string][]string{"g1": {"root", "\u212Aate"}},
			boundTo: map[string][]string{"g1": {"root", "\u212Aate"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}),
			live: map[string][]string{"g1": {"\u212Aate", "root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"\u212Aate", "root"}}},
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
			live: root, read: &root, wantGets: 1, wantSent: root},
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
		// update that keeps the map sends NetBird's bytes, never the
		// state's; one that changes the map stops before writing, unless it
		// removes the whole map. Names in NFC appended or reordered are
		// written as planned.
		"kept, live name in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}}, read: &map[string][]string{"g1": {"\u212Aate"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate"}}),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"\u212Aate"}}},
		"ignored, live name in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}}, read: &map[string][]string{"g1": {"\u212Aate"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate"}}),
			config: ptr(testAuthorizedGroups(root)), live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1,
			wantSent: map[string][]string{"g1": {"\u212Aate"}}},
		"configured, name added next to one in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}}, read: &map[string][]string{"g1": {"\u212Aate"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}), config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}})),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantError: "Local user name not representable"},
		"configured, name in another Unicode form replaced": {stored: map[string][]string{"g1": {"Kate"}}, read: &map[string][]string{"g1": {"\u212Aate"}},
			planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantError: "Local user name not representable"},
		"configured, two live spellings of one name replaced": {stored: map[string][]string{"g1": {"Kate", "Kate"}}, read: &map[string][]string{"g1": {"Kate", "\u212Aate"}},
			planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {"Kate", "\u212Aate"}}, wantGets: 1, wantError: "Local user name not representable"},
		"removed, live name in another Unicode form": {stored: map[string][]string{"g1": {"Kate"}}, read: &map[string][]string{"g1": {"\u212Aate"}},
			planned: testAuthorizedGroups(nil), config: ptr(testAuthorizedGroups(nil)),
			live: map[string][]string{"g1": {"\u212Aate"}}, wantGets: 1, wantSent: map[string][]string{}},
		// The state holds a name or a key as a CLI with newer tables
		// normalized it (simulated with U+0378 and U+0379, unassigned so
		// far), which the provider's tables do not. Kept, the map is sent
		// as NetBird holds it; changed, the update stops.
		"kept, name the CLI composed": {stored: map[string][]string{"g1": {"dev\u0379"}},
			read: &map[string][]string{"g1": {"dev\u0378\u0307"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"dev\u0379"}}),
			live: map[string][]string{"g1": {"dev\u0378\u0307"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"dev\u0378\u0307"}}},
		"configured, name the CLI composed replaced": {stored: map[string][]string{"g1": {"dev\u0379"}},
			read: &map[string][]string{"g1": {"dev\u0378\u0307"}}, planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {"dev\u0378\u0307"}}, wantGets: 1, wantError: "Local user name not representable"},
		"kept, key the CLI composed": {stored: map[string][]string{"g1": {"root"}, "dev\u0379": {"ops"}},
			read: &map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "dev\u0379": {"ops"}}),
			live: map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}}, wantGets: 1,
			wantSent: map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}}},
		"kept, two keys the CLI merged": {stored: map[string][]string{"g1": {"root"}, "dev\u0379": {"ops"}},
			read: &map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}, "dev\u0379": {"other"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "dev\u0379": {"ops"}}),
			live: map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}, "dev\u0379": {"other"}}, wantGets: 1,
			wantError: "Ambiguous authorized_groups keys in NetBird"},
		"configured, new key not in NFC": {stored: map[string][]string{"g1": {"root"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}),
			config:  ptr(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u212A": {"ops"}})),
			live:    map[string][]string{"g1": {"root"}}, wantGets: 1, wantError: "ID not in Unicode normal form C"},
		"configured, two new keys one in NFC": {stored: map[string][]string{"g1": {"root"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u00C5": {"ops"}, "A\u030A": {"dev"}}),
			config:  ptr(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u00C5": {"ops"}, "A\u030A": {"dev"}})),
			live:    map[string][]string{"g1": {"root"}}, wantGets: 1, wantError: "ID not in Unicode normal form C"},
		"configured, key the CLI composed, name changed": {stored: map[string][]string{"g1": {"root"}, "dev\u0379": {"ops"}},
			read: &map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "dev\u0379": {"ops"}}),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "dev\u0379": {"ops"}})),
			live:   map[string][]string{"g1": {"root"}, "dev\u0378\u0307": {"ops"}}, wantGets: 1, wantError: "Local user name not representable"},
		"configured, key not in NFC, name changed": {stored: map[string][]string{"g1": {"root"}, "K": {"ops"}},
			read: &map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "K": {"ops"}}),
			config: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "K": {"ops"}})),
			live:   map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}, wantGets: 1, wantError: "Local user name not representable"},
		// x/text inserts U+034F after 30 non-starters, counted by tables
		// that may disagree about one of them (U+0897 has a combining
		// class since Unicode 16).
		"kept, long run of non-starters": {stored: map[string][]string{"g1": {longRunOlder}}, read: &map[string][]string{"g1": {longRunRaw}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {longRunOlder}}),
			live:    map[string][]string{"g1": {longRunRaw}}, wantGets: 1, wantSent: map[string][]string{"g1": {longRunRaw}}},
		"ignored, long run of non-starters next to the older form": {stored: map[string][]string{"g1": {longRunOlder, longRunOlder}},
			read:    &map[string][]string{"g1": {longRunRaw, longRunOlder}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {longRunOlder, longRunOlder}}), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {longRunRaw, longRunOlder}}, wantGets: 1, wantSent: map[string][]string{"g1": {longRunRaw, longRunOlder}}},
		"configured, long run of non-starters replaced": {stored: map[string][]string{"g1": {longRunOlder}}, read: &map[string][]string{"g1": {longRunRaw}},
			planned: testAuthorizedGroups(root), config: ptr(testAuthorizedGroups(root)),
			live: map[string][]string{"g1": {longRunRaw}}, wantGets: 1, wantError: "Local user name not representable"},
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
			// The refresh the plan was made from recorded the map it read:
			// the stored one, or read.
			refreshed := tc.stored
			if tc.read != nil {
				refreshed = *tc.read
			}
			private := fakePrivate{}
			readRule := api.PolicyRule{Id: ptr("r1")}
			if refreshed != nil {
				readRule.AuthorizedGroups = &refreshed
			}
			boundTo := prior.Rules
			if tc.boundTo != nil {
				boundTo = testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(tc.boundTo) })).Rules
			}
			testRecordLocalUsers(t, private, &api.Policy{Rules: []api.PolicyRule{readRule}}, boundTo)
			resp := resource.UpdateResponse{State: state}
			r.update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, private, &resp)
			if want := tc.wantGets + map[bool]int{true: 1}[tc.readsBack]; gets != want {
				t.Errorf("expected %d reads, found %d", want, gets)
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
			// NetBird, here a server that stores nothing, kept the previous
			// order of a reorder: the update warns about it (#243).
			warned := false
			for _, d := range resp.Diagnostics.Warnings() {
				warned = warned || d.Summary() == "Order not stored: netbird_policy rule[0].authorized_groups"
			}
			if warned != tc.readsBack {
				t.Errorf("expected the warning %v, found %v", tc.readsBack, resp.Diagnostics)
			}
		})
	}
}

// longRunRaw is a local user name with 31 non-starters after "dev", one of
// them U+0897, and longRunOlder the form x/text with Unicode 15 tables
// normalizes it to, with U+034F inserted after 30 of them.
var (
	longRunRaw   = "dev\u0897" + strings.Repeat("\u0301", 31)
	longRunOlder = "dev\u0897" + strings.Repeat("\u0301", 30) + "\u034F\u0301"
)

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
		// U+0378 is unassigned in every Unicode version so far: a name
		// with a character the provider's tables do not know may be
		// another string to the CLI.
		rule(map[string][]string{"g1": {"dev\u0378"}}),
		// A key not in NFC, and a run of non-starters long enough for the
		// stream-safe format.
		rule(map[string][]string{"g1": {"root"}, "\u212A": {"root"}}),
		rule(map[string][]string{"g1": {"dev" + strings.Repeat("\u0301", 30)}}),
	}}
	diags := localUserNameWarnings(policy)
	if diags.HasError() || diags.WarningsCount() != 5 {
		t.Fatalf("expected five warnings, found %v", diags)
	}
	for i, want := range []int{1, 3, 4, 5, 6} {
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
	return strings.ContainsAny(s, "\u212A\u0301\u0378\u0307") || strings.Contains(s, "Kate") || strings.Contains(s, "Jos") || strings.Contains(s, "dev")
}

// Test_localUsersNotVouched (#232, #234): before an update, a rule whose
// authorized_groups the plan changes stops while the live map (the rule with
// the stored rule ID) holds a key or a name the provider cannot vouch the CLI
// holds with NetBird's bytes. A map the plan keeps, leaves unknown or
// removes as a whole is not refused. The diagnostic names the rule, not a
// path, and shows no name.
func Test_localUsersNotVouched(t *testing.T) {
	const kelvin = "\u212Aate"
	unknown := types.MapUnknown(types.ListType{ElemType: types.StringType})
	root := map[string][]string{"g1": {"root"}}
	for name, tc := range map[string]struct {
		live    map[string][]string
		liveID  string
		stored  map[string][]string
		planned *types.Map // nil: the stored map
		refused bool
		summary string // of the refusal; "Local user name not representable" if empty
	}{
		"vouched, changed":                {live: root, stored: root, planned: ptr(testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}))},
		"kelvin, kept":                    {live: map[string][]string{"g1": {kelvin}}, stored: map[string][]string{"g1": {"Kate"}}},
		"kelvin, changed":                 {live: map[string][]string{"g1": {kelvin}}, stored: map[string][]string{"g1": {"Kate"}}, planned: ptr(testAuthorizedGroups(root)), refused: true},
		"kelvin, removed":                 {live: map[string][]string{"g1": {kelvin}}, stored: map[string][]string{"g1": {"Kate"}}, planned: ptr(testAuthorizedGroups(nil))},
		"kelvin, unknown":                 {live: map[string][]string{"g1": {kelvin}}, stored: map[string][]string{"g1": {"Kate"}}, planned: &unknown},
		"kelvin, stored rule gone":        {live: map[string][]string{"g1": {kelvin}}, liveID: "other", stored: map[string][]string{"g1": {"Kate"}}, planned: ptr(testAuthorizedGroups(root))},
		"decomposed, changed":             {live: map[string][]string{"g1": {"Jose\u0301"}}, stored: map[string][]string{"g1": {"Jos\u00e9"}}, planned: ptr(testAuthorizedGroups(root)), refused: true},
		"key not in NFC, changed":         {live: map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}, stored: map[string][]string{"g1": {"root"}, "K": {"ops"}}, planned: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "K": {"ops"}})), refused: true},
		"key not in NFC, kept":            {live: map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}, stored: map[string][]string{"g1": {"root"}, "K": {"ops"}}},
		"unknown character, changed":      {live: map[string][]string{"g1": {"dev\u0378"}}, stored: map[string][]string{"g1": {"dev\u0378"}}, planned: ptr(testAuthorizedGroups(root)), refused: true},
		"unknown character in key":        {live: map[string][]string{"g1": {"root"}, "dev\u0378": {"ops"}}, stored: map[string][]string{"g1": {"root"}, "dev\u0378": {"ops"}}, planned: ptr(testAuthorizedGroups(map[string][]string{"g1": {"admin"}, "dev\u0378": {"ops"}})), refused: true},
		"Unicode 16 composition, changed": {live: map[string][]string{"g1": {"dev\U000105D2\u0307"}}, stored: map[string][]string{"g1": {"dev\U000105C9"}}, planned: ptr(testAuthorizedGroups(root)), refused: true},
		"long run, changed":               {live: map[string][]string{"g1": {longRunRaw}}, stored: map[string][]string{"g1": {longRunOlder}}, planned: ptr(testAuthorizedGroups(root)), refused: true},
		"long run, kept":                  {live: map[string][]string{"g1": {longRunRaw}}, stored: map[string][]string{"g1": {longRunOlder}}},
		// The CLI took two of NetBird's keys for one: the state cannot stand
		// for the map NetBird keeps.
		"two keys merged, kept": {live: map[string][]string{"g1": {"root"}, "dev\U000105D2\u0307": {"ops"}, "dev\U000105C9": {"dev"}},
			stored: map[string][]string{"g1": {"root"}, "dev\U000105C9": {"ops"}}, refused: true, summary: "Ambiguous authorized_groups keys in NetBird"},
		// Another number of names under one key, or a key in NFC the state
		// lacks, does not tell a merge (#243).
		"names per key differ, kept": {live: map[string][]string{"g1": {"root"}, "g2": {"ops", "dev"}},
			stored: map[string][]string{"g1": {"root"}, "g2": {"ops"}}},
		"key in NFC added, kept": {live: map[string][]string{"g1": {"root"}, "g2": {"ops"}},
			stored: map[string][]string{"g1": {"root"}}},
		"same shape, kept": {live: map[string][]string{"g1": {"root"}, "g2": {"ops", "dev"}},
			stored: map[string][]string{"g1": {"root"}, "g2": {"ops", "dev"}}},
		"two keys merged, unknown": {live: map[string][]string{"g1": {"root"}, "dev\U000105D2\u0307": {"ops"}, "dev\U000105C9": {"dev"}},
			stored: map[string][]string{"g1": {"root"}, "dev\U000105C9": {"ops"}}, planned: &unknown},
	} {
		t.Run(name, func(t *testing.T) {
			liveID := tc.liveID
			if liveID == "" {
				liveID = "r1"
			}
			live := &api.Policy{Rules: []api.PolicyRule{{Id: &liveID, AuthorizedGroups: &tc.live}}}
			prior := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(tc.stored) }))
			planned := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = testAuthorizedGroups(tc.stored)
				if tc.planned != nil {
					r.AuthorizedGroups = *tc.planned
				}
			}))
			d := localUsersNotVouched(prior, planned, live)
			if d.HasError() != tc.refused {
				t.Fatalf("expected a refusal %v, found %v", tc.refused, d)
			}
			for _, e := range d {
				if tc.summary != "" {
					if e.Summary() != tc.summary || !strings.Contains(e.Detail(), "rule[0].authorized_groups") || !strings.Contains(e.Detail(), "Nothing was changed") {
						t.Errorf("unexpected diagnostic %v", e)
					}
				} else if e.Summary() != "Local user name not representable" || !strings.Contains(e.Detail(), "rule[0].authorized_groups") ||
					!strings.Contains(e.Detail(), "authorized_groups = {}") || !strings.Contains(e.Detail(), "enabled = false") {
					t.Errorf("unexpected diagnostic %v", e)
				}
				if _, ok := e.(diag.DiagnosticWithPath); ok {
					t.Errorf("expected no attribute path, found %v", e)
				}
				if testShowsLocalUser(e.Detail()) || strings.Contains(e.Detail(), longRunRaw[:5]) {
					t.Errorf("the diagnostic shows a name: %s", e.Detail())
				}
			}
		})
	}
}

// Test_vouchedString: a string the CLI holds with its bytes whatever its
// Unicode tables: in NFC, with characters the provider's tables assign, and
// with at most 29 non-starters in a row, after which x/text's stream-safe
// format may insert U+034F where another table would not.
func Test_vouchedString(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"root", true},
		{"Jos\u00e9", true},
		{"\u212Aate", false},
		{"Jose\u0301", false},
		{"dev\u0378", false},
		{"dev" + strings.Repeat("\u0301", 29), true},
		{"dev" + strings.Repeat("\u0301", 30), false},
		{"dev" + strings.Repeat("\u0301", 29) + "x" + strings.Repeat("\u0301", 29), true},
		{longRunRaw, false},
		{longRunOlder, false},
	} {
		if got := vouchedString(tc.s); got != tc.want {
			t.Errorf("vouchedString(%+q) = %v, expected %v", tc.s, got, tc.want)
		}
	}
	if !vouchedAuthorizedGroups(nil) || !vouchedAuthorizedGroups(&map[string][]string{"g1": {"root"}}) ||
		vouchedAuthorizedGroups(&map[string][]string{"\u212A": {"root"}}) || vouchedAuthorizedGroups(&map[string][]string{"g1": {"root", "\u212Aate"}}) {
		t.Error("vouchedAuthorizedGroups does not check every key and name")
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

// Test_policyAPIToTerraform_localUsersInNFC (#232, #234, #243): a name
// NetBird holds in another form than the stored one is not matched with it:
// the names take NetBird's order, which NetBird keeps as given, so a name in
// the place of the stored one stays there, and the state holds NetBird's
// bytes, which Terraform normalizes with its own tables, so a name changed
// on the server shows wherever the CLI tells the spellings apart.
func Test_policyAPIToTerraform_localUsersInNFC(t *testing.T) {
	ctx := context.Background()
	stored := testAuthorizedGroups(map[string][]string{"g1": {"root", "Kate"}})
	data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = stored }))
	groups := map[string][]string{"g1": {"root", "\u212Aate"}}
	policy := &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
		Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
		Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
	}}}
	if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
		t.Fatal(d)
	}
	got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
	if want := testAuthorizedGroups(map[string][]string{"g1": {"root", "\u212Aate"}}); !got.Equal(want) {
		t.Errorf("expected NetBird's order and bytes %v, found %v", want, got)
	}
}

// Test_policyAPIToTerraform_localUsersRaw (#234 review, #243): the names
// are compared with the prior list by their bytes; otherwise the state takes
// them as NetBird holds them, in its order: a name the provider's Unicode
// tables would compose and Terraform's do not (as for U+105D2 U+0307, which
// Unicode 16 composes, between a provider built with Go 1.27 and a Terraform
// built with Go 1.26) stays as configured. Without a prior list (an import)
// the names are in NetBird's order; the data source sorts them by their
// bytes (Test_policyDataSourceLocalUsersSorted). A decomposed name stands
// in for the table difference, which no single Go version shows.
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
		// NetBird's order and bytes, never the prior's (#243).
		"prior in another order":    {prior: &map[string][]string{"g1": {"zed", "Jose\u0301"}}, live: []string{"Jose\u0301", "zed"}, want: []string{"Jose\u0301", "zed"}},
		"no prior, NetBird's order": {live: []string{"\u212Aate", "root"}, want: []string{"\u212Aate", "root"}},
		"no prior, one name":        {live: []string{"Jose\u0301"}, want: []string{"Jose\u0301"}},
		"prior with other names":    {prior: &map[string][]string{"g1": {"admin"}}, live: []string{"\u212Aate", "root"}, want: []string{"\u212Aate", "root"}},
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

// Test_localUsersChangedAfterPlan (#234): the update compares each rule's
// live authorized_groups with the record of the refresh by their bytes, in
// any order, so a name changed on the server to a spelling with the same
// NFC form stops it; a request that sends what NetBird holds goes on, and
// without a record a rule with a map stops with "not recorded".
func Test_localUsersChangedAfterPlan(t *testing.T) {
	policy := func(groups map[string][]string) *api.Policy {
		r := api.PolicyRule{Id: ptr("r1")}
		if groups != nil {
			r.AuthorizedGroups = &groups
		}
		return &api.Policy{Rules: []api.PolicyRule{r}}
	}
	for name, tc := range map[string]struct {
		read     *map[string][]string // nil: no record
		stored   map[string][]string
		live     map[string][]string
		request  map[string][]string
		want     string
		recorded bool
		unknown  bool                // the plan leaves the map unknown
		boundTo  map[string][]string // the state the record was written with, if not the prior one
		unbound  bool                // the record was written by a build that did not bind it
		changed  map[string][]string // the planned map, if the plan changes it
	}{
		"unknown, changed on the server": {read: &map[string][]string{"g1": {"root"}}, live: map[string][]string{"g1": {"admin"}}, recorded: true, unknown: true},
		"unchanged":                      {read: &map[string][]string{"g1": {"root", "Kate"}}, live: map[string][]string{"g1": {"root", "Kate"}}, recorded: true},
		// NetBird keeps the names in the order given: a reorder is a change
		// (#243).
		"reordered on the server":   {read: &map[string][]string{"g1": {"root", "Kate"}}, live: map[string][]string{"g1": {"Kate", "root"}}, recorded: true, want: "Policy changed after the plan"},
		"respelled on the server":   {read: &map[string][]string{"g1": {"Kate"}}, live: map[string][]string{"g1": {"\u212Aate"}}, recorded: true, want: "Policy changed after the plan"},
		"respelled the other way":   {read: &map[string][]string{"g1": {"\u212Aate"}}, live: map[string][]string{"g1": {"Kate"}}, recorded: true, want: "Policy changed after the plan"},
		"name added":                {read: &map[string][]string{"g1": {"root"}}, live: map[string][]string{"g1": {"root", "admin"}}, recorded: true, want: "Policy changed after the plan"},
		"map removed":               {read: &map[string][]string{"g1": {"root"}}, request: map[string][]string{"g1": {"root"}}, recorded: true, want: "Policy changed after the plan"},
		"server holds what is sent": {read: &map[string][]string{"g1": {"root"}}, live: map[string][]string{"g1": {"admin"}}, request: map[string][]string{"g1": {"admin"}}, recorded: true},
		"no record, live map":       {live: map[string][]string{"g1": {"root"}}, want: "Policy not recorded"},
		"no record, stored map":     {stored: map[string][]string{"g1": {"root"}}, want: "Policy not recorded"},
		"no record, no map":         {},
		// A provider that does not know the records changed the state, as
		// a downgrade to v0.2.0 does: the record no longer describes it.
		"recorded for another state": {read: &map[string][]string{"g1": {"root", "Kate"}}, stored: map[string][]string{"g1": {"Kate", "root"}},
			boundTo: map[string][]string{"g1": {"root", "Kate"}}, live: map[string][]string{"g1": {"root", "Kate"}}, recorded: true, want: "Policy not recorded"},
		// Without a record that matches the state, a map the plan keeps as
		// NetBird holds it is sent as NetBird holds it; a changed one waits
		// for a refresh.
		"recorded without the state": {read: &map[string][]string{"g1": {"root"}}, stored: map[string][]string{"g1": {"root"}},
			live: map[string][]string{"g1": {"root"}}, recorded: true, unbound: true},
		"recorded without the state, changed": {read: &map[string][]string{"g1": {"root"}}, stored: map[string][]string{"g1": {"root"}}, changed: map[string][]string{"g1": {"admin"}},
			live: map[string][]string{"g1": {"root"}}, recorded: true, unbound: true, want: "Policy not recorded"},
		"recorded for another state, kept": {read: &map[string][]string{"g1": {"root", "Kate"}}, stored: map[string][]string{"g1": {"root", "Kate"}},
			boundTo: map[string][]string{"g1": {"Kate", "root"}}, live: map[string][]string{"g1": {"root", "Kate"}}, recorded: true},
		// Terraform holds the state in its own NFC: the record still counts.
		"recorded with NetBird's bytes": {read: &map[string][]string{"g1": {"\u212Aate"}}, stored: map[string][]string{"g1": {"Kate"}},
			boundTo: map[string][]string{"g1": {"\u212Aate"}}, live: map[string][]string{"g1": {"\u212Aate"}}, recorded: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			private := fakePrivate{}
			prior := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.stored != nil {
					r.AuthorizedGroups = testAuthorizedGroups(tc.stored)
				}
			}))
			if tc.recorded {
				written := prior
				if tc.boundTo != nil {
					written = testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(tc.boundTo) }))
				}
				testRecordLocalUsers(t, private, policy(*tc.read), written.Rules)
				if tc.unbound {
					testUnbind(t, private)
				}
			}
			record, d := localUsersReadOf(ctx, private, prior.Rules, policy(tc.live))
			if d.HasError() {
				t.Fatal(d)
			}
			rules := []api.PolicyRuleUpdate{{Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh}}
			if tc.request != nil {
				rules[0].AuthorizedGroups = &tc.request
			}
			var diags diag.Diagnostics
			planned := prior
			if tc.changed != nil {
				planned = testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(tc.changed) }))
			}
			if tc.unknown {
				planned = testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
					r.AuthorizedGroups = types.MapUnknown(types.ListType{ElemType: types.StringType})
				}))
			}
			stop := localUsersChangedAfterPlan(record, rules, prior, planned, policy(tc.live), &diags)
			if tc.want == "" {
				if stop || diags.HasError() {
					t.Fatalf("expected no refusal, found %v", diags)
				}
				return
			}
			if !stop || diags.ErrorsCount() != 1 || diags[0].Summary() != tc.want {
				t.Fatalf("expected %q, found %v", tc.want, diags)
			}
			if !strings.Contains(diags[0].Detail(), "rule[0].authorized_groups") || testShowsLocalUser(diags[0].Detail()) {
				t.Errorf("expected the detail to name rule[0].authorized_groups and no user, found %q", diags[0].Detail())
			}
		})
	}
	// The record holds digests, not names.
	private := fakePrivate{}
	written := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
		r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"Kate"}})
	}))
	if d := saveLocalUsersRead(context.Background(), private, policy(map[string][]string{"g1": {"Kate"}}), written.Rules); d.HasError() {
		t.Fatal(d)
	}
	if raw := string(private[policyLocalUsersRecordKey]); raw == "" || strings.Contains(raw, "Kate") || strings.Contains(raw, "g1") {
		t.Errorf("the record is missing or shows a name or a group: %s", raw)
	}
	if d := saveLocalUsersRead(context.Background(), private, nil, written.Rules); d.HasError() || len(private[policyLocalUsersRecordKey]) != 0 {
		t.Errorf("expected the record removed, found %q (%v)", private[policyLocalUsersRecordKey], d)
	}
}

// Test_policyDataSourceLocalUsersSorted: the data source, which has no prior
// list, reports the names sorted by their bytes, as before #243.
func Test_policyDataSourceLocalUsersSorted(t *testing.T) {
	ctx := context.Background()
	groups := map[string][]string{"g1": {"\u212Aate", "root", "admin"}, "g2": {}}
	policy := &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
		Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
		Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
	}}}
	var data PolicyModel
	if d := policyDataSourceAPIToTerraform(ctx, policy, &data); d.HasError() {
		t.Fatal(d)
	}
	got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
	if want := testAuthorizedGroups(map[string][]string{"g1": {"admin", "root", "\u212Aate"}, "g2": {}}); !got.Equal(want) {
		t.Errorf("expected %v, found %v", want, got)
	}
}

// Test_Policy_recordLocalUsersWritten (#234, #243): after a write the policy
// is read back, and its local user names are recorded only when the read
// back holds exactly what the write answered, or the previous order of a
// group whose reorder alone NetBird did not store; otherwise the record is
// removed, so the next refresh reads NetBird's order and the next update
// without a refresh refuses. The server answers the read with another
// client's reorder made between the write and the read, as a proxy timed
// it against NetBird.
func Test_Policy_recordLocalUsersWritten(t *testing.T) {
	ctx := context.Background()
	// The answer of an update carries the request, whose rule has no ID.
	written := &api.Policy{Id: ptr("p1"), Rules: []api.PolicyRule{{AuthorizedGroups: &map[string][]string{"g1": {"root", "admin"}}}}}
	for name, tc := range map[string]struct {
		stored     *map[string][]string // what the read back answers; nil fails it
		wantRecord bool
	}{
		"read back as written": {stored: &map[string][]string{"g1": {"root", "admin"}}, wantRecord: true},
		// An update that only reordered the names, which NetBird does not
		// store: the state holds an order NetBird does not, which no record
		// may back, so the rule is recorded unbound (#243).
		"order not stored": {stored: &map[string][]string{"g1": {"admin", "root"}}},
		// Another client reordered the names between the write and the
		// read: recording that order would back the state's (#243).
		"reordered meanwhile": {stored: &map[string][]string{"g1": {"admin", "root"}}},
		"changed meanwhile":   {stored: &map[string][]string{"g1": {"admin"}}},
		"read fails":          {},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || tc.stored == nil {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
					return
				}
				_ = json.NewEncoder(w).Encode(api.Policy{Id: ptr("p1"), Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: tc.stored}}})
			}))
			defer srv.Close()
			r := &Policy{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			private := fakePrivate{"policy_local_users_read": []byte(`{"r1":"old"}`)}
			state := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}})
			}))
			stored, d := r.recordLocalUsersWritten(ctx, private, written, state.Rules, false)
			if d.HasError() || (stored == nil) != (tc.stored == nil) {
				t.Fatalf("unexpected read back %v (%v)", stored, d)
			}
			record, _ := localUsersReadOf(ctx, private, state.Rules, &api.Policy{})
			if got, ok := record["r1"]; tc.wantRecord != ok || tc.wantRecord && got != localUsersDigest(tc.stored) {
				t.Errorf("expected a record %v, found %v", tc.wantRecord, record)
			}
		})
	}
}

// Test_plannedKeyProblems (#234): before a write, a key of the request's
// authorized_groups not in NFC by the provider's tables is refused, also one
// of two keys that are one string in NFC, and one of a map sent as NetBird
// holds it, which the diagnostic tells to correct in NetBird. The diagnostic
// names the rule and shows no key.
func Test_plannedKeyProblems(t *testing.T) {
	for name, tc := range map[string]struct {
		groups  *map[string][]string
		kept    bool
		refused bool
	}{
		"in NFC":            {groups: &map[string][]string{"g1": {"root"}, "\u00C5": {"ops"}}},
		"no map":            {},
		"not in NFC":        {groups: &map[string][]string{"g1": {"root"}, "\u212A": {"ops"}}, refused: true},
		"two keys, one NFC": {groups: &map[string][]string{"\u00C5": {"root"}, "A\u030A": {"ops"}}, refused: true},
		"not in NFC, kept":  {groups: &map[string][]string{"\u212A": {"ops"}}, kept: true, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			rules := []api.PolicyRuleUpdate{{Name: "ok"}, {Name: "r", AuthorizedGroups: tc.groups}}
			d := plannedKeyProblems(rules, func(i int) bool { return i == 1 && tc.kept })
			if d.HasError() != tc.refused {
				t.Fatalf("expected a refusal %v, found %v", tc.refused, d)
			}
			for _, e := range d {
				if !strings.Contains(e.Detail(), "rule[1].authorized_groups") || strings.ContainsAny(e.Detail(), "\u212A\u030A\u00C5") ||
					strings.Contains(e.Detail(), "Correct the key in NetBird") != tc.kept ||
					strings.Contains(e.Detail(), "The provider did not send this policy to NetBird") == tc.kept {
					t.Errorf("unexpected diagnostic %v", e)
				}
			}
		})
	}
}

// Test_keepPlannedAuthorizedGroups (#234): after an update that kept a rule's
// map and sent NetBird's bytes, the result takes the planned map when
// NetBird answered with what was sent, so a CLI with other Unicode tables
// than the one that wrote the state gets the planned value back; a map the
// plan changed, an answer with another map, or another rule ID keeps the
// answer.
func Test_keepPlannedAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	stored := map[string][]string{"g1": {"Kate", "a"}}
	sentGroups := map[string][]string{"g1": {"\u212Aate", "a"}}
	answerGroups := map[string][]string{"g1": {"a", "\u212Aate"}}
	for name, tc := range map[string]struct {
		planned  map[string][]string
		answer   map[string][]string
		answerID string
		want     map[string][]string
	}{
		"kept, answered as sent":   {planned: stored, answer: answerGroups, answerID: "r1", want: stored},
		"kept, answered otherwise": {planned: stored, answer: map[string][]string{"g1": {"a"}}, answerID: "r1", want: map[string][]string{"g1": {"a"}}},
		"kept, other rule ID":      {planned: stored, answer: answerGroups, answerID: "r2", want: map[string][]string{"g1": {"a", "\u212Aate"}}},
		"changed":                  {planned: map[string][]string{"g1": {"a", "root"}}, answer: answerGroups, answerID: "r1", want: map[string][]string{"g1": {"a", "\u212Aate"}}},
	} {
		t.Run(name, func(t *testing.T) {
			prior := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(stored) }))
			planned := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Id = types.StringUnknown() // as a plan may leave it
				r.AuthorizedGroups = testAuthorizedGroups(tc.planned)
			}))
			result := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.Id = types.StringValue(tc.answerID)
				r.AuthorizedGroups = testAuthorizedGroups(tc.answer)
			}))
			sent := []api.PolicyRuleUpdate{{Name: "ssh", AuthorizedGroups: &sentGroups}}
			answer := &api.Policy{Rules: []api.PolicyRule{{Id: &tc.answerID, AuthorizedGroups: &tc.answer}}}
			got, d := keepPlannedAuthorizedGroups(ctx, result.Rules, sent, prior, planned, answer)
			if d.HasError() {
				t.Fatal(d)
			}
			if groups := listElementObject(got, 0).Attributes()["authorized_groups"]; !groups.Equal(testAuthorizedGroups(tc.want)) {
				t.Errorf("authorized_groups %v, expected %v", groups, tc.want)
			}
		})
	}
}

// Test_keyNotNFCWarning (#234): the plan warns, without failing, about a
// known key not in NFC by the provider's tables, naming the rule and the
// create_before_destroy remedy for a replacement, never the key.
func Test_keyNotNFCWarning(t *testing.T) {
	if d := keyNotNFCWarning(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u00C5": nil}), 0); len(d) != 0 {
		t.Errorf("expected no warning, found %v", d)
	}
	d := keyNotNFCWarning(testAuthorizedGroups(map[string][]string{"g1": {"root"}, "\u212A": {"ops"}, "A\u030A": nil}), 2)
	if len(d) != 1 || d.HasError() || !strings.Contains(d[0].Detail(), "rule[2].authorized_groups") ||
		!strings.Contains(d[0].Detail(), "create_before_destroy") || strings.ContainsAny(d[0].Detail(), "\u212A\u030A") {
		t.Errorf("unexpected diagnostics %v", d)
	}
}

// Test_policyLocalUsersReadNetBirdOrder (#243): a refresh reads a rule's
// local users exactly as NetBird holds them, byte for byte and in its order,
// whatever the state's order and whatever the record: no record backs an
// order NetBird did not store, so an index names the user NetBird holds
// there.
func Test_policyLocalUsersReadNetBirdOrder(t *testing.T) {
	ctx := context.Background()
	live := func(groups map[string][]string) *api.Policy {
		return &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
			Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
		}}}
	}
	for name, tc := range map[string]struct{ state, netbird map[string][]string }{
		"reordered":            {state: map[string][]string{"g1": {"alice", "bob"}}, netbird: map[string][]string{"g1": {"bob", "alice"}}},
		"other name":           {state: map[string][]string{"g1": {"charlie", "alice"}}, netbird: map[string][]string{"g1": {"bob", "alice"}}},
		"repeats":              {state: map[string][]string{"g1": {"root", "root", "admin"}}, netbird: map[string][]string{"g1": {"admin", "root", "root"}}},
		"NetBird's bytes":      {state: map[string][]string{"g1": {"Kate", "zed"}}, netbird: map[string][]string{"g1": {"zed", "\u212Aate"}}},
		"one group reordered":  {state: map[string][]string{"g1": {"a", "b"}, "g2": {"x", "y"}}, netbird: map[string][]string{"g1": {"b", "a"}, "g2": {"x", "y"}}},
		"no prior (an import)": {netbird: map[string][]string{"g1": {"root", "admin"}}},
	} {
		t.Run(name, func(t *testing.T) {
			data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				if tc.state != nil {
					r.AuthorizedGroups = testAuthorizedGroups(tc.state)
				}
			}))
			// A record of the state's order, as an update NetBird did not
			// store once left, changes nothing.
			private := fakePrivate{}
			saveLocalUsersRead(ctx, private, live(tc.state), data.Rules)
			policy := live(tc.netbird)
			if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
				t.Fatal(d)
			}
			got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
			if want := testAuthorizedGroups(tc.netbird); !got.Equal(want) {
				t.Errorf("expected %v, found %v", want, got)
			}
		})
	}
	// A rule NetBird holds no map for keeps its stored {}.
	data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{}) }))
	policy := live(nil)
	policy.Rules[0].AuthorizedGroups = nil
	if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
		t.Fatal(d)
	}
	if got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map); got.IsNull() {
		t.Error("expected the stored {} kept")
	}
}

// Test_localUsersRecord_otherWriter (#243 review round 3): Terraform keeps
// the private state across provider versions, and a build before this
// record wrote policy_local_users_read with the names sorted, next to a
// binding of this branch's earlier builds that survives its writes. Those
// keys are never read, so an earlier record cannot validate with another
// writer's binding; the record of this build holds both parts and stays
// what it described; a save clears the earlier keys.
func Test_localUsersRecord_otherWriter(t *testing.T) {
	ctx := context.Background()
	groups := func(users ...string) *map[string][]string { return &map[string][]string{"g1": users} }
	state := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
		r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"bob", "alice"}})
	})).Rules
	// Another client reordered the names after the plan.
	live := &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: groups("alice", "bob")}}}
	legacyRead, _ := json.Marshal(map[string]string{"r1": localUsersSetDigest(live.Rules[0].AuthorizedGroups)})
	legacyState, _ := json.Marshal(localUsersStateRecord(ctx, state))
	private := fakePrivate{"policy_local_users_read": legacyRead, "policy_local_users_state": legacyState}
	if record, _ := localUsersReadOf(ctx, private, state, live); len(record) != 0 {
		t.Errorf("expected an earlier record next to a binding not trusted, found %v", record)
	}
	// A record of this build, written before an older build applied a
	// description: it still holds the order NetBird had, so the reorder
	// tells.
	testRecordLocalUsers(t, private, &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: groups("bob", "alice")}}}, state)
	if record, _ := localUsersReadOf(ctx, private, state, live); record["r1"] != localUsersDigest(groups("bob", "alice")) || record["r1"] == localUsersDigest(live.Rules[0].AuthorizedGroups) {
		t.Errorf("expected the record of NetBird's earlier order, found %v", record)
	}
	if d := saveLocalUsersRead(ctx, private, live, state); d.HasError() {
		t.Fatal(d)
	}
	for _, key := range legacyLocalUsersKeys {
		if len(private[key]) != 0 {
			t.Errorf("expected %s cleared", key)
		}
	}
}

// Test_localUsersOrderNotStored (#243): the warning names the rules' maps,
// no group, and tells that the plan shows the reorder again and how to
// clear it.
func Test_localUsersOrderNotStored(t *testing.T) {
	var d diag.Diagnostics
	localUsersOrderNotStored(&d, nil)
	if len(d) != 0 {
		t.Fatalf("expected no warning, found %v", d)
	}
	localUsersOrderNotStored(&d, []path.Path{path.Root("rule").AtListIndex(0).AtName("authorized_groups"), path.Root("rule").AtListIndex(2).AtName("authorized_groups")})
	if len(d) != 1 || d.HasError() || d[0].Summary() != "Order not stored: netbird_policy rule[0].authorized_groups, rule[2].authorized_groups" {
		t.Fatalf("unexpected diagnostics %v", d)
	}
	for _, want := range []string{"NetBird ignores a change of only the order", "  - rule[2].authorized_groups", "shows the reorder again",
		"change the order together with another attribute", "use NetBird's order in the configuration"} {
		if !strings.Contains(d[0].Detail(), want) {
			t.Errorf("expected the detail to hold %q: %s", want, d[0].Detail())
		}
	}
}

// Test_reorderedLocalUsers: an update that sends a group's names in another
// order is found, and warned about when NetBird kept the previous order,
// once per rule, by a path without the group.
func Test_reorderedLocalUsers(t *testing.T) {
	rule := func(groups map[string][]string) api.PolicyRule {
		return api.PolicyRule{Id: ptr("r1"), AuthorizedGroups: &groups}
	}
	live := &api.Policy{Rules: []api.PolicyRule{rule(map[string][]string{"g1": {"a", "b"}, "g2": {"x", "y"}, "g3": {"m"}, "g4": {"p", "q"}})}}
	// g3 changes its names and g4 is sent as NetBird holds it: neither is
	// a reorder.
	// The request carries no rule ID, as the plan leaves it unknown: the
	// rule is taken by the prior state's ID.
	sent := []api.PolicyRuleUpdate{{AuthorizedGroups: &map[string][]string{"g1": {"b", "a"}, "g2": {"y", "x"}, "g3": {"m", "n"}, "g4": {"p", "q"}}}}
	reordered := reorderedLocalUsers(sent, []string{"r1"}, live)
	if len(reordered) != 2 || reordered[0].key != "g1" || reordered[1].key != "g2" {
		t.Fatalf("expected g1 and g2 reordered, found %+v", reordered)
	}
	kept := keptLocalUsersOrder(reordered, live)
	if len(kept) != 1 || kept[0].String() != "rule[0].authorized_groups" {
		t.Errorf("expected one path without the group, found %v", kept)
	}
	stored := &api.Policy{Rules: []api.PolicyRule{rule(map[string][]string{"g1": {"b", "a"}, "g2": {"y", "x"}})}}
	if kept := keptLocalUsersOrder(reordered, stored); len(kept) != 0 {
		t.Errorf("expected nothing kept, found %v", kept)
	}
	// A rule without a prior ID (a new one) or a map is left out.
	if got := reorderedLocalUsers([]api.PolicyRuleUpdate{{AuthorizedGroups: sent[0].AuthorizedGroups}, {}}, []string{"", "r1"}, live); len(got) != 0 {
		t.Errorf("expected nothing, found %+v", got)
	}
}

// Test_localUsersBound (#243): the records of a rule count only while the
// prior state holds the map they were written with, byte for byte, or as
// the exact NFC of the bytes NetBird holds there; another order, another
// name, or a form the provider's tables do not give, leaves the rule
// unrecorded.
func Test_localUsersBound(t *testing.T) {
	ctx := context.Background()
	rules := func(users ...string) types.List {
		return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": users})
		})).Rules
	}
	ivan, petr := "\u0438\u0432\u0430\u043d", "\u043f\u0435\u0442\u0440"
	for name, tc := range map[string]struct {
		written []string // as written to the state
		prior   []string // as the state holds it now
		live    []string // as NetBird holds it now
		want    bool
	}{
		"as written":        {written: []string{ivan, petr}, prior: []string{ivan, petr}, live: []string{ivan, petr}, want: true},
		"reordered":         {written: []string{ivan, petr}, prior: []string{petr, ivan}, live: []string{ivan, petr}},
		"other name":        {written: []string{"alice", "bob"}, prior: []string{"carol", "bob"}, live: []string{"alice", "bob"}},
		"accents reordered": {written: []string{"Jos\u00e9", "Jos\u00e8"}, prior: []string{"Jos\u00e8", "Jos\u00e9"}, live: []string{"Jos\u00e9", "Jos\u00e8"}},
		"han reordered":     {written: []string{"\u5c71\u7530", "\u4f50\u85e4"}, prior: []string{"\u4f50\u85e4", "\u5c71\u7530"}, live: []string{"\u5c71\u7530", "\u4f50\u85e4"}},
		"Terraform's NFC":   {written: []string{"\u212Aate", "root"}, prior: []string{"Kate", "root"}, live: []string{"\u212Aate", "root"}, want: true},
		// The state is the exact NFC of what was written: bound, and the
		// record then tells NetBird's change after the plan.
		"NFC, NetBird changed since": {written: []string{"\u212Aate", "root"}, prior: []string{"Kate", "root"}, live: []string{"Kate", "root"}, want: true},
		// The state holds the bytes written, not their NFC.
		"bytes written, NetBird changed since": {written: []string{"\u212Aate", "root"}, prior: []string{"\u212Aate", "root"}, live: []string{"carol", "root"}, want: true},
		"NFC, moved":                           {written: []string{"root", "\u212Aate"}, prior: []string{"Kate", "root"}, live: []string{"root", "\u212Aate"}},
		// D and C are one string in NFC from Unicode 16 on: a state that
		// holds D for C written is not the state written.
		"D for C": {written: []string{"dev\U000105c9", "bob"}, prior: []string{"dev\U000105d2\u0307", "bob"}, live: []string{"dev\U000105c9", "bob"}},
		// Characters the provider's tables do not assign count by their
		// bytes, not only by their position.
		"unassigned, reordered": {written: []string{"a\u0378", "b\u0378"}, prior: []string{"b\u0378", "a\u0378"}, live: []string{"a\u0378", "b\u0378"}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := testBinding(localUsersStateRecord(ctx, rules(tc.written...)))
			if err != nil {
				t.Fatal(err)
			}
			private := fakePrivate{policyLocalUsersRecordKey: raw}
			live := &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"g1": tc.live}}}}
			bound, d := localUsersBound(ctx, private, rules(tc.prior...), live)
			if d.HasError() || bound["r1"] != tc.want {
				t.Errorf("expected bound %v, found %v (%v)", tc.want, bound, d)
			}
		})
	}
	// A key: the state holds the NFC of NetBird's key.
	keyed := func(key string) types.List {
		return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{key: {"root"}})
		})).Rules
	}
	raw, _ := testBinding(localUsersStateRecord(ctx, keyed("\u212Aey")))
	live := &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"\u212Aey": {"root"}}}}}
	if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: raw}, keyed("Key"), live); !bound["r1"] {
		t.Error("expected the NFC of NetBird's key bound")
	}
	// D for the C written and held: the provider's NFC takes them for one,
	// the state does not.
	raw, _ = testBinding(localUsersStateRecord(ctx, keyed("dev\U000105c9")))
	live = &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"dev\U000105c9": {"root"}}}}}
	if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: raw}, keyed("dev\U000105d2\u0307"), live); bound["r1"] {
		t.Error("expected a key D for C unbound")
	}
	// A key the state holds beside another form of it NetBird holds is not
	// replaced by NetBird's: that would merge two keys of the state.
	raw, _ = testBinding(localUsersStateRecord(ctx, testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
		r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"\u212Ax": {"b"}})
	})).Rules))
	live = &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"\u212Ax": {"b"}}}}}
	two := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
		r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"\u212Ax": {"a"}, "Kx": {"b"}})
	})).Rules
	for range 20 { // map order decides which key a merge would keep
		if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: raw}, two, live); bound["r1"] {
			t.Fatal("expected a state with two forms of NetBird's key unbound")
		}
	}
	// Two keys NetBird holds that the CLI merged: the map written has no
	// exact NFC, and a state that holds one of them is not it.
	merged := map[string][]string{"Kx": {"root"}, "\u212Ax": {"ops"}}
	both := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(merged) })).Rules
	raw, _ = testBinding(localUsersStateRecord(ctx, both))
	live = &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &merged}}}
	for _, names := range []string{"root", "ops"} {
		if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: raw}, keyed("Kx"), live); bound["r1"] {
			t.Errorf("expected a merged key holding %s unbound", names)
		}
		keyed = func(key string) types.List {
			return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{key: {"ops"}})
			})).Rules
		}
	}
	// A build with Unicode 15 tables wrote D, which it does not compose, and
	// a CLI with newer tables holds C: the exact NFC of NetBird's D by this
	// build's tables, so the state is the one written.
	if norm.Version >= "16" {
		d := localUsersStateDigest(&map[string][]string{"g1": {"dev\U000105d2\u0307", "bob"}})
		raw, _ = testBinding(map[string]localUsersStateDigests{"r1": {Bytes: d, NFC: d}})
		live = &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"g1": {"dev\U000105d2\u0307", "bob"}}}}}
		private := fakePrivate{policyLocalUsersRecordKey: raw}
		if bound, _ := localUsersBound(ctx, private, rules("dev\U000105c9", "bob"), live); !bound["r1"] {
			t.Error("expected the CLI's NFC of the D written bound")
		}
		if bound, _ := localUsersBound(ctx, private, rules("bob", "dev\U000105c9"), live); bound["r1"] {
			t.Error("expected the CLI's NFC of the D written, reordered, unbound")
		}
	}
	// A record of another version counts as absent, also one that would
	// bind.
	other, _ := testBinding(localUsersStateRecord(ctx, rules("a")))
	other = []byte(strings.Replace(string(other), fmt.Sprintf(`"version":%d`, localUsersRecordVersion), `"version":99`, 1))
	live = &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"g1": {"a"}}}}}
	if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: other}, rules("a"), live); bound["r1"] || !strings.Contains(string(other), "99") {
		t.Error("expected a record of another version absent")
	}
	// A record a build wrote before the binding counts as absent, also one
	// in the format of an unreleased build.
	for _, old := range []string{"", `{"tables":"15.0.0/15.0.0","rules":{"r1":{"nfc":"x","skeleton":"y"}}}`, `{"r1":{"bytes":"x","nfc":"y"}}`,
		`{"version":2,"rules":{"r1":{"read":"x","bytes":"y"}}}`} {
		if bound, _ := localUsersBound(ctx, fakePrivate{policyLocalUsersRecordKey: []byte(old)}, rules("a"), live); bound["r1"] {
			t.Errorf("expected %q to count as absent", old)
		}
	}
}

// Test_saveLocalUsersRead_binding (#243): a rule is bound only while its
// state holds NetBird's map in NetBird's order, byte for byte or as the
// exact NFC of NetBird's bytes; a state in another order, as "Order not
// stored" leaves it, is recorded unbound, so no record backs it.
func Test_saveLocalUsersRead_binding(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		state, netbird map[string][]string
		want           bool
	}{
		"NetBird's order":        {state: map[string][]string{"g1": {"bob", "alice"}}, netbird: map[string][]string{"g1": {"bob", "alice"}}, want: true},
		"order not stored":       {state: map[string][]string{"g1": {"alice", "bob"}}, netbird: map[string][]string{"g1": {"bob", "alice"}}},
		"one group of two":       {state: map[string][]string{"g1": {"a", "b"}, "g2": {"x", "y"}}, netbird: map[string][]string{"g1": {"a", "b"}, "g2": {"y", "x"}}},
		"NFC of NetBird's bytes": {state: map[string][]string{"g1": {"Kate", "root"}}, netbird: map[string][]string{"g1": {"\u212Aate", "root"}}, want: true},
		"NFC, other order":       {state: map[string][]string{"g1": {"root", "Kate"}}, netbird: map[string][]string{"g1": {"\u212Aate", "root"}}},
		"other name":             {state: map[string][]string{"g1": {"carol"}}, netbird: map[string][]string{"g1": {"bob"}}},
		"{} for none":            {state: map[string][]string{}, want: true},
		"none":                   {want: true},
		"none in the state":      {netbird: map[string][]string{"g1": {"bob"}}},
		"a key NetBird does not": {state: map[string][]string{"g1": {"bob"}, "g2": {"x"}}, netbird: map[string][]string{"g1": {"bob"}}},
		"NetBird's key, its NFC": {state: map[string][]string{"Key": {"root"}}, netbird: map[string][]string{"\u212Aey": {"root"}}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			state := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = types.MapNull(types.ListType{ElemType: types.StringType})
				if tc.state != nil {
					r.AuthorizedGroups = testAuthorizedGroups(tc.state)
				}
			})).Rules
			live := &api.Policy{Rules: []api.PolicyRule{{Id: ptr("r1")}}}
			if tc.netbird != nil {
				live.Rules[0].AuthorizedGroups = &tc.netbird
			}
			private := fakePrivate{}
			if d := saveLocalUsersRead(ctx, private, live, state); d.HasError() {
				t.Fatal(d)
			}
			if bound, _ := localUsersBound(ctx, private, state, live); bound["r1"] != tc.want {
				t.Errorf("expected bound %v, found %v", tc.want, bound)
			}
		})
	}
}
