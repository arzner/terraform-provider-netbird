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
	"slices"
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
		stored     map[string][]string  // the map in the state; nil stores none
		read       *map[string][]string // the map the refresh recorded, if not stored
		boundTo    map[string][]string  // the state the record was written with, if not the stored one
		planned    types.Map
		config     *types.Map // the map the configuration sets; nil leaves it out
		liveRuleID string
		live       map[string][]string
		wantGets   int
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
		// After "Order not stored" the state holds the configured order of
		// NetBird's names, which an update of another attribute stores;
		// with other bytes than NetBird's, the names go in NetBird's order.
		"kept, order not stored": {stored: map[string][]string{"g1": {"root", "admin"}}, read: &map[string][]string{"g1": {"admin", "root"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}}),
			live:    map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root", "admin"}}},
		"kept, order not stored, name in another Unicode form": {stored: map[string][]string{"g1": {"Kate", "root"}}, read: &map[string][]string{"g1": {"root", "\u212Aate"}},
			planned: testAuthorizedGroups(map[string][]string{"g1": {"Kate", "root"}}),
			live:    map[string][]string{"g1": {"root", "\u212Aate"}}, wantGets: 1, wantSent: map[string][]string{"g1": {"root", "\u212Aate"}}},
		// The record was written with another state, as before a downgrade:
		// the update asks for a refresh, unless the state could not match
		// it anyway, as the CLI merged two keys NetBird holds.
		"kept, record of another state": {stored: map[string][]string{"g1": {"root", "admin"}}, read: &map[string][]string{"g1": {"admin", "root"}},
			boundTo: map[string][]string{"g1": {"admin", "root"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}}),
			live: map[string][]string{"g1": {"admin", "root"}}, wantGets: 1, wantError: "Policy not recorded"},
		"kept, keys merged by the CLI": {stored: map[string][]string{"g1": {"root"}}, read: &map[string][]string{"g1": {"root"}, "g9": {"ops"}},
			boundTo: map[string][]string{"g1": {"root"}, "g9": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			live: map[string][]string{"g1": {"root"}, "g9": {"ops"}}, wantGets: 1, wantError: "Ambiguous authorized_groups keys in NetBird"},
		"kept, keys merged by the CLI, changed since": {stored: map[string][]string{"g1": {"root"}}, read: &map[string][]string{"g1": {"root"}, "g9": {"ops"}},
			boundTo: map[string][]string{"g1": {"root"}, "g9": {"ops"}}, planned: testAuthorizedGroups(map[string][]string{"g1": {"root"}}),
			live: map[string][]string{"g1": {"root"}, "g9": {"ops", "dev"}}, wantGets: 1, wantError: "Policy not recorded"},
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
			if d := saveLocalUsersRead(ctx, private, &api.Policy{Rules: []api.PolicyRule{readRule}}, boundTo); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.UpdateResponse{State: state}
			r.update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, private, &resp)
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
		"names per key differ, kept": {live: map[string][]string{"g1": {"root"}, "g2": {"ops", "dev"}},
			stored: map[string][]string{"g1": {"root"}, "g2": {"ops"}}, refused: true, summary: "Ambiguous authorized_groups keys in NetBird"},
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
		"prior not composed by Terraform": {prior: &map[string][]string{"g1": {"zed", "Jose\u0301"}}, live: []string{"Jose\u0301", "zed"}, want: []string{"zed", "Jose\u0301"}},
		"no prior, NetBird's order":       {live: []string{"\u212Aate", "root"}, want: []string{"\u212Aate", "root"}},
		"no prior, one name":              {live: []string{"Jose\u0301"}, want: []string{"Jose\u0301"}},
		"prior with other names":          {prior: &map[string][]string{"g1": {"admin"}}, live: []string{"\u212Aate", "root"}, want: []string{"\u212Aate", "root"}},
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
		"recorded without the state": {read: &map[string][]string{"g1": {"root"}}, stored: map[string][]string{"g1": {"root"}},
			live: map[string][]string{"g1": {"root"}}, recorded: true, unbound: true, want: "Policy not recorded"},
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
				if d := saveLocalUsersRead(ctx, private, policy(*tc.read), written.Rules); d.HasError() {
					t.Fatal(d)
				}
				if tc.unbound {
					delete(private, policyLocalUsersStateKey)
				}
			}
			record, _, d := localUsersReadOf(ctx, private, prior.Rules, policy(tc.live))
			if d.HasError() {
				t.Fatal(d)
			}
			rules := []api.PolicyRuleUpdate{{Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh}}
			if tc.request != nil {
				rules[0].AuthorizedGroups = &tc.request
			}
			var diags diag.Diagnostics
			planned := prior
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
	for _, key := range []string{policyLocalUsersReadKey, policyLocalUsersOrderKey, policyLocalUsersStateKey} {
		if raw := string(private[key]); raw == "" || strings.Contains(raw, "Kate") || strings.Contains(raw, "g1") {
			t.Errorf("the record %s is missing or shows a name or a group: %s", key, raw)
		}
	}
	if d := saveLocalUsersRead(context.Background(), private, nil, written.Rules); d.HasError() || len(private[policyLocalUsersReadKey]) != 0 || len(private[policyLocalUsersStateKey]) != 0 {
		t.Errorf("expected the record removed, found %q (%v)", private[policyLocalUsersReadKey], d)
	}
}

// Test_localUsersInPriorOrder (#234, #243): the prior order when prior
// holds the same names byte for byte, NetBird's otherwise; the names are
// NetBird's bytes.
func Test_localUsersInPriorOrder(t *testing.T) {
	for _, tc := range []struct {
		prior, live, want []string
	}{
		{[]string{"Kate", "\u212Aate"}, []string{"\u212Aate", "Kate"}, []string{"Kate", "\u212Aate"}},
		{[]string{"\u212Aate", "Kate"}, []string{"Kate", "\u212Aate"}, []string{"\u212Aate", "Kate"}},
		{[]string{"root", "admin"}, []string{"admin", "root"}, []string{"root", "admin"}},
		{[]string{"root", "root", "admin"}, []string{"admin", "root", "root"}, []string{"root", "root", "admin"}},
		// No prior (an import): NetBird's order.
		{nil, []string{"root", "\u212Aate", "admin"}, []string{"root", "\u212Aate", "admin"}},
		{[]string{"root"}, []string{}, []string{}},
		// Other names: NetBird's order, so an index names the user NetBird
		// holds there. [charlie, alice] in the state, NetBird [bob, alice]:
		// ignore_changes on index 0 keeps bob instead of planning
		// [alice, alice].
		{[]string{"charlie", "alice"}, []string{"bob", "alice"}, []string{"bob", "alice"}},
		{[]string{"root"}, []string{"admin", "root"}, []string{"admin", "root"}},
		{[]string{"root", "admin"}, []string{"admin", "root", "root"}, []string{"admin", "root", "root"}},
		// A name prior holds in another form, one in the provider's NFC but
		// not in the CLI's, is another name: it is not matched in NFC.
		{[]string{"Kate", "zed"}, []string{"zed", "\u212Aate"}, []string{"zed", "\u212Aate"}},
		{[]string{"zed", "Kate"}, []string{"\u212Aate", "zed"}, []string{"\u212Aate", "zed"}},
	} {
		if got := localUsersInPriorOrder(tc.prior, tc.live); !slices.Equal(got, tc.want) {
			t.Errorf("localUsersInPriorOrder(%+q, %+q) = %+q, expected %+q", tc.prior, tc.live, got, tc.want)
		}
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

// Test_Policy_recordLocalUsersWritten (#234): after a write the policy is
// read back, and its local user names are recorded only when the read back
// holds what the write answered; otherwise the record is removed, so the next
// update without a refresh refuses.
func Test_Policy_recordLocalUsersWritten(t *testing.T) {
	ctx := context.Background()
	written := &api.Policy{Id: ptr("p1"), Rules: []api.PolicyRule{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"g1": {"root", "admin"}}}}}
	for name, tc := range map[string]struct {
		stored     *map[string][]string // what the read back answers; nil fails it
		wantRecord bool
	}{
		"read back as written": {stored: &map[string][]string{"g1": {"root", "admin"}}, wantRecord: true},
		// An update that only reordered the names, which NetBird does not
		// store: the order NetBird kept is recorded (#243).
		"order not stored":  {stored: &map[string][]string{"g1": {"admin", "root"}}, wantRecord: true},
		"changed meanwhile": {stored: &map[string][]string{"g1": {"admin"}}},
		"read fails":        {},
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
			private := fakePrivate{policyLocalUsersReadKey: []byte(`{"r1":"old"}`)}
			state := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"root", "admin"}})
			}))
			if d := r.recordLocalUsersWritten(ctx, private, written, state.Rules); d.HasError() {
				t.Fatal(d)
			}
			record, _, _ := localUsersReadOf(ctx, private, state.Rules, &api.Policy{})
			if tc.wantRecord != (record != nil) || tc.wantRecord && record["r1"] != localUsersDigest(tc.stored) {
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

// Test_policyLocalUsersReadInNetBirdOrder (#243): a refresh keeps the
// state's order of a rule's local users only while the record of the last
// refresh or write holds NetBird's order; otherwise it reads NetBird's.
func Test_policyLocalUsersReadInNetBirdOrder(t *testing.T) {
	ctx := context.Background()
	live := func(users ...string) *api.Policy {
		groups := map[string][]string{"g1": users}
		return &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
			Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g2"}}, AuthorizedGroups: &groups,
		}}}
	}
	state := func(users ...string) types.List {
		return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": users})
		})).Rules
	}
	for name, tc := range map[string]struct {
		record  *api.Policy
		boundTo types.List // the state the record was written with, if not the prior one
		want    []string
	}{
		// "Order not stored": the record holds NetBird's order.
		"record of NetBird's order": {record: live("bob", "alice"), want: []string{"alice", "bob"}},
		// Another client reordered the names after the last refresh.
		"reordered outside": {record: live("alice", "bob"), want: []string{"bob", "alice"}},
		"no record":         {want: []string{"bob", "alice"}},
		// A provider that does not know the record changed the state after
		// it was written, as a downgrade does: it no longer backs the
		// state's order.
		"record of another state": {record: live("bob", "alice"), boundTo: state("bob", "alice"), want: []string{"bob", "alice"}},
	} {
		t.Run(name, func(t *testing.T) {
			private := fakePrivate{}
			if tc.record != nil {
				bound := tc.boundTo
				if bound.IsNull() {
					bound = state("alice", "bob")
				}
				saveLocalUsersRead(ctx, private, tc.record, bound)
			}
			data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
				r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"alice", "bob"}})
			}))
			policy := live("bob", "alice")
			if d := policyLocalUsersReadInNetBirdOrder(ctx, private, policy, &data); d.HasError() {
				t.Fatal(d)
			}
			if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
				t.Fatal(d)
			}
			got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
			if want := testAuthorizedGroups(map[string][]string{"g1": tc.want}); !got.Equal(want) {
				t.Errorf("expected %v, found %v", want, got)
			}
		})
	}
	// A rule NetBird holds no map for keeps its stored {}.
	data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) { r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{}) }))
	policy := live()
	policy.Rules[0].AuthorizedGroups = nil
	if d := policyLocalUsersReadInNetBirdOrder(ctx, fakePrivate{}, policy, &data); d.HasError() {
		t.Fatal(d)
	}
	if got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map); got.IsNull() {
		t.Error("expected the stored {} kept")
	}
}

// Test_policyLocalUsersReadInNetBirdOrder_byGroup: the record backs each
// group's order on its own: a group another client reordered is read in
// NetBird's order, while one whose reorder NetBird did not store keeps the
// state's.
func Test_policyLocalUsersReadInNetBirdOrder_byGroup(t *testing.T) {
	ctx := context.Background()
	policy := func(groups map[string][]string) *api.Policy {
		return &api.Policy{Id: ptr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
			Id: ptr("r1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			Sources: &[]api.GroupMinimum{{Id: "g1"}, {Id: "g2"}}, Destinations: &[]api.GroupMinimum{{Id: "g3"}}, AuthorizedGroups: &groups,
		}}}
	}
	private := fakePrivate{}
	// The last write: g1 reordered to [a, b], which NetBird did not store;
	// g2 as written.
	data := testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
		r.Sources = testStringList("g1", "g2")
		r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": {"a", "b"}, "g2": {"x", "y"}})
	}))
	saveLocalUsersRead(ctx, private, policy(map[string][]string{"g1": {"b", "a"}, "g2": {"x", "y"}}), data.Rules)
	// Since then another client reordered g2.
	live := policy(map[string][]string{"g1": {"b", "a"}, "g2": {"y", "x"}})
	if d := policyLocalUsersReadInNetBirdOrder(ctx, private, live, &data); d.HasError() {
		t.Fatal(d)
	}
	if d := policyAPIToTerraform(ctx, live, &data); d.HasError() {
		t.Fatal(d)
	}
	got, _ := listElementObject(data.Rules, 0).Attributes()["authorized_groups"].(types.Map)
	if want := testAuthorizedGroups(map[string][]string{"g1": {"a", "b"}, "g2": {"y", "x"}}); !got.Equal(want) {
		t.Errorf("expected %v, found %v", want, got)
	}
	if raw := string(private[policyLocalUsersOrderKey]); strings.Contains(raw, "g1") || strings.Contains(raw, "\"a\"") {
		t.Errorf("the order record holds a name in clear: %s", raw)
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
	sent := []api.PolicyRuleUpdate{{Id: ptr("r1"), AuthorizedGroups: &map[string][]string{"g1": {"b", "a"}, "g2": {"y", "x"}, "g3": {"m", "n"}, "g4": {"p", "q"}}}}
	reordered := reorderedLocalUsers(sent, live)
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
	// A rule without an ID (a new one) or a map is left out.
	if got := reorderedLocalUsers([]api.PolicyRuleUpdate{{AuthorizedGroups: sent[0].AuthorizedGroups}, {Id: ptr("r1")}}, live); len(got) != 0 {
		t.Errorf("expected nothing, found %+v", got)
	}
}

// Test_localUsersStateDigest (#243): the digest binding the records to the
// state holds the order of keys' names and survives Terraform's NFC, also
// by other tables, but not a reorder or another name.
func Test_localUsersStateDigest(t *testing.T) {
	ctx := context.Background()
	digest := func(groups map[string][]string) string {
		t.Helper()
		d, ok := localUsersStateDigest(ctx, testAuthorizedGroups(groups), localUsersStateString)
		if !ok {
			t.Fatal("expected a digest")
		}
		return d
	}
	long := "e" + strings.Repeat("\u0301", 31)
	same := [][2]map[string][]string{
		{{"g1": {"\u212Aate", "root"}}, {"g1": {"Kate", "root"}}},
		{{"g1": {"e\u0301"}}, {"g1": {"\u00e9"}}},
		// A CLI with other tables may change these: only their position counts.
		{{"g1": {"dev\u0378", "root"}}, {"g1": {"dev\u0379", "root"}}},
		{{"g1": {long}}, {"g1": {"x\u0379"}}},
		{{"\u212Aey": {"root"}}, {"Key": {"root"}}},
		// Two keys that take one form: the digest does not depend on
		// which one a map visits first.
		{{"dev\u0378": {"a"}, "dev\u0379": {"b"}}, {"dev\u0379": {"a"}, "dev\u0378": {"b"}}},
	}
	for _, c := range same {
		if digest(c[0]) != digest(c[1]) {
			t.Errorf("expected one digest for %+q and %+q", c[0], c[1])
		}
	}
	differ := [][2]map[string][]string{
		{{"g1": {"alice", "bob"}}, {"g1": {"bob", "alice"}}},
		{{"g1": {"dev\u0378", "root"}}, {"g1": {"root", "dev\u0378"}}},
		{{"g1": {"alice"}}, {"g1": {"bob"}}},
		{{"g1": {"alice"}}, {"g2": {"alice"}}},
		{{"g1": {}}, nil},
	}
	for _, c := range differ {
		if digest(c[0]) == digest(c[1]) {
			t.Errorf("expected other digests for %+q and %+q", c[0], c[1])
		}
	}
	colliding := map[string][]string{"dev\u0378": {"a"}, "dev\u0379": {"b"}}
	first := digest(colliding)
	for range 20 {
		if digest(colliding) != first {
			t.Fatal("expected a stable digest")
		}
	}
	if _, ok := localUsersStateDigest(ctx, types.MapUnknown(types.ListType{ElemType: types.StringType}), localUsersStateString); ok {
		t.Error("expected no digest of an unknown map")
	}
}

// Test_localUsersSkeleton (#243): the skeleton two provider builds with
// other Unicode tables agree on: the forms Terraform may hold of one string
// share it, another order or another ASCII letter does not.
func Test_localUsersSkeleton(t *testing.T) {
	for _, c := range [][2]string{
		{"\u212Aate", "Kate"},
		{"e\u0301", "\u00e9"},
		{"dev\U000105d2\u0307", "dev\U000105c9"},
		{"e" + strings.Repeat("\u0301", 31), "e" + strings.Repeat("\u0301", 30) + "\u034f\u0301"},
		// A character the provider's tables do not assign, which newer ones
		// may decompose into two.
		{"dev\u0378", "dev\u0378\u0307"},
	} {
		if localUsersSkeleton(c[0]) != localUsersSkeleton(c[1]) {
			t.Errorf("expected one skeleton for %+q and %+q", c[0], c[1])
		}
	}
	for _, c := range [][2]string{{"alice", "bob"}, {"Kate", "Mate"}, {"ab", "ba"}} {
		if localUsersSkeleton(c[0]) == localUsersSkeleton(c[1]) {
			t.Errorf("expected other skeletons for %+q and %+q", c[0], c[1])
		}
	}
}

// Test_localUsersBound_otherTables (#243): a record written by a provider
// build with other Unicode tables is compared by the skeleton, so switching
// builds keeps it, while a reorder still does not.
func Test_localUsersBound_otherTables(t *testing.T) {
	ctx := context.Background()
	rules := func(users ...string) types.List {
		return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": users})
		})).Rules
	}
	written := localUsersStateRecord(ctx, rules("dev\U000105d2\u0307", "root"))
	written.Tables = "other"
	for name, tc := range map[string]struct {
		prior types.List
		want  bool
	}{
		"same map, other form":  {prior: rules("dev\U000105c9", "root"), want: true},
		"same map, other order": {prior: rules("root", "dev\U000105c9")},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(written)
			if err != nil {
				t.Fatal(err)
			}
			private := fakePrivate{policyLocalUsersStateKey: raw}
			bound, d := localUsersBound(ctx, private, tc.prior)
			if d.HasError() || bound["r1"] != tc.want {
				t.Errorf("expected bound %v, found %v (%v)", tc.want, bound, d)
			}
		})
	}
}

// Test_localUsersBound_sameTables: a record the provider's tables wrote is
// compared in NFC, which tells apart names the skeleton does not.
func Test_localUsersBound_sameTables(t *testing.T) {
	ctx := context.Background()
	rules := func(users ...string) types.List {
		return testPolicyModel("p", testPolicyRule(t, func(r *PolicyRuleModel) {
			r.AuthorizedGroups = testAuthorizedGroups(map[string][]string{"g1": users})
		})).Rules
	}
	raw, err := json.Marshal(localUsersStateRecord(ctx, rules("\u0438\u0432\u0430\u043d", "\u043f\u0435\u0442\u0440")))
	if err != nil {
		t.Fatal(err)
	}
	private := fakePrivate{policyLocalUsersStateKey: raw}
	for prior, want := range map[*types.List]bool{
		ptr(rules("\u0438\u0432\u0430\u043d", "\u043f\u0435\u0442\u0440")): true,
		ptr(rules("\u043f\u0435\u0442\u0440", "\u0438\u0432\u0430\u043d")): false,
	} {
		if bound, d := localUsersBound(ctx, private, *prior); d.HasError() || bound["r1"] != want {
			t.Errorf("expected bound %v, found %v (%v)", want, bound, d)
		}
	}
}
