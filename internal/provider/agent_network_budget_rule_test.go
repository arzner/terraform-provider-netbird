// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_agentNetworkBudgetRuleAPIToTerraform(t *testing.T) {
	ctx := context.Background()
	rule := &api.AgentNetworkBudgetRule{
		Id: "ainbud_1", Name: "contractors", Enabled: true,
		TargetGroups: []string{"g2", "g1"},
		Limits: api.AgentNetworkPolicyLimits{
			TokenLimit:  api.AgentNetworkPolicyTokenLimit{Enabled: true, UserCap: 1000, WindowSeconds: 86400},
			BudgetLimit: api.AgentNetworkPolicyBudgetLimit{GroupCapUsd: 2.5, WindowSeconds: 2592000},
		},
	}
	var data AgentNetworkBudgetRuleModel
	if d := agentNetworkBudgetRuleAPIToTerraform(ctx, rule, &data); d.HasError() {
		t.Fatal(d)
	}
	if data.Id.ValueString() != "ainbud_1" || data.Name.ValueString() != "contractors" || !data.Enabled.ValueBool() {
		t.Errorf("unexpected scalars: %+v", data)
	}
	// The server keeps the given order; nil targets read as [].
	if !data.TargetGroups.Equal(types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2"), types.StringValue("g1")})) {
		t.Errorf("unexpected target_groups %v", data.TargetGroups)
	}
	if !data.TargetUsers.Equal(types.ListValueMust(types.StringType, []attr.Value{})) {
		t.Errorf("expected empty target_users, found %v", data.TargetUsers)
	}
	token := data.TokenLimit.Attributes()
	if !token["enabled"].Equal(types.BoolValue(true)) || !token["user_cap"].Equal(types.Int64Value(1000)) ||
		!token["window_seconds"].Equal(types.Int64Value(86400)) {
		t.Errorf("unexpected token_limit %v", data.TokenLimit)
	}
	if !data.BudgetLimit.Attributes()["group_cap_usd"].Equal(types.Float64Value(2.5)) {
		t.Errorf("unexpected budget_limit %v", data.BudgetLimit)
	}
}

// The update replaces the whole rule: the server starts from an empty one,
// so an enabled flag or a target list left out of the request would be
// reset. Every field is sent, the empty lists too.
func Test_agentNetworkBudgetRuleRequest(t *testing.T) {
	ctx := context.Background()
	token, budget, _ := agentNetworkLimitsToTerraform(ctx, api.AgentNetworkPolicyLimits{
		TokenLimit: api.AgentNetworkPolicyTokenLimit{Enabled: true, GroupCap: 5, WindowSeconds: 60},
	})
	data := AgentNetworkBudgetRuleModel{
		Name:         types.StringValue("r"),
		Enabled:      types.BoolValue(false),
		TargetGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
		TargetUsers:  types.ListValueMust(types.StringType, []attr.Value{}),
		TokenLimit:   token,
		BudgetLimit:  budget,
	}
	req, d := agentNetworkBudgetRuleRequest(ctx, &data)
	if d.HasError() {
		t.Fatal(d)
	}
	b, _ := json.Marshal(req)
	body := string(b)
	for _, want := range []string{`"enabled":false`, `"target_groups":["g1"]`, `"target_users":`, `"group_cap":5`} {
		if !strings.Contains(body, want) {
			t.Errorf("expected %s in the request, found %s", want, body)
		}
	}
	if strings.Contains(body, `"target_users":null`) {
		t.Errorf("an empty target list must be sent as [], found %s", body)
	}
}

// The server's limit rules are refused at plan time, as for a policy. A cap
// left out of the configuration is adopted, so the configuration does not
// know it yet: ValidateConfig lets it pass and ModifyPlan checks the planned
// value.
func Test_agentNetworkBudgetRule_validateConfig(t *testing.T) {
	ctx := context.Background()
	r := &AgentNetworkBudgetRule{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	limitType, ok := typ.AttributeTypes["token_limit"].(tftypes.Object)
	if !ok {
		t.Fatal("token_limit is not an object")
	}
	value := func(groupCap, window int64, userCap any) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["name"] = tftypes.NewValue(tftypes.String, "r")
		values["token_limit"] = tftypes.NewValue(limitType, map[string]tftypes.Value{
			"enabled":        tftypes.NewValue(tftypes.Bool, true),
			"group_cap":      tftypes.NewValue(tftypes.Number, groupCap),
			"user_cap":       tftypes.NewValue(tftypes.Number, userCap),
			"window_seconds": tftypes.NewValue(tftypes.Number, window),
		})
		return tftypes.NewValue(typ, values)
	}
	for name, tc := range map[string]struct {
		groupCap, window   int64
		configErr, planErr string
	}{
		"no cap":       {0, 3600, "", "group_cap or user_cap to be greater than 0"},
		"short window": {10, 30, "window_seconds must be at least 60", "window_seconds must be at least 60"},
		"valid":        {10, 3600, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			check := func(stage string, diags diag.Diagnostics, want string) {
				got := diagText(diags)
				if want == "" && diags.HasError() || !strings.Contains(got, want) {
					t.Errorf("%s: expected %q, found %q", stage, want, got)
				}
			}
			var vresp resource.ValidateConfigResponse
			r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: value(tc.groupCap, tc.window, nil)}}, &vresp)
			check("config", vresp.Diagnostics, tc.configErr)
			// The plan holds user_cap as adopted: 0 for a new rule.
			planned := value(tc.groupCap, tc.window, int64(0))
			var mresp resource.ModifyPlanResponse
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: sch.Schema, Raw: value(tc.groupCap, tc.window, nil)},
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
			}, &mresp)
			check("plan", mresp.Diagnostics, tc.planErr)
			// Destroy is never refused.
			var dresp resource.ModifyPlanResponse
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Plan:  tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
				State: tfsdk.State{Schema: sch.Schema, Raw: planned},
			}, &dresp)
			check("destroy", dresp.Diagnostics, "")
		})
	}
}

// A null element cannot be sent: the list would turn into a null, which
// NetBird reads as no targets, a rule for every caller. The request is
// refused with an error on the attribute instead.
func Test_agentNetworkBudgetRuleRequest_nullTarget(t *testing.T) {
	ctx := context.Background()
	data := AgentNetworkBudgetRuleModel{
		Name:         types.StringValue("r"),
		Enabled:      types.BoolValue(true),
		TargetGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringNull()}),
		TargetUsers:  types.ListValueMust(types.StringType, []attr.Value{}),
	}
	_, d := agentNetworkBudgetRuleRequest(ctx, &data)
	if !d.HasError() {
		t.Fatal("expected an error for a null target")
	}
	// And the schema refuses it while planning.
	var sch resource.SchemaResponse
	(&AgentNetworkBudgetRule{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	targets, ok := sch.Schema.Attributes["target_groups"].(interface{ ListValidators() []validator.List })
	if !ok || len(targets.ListValidators()) == 0 {
		t.Error("expected validators on target_groups")
	}
}

// A cap known only at apply may be positive, so the "at least one cap"
// check waits for it, for token and USD caps alike; so does a null cap, which
// is adopted and checked on the planned value.
func Test_validateLimit_unknownCap(t *testing.T) {
	ctx := context.Background()
	token := func(groupCap, userCap types.Int64) types.Object {
		o, _ := types.ObjectValueFrom(ctx, AgentNetworkTokenLimitModel{}.TFType().AttrTypes, AgentNetworkTokenLimitModel{
			Enabled: types.BoolValue(true), GroupCap: groupCap, UserCap: userCap, WindowSeconds: types.Int64Value(3600),
		})
		return o
	}
	budget := func(groupCap, userCap types.Float64) types.Object {
		o, _ := types.ObjectValueFrom(ctx, AgentNetworkBudgetLimitModel{}.TFType().AttrTypes, AgentNetworkBudgetLimitModel{
			Enabled: types.BoolValue(true), GroupCapUsd: groupCap, UserCapUsd: userCap, WindowSeconds: types.Int64Value(3600),
		})
		return o
	}
	nullBudget := types.ObjectNull(AgentNetworkBudgetLimitModel{}.TFType().AttrTypes)
	nullToken := types.ObjectNull(AgentNetworkTokenLimitModel{}.TFType().AttrTypes)
	for name, tc := range map[string]struct {
		token, budget types.Object
		wantErr       bool
	}{
		"token: unknown user cap":   {token(types.Int64Null(), types.Int64Unknown()), nullBudget, false},
		"token: both null":          {token(types.Int64Null(), types.Int64Null()), nullBudget, false},
		"token: zero and unknown":   {token(types.Int64Value(0), types.Int64Unknown()), nullBudget, false},
		"budget: unknown group cap": {nullToken, budget(types.Float64Unknown(), types.Float64Null()), false},
		"budget: both zero":         {nullToken, budget(types.Float64Value(0), types.Float64Value(0)), true},
	} {
		t.Run(name, func(t *testing.T) {
			var diags diag.Diagnostics
			validateAgentNetworkLimits(tc.token, tc.budget, &diags)
			if diags.HasError() != tc.wantErr {
				t.Errorf("expected an error %v, found %v", tc.wantErr, diags)
			}
		})
	}
}

// NetBird trims with strings.TrimSpace, so a no-break space is blank too.
func Test_nonBlankString(t *testing.T) {
	for value, wantErr := range map[string]bool{"": true, " \t": true, "\u00a0": true, "g1": false, " g1 ": false} {
		var resp validator.StringResponse
		nonBlankString{}.ValidateString(context.Background(), validator.StringRequest{ConfigValue: types.StringValue(value)}, &resp)
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: expected an error %v, found %v", value, wantErr, resp.Diagnostics)
		}
	}
}
