// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Two keys NetBird stores as written but Terraform folds into one: "café"
// precomposed (NFC) and with a combining accent (NFD).
const (
	nfcKey = "caf\u00e9"
	nfdKey = "cafe\u0301"
)

// A read that finds two keys colliding after NFC must fail and name the
// attribute, never keep one of the two values silently, and never print the key.
func Test_agentNetworkProviderAPIToTerraform_extraValuesNFCCollision(t *testing.T) {
	res := &api.AgentNetworkProvider{
		Id: "p1", ProviderId: "custom", Name: "n", UpstreamUrl: "u",
		ExtraValues: &map[string]string{nfcKey: "a", nfdKey: "b"},
	}
	var out AgentNetworkProviderModel
	d := agentNetworkProviderAPIToTerraform(context.Background(), res, &out)
	if !d.HasError() {
		t.Fatalf("expected an error for extra_values keys colliding after NFC, found %v", out.ExtraValues)
	}
	text := d.Errors()[0].Summary() + " " + d.Errors()[0].Detail()
	if !strings.Contains(text, "extra_values") {
		t.Errorf("error does not name extra_values: %s", text)
	}
	if strings.Contains(text, nfcKey) || strings.Contains(text, nfdKey) || strings.Contains(text, "caf") {
		t.Errorf("error names the key: %s", text)
	}

	// Distinct keys still map.
	res.ExtraValues = &map[string]string{nfcKey: "a", "cafe": "b"}
	if d := agentNetworkProviderAPIToTerraform(context.Background(), res, &out); d.HasError() {
		t.Fatalf("expected no error for distinct keys, found %v", d)
	}
}

func Test_policyAPIToTerraform_authorizedGroupsNFCCollision(t *testing.T) {
	ctx := context.Background()
	data := PolicyModel{Rules: types.ListNull(PolicyRuleModel{}.TFType()), SourcePostureChecks: types.ListNull(types.StringType)}
	policy := &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
		Id: valPtr("r1"), Name: "r", Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolNetbirdSsh, Enabled: true,
		AuthorizedGroups: &map[string][]string{nfcKey: {"root"}, nfdKey: {"admin"}},
	}}}
	d := policyAPIToTerraform(ctx, policy, &data)
	if !d.HasError() {
		t.Fatal("expected an error for authorized_groups keys colliding after NFC")
	}
	text := d.Errors()[0].Summary() + " " + d.Errors()[0].Detail()
	if !strings.Contains(text, "authorized_groups") || strings.Contains(text, "caf") {
		t.Errorf("error must name authorized_groups and not the key: %s", text)
	}
}

// NetBird keeps only the first model with a given id, for routing and for
// pricing alike, so a repeated id is refused at plan time.
func Test_agentNetworkProviderModelsUniqueIDs(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&AgentNetworkProvider{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	attrDef, ok := sch.Schema.Attributes["models"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("models is not a list nested attribute")
	}
	objType := AgentNetworkProviderModelItem{}.TFType()
	model := func(id types.String, in float64) attr.Value {
		return types.ObjectValueMust(objType.AttrTypes, map[string]attr.Value{
			"id": id, "input_per_1k": types.Float64Value(in), "output_per_1k": types.Float64Value(in),
			"cached_input_per_1k": types.Float64Null(), "cache_read_per_1k": types.Float64Null(), "cache_creation_per_1k": types.Float64Null(),
		})
	}
	for name, tc := range map[string]struct {
		models  []attr.Value
		wantErr bool
	}{
		"distinct":            {[]attr.Value{model(types.StringValue("a"), 2), model(types.StringValue("b"), 1)}, false},
		"duplicate":           {[]attr.Value{model(types.StringValue("a"), 2), model(types.StringValue("a"), 1)}, true},
		"duplicate after NFC": {[]attr.Value{model(types.StringValue(nfcKey), 2), model(types.StringValue(nfdKey), 1)}, true},
		"unknown id":          {[]attr.Value{model(types.StringValue("a"), 2), model(types.StringUnknown(), 1)}, false},
	} {
		value := types.ListValueMust(objType, tc.models)
		var resp validator.ListResponse
		for _, v := range attrDef.Validators {
			v.ValidateList(ctx, validator.ListRequest{Path: path.Root("models"), ConfigValue: value}, &resp)
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("%s: expected error %v, found %v", name, tc.wantErr, resp.Diagnostics)
		}
		if tc.wantErr && resp.Diagnostics.HasError() {
			withPath, ok := resp.Diagnostics.Errors()[0].(diag.DiagnosticWithPath)
			if !ok || !withPath.Path().Equal(path.Root("models").AtListIndex(1).AtName("id")) {
				t.Errorf("%s: expected the error at models[1].id, found %v", name, resp.Diagnostics)
			}
		}
	}
}

// Of models sharing an id NetBird uses the first, so the mapping keeps the
// server's order for them instead of sorting by content, whatever the state
// held before (an import, or a refresh after the server swapped them).
func Test_agentNetworkProviderAPIToTerraform_duplicateModelsKeepServerOrder(t *testing.T) {
	ctx := context.Background()
	res := &api.AgentNetworkProvider{Id: "p1", ProviderId: "custom", Name: "n", UpstreamUrl: "u",
		Models: []api.AgentNetworkProviderModel{
			{Id: "m", InputPer1k: 2, OutputPer1k: 2},
			{Id: "m", InputPer1k: 1, OutputPer1k: 1},
		}}
	rates := func(l types.List) []float64 {
		var items []AgentNetworkProviderModelItem
		l.ElementsAs(ctx, &items, false)
		var out []float64
		for _, i := range items {
			out = append(out, i.InputPer1k.ValueFloat64())
		}
		return out
	}
	var out AgentNetworkProviderModel
	if d := agentNetworkProviderAPIToTerraform(ctx, res, &out); d.HasError() {
		t.Fatal(d)
	}
	if got := rates(out.Models); len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Errorf("import: expected the server order [2 1], found %v", got)
	}
	res.Models[0], res.Models[1] = res.Models[1], res.Models[0]
	if d := agentNetworkProviderAPIToTerraform(ctx, res, &out); d.HasError() {
		t.Fatal(d)
	}
	if got := rates(out.Models); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("refresh after a swap: expected the server order [1 2], found %v", got)
	}
}

// The order of models matters to NetBird (the first model per routing id and
// per pricing key wins) and NetBird keeps the order it was sent, so the
// mapping keeps the server's order for distinct ids too, whatever the state
// held before.
func Test_agentNetworkProviderAPIToTerraform_modelsInServerOrder(t *testing.T) {
	ctx := context.Background()
	objType := AgentNetworkProviderModelItem{}.TFType()
	item := func(id string) attr.Value {
		return types.ObjectValueMust(objType.AttrTypes, map[string]attr.Value{
			"id": types.StringValue(id), "input_per_1k": types.Float64Value(1), "output_per_1k": types.Float64Value(1),
			"cached_input_per_1k": types.Float64Null(), "cache_read_per_1k": types.Float64Null(), "cache_creation_per_1k": types.Float64Null(),
		})
	}
	res := &api.AgentNetworkProvider{Id: "p1", ProviderId: "custom", Name: "n", UpstreamUrl: "u",
		Models: []api.AgentNetworkProviderModel{{Id: "b", InputPer1k: 1, OutputPer1k: 1}, {Id: "a", InputPer1k: 1, OutputPer1k: 1}}}
	for name, prior := range map[string]types.List{
		"import":                 types.ListNull(objType),
		"state in another order": types.ListValueMust(objType, []attr.Value{item("a"), item("b")}),
	} {
		out := AgentNetworkProviderModel{Models: prior}
		if d := agentNetworkProviderAPIToTerraform(ctx, res, &out); d.HasError() {
			t.Fatal(d)
		}
		want := types.ListValueMust(objType, []attr.Value{item("b"), item("a")})
		if !out.Models.Equal(want) {
			t.Errorf("%s: expected the server order [b a], found %v", name, out.Models)
		}
	}
}
