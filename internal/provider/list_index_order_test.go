package provider

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// listStrings is the strings of a list, nil when v is not a known list.
func listStrings(v attr.Value) []string {
	l, ok := v.(types.List)
	if !ok || l.IsNull() || l.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(l.Elements()))
	for _, e := range l.Elements() {
		s, _ := e.(types.String)
		out = append(out, s.ValueString())
	}
	return out
}

// strList is a list of strings.
func strList(values ...string) types.List {
	elems := make([]attr.Value, len(values))
	for i, v := range values {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

// Test_agentNetworkGuardrail_modelsOrder: the resource reads a guardrail's
// models in NetBird's order exactly, also against a prior holding the same
// models in another order, so an index names the model NetBird holds there
// (#243); the data sources keep them sorted.
func Test_agentNetworkGuardrail_modelsOrder(t *testing.T) {
	ctx := context.Background()
	g := &api.AgentNetworkGuardrail{Id: "g", Name: "n", Checks: guardrailChecks(true, []string{"o4-mini", "gpt-4.1"}, false, false)}
	models := func(data AgentNetworkGuardrailModel) []string {
		return listStrings(data.ModelAllowlist.Attributes()["models"])
	}
	sortedPrior := func() AgentNetworkGuardrailModel {
		return AgentNetworkGuardrailModel{ModelAllowlist: types.ObjectValueMust(AgentNetworkModelAllowlistModel{}.TFType().AttrTypes, map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"models":  strList("gpt-4.1", "o4-mini"),
		})}
	}
	var imported AgentNetworkGuardrailModel
	if d := agentNetworkGuardrailAPIToTerraform(ctx, g, &imported); d.HasError() {
		t.Fatal(d)
	}
	if got := models(imported); !slices.Equal(got, []string{"o4-mini", "gpt-4.1"}) {
		t.Errorf("import: expected NetBird's order, found %q", got)
	}
	refreshed := sortedPrior()
	if d := agentNetworkGuardrailAPIToTerraform(ctx, g, &refreshed); d.HasError() {
		t.Fatal(d)
	}
	if got := models(refreshed); !slices.Equal(got, []string{"o4-mini", "gpt-4.1"}) {
		t.Errorf("refresh of a sorted state: expected NetBird's order, found %q", got)
	}
	var ds AgentNetworkGuardrailModel
	if d := agentNetworkGuardrailAPIToTerraformOrdered(ctx, g, &ds, sortedList); d.HasError() {
		t.Fatal(d)
	}
	if got := models(ds); !slices.Equal(got, []string{"gpt-4.1", "o4-mini"}) {
		t.Errorf("data source: expected the models sorted, found %q", got)
	}
}

// Test_agentNetworkGuardrail_guardInOrder: the check for changes after the
// plan compares a guardrail's models by index, so NetBird holding the state's
// models in another order is a change (#243).
func Test_agentNetworkGuardrail_guardInOrder(t *testing.T) {
	ctx := context.Background()
	if !slices.Contains(agentNetworkGuardrailGuardOptions.orderedStrings, "model_allowlist.models") {
		t.Fatalf("expected model_allowlist.models compared in order, found %q", agentNetworkGuardrailGuardOptions.orderedStrings)
	}
	var sch resource.SchemaResponse
	(&AgentNetworkGuardrail{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	for _, key := range agentNetworkGuardrailGuardOptions.orderedStrings {
		parts := strings.Split(key, ".")
		p := path.Root(parts[0])
		for _, part := range parts[1:] {
			p = p.AtName(part)
		}
		if _, d := sch.Schema.AttributeAtPath(ctx, p); d.HasError() {
			t.Errorf("%s is not an attribute of the schema: %v", key, d)
		}
	}
	if !isStaleInOrder(ctx, strList("gpt-4.1", "o4-mini"), strList("gpt-4.1", "o4-mini"), strList("o4-mini", "gpt-4.1")) {
		t.Error("expected the state's models in another order to be a change")
	}
}

// Test_reverseProxyService_restrictionsOrder: the resource reads the access
// restriction lists in NetBird's order exactly, also against a prior holding
// the same entries in another order (#243); the data source keeps them
// sorted.
func Test_reverseProxyService_restrictionsOrder(t *testing.T) {
	ctx := context.Background()
	cidrs, countries := []string{"10.3.0.0/16", "10.1.0.0/16"}, []string{"US", "DE"}
	svc := &api.Service{Id: "s", Name: "s", Domain: "s.example", AccessRestrictions: &api.AccessRestrictions{
		AllowedCidrs: &cidrs, BlockedCidrs: &cidrs, AllowedCountries: &countries, BlockedCountries: &countries,
	}}
	lists := func(data ReverseProxyServiceModel) [][]string {
		a := data.AccessRestrictions.Attributes()
		return [][]string{listStrings(a["allowed_cidrs"]), listStrings(a["blocked_cidrs"]), listStrings(a["allowed_countries"]), listStrings(a["blocked_countries"])}
	}
	want := func(got [][]string, cidrs, countries []string) bool {
		return slices.Equal(got[0], cidrs) && slices.Equal(got[1], cidrs) && slices.Equal(got[2], countries) && slices.Equal(got[3], countries)
	}
	var imported ReverseProxyServiceModel
	if d := reverseProxyServiceAPIToTerraform(ctx, svc, &imported); d.HasError() {
		t.Fatal(d)
	}
	if got := lists(imported); !want(got, cidrs, countries) {
		t.Errorf("import: expected NetBird's order, found %q", got)
	}
	// A state an earlier version wrote, sorted.
	refreshed := ReverseProxyServiceModel{AccessRestrictions: types.ObjectValueMust(ReverseProxyAccessRestrictionsModel{}.TFType().AttrTypes, map[string]attr.Value{
		"allowed_cidrs":     strList("10.1.0.0/16", "10.3.0.0/16"),
		"blocked_cidrs":     strList("10.1.0.0/16", "10.3.0.0/16"),
		"allowed_countries": strList("DE", "US"),
		"blocked_countries": strList("DE", "US"),
		"crowdsec_mode":     types.StringNull(),
	})}
	if d := reverseProxyServiceAPIToTerraform(ctx, svc, &refreshed); d.HasError() {
		t.Fatal(d)
	}
	if got := lists(refreshed); !want(got, cidrs, countries) {
		t.Errorf("refresh of a sorted state: expected NetBird's order, found %q", got)
	}
	var ds ReverseProxyServiceModel
	if d := reverseProxyServiceAPIToTerraformOrdered(ctx, svc, &ds, sortedList); d.HasError() {
		t.Fatal(d)
	}
	if got := lists(ds); !want(got, []string{"10.1.0.0/16", "10.3.0.0/16"}, []string{"DE", "US"}) {
		t.Errorf("data source: expected the lists sorted, found %q", got)
	}
}
