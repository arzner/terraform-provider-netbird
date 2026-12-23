package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_policyAPIToTerraform(t *testing.T) {
	cases := []struct {
		resource *api.Policy
		expected PolicyModel
	}{
		{
			resource: &api.Policy{
				Id:                  valPtr("p1"),
				Name:                "testPol",
				Description:         valPtr("Test"),
				Enabled:             true,
				SourcePostureChecks: []string{"pc1"},
				Rules: []api.PolicyRule{
					{
						Action:        api.PolicyRuleActionAccept,
						Bidirectional: true,
						Description:   valPtr("Test"),
						Sources: &[]api.GroupMinimum{
							{
								Id: "g1",
							},
						},
						Destinations: &[]api.GroupMinimum{
							{
								Id: "g2",
							},
						},
						Enabled:  true,
						Id:       valPtr("p1"),
						Name:     "testPol",
						Ports:    &[]string{"22"},
						Protocol: api.PolicyRuleProtocolAll,
					},
				},
			},
			expected: PolicyModel{
				Id:                  types.StringValue("p1"),
				Name:                types.StringValue("testPol"),
				Description:         types.StringValue("Test"),
				Enabled:             types.BoolValue(true),
				SourcePostureChecks: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("pc1")}),
				Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
					"id":                   types.StringValue("p1"),
					"action":               types.StringValue("accept"),
					"bidirectional":        types.BoolValue(true),
					"description":          types.StringValue("Test"),
					"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
					"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
					"enabled":              types.BoolValue(true),
					"name":                 types.StringValue("testPol"),
					"ports":                types.ListValueMust(types.StringType, []attr.Value{types.StringValue("22")}),
					"protocol":             types.StringValue("all"),
					"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
					"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"authorized_groups":    types.MapNull(types.ListType{ElemType: types.StringType}),
				})}),
			},
		},
		{
			resource: &api.Policy{
				Id:                  valPtr("p1"),
				Name:                "testPol",
				Description:         valPtr("Test"),
				Enabled:             true,
				SourcePostureChecks: []string{"pc1"},
				Rules: []api.PolicyRule{
					{
						Action:        api.PolicyRuleActionAccept,
						Bidirectional: true,
						Description:   valPtr("Test"),
						SourceResource: &api.Resource{
							Id:   "r1",
							Type: api.ResourceTypeDomain,
						},
						DestinationResource: &api.Resource{
							Id:   "r2",
							Type: api.ResourceTypeDomain,
						},
						Enabled:  true,
						Id:       valPtr("p1"),
						Name:     "testPol",
						Ports:    &[]string{"22"},
						Protocol: api.PolicyRuleProtocolAll,
					},
				},
			},
			expected: PolicyModel{
				Id:                  types.StringValue("p1"),
				Name:                types.StringValue("testPol"),
				Description:         types.StringValue("Test"),
				Enabled:             types.BoolValue(true),
				SourcePostureChecks: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("pc1")}),
				Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
					"id":            types.StringValue("p1"),
					"action":        types.StringValue("accept"),
					"bidirectional": types.BoolValue(true),
					"description":   types.StringValue("Test"),
					"sources":       types.ListNull(types.StringType),
					"destinations":  types.ListNull(types.StringType),
					"enabled":       types.BoolValue(true),
					"name":          types.StringValue("testPol"),
					"ports":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("22")}),
					"protocol":      types.StringValue("all"),
					"port_ranges":   types.ListNull(PolicyRulePortRangeModel{}.TFType()),
					"source_resource": types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{
						"id":   types.StringValue("r1"),
						"type": types.StringValue("domain"),
					}),
					"destination_resource": types.ObjectValueMust(PolicyRuleResourceModel{}.TFType().AttrTypes, map[string]attr.Value{
						"id":   types.StringValue("r2"),
						"type": types.StringValue("domain"),
					}),
					"authorized_groups": types.MapNull(types.ListType{ElemType: types.StringType}),
				})}),
			},
		},
		{
			resource: &api.Policy{
				Id:                  valPtr("p3"),
				Name:                "sshPolicy",
				Description:         valPtr("SSH with authorized groups"),
				Enabled:             true,
				SourcePostureChecks: []string{},
				Rules: []api.PolicyRule{
					{
						Action:        api.PolicyRuleActionAccept,
						Bidirectional: true,
						Sources: &[]api.GroupMinimum{
							{Id: "g1"},
						},
						Destinations: &[]api.GroupMinimum{
							{Id: "g2"},
						},
						Enabled:  true,
						Id:       valPtr("r3"),
						Name:     "ssh-rule",
						Protocol: api.PolicyRuleProtocolNetbirdSsh,
						AuthorizedGroups: &map[string][]string{
							"g1": {"root", "admin"},
						},
					},
				},
			},
			expected: PolicyModel{
				Id:                  types.StringValue("p3"),
				Name:                types.StringValue("sshPolicy"),
				Description:         types.StringValue("SSH with authorized groups"),
				Enabled:             types.BoolValue(true),
				SourcePostureChecks: types.ListValueMust(types.StringType, []attr.Value{}),
				Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
					"id":                   types.StringValue("r3"),
					"action":               types.StringValue("accept"),
					"bidirectional":        types.BoolValue(true),
					"description":          types.StringNull(),
					"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
					"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
					"enabled":              types.BoolValue(true),
					"name":                 types.StringValue("ssh-rule"),
					"ports":                types.ListNull(types.StringType),
					"protocol":             types.StringValue("netbird-ssh"),
					"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
					"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					// Without a prior list, in NetBird's order (#243).
					"authorized_groups": types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
						"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root"), types.StringValue("admin")}),
					}),
				})}),
			},
		},
	}

	for _, c := range cases {
		var out PolicyModel
		outDiag := policyAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_policyRulesTerraformToAPI(t *testing.T) {
	cases := []struct {
		resource *PolicyModel
		expected []api.PolicyRuleUpdate
	}{
		{
			resource: &PolicyModel{
				Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{
					types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
						"id":                   types.StringValue("r1"),
						"action":               types.StringValue("accept"),
						"bidirectional":        types.BoolValue(false),
						"description":          types.StringValue("Test"),
						"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
						"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
						"enabled":              types.BoolValue(false),
						"name":                 types.StringValue("test"),
						"ports":                types.ListValueMust(types.StringType, []attr.Value{types.StringValue("22")}),
						"protocol":             types.StringValue("all"),
						"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
						"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
						"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
						"authorized_groups":    types.MapNull(types.ListType{ElemType: types.StringType}),
					}),
				}),
			},
			expected: []api.PolicyRuleUpdate{
				{
					Action:        api.PolicyRuleUpdateActionAccept,
					Bidirectional: false,
					Description:   valPtr("Test"),
					Sources:       &[]string{"g1"},
					Destinations:  &[]string{"g2"},
					Enabled:       false,
					Id:            valPtr("r1"),
					Name:          "test",
					Ports:         &[]string{"22"},
					Protocol:      api.PolicyRuleUpdateProtocolAll,
				},
			},
		},
		{
			resource: &PolicyModel{
				Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{
					types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
						"id":                   types.StringValue("r2"),
						"action":               types.StringValue("accept"),
						"bidirectional":        types.BoolValue(true),
						"description":          types.StringNull(),
						"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
						"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
						"enabled":              types.BoolValue(true),
						"name":                 types.StringValue("ssh-rule"),
						"ports":                types.ListNull(types.StringType),
						"protocol":             types.StringValue("netbird-ssh"),
						"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
						"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
						"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
						"authorized_groups": types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
							"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")}),
						}),
					}),
				}),
			},
			expected: []api.PolicyRuleUpdate{
				{
					Action:        api.PolicyRuleUpdateActionAccept,
					Bidirectional: true,
					Sources:       &[]string{"g1"},
					Destinations:  &[]string{"g2"},
					Enabled:       true,
					Id:            valPtr("r2"),
					Name:          "ssh-rule",
					Protocol:      api.PolicyRuleUpdateProtocolNetbirdSsh,
					AuthorizedGroups: &map[string][]string{
						"g1": {"root"},
					},
				},
			},
		},
	}

	for _, c := range cases {
		out, outDiag := policyRulesTerraformToAPI(context.Background(), c.resource)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}

}

func Test_policyRulesAuthorizedGroupsValidation(t *testing.T) {
	// authorized_groups should be rejected for non netbird-ssh protocols
	protocols := []string{"all", "tcp", "udp", "icmp"}
	for _, proto := range protocols {
		model := &PolicyModel{
			Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{
				types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
					"id":                   types.StringValue("r1"),
					"action":               types.StringValue("accept"),
					"bidirectional":        types.BoolValue(true),
					"description":          types.StringNull(),
					"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
					"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
					"enabled":              types.BoolValue(true),
					"name":                 types.StringValue("test"),
					"ports":                types.ListNull(types.StringType),
					"protocol":             types.StringValue(proto),
					"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
					"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
					"authorized_groups": types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
						"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")}),
					}),
				}),
			}),
		}
		_, diag := policyRulesTerraformToAPI(context.Background(), model)
		if !diag.HasError() {
			t.Fatalf("Expected validation error for protocol %q with authorized_groups set, but got none", proto)
		}
	}

	// a non-empty authorized_groups needs an entry for every source
	model := &PolicyModel{
		Rules: types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{
			types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, map[string]attr.Value{
				"id":                   types.StringValue("r1"),
				"action":               types.StringValue("accept"),
				"bidirectional":        types.BoolValue(true),
				"description":          types.StringNull(),
				"sources":              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g2")}),
				"destinations":         types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g2")}),
				"enabled":              types.BoolValue(true),
				"name":                 types.StringValue("test"),
				"ports":                types.ListNull(types.StringType),
				"protocol":             types.StringValue("netbird-ssh"),
				"port_ranges":          types.ListNull(PolicyRulePortRangeModel{}.TFType()),
				"source_resource":      types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
				"destination_resource": types.ObjectNull(PolicyRuleResourceModel{}.TFType().AttrTypes),
				"authorized_groups": types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
					"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")}),
				}),
			}),
		}),
	}
	_, diag := policyRulesTerraformToAPI(context.Background(), model)
	if !diag.HasError() || !strings.Contains(fmt.Sprint(diag), "g2") {
		t.Fatalf("Expected a validation error naming g2, found %v", diag)
	}

	// a user list that does not convert is not sent (an empty list would
	// mean every local user)
	first, ok := model.Rules.Elements()[0].(types.Object)
	if !ok {
		t.Fatal("a rule is not an object")
	}
	rule := first.Attributes()
	attrs := map[string]attr.Value{}
	for k, v := range rule {
		attrs[k] = v
	}
	attrs["authorized_groups"] = types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
		"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")}),
		"g2": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("admin"), types.StringNull()}),
	})
	model.Rules = types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, attrs)})
	if req, diag := policyRulesTerraformToAPI(context.Background(), model); !diag.HasError() || req != nil {
		t.Fatalf("Expected an error and no request for a null user, found %v, %v", req, diag)
	}
	// nor a null list, which the server would store as every local user
	attrs["authorized_groups"] = types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
		"g1": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")}),
		"g2": types.ListNull(types.StringType),
	})
	model.Rules = types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, attrs)})
	if req, diag := policyRulesTerraformToAPI(context.Background(), model); !diag.HasError() || req != nil {
		t.Fatalf("Expected an error and no request for a null list, found %v, %v", req, diag)
	}
}

// The server needs an entry for every source and accepts other keys.
func Test_sourcesWithoutAuthorizedUsers(t *testing.T) {
	users := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")})
	groups := func(keys ...string) types.Map {
		m := map[string]attr.Value{}
		for _, k := range keys {
			m[k] = users
		}
		return types.MapValueMust(types.ListType{ElemType: types.StringType}, m)
	}
	for name, tc := range map[string]struct {
		sources []string
		groups  types.Map
		want    []string
	}{
		"every source":      {[]string{"g1", "g2"}, groups("g1", "g2"), nil},
		"an extra key":      {[]string{"g1"}, groups("g1", "other"), nil},
		"a source left out": {[]string{"g1", "g2"}, groups("g1"), []string{"g2"}},
		"empty map":         {[]string{"g1"}, groups(), nil},
		"no sources":        {nil, groups("g1"), nil},
		"unknown map":       {[]string{"g1"}, types.MapUnknown(types.ListType{ElemType: types.StringType}), nil},
	} {
		var sources *[]string
		if tc.sources != nil {
			sources = &tc.sources
		}
		if got := sourcesWithoutAuthorizedUsers(sources, tc.groups); !slices.Equal(got, tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}

// ValidateConfig refuses at plan time what the server would refuse or drop.
func Test_policyValidateConfigAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	r := &Policy{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	rulesType, ok := typ.AttributeTypes["rule"].(tftypes.List)
	if !ok {
		t.Fatal("rule is not a list")
	}
	ruleType, ok := rulesType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a rule is not an object")
	}
	strs := func(v ...string) tftypes.Value {
		var l []tftypes.Value
		for _, s := range v {
			l = append(l, tftypes.NewValue(tftypes.String, s))
		}
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, l)
	}
	config := func(protocol string, keys ...string) tftypes.Value {
		rule := map[string]tftypes.Value{}
		for n, at := range ruleType.AttributeTypes {
			rule[n] = tftypes.NewValue(at, nil)
		}
		if protocol != "" {
			rule["protocol"] = tftypes.NewValue(tftypes.String, protocol)
		}
		rule["sources"] = strs("g1", "g2")
		m := map[string]tftypes.Value{}
		for _, k := range keys {
			m[k] = strs("root")
		}
		rule["authorized_groups"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.List{ElementType: tftypes.String}}, m)
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["rule"] = tftypes.NewValue(rulesType, []tftypes.Value{tftypes.NewValue(ruleType, rule)})
		return tftypes.NewValue(typ, values)
	}
	// withRule changes the rule of a configuration built by config.
	withRule := func(v tftypes.Value, change func(map[string]tftypes.Value)) tftypes.Value {
		var top map[string]tftypes.Value
		if err := v.As(&top); err != nil {
			t.Fatal(err)
		}
		var rules []tftypes.Value
		if err := top["rule"].As(&rules); err != nil {
			t.Fatal(err)
		}
		var rule map[string]tftypes.Value
		if err := rules[0].As(&rule); err != nil {
			t.Fatal(err)
		}
		change(rule)
		top["rule"] = tftypes.NewValue(rulesType, []tftypes.Value{tftypes.NewValue(ruleType, rule)})
		return tftypes.NewValue(typ, top)
	}
	sources := func(v, list tftypes.Value) tftypes.Value {
		return withRule(v, func(r map[string]tftypes.Value) { r["sources"] = list })
	}
	unknownSecond := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "g1"), tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	withProtocol := func(v, protocol tftypes.Value) tftypes.Value {
		return withRule(v, func(r map[string]tftypes.Value) { r["protocol"] = protocol })
	}
	nullUsers := func(v tftypes.Value) tftypes.Value {
		return withRule(v, func(r map[string]tftypes.Value) {
			r["authorized_groups"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.List{ElementType: tftypes.String}}, map[string]tftypes.Value{
				"g1": strs("root"), "g2": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
			})
		})
	}
	userList := func(v, user tftypes.Value) tftypes.Value {
		return withRule(v, func(r map[string]tftypes.Value) {
			list := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "admin"), user})
			r["authorized_groups"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.List{ElementType: tftypes.String}}, map[string]tftypes.Value{
				"g1": strs("root"), "g2": list,
			})
		})
	}
	for name, tc := range map[string]struct {
		config    tftypes.Value
		wantError bool
	}{
		"every source": {config("netbird-ssh", "g1", "g2"), false},
		"null users":   {nullUsers(config("netbird-ssh", "g1", "g2")), true},
		"null user":    {userList(config("netbird-ssh", "g1", "g2"), tftypes.NewValue(tftypes.String, nil)), true},
		"unknown user": {userList(config("netbird-ssh", "g1", "g2"), tftypes.NewValue(tftypes.String, tftypes.UnknownValue)), false},
		// Checked on the plan instead, which ignore_changes can make differ.
		"a source left out, in the configuration": {config("netbird-ssh", "g1"), false},
		"not netbird-ssh, in the configuration":   {config("tcp", "g1", "g2"), false},
		// A source group listed twice is refused by index (#253).
		"a source twice":          {sources(config("tcp"), strs("g1", "g2", "g1")), true},
		"a source twice, unknown": {sources(config("tcp"), unknownSecond), false},
	} {
		resp := resource.ValidateConfigResponse{}
		r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: tc.config}}, &resp)
		if resp.Diagnostics.HasError() != tc.wantError {
			t.Errorf("%s: expected error %v, found %v", name, tc.wantError, resp.Diagnostics)
		}
	}
	// The repeat is named by its indexes, not tied to the attribute, whose
	// configuration line would show the ID, and without the ID.
	resp := resource.ValidateConfigResponse{}
	r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: sources(config("tcp"), strs("g1", "g2", "g1"))}}, &resp)
	if len(resp.Diagnostics) != 1 {
		t.Fatalf("expected one diagnostic, found %v", resp.Diagnostics)
	}
	if d := resp.Diagnostics[0]; d.Summary() != sourceListedTwiceSummary || !strings.Contains(d.Detail(), "rule[0].sources[2] is the group at rule[0].sources[0]:") ||
		strings.Contains(d.Detail(), "g1") || strings.Contains(d.Detail(), "in the plan") {
		t.Errorf("unexpected diagnostic %v", d)
	} else if wp, ok := d.(diag.DiagnosticWithPath); ok && len(wp.Path().Steps()) > 0 {
		t.Errorf("tied to %s", wp.Path())
	}
	// The plan holds what is sent: ignore_changes can keep a protocol or a
	// source the configuration changed.
	for name, tc := range map[string]struct {
		plan      tftypes.Value
		wantError bool
	}{
		"every source":                     {config("netbird-ssh", "g1", "g2"), false},
		"an extra key":                     {config("netbird-ssh", "g1", "g2", "g3"), false},
		"a source left out":                {config("netbird-ssh", "g1"), true},
		"not netbird-ssh":                  {config("tcp", "g1", "g2"), true},
		"the default all":                  {config("all", "g1", "g2"), true},
		"protocol unknown, complete":       {withProtocol(config("netbird-ssh", "g1", "g2"), tftypes.NewValue(tftypes.String, tftypes.UnknownValue)), false},
		"protocol unknown, source missing": {withProtocol(config("netbird-ssh", "g1"), tftypes.NewValue(tftypes.String, tftypes.UnknownValue)), true},
		"an empty key kept from the state": {config("netbird-ssh", "g1", "g2", ""), true},
	} {
		resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: tc.plan}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: tc.plan}}, &resp)
		if resp.Diagnostics.HasError() != tc.wantError {
			t.Errorf("plan, %s: expected error %v, found %v", name, tc.wantError, resp.Diagnostics)
		}
	}
}

func Test_portRegex(t *testing.T) {
	r := regexp.MustCompile(portStringRegex)
	for i := range 65536 {
		str := strconv.FormatInt(int64(i), 10)
		if !r.MatchString(str) {
			t.Fatalf("Expected %d to match regex", i)
		}
	}

	noMatchCases := []string{
		"-1",
		"65536",
		"100000",
		"65635",
	}
	for _, c := range noMatchCases {
		if r.MatchString(c) {
			t.Fatalf("Exepected %s not to match regex", c)
		}
	}
}

// The server leaves an empty authorized_groups out of the response: a planned
// or stored empty map stays empty, and without one the read is null.
func Test_policyAPIToTerraform_emptyAuthorizedGroups(t *testing.T) {
	ctx := context.Background()
	mapType := types.ListType{ElemType: types.StringType}
	prior := func(groups types.Map) types.List {
		attrs := map[string]attr.Value{}
		for n, at := range (PolicyRuleModel{}).TFType().AttrTypes {
			v, err := at.ValueFromTerraform(ctx, tftypes.NewValue(at.TerraformType(ctx), nil))
			if err != nil {
				t.Fatal(err)
			}
			attrs[n] = v
		}
		attrs["authorized_groups"] = groups
		return types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, attrs)})
	}
	empty := types.MapValueMust(mapType, map[string]attr.Value{})
	for name, tc := range map[string]struct {
		prior    types.List
		want     types.Map
		protocol api.PolicyRuleProtocol
	}{
		"planned empty":           {prior(empty), empty, api.PolicyRuleProtocolNetbirdSsh},
		"protocol changed to tcp": {prior(empty), types.MapNull(mapType), api.PolicyRuleProtocolTcp},
		"import":                  {types.ListNull(PolicyRuleModel{}.TFType()), types.MapNull(mapType), api.PolicyRuleProtocolNetbirdSsh},
	} {
		data := PolicyModel{Rules: tc.prior, SourcePostureChecks: types.ListNull(types.StringType)}
		policy := &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{{
			Id: valPtr("r1"), Name: "r", Action: api.PolicyRuleActionAccept, Protocol: tc.protocol, Enabled: true,
		}}}
		if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		var rules []PolicyRuleModel
		data.Rules.ElementsAs(ctx, &rules, false)
		if len(rules) != 1 || !rules[0].AuthorizedGroups.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, rules)
		}
	}
}

// A null element in sources or destinations is refused at plan time: the
// request would carry no list, and the server refuses the rule.
func Test_policyRuleGroupsNoNull(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	block, ok := sch.Schema.Blocks["rule"].(schema.ListNestedBlock)
	if !ok {
		t.Fatal("rule is not a list block")
	}
	for _, name := range []string{"sources", "destinations"} {
		la, ok := block.NestedObject.Attributes[name].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s is not a list", name)
		}
		value := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringNull()})
		found := false
		for _, v := range la.Validators {
			var resp validator.ListResponse
			v.ValidateList(ctx, validator.ListRequest{Path: path.Root(name), ConfigValue: value}, &resp)
			for _, d := range resp.Diagnostics.Errors() {
				found = found || d.Summary() == "Null List Value"
			}
		}
		if !found {
			t.Errorf("%s: expected a null element refused", name)
		}
	}
}

// Both server versions return an authorized_groups entry without users as
// []; a null one, decoded defensively, reads the same way.
func Test_policyAPIToTerraform_nullUsers(t *testing.T) {
	ctx := context.Background()
	var policy api.Policy
	if err := json.Unmarshal([]byte(`{"id": "p1", "name": "p", "enabled": true, "rules": [{"id": "r1", "name": "r",
		"action": "accept", "protocol": "netbird-ssh", "enabled": true, "bidirectional": false,
		"sources": null, "destinations": null, "authorized_groups": {"g1": null}}]}`), &policy); err != nil {
		t.Fatal(err)
	}
	data := PolicyModel{Rules: types.ListNull(PolicyRuleModel{}.TFType()), SourcePostureChecks: types.ListNull(types.StringType)}
	if d := policyAPIToTerraform(ctx, &policy, &data); d.HasError() {
		t.Fatal(d)
	}
	var rules []PolicyRuleModel
	data.Rules.ElementsAs(ctx, &rules, false)
	want := types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{"g1": types.ListValueMust(types.StringType, []attr.Value{})})
	if len(rules) != 1 || !rules[0].AuthorizedGroups.Equal(want) {
		t.Errorf("expected %v, found %v", want, rules)
	}
}

// An empty authorized_groups key names no group; a peer would read a map
// with only that key as no restriction.
func Test_policyAuthorizedGroupsEmptyKey(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	block, ok := sch.Schema.Blocks["rule"].(schema.ListNestedBlock)
	if !ok {
		t.Fatalf("rule is %T", sch.Schema.Blocks["rule"])
	}
	at, ok := block.NestedObject.Attributes["authorized_groups"].(schema.MapAttribute)
	if !ok {
		t.Fatal("authorized_groups is not a MapAttribute")
	}
	users := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("root")})
	mapType := types.ListType{ElemType: types.StringType}
	for key, wantError := range map[string]bool{"": true, "g1": false} {
		var resp validator.MapResponse
		for _, v := range at.Validators {
			v.ValidateMap(ctx, validator.MapRequest{Path: path.Root("authorized_groups"),
				ConfigValue: types.MapValueMust(mapType, map[string]attr.Value{key: users})}, &resp)
		}
		if resp.Diagnostics.HasError() != wantError {
			t.Errorf("key %q: expected error %v, found %v", key, wantError, resp.Diagnostics)
		}
	}
}

// policyAPIToTerraform reads a side without groups or a resource as an empty
// group list, also without prior state (import, data source); a resource
// selected outside Terraform replaces the empty list.
func Test_policyAPIToTerraform_emptyGroupLists(t *testing.T) {
	ctx := context.Background()
	empty := types.ListValueMust(types.StringType, []attr.Value{})
	priorRule := func() types.List {
		attrs := map[string]attr.Value{}
		for n, at := range (PolicyRuleModel{}).TFType().AttrTypes {
			v, err := at.ValueFromTerraform(ctx, tftypes.NewValue(at.TerraformType(ctx), nil))
			if err != nil {
				t.Fatal(err)
			}
			attrs[n] = v
		}
		attrs["sources"], attrs["destinations"] = empty, empty
		return types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, attrs)})
	}
	policy := func(resource bool) *api.Policy {
		rule := api.PolicyRule{Id: valPtr("r1"), Name: "r", Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolAll, Enabled: true}
		if resource {
			rule.DestinationResource = &api.Resource{Id: "res1", Type: api.ResourceTypeHost}
		}
		return &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{rule}}
	}
	for name, tc := range map[string]struct {
		prior                 types.List
		resource              bool
		sources, destinations types.List
	}{
		"import":                         {types.ListNull(PolicyRuleModel{}.TFType()), false, empty, empty},
		"import with a resource":         {types.ListNull(PolicyRuleModel{}.TFType()), true, empty, types.ListNull(types.StringType)},
		"empty lists kept":               {priorRule(), false, empty, empty},
		"destination resource elsewhere": {priorRule(), true, empty, types.ListNull(types.StringType)},
	} {
		data := PolicyModel{Rules: tc.prior, SourcePostureChecks: types.ListNull(types.StringType)}
		if d := policyAPIToTerraform(ctx, policy(tc.resource), &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		var rules []PolicyRuleModel
		if d := data.Rules.ElementsAs(ctx, &rules, false); d.HasError() || len(rules) != 1 {
			t.Fatalf("%s: %v %v", name, d, rules)
		}
		if !rules[0].Sources.Equal(tc.sources) || !rules[0].Destinations.Equal(tc.destinations) {
			t.Errorf("%s: expected sources %v and destinations %v, found %v and %v", name, tc.sources, tc.destinations, rules[0].Sources, rules[0].Destinations)
		}
	}
}

// The server stores ports = [] and port_ranges = [] as no ports and leaves
// them out of the response: a planned or stored empty list stays empty, a
// null one stays null, and without one (an import) the read is null.
func Test_policyAPIToTerraform_emptyPorts(t *testing.T) {
	ctx := context.Background()
	rangeType := PolicyRulePortRangeModel{}.TFType()
	emptyPorts := types.ListValueMust(types.StringType, []attr.Value{})
	emptyRanges := types.ListValueMust(rangeType, []attr.Value{})
	nullPorts, nullRanges := types.ListNull(types.StringType), types.ListNull(rangeType)
	priorRule := func(ports, ranges types.List) types.List {
		attrs := map[string]attr.Value{}
		for n, at := range (PolicyRuleModel{}).TFType().AttrTypes {
			v, err := at.ValueFromTerraform(ctx, tftypes.NewValue(at.TerraformType(ctx), nil))
			if err != nil {
				t.Fatal(err)
			}
			attrs[n] = v
		}
		attrs["ports"], attrs["port_ranges"] = ports, ranges
		return types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, attrs)})
	}
	livePorts := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("443")})
	liveRanges := types.ListValueMust(rangeType, []attr.Value{types.ObjectValueMust(rangeType.AttrTypes, map[string]attr.Value{
		"start": types.Int32Value(8000), "end": types.Int32Value(8080),
	})})
	for name, tc := range map[string]struct {
		prior         types.List
		live          api.PolicyRule
		ports, ranges types.List
	}{
		"import":             {types.ListNull(PolicyRuleModel{}.TFType()), api.PolicyRule{}, nullPorts, nullRanges},
		"empty ports kept":   {priorRule(emptyPorts, nullRanges), api.PolicyRule{}, emptyPorts, nullRanges},
		"empty ranges kept":  {priorRule(nullPorts, emptyRanges), api.PolicyRule{}, nullPorts, emptyRanges},
		"null kept":          {priorRule(nullPorts, nullRanges), api.PolicyRule{}, nullPorts, nullRanges},
		"unknown reads null": {priorRule(types.ListUnknown(types.StringType), types.ListUnknown(rangeType)), api.PolicyRule{}, nullPorts, nullRanges},
		// A port set outside Terraform is read, not hidden by the stored [].
		"live ports over empty":  {priorRule(emptyPorts, nullRanges), api.PolicyRule{Ports: &[]string{"443"}}, livePorts, nullRanges},
		"live range over empty":  {priorRule(nullPorts, emptyRanges), api.PolicyRule{PortRanges: &[]api.RulePortRange{{Start: 8000, End: 8080}}}, nullPorts, liveRanges},
		"live range, ports kept": {priorRule(emptyPorts, nullRanges), api.PolicyRule{PortRanges: &[]api.RulePortRange{{Start: 8000, End: 8080}}}, emptyPorts, liveRanges},
	} {
		data := PolicyModel{Rules: tc.prior, SourcePostureChecks: types.ListNull(types.StringType)}
		live := tc.live
		live.Id, live.Name, live.Action, live.Protocol, live.Enabled = valPtr("r1"), "r", api.PolicyRuleActionAccept, api.PolicyRuleProtocolTcp, true
		policy := &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, Rules: []api.PolicyRule{live}}
		if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		var rules []PolicyRuleModel
		if d := data.Rules.ElementsAs(ctx, &rules, false); d.HasError() || len(rules) != 1 {
			t.Fatalf("%s: %v %v", name, d, rules)
		}
		if !rules[0].Ports.Equal(tc.ports) || !rules[0].PortRanges.Equal(tc.ranges) {
			t.Errorf("%s: expected ports %v and port_ranges %v, found %v and %v", name, tc.ports, tc.ranges, rules[0].Ports, rules[0].PortRanges)
		}
	}
}

// NetBird reports each source group once, so a repeated source is refused,
// by ValidateConfig and the final-plan check, which name indexes only
// (Test_policyValidateConfigAuthorizedGroups, Test_sourceListedTwice). No
// attribute validator refuses a repeat, as listvalidator.UniqueValues did,
// whose message holds the value (#253); destinations come back as stored
// and stay accepted.
func Test_policyRuleGroupsUnique(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	block, ok := sch.Schema.Blocks["rule"].(schema.ListNestedBlock)
	if !ok {
		t.Fatal("rule is not a list block")
	}
	value := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g1")})
	for _, name := range []string{"sources", "destinations"} {
		la, ok := block.NestedObject.Attributes[name].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s is not a list", name)
		}
		for _, v := range la.Validators {
			var resp validator.ListResponse
			v.ValidateList(ctx, validator.ListRequest{Path: path.Root(name), ConfigValue: value}, &resp)
			// ConflictsWith fails here on its path expression, which this
			// request without a configuration cannot resolve.
			for _, d := range resp.Diagnostics.Errors() {
				if strings.Contains(d.Detail(), "duplicate") || strings.Contains(d.Detail(), "g1") {
					t.Errorf("%s: a validator refuses the repeat: %v", name, d)
				}
			}
		}
	}
}

// The server stores a policy without the IDs that name no object: every ID
// sent and not answered is named once, on its attribute.
func Test_missingPolicyIDs(t *testing.T) {
	groups := func(ids ...string) *[]api.GroupMinimum {
		g := []api.GroupMinimum{}
		for _, id := range ids {
			g = append(g, api.GroupMinimum{Id: id})
		}
		return &g
	}
	rules := []api.PolicyRuleUpdate{{
		Sources:      &[]string{"g1", "gone", "gone"},
		Destinations: &[]string{"g2", "gone-a", "g1", "gone-b"},
	}}
	got := &api.Policy{
		SourcePostureChecks: []string{"pc1"},
		Rules:               []api.PolicyRule{{Sources: groups("g1"), Destinations: groups("g2", "g1")}},
	}
	diags := missingPolicyIDs(rules, &[]string{"pc1", "pc-gone"}, got)
	want := map[string]string{
		"rule[0].sources":       "The server has no group with the ID gone and stored the policy without it.",
		"rule[0].destinations":  "The server has no groups with the IDs gone-a, gone-b and stored the policy without them.",
		"source_posture_checks": "The server has no posture check with the ID pc-gone and stored the policy without it.",
	}
	if len(diags) != len(want) {
		t.Fatalf("expected %d errors, found %v", len(want), diags)
	}
	for _, d := range diags {
		wd, ok := d.(diag.DiagnosticWithPath)
		if !ok {
			t.Fatalf("expected an attribute error, found %v", d)
		}
		w, ok := want[wd.Path().String()]
		if !ok || !strings.HasPrefix(d.Detail(), w) {
			t.Errorf("%s: expected a detail starting %q, found %q", wd.Path(), w, d.Detail())
		}
	}
	// Nothing sent, nothing missing; a resource selector sends no groups.
	if d := missingPolicyIDs([]api.PolicyRuleUpdate{{}}, nil, &api.Policy{Rules: []api.PolicyRule{{}}}); d.HasError() {
		t.Errorf("expected no error, found %v", d)
	}
	if d := missingPolicyIDs(rules, nil, got); len(d) != 2 {
		t.Errorf("expected errors for the sources and the destinations, found %v", d)
	}
}

// A list the server stored with some planned IDs left out keeps the planned
// order of the others; any other list maps as apiOrderStringList does, in the
// server's order. IDs match in Unicode normal form C and keep the server's
// spelling.
func Test_apiOrderSubsetList(t *testing.T) {
	ctx := context.Background()
	list := func(v ...string) types.List {
		l, d := types.ListValueFrom(ctx, types.StringType, v)
		if d.HasError() {
			t.Fatal(d)
		}
		return l
	}
	for name, tc := range map[string]struct {
		prior  types.List
		values []string
		want   types.List
	}{
		"subset keeps the order":    {list("b", "gone", "a"), []string{"b", "a"}, list("b", "a")},
		"server order ignored":      {list("b", "gone", "a"), []string{"a", "b"}, list("b", "a")},
		"duplicates counted":        {list("a", "a", "b"), []string{"a", "b"}, list("a", "b")},
		"same elements":             {list("b", "a"), []string{"a", "b"}, list("b", "a")},
		"new element, server order": {list("b", "a"), []string{"c", "b"}, list("c", "b")},
		"no prior, server order":    {types.ListNull(types.StringType), []string{"b", "a"}, list("b", "a")},
		"unknown prior":             {types.ListUnknown(types.StringType), []string{"b", "a"}, list("b", "a")},
		"other normal form":         {list("x\u00e9", "gone", "a"), []string{"a", "xe\u0301"}, list("xe\u0301", "a")},
		"same bytes first":          {list("\u00e9", "e\u0301"), []string{"e\u0301", "\u00e9"}, list("\u00e9", "e\u0301")},
		"nil stays null":            {list("a"), nil, types.ListNull(types.StringType)},
		"all left out stays empty":  {list("gone"), []string{}, types.ListValueMust(types.StringType, []attr.Value{})},
	} {
		got, d := apiOrderSubsetList(ctx, tc.prior, tc.values)
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if !got.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}

// A list with a null element is refused at plan time and, should one reach
// the request, is an error instead of a request without the list's elements.
func Test_policyNullListElements(t *testing.T) {
	ctx := context.Background()
	value := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("x"), types.StringNull()})
	if _, d := stringListPointer(ctx, value, path.Root("source_posture_checks")); !d.HasError() {
		t.Error("expected a list with a null element to be an error")
	}
	if got, d := stringListPointer(ctx, types.ListNull(types.StringType), path.Root("x")); d.HasError() || got != nil {
		t.Errorf("expected nil for a null list, found %v %v", got, d)
	}
	var sch resource.SchemaResponse
	(&Policy{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	block, ok := sch.Schema.Blocks["rule"].(schema.ListNestedBlock)
	if !ok {
		t.Fatal("rule is not a list block")
	}
	lists := map[string]schema.Attribute{
		"source_posture_checks": sch.Schema.Attributes["source_posture_checks"],
		"ports":                 block.NestedObject.Attributes["ports"],
	}
	for name, a := range lists {
		la, ok := a.(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s is not a list", name)
		}
		found := false
		for _, v := range la.Validators {
			var resp validator.ListResponse
			v.ValidateList(ctx, validator.ListRequest{Path: path.Root(name), ConfigValue: value}, &resp)
			for _, d := range resp.Diagnostics.Errors() {
				found = found || d.Summary() == "Null List Value"
			}
		}
		if !found {
			t.Errorf("%s: expected a null element refused", name)
		}
	}
}

// The server reports source_posture_checks as null when an update from none
// to [] wrote nothing: a planned or stored [] stays, anything else is null,
// and an empty list the server does report stays empty.
func Test_policyAPIToTerraform_emptyPostureChecks(t *testing.T) {
	ctx := context.Background()
	empty := types.ListValueMust(types.StringType, []attr.Value{})
	null := types.ListNull(types.StringType)
	for name, tc := range map[string]struct {
		prior types.List
		live  []string
		want  types.List
	}{
		"planned empty, null on the server": {empty, nil, empty},
		"stored null":                       {null, nil, null},
		"unknown":                           {types.ListUnknown(types.StringType), nil, null},
		"empty on the server":               {null, []string{}, empty},
		"a check on the server":             {empty, []string{"pc1"}, types.ListValueMust(types.StringType, []attr.Value{types.StringValue("pc1")})},
	} {
		data := PolicyModel{Rules: types.ListNull(PolicyRuleModel{}.TFType()), SourcePostureChecks: tc.prior}
		policy := &api.Policy{Id: valPtr("p1"), Name: "p", Enabled: true, SourcePostureChecks: tc.live, Rules: []api.PolicyRule{{
			Id: valPtr("r1"), Name: "r", Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolAll, Enabled: true,
		}}}
		if d := policyAPIToTerraform(ctx, policy, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if !data.SourcePostureChecks.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, data.SourcePostureChecks)
		}
	}
}
