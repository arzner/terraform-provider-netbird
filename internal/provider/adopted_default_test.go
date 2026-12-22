// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// keptDefaults are the attributes that keep a schema Default (#212): fields
// of a nested element defined wholly by its configuration and matched to
// the state by position, which the API requires and NetBird has no default
// for.
var keptDefaults = map[string]bool{
	"netbird_nameserver_group.nameservers.ns_type":                  true,
	"netbird_nameserver_group.nameservers.port":                     true,
	"netbird_policy.rule.action":                                    true,
	"netbird_policy.rule.protocol":                                  true,
	"netbird_policy.rule.bidirectional":                             true,
	"netbird_policy.rule.enabled":                                   true,
	"netbird_reverse_proxy_service.targets.enabled":                 true,
	"netbird_reverse_proxy_service.targets.options.direct_upstream": true,
}

// Test_noResettingDefaults: an attribute left out of the configuration keeps
// the server's value on update (adoptedDefault); a schema Default would plan
// the provider's default on every update and reset what NetBird holds.
func Test_noResettingDefaults(t *testing.T) {
	ctx := context.Background()
	p := &NetBirdProvider{}
	var found []string
	seen := map[string]bool{}
	for _, newResource := range p.Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		var walk func(prefix string, nodes map[string]schemaNode)
		walk = func(prefix string, nodes map[string]schemaNode) {
			for name, n := range nodes {
				path := prefix + name
				if f := reflect.ValueOf(n.value).FieldByName("Default"); f.IsValid() && !f.IsNil() {
					seen[path] = true
					if !keptDefaults[path] {
						found = append(found, path)
					}
				}
				walk(path+".", n.children)
			}
		}
		walk(meta.TypeName+".", resourceChildren(sch.Schema.Attributes, sch.Schema.Blocks))
	}
	sort.Strings(found)
	for _, f := range found {
		t.Errorf("%s has a schema Default, which resets the server's value when left out; use adoptedDefault", f)
	}
	for k := range keptDefaults {
		if !seen[k] {
			t.Errorf("%s is listed as a kept Default but has none", k)
		}
	}
}

// Test_adoptedDefault: left out, the default on create, the stored value on
// update; a configured value and a destroy are left alone.
func Test_adoptedDefault(t *testing.T) {
	ctx := context.Background()
	m := adoptBool(true)
	objType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"x": tftypes.Bool}}
	plan := tfsdk.Plan{Raw: tftypes.NewValue(objType, map[string]tftypes.Value{"x": tftypes.NewValue(tftypes.Bool, nil)})}
	destroy := tfsdk.Plan{Raw: tftypes.NewValue(objType, nil)}
	for name, tc := range map[string]struct {
		config, state types.Bool
		plan          tfsdk.Plan
		want          attr.Value
	}{
		"create":     {types.BoolNull(), types.BoolNull(), plan, types.BoolValue(true)},
		"update":     {types.BoolNull(), types.BoolValue(false), plan, types.BoolValue(false)},
		"configured": {types.BoolValue(false), types.BoolValue(true), plan, types.BoolUnknown()},
		"destroy":    {types.BoolNull(), types.BoolValue(false), destroy, types.BoolUnknown()},
	} {
		resp := planmodifier.BoolResponse{PlanValue: types.BoolUnknown()}
		m.PlanModifyBool(ctx, planmodifier.BoolRequest{ConfigValue: tc.config, StateValue: tc.state, Plan: tc.plan}, &resp)
		if !resp.PlanValue.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, resp.PlanValue)
		}
	}
}

// Test_optionalDescriptionsSayWhenLeftOut: every Optional attribute says what
// leaving it out of the configuration does, adopted, a default, cleared, or
// refused (#215).
func Test_optionalDescriptionsSayWhenLeftOut(t *testing.T) {
	ctx := context.Background()
	p := &NetBirdProvider{}
	var missing []string
	for _, newResource := range p.Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		var walk func(prefix string, nodes map[string]schemaNode)
		walk = func(prefix string, nodes map[string]schemaNode) {
			for name, n := range nodes {
				path := prefix + name
				if a, ok := n.value.(interface {
					IsOptional() bool
					GetMarkdownDescription() string
				}); ok && a.IsOptional() {
					d := strings.ToLower(a.GetMarkdownDescription())
					if !strings.Contains(d, "left out") && !strings.Contains(d, "omit") {
						missing = append(missing, path)
					}
				}
				walk(path+".", n.children)
			}
		}
		walk(meta.TypeName+".", resourceChildren(sch.Schema.Attributes, sch.Schema.Blocks))
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s does not say what leaving it out does", m)
	}
}
