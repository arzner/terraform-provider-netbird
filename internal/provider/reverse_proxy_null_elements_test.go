package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Test_reverseProxyService_nullElementsRefusedAtPlan validates new services
// with a null element in each collection: Terraform must stop before the
// plan, as it does for a list left out or an element not known yet.
func Test_reverseProxyService_nullElementsRefusedAtPlan(t *testing.T) {
	p := newHostPlanner(t)
	nullString := tftypes.NewValue(tftypes.String, nil)
	base := func() tftypes.Value {
		return p.public(p.service("http", false, hostTarget{id: "peer1", targetType: "peer"}))
	}
	listOf := func(typ tftypes.Type, values ...tftypes.Value) tftypes.Value { return tftypes.NewValue(typ, values) }
	restrictions := func(name string, values ...tftypes.Value) tftypes.Value {
		objType, _ := p.typ.AttributeTypes["access_restrictions"].(tftypes.Object)
		attrs := map[string]tftypes.Value{}
		for n, at := range objType.AttributeTypes {
			attrs[n] = tftypes.NewValue(at, nil)
		}
		attrs[name] = listOf(objType.AttributeTypes[name], values...)
		return p.set(base(), "access_restrictions", tftypes.NewValue(objType, attrs))
	}
	targetsType, _ := p.typ.AttributeTypes["targets"].(tftypes.List)
	headerAuthsType, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	bearerType, _ := p.authType.AttributeTypes["bearer_auth"].(tftypes.Object)
	for name, config := range map[string]tftypes.Value{
		"allowed_cidrs":     restrictions("allowed_cidrs", nullString),
		"blocked_cidrs":     restrictions("blocked_cidrs", tftypes.NewValue(tftypes.String, "10.0.0.0/8"), nullString),
		"allowed_countries": restrictions("allowed_countries", nullString),
		"blocked_countries": restrictions("blocked_countries", nullString),
		"access_groups":     p.set(base(), "access_groups", listOf(p.typ.AttributeTypes["access_groups"], nullString)),
		"targets": p.set(base(), "targets", listOf(targetsType,
			p.target(hostTarget{id: "peer1", targetType: "peer"}, false), tftypes.NewValue(targetsType.ElementType, nil))),
		"header_auths": p.withAuth(base(), "header_auths", listOf(headerAuthsType, tftypes.NewValue(headerAuthsType.ElementType, nil))),
		"distribution_groups": p.withAuth(base(), "bearer_auth", tftypes.NewValue(bearerType, map[string]tftypes.Value{
			"enabled":             tftypes.NewValue(tftypes.Bool, false),
			"distribution_groups": listOf(bearerType.AttributeTypes["distribution_groups"], nullString),
		})),
		"custom_headers": p.set(base(), "targets", listOf(targetsType, func() tftypes.Value {
			var values, opts map[string]tftypes.Value
			if err := p.target(hostTarget{id: "peer1", targetType: "peer", headers: map[string]string{"X-Env": "a"}}, false).As(&values); err != nil {
				t.Fatal(err)
			}
			if err := values["options"].As(&opts); err != nil {
				t.Fatal(err)
			}
			opts["custom_headers"] = tftypes.NewValue(p.optsType.AttributeTypes["custom_headers"], map[string]tftypes.Value{"X-Env": nullString})
			values["options"] = tftypes.NewValue(p.optsType, opts)
			return tftypes.NewValue(p.targetType, values)
		}())),
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			refused := false
			for _, d := range p.validate(config) {
				refused = refused || d.Severity == tfprotov6.DiagnosticSeverityError && strings.HasPrefix(d.Summary, "Null")
			}
			if !refused {
				t.Errorf("expected a null element of %s refused, found %v", name, p.validate(config))
			}
		})
	}
}

// Test_countryCode follows NetBird's normalizeCountryList: 2 bytes before
// and after upper-casing, without an ASCII restriction NetBird does not have,
// and in upper case, which NetBird stores the code in (#222).
func Test_countryCode(t *testing.T) {
	for code, refused := range map[string]bool{
		"DE": false, "12": false,
		"de": true, "De": true, // NetBird answers with "DE"
		"É":   false, // 2 bytes, stored as it is
		"é":   true,  // NetBird answers with "É"
		"ı":   true,  // 2 bytes, but "I" is 1
		"DEU": true, "D": true, "": true,
	} {
		var resp validator.StringResponse
		countryCode{}.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("c"), ConfigValue: types.StringValue(code),
		}, &resp)
		if resp.Diagnostics.HasError() != refused {
			t.Errorf("%q: expected refused %t, found %v", code, refused, resp.Diagnostics)
		}
	}
}
