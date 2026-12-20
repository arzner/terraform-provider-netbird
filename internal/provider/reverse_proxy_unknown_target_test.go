package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// requiredTargetAttributes are the Required attributes of a target, the ones
// terraform-plugin-framework v1.19.0 reports as missing for a target that is
// a wholly unknown object.
var requiredTargetAttributes = []string{"target_id", "target_type", "port", "protocol"}

// withTargets replaces the targets of a service value.
func (p hostPlanner) withTargets(service tftypes.Value, targets ...tftypes.Value) tftypes.Value {
	p.t.Helper()
	var values map[string]tftypes.Value
	if err := service.As(&values); err != nil {
		p.t.Fatal(err)
	}
	values["targets"] = tftypes.NewValue(p.typ.AttributeTypes["targets"], targets)
	return tftypes.NewValue(p.typ, values)
}

// validate runs one ValidateResourceConfig and returns its diagnostics.
func (p hostPlanner) validate(config tftypes.Value) []*tfprotov6.Diagnostic {
	p.t.Helper()
	d, err := tfprotov6.NewDynamicValue(p.typ, config)
	if err != nil {
		p.t.Fatal(err)
	}
	resp, err := p.server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "netbird_reverse_proxy_service", Config: &d,
	})
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.Diagnostics
}

// Test_ReverseProxyService_unknownTargetObject covers targets = [var.target]
// with a target object that is not known yet, as in terraform validate or
// when the object is a resource output (#143).
//
// terraform-plugin-framework v1.19.0 validates the attributes of an unknown
// element of a nested list as if they were null and reports every Required
// one as missing (hashicorp/terraform-plugin-framework#1346, fix proposed in
// #1347). The provider cannot avoid that without taking Required off the
// target attributes, so the resource documents it. This test pins that the
// errors are only the framework's, at the unknown target, that the provider
// still checks the known targets next to it, and that the plan, which does
// not run attribute validation, accepts the unknown target in every mode.
//
// Once a framework release skips the attributes of an unknown object, the
// first two cases fail: expect no error for the unknown target there, and
// remove the note from the targets description and the CHANGELOG.
func Test_ReverseProxyService_unknownTargetObject(t *testing.T) {
	p := newHostPlanner(t)
	unknown := tftypes.NewValue(p.targetType, tftypes.UnknownValue)
	targetsPath := tftypes.NewAttributePath().WithAttributeName("targets")
	frameworkErrors := func(i int) []*tftypes.AttributePath {
		var paths []*tftypes.AttributePath
		for _, name := range requiredTargetAttributes {
			paths = append(paths, targetsPath.WithElementKeyInt(i).WithAttributeName(name))
		}
		return paths
	}

	for name, tc := range map[string]struct {
		targets []tftypes.Value
		// want are the attributes errors are reported at, one each.
		want []*tftypes.AttributePath
	}{
		"unknown target": {
			targets: []tftypes.Value{unknown},
			want:    frameworkErrors(0),
		},
		"blank target_id next to an unknown target": {
			targets: []tftypes.Value{p.target(hostTarget{id: "", targetType: "peer"}, false), unknown},
			want:    append([]*tftypes.AttributePath{targetsPath.WithElementKeyInt(0).WithAttributeName("target_id")}, frameworkErrors(1)...),
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := p.withTargets(p.service("http", false), tc.targets...)
			var errs []*tftypes.AttributePath
			for _, d := range p.validate(config) {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					errs = append(errs, d.Attribute)
				}
			}
			if len(errs) != len(tc.want) {
				t.Fatalf("expected errors at %v, found them at %v", tc.want, errs)
			}
			for _, w := range tc.want {
				found := false
				for _, e := range errs {
					found = found || (e != nil && e.Equal(w))
				}
				if !found {
					t.Errorf("expected an error at %s, found them at %v", w, errs)
				}
			}
		})
	}

	for _, mode := range []string{"http", "tcp", "udp", "tls"} {
		t.Run("create plan, "+mode, func(t *testing.T) {
			config := p.withTargets(p.service(mode, false), unknown)
			if mode != "http" {
				// TLS has no assigned port; the others take one too.
				var values map[string]tftypes.Value
				if err := config.As(&values); err != nil {
					t.Fatal(err)
				}
				values["listen_port"] = tftypes.NewValue(tftypes.Number, 8443)
				config = tftypes.NewValue(p.typ, values)
			}
			for _, d := range p.plan(tftypes.NewValue(p.typ, nil), config) {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Errorf("expected the plan to pass, found %s: %s (%s)", d.Summary, d.Detail, d.Attribute)
				}
			}
		})
	}
}
