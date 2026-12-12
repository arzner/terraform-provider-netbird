package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Test_ReverseProxyService_refusesMissingTargets validates through the
// provider server, which is where attribute validators run. The server
// refuses a service without targets and a target without an ID in every mode
// (v0.84.1: Service.Validate, validateHTTPTarget, validateL4Target), so the
// configuration is refused before a replacement can delete the current
// service. Values not known yet pass: terraform validate sends every variable
// as unknown, and an ID of a resource in the same plan is unknown until apply.
func Test_ReverseProxyService_refusesMissingTargets(t *testing.T) {
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&ReverseProxyService{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	targetsType, ok := typ.AttributeTypes["targets"].(tftypes.List)
	if !ok {
		t.Fatal("targets is not a list")
	}
	targetType, ok := targetsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a target is not an object")
	}
	authType, ok := typ.AttributeTypes["auth"].(tftypes.Object)
	if !ok {
		t.Fatal("auth is not an object")
	}
	auth := map[string]tftypes.Value{}
	for n, at := range authType.AttributeTypes {
		auth[n] = tftypes.NewValue(at, nil)
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	unknownString := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	// target is a peer target with the given ID, for the given protocol.
	target := func(id tftypes.Value, protocol string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range targetType.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["target_id"] = id
		values["target_type"] = str("peer")
		values["port"] = tftypes.NewValue(tftypes.Number, 8080)
		values["protocol"] = str(protocol)
		return tftypes.NewValue(targetType, values)
	}
	list := func(targets ...tftypes.Value) tftypes.Value {
		return tftypes.NewValue(targetsType, targets)
	}
	targetsPath := tftypes.NewAttributePath().WithAttributeName("targets")
	idPath := func(i int) *tftypes.AttributePath {
		return targetsPath.WithElementKeyInt(i).WithAttributeName("target_id")
	}

	for name, tc := range map[string]struct {
		mode    string
		targets tftypes.Value
		// want is the attribute the one error is reported at; nil for none.
		want *tftypes.AttributePath
	}{
		"one target":                  {mode: "http", targets: list(target(str("peer1"), "http"))},
		"no targets":                  {mode: "http", targets: list(), want: targetsPath},
		"no targets, mode left out":   {targets: list(), want: targetsPath},
		"no targets, mode unknown":    {mode: "unknown", targets: list(), want: targetsPath},
		"no targets on a tcp service": {mode: "tcp", targets: list(), want: targetsPath},
		"blank target_id":             {mode: "http", targets: list(target(str(""), "http")), want: idPath(0)},
		"blank target_id on a udp service": {
			mode: "udp", targets: list(target(str(""), "udp")), want: idPath(0),
		},
		"blank target_id on the second target": {
			mode: "http", targets: list(target(str("peer1"), "http"), target(str(""), "http")), want: idPath(1),
		},
		// The server takes a whitespace-only ID as set and fails the lookup
		// of the peer or resource, as it does for any ID that does not exist.
		"whitespace target_id": {mode: "http", targets: list(target(str(" "), "http"))},
		"targets unknown":      {mode: "http", targets: tftypes.NewValue(targetsType, tftypes.UnknownValue)},
		"targets unknown on a udp service": {
			mode: "udp", targets: tftypes.NewValue(targetsType, tftypes.UnknownValue),
		},
		"target_id unknown": {mode: "http", targets: list(target(unknownString, "http"))},
		"target_id unknown on a udp service": {
			mode: "udp", targets: list(target(unknownString, "udp")),
		},
	} {
		t.Run(name, func(t *testing.T) {
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["name"] = str("svc")
			values["domain"] = str("svc.example")
			switch tc.mode {
			case "":
			case "unknown":
				values["mode"] = unknownString
			default:
				values["mode"] = str(tc.mode)
			}
			values["targets"] = tc.targets
			values["auth"] = tftypes.NewValue(authType, auth)
			config, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "netbird_reverse_proxy_service", Config: &config,
			})
			if err != nil {
				t.Fatal(err)
			}
			var errs []*tfprotov6.Diagnostic
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					errs = append(errs, d)
				}
			}
			if tc.want == nil {
				for _, d := range errs {
					t.Errorf("expected the configuration to pass, found %s: %s (%s)", d.Summary, d.Detail, d.Attribute)
				}
				return
			}
			if len(errs) != 1 || errs[0].Attribute == nil || !errs[0].Attribute.Equal(tc.want) {
				t.Fatalf("expected one error at %s, found %d: %v", tc.want, len(errs), resp.Diagnostics)
			}
		})
	}
}
