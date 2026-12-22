package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Test_PostureCheck_unknownLocationObject covers
// locations = [terraform_data.x.output], a location that is a wholly
// unknown object (#227).
//
// terraform-plugin-framework v1.19.0 validates the attributes of an unknown
// element of a nested list as if they were null and reports a Required one
// as missing (hashicorp/terraform-plugin-framework#1346, fix proposed in
// #1347), as for the targets and header auths of netbird_reverse_proxy_service.
// Attribute validators run after that and cannot remove the error, and
// taking Required off country_code would publish a schema that calls it
// optional, so the locations description documents the limitation. This test
// pins that the error is only the framework's, at the unknown location, that
// the known location next to it is still checked, and that an unknown
// country_code or an unknown list passes.
//
// Once a framework release skips the attributes of an unknown object, the
// first case fails: expect no error there, and remove the note from the
// locations description and, while it is still unreleased, from
// CHANGELOG.md; after a release, record the fix as a new entry instead.
func Test_PostureCheck_unknownLocationObject(t *testing.T) {
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&PostureCheck{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	geoType, _ := typ.AttributeTypes["geo_location_check"].(tftypes.Object)
	locsType, _ := geoType.AttributeTypes["locations"].(tftypes.List)
	locType, _ := locsType.ElementType.(tftypes.Object)
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	location := func(code tftypes.Value) tftypes.Value {
		return tftypes.NewValue(locType, map[string]tftypes.Value{"country_code": code, "city_name": tftypes.NewValue(tftypes.String, nil)})
	}
	config := func(locations tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["name"] = str("pc")
		values["geo_location_check"] = tftypes.NewValue(geoType, map[string]tftypes.Value{"action": str("allow"), "locations": locations})
		return tftypes.NewValue(typ, values)
	}
	list := func(elems ...tftypes.Value) tftypes.Value { return tftypes.NewValue(locsType, elems) }
	unknownLocation := tftypes.NewValue(locType, tftypes.UnknownValue)
	codePath := func(i int) *tftypes.AttributePath {
		return tftypes.NewAttributePath().WithAttributeName("geo_location_check").WithAttributeName("locations").WithElementKeyInt(i).WithAttributeName("country_code")
	}
	type problem struct {
		summary string
		path    *tftypes.AttributePath
	}
	for name, tc := range map[string]struct {
		locations tftypes.Value
		want      []problem
	}{
		"unknown location": {
			locations: list(location(str("DE")), unknownLocation),
			want:      []problem{{"Missing Configuration for Required Attribute", codePath(1)}},
		},
		"unknown location next to an invalid one": {
			locations: list(location(str("D")), unknownLocation),
			want:      []problem{{"Invalid country code", codePath(0)}, {"Missing Configuration for Required Attribute", codePath(1)}},
		},
		"unknown country_code": {locations: list(location(tftypes.NewValue(tftypes.String, tftypes.UnknownValue)))},
		"unknown locations":    {locations: tftypes.NewValue(locsType, tftypes.UnknownValue)},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := tfprotov6.NewDynamicValue(typ, config(tc.locations))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: "netbird_posture_check", Config: &d})
			if err != nil {
				t.Fatal(err)
			}
			var got []problem
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					got = append(got, problem{d.Summary, d.Attribute})
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("expected %v, found %+v", tc.want, resp.Diagnostics)
			}
			for _, w := range tc.want {
				found := false
				for _, g := range got {
					found = found || g.summary == w.summary && g.path.Equal(w.path)
				}
				if !found {
					t.Errorf("expected %q at %s, found %+v", w.summary, w.path, got)
				}
			}
		})
	}
}
