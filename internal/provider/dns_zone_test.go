package provider

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_dnsZoneAPIToTerraform(t *testing.T) {
	cases := []struct {
		resource *api.Zone
		expected DNSZoneModel
	}{
		{
			resource: &api.Zone{
				Id:                 "zone123",
				Name:               "Test Zone",
				Domain:             "example.com",
				Enabled:            true,
				EnableSearchDomain: false,
				DistributionGroups: []string{},
			},
			expected: DNSZoneModel{
				Id:                 types.StringValue("zone123"),
				Name:               types.StringValue("Test Zone"),
				Domain:             types.StringValue("example.com"),
				Enabled:            types.BoolValue(true),
				EnableSearchDomain: types.BoolValue(false),
				DistributionGroups: types.SetValueMust(types.StringType, []attr.Value{}),
			},
		},
		{
			resource: &api.Zone{
				Id:                 "zone456",
				Name:               "Internal Zone",
				Domain:             "internal.local",
				Enabled:            false,
				EnableSearchDomain: true,
				DistributionGroups: []string{"grp1", "grp2"},
			},
			expected: DNSZoneModel{
				Id:                 types.StringValue("zone456"),
				Name:               types.StringValue("Internal Zone"),
				Domain:             types.StringValue("internal.local"),
				Enabled:            types.BoolValue(false),
				EnableSearchDomain: types.BoolValue(true),
				DistributionGroups: types.SetValueMust(types.StringType, []attr.Value{
					types.StringValue("grp1"),
					types.StringValue("grp2"),
				}),
			},
		},
	}

	for _, c := range cases {
		var out DNSZoneModel
		outDiag := dnsZoneAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_zoneDomain(t *testing.T) {
	for d, ok := range map[string]bool{
		"example.com":   true,
		"lan":           true,
		"test.local":    true,
		"example.com.":  false,
		"*.example.com": false,
		"-bad.example":  false,
		"a..b":          false,
	} {
		var resp validator.StringResponse
		zoneDomain{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("domain"), ConfigValue: types.StringValue(d)}, &resp)
		if resp.Diagnostics.HasError() == ok {
			t.Errorf("%q: expected valid %v, found %v", d, ok, resp.Diagnostics)
		}
	}
}

// Test_dnsZone_nameLength: the server refuses a zone name longer than 255
// bytes (Zone.Validate measures len(name)), so the plan counts bytes too. A
// 255-byte name tells the limit from 254, and 128 two-byte characters tell
// bytes from characters.
func Test_dnsZone_nameLength(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&DNSZone{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	name, ok := sch.Schema.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatal("name is not a string attribute")
	}
	for _, c := range []struct {
		desc  string
		name  string
		valid bool
	}{
		{"1 byte", "n", true},
		{"255 bytes", strings.Repeat("n", 255), true},
		{"255 bytes in 128 characters", strings.Repeat("é", 127) + "n", true},
		{"empty", "", false},
		{"256 bytes", strings.Repeat("n", 256), false},
		{"256 bytes in 128 characters", strings.Repeat("é", 128), false},
	} {
		var resp validator.StringResponse
		for _, v := range name.Validators {
			v.ValidateString(ctx, validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(c.name)}, &resp)
		}
		if resp.Diagnostics.HasError() == c.valid {
			t.Errorf("%s: expected valid %v, found %v", c.desc, c.valid, resp.Diagnostics)
		}
	}
}

// Test_dnsZone_groupLookupStaysOnEndpoint: a group ID with path segments is

// Test_dnsZone_planSendsNoRequest: neither a create nor a replacement for a
// new domain sends a request at plan time; whether the groups exist is the
// server's to say.
func Test_dnsZone_planSendsNoRequest(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ctx := context.Background()
	r := &DNSZone{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["name"] = tftypes.NewValue(tftypes.String, "z")
	values["domain"] = tftypes.NewValue(tftypes.String, "new.local")
	values["distribution_groups"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "g1")})
	config := tftypes.NewValue(typ, values)
	// tftypes keeps the map it is given: the prior zone gets its own.
	old := maps.Clone(values)
	old["id"] = tftypes.NewValue(tftypes.String, "z1")
	old["domain"] = tftypes.NewValue(tftypes.String, "old.local")
	existing := tftypes.NewValue(typ, old)
	for name, prior := range map[string]tftypes.Value{"create": tftypes.NewValue(typ, nil), "replacement": existing} {
		req := resource.ModifyPlanRequest{
			Config: tfsdk.Config{Schema: sch.Schema, Raw: config},
			Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: config},
			State:  tfsdk.State{Schema: sch.Schema, Raw: prior},
		}
		resp := resource.ModifyPlanResponse{Plan: req.Plan}
		r.ModifyPlan(ctx, req, &resp)
		if resp.Diagnostics.HasError() || requests != 0 {
			t.Errorf("%s: expected a plan without requests, found %v after %d requests", name, resp.Diagnostics, requests)
		}
	}
}

// NetBird keeps a domain as given, while Terraform normalizes a configured
// string to NFC: "\u212a.example" (KELVIN SIGN) on the server is configured
// as "K.example". Case stays significant: NetBird holds "MiXeD.example" and
// "mixed.example" side by side.
func Test_dnsZoneMatches_domain(t *testing.T) {
	for _, tc := range []struct {
		stored, configured string
		want               bool
	}{
		{"\u212a.example", "K.example", true},
		{"\u212a.example", "\u212a.example", true},
		{"K.example", "K.example", true},
		{"MiXeD.example", "MiXeD.example", true},
		{"MiXeD.example", "mixed.example", false},
		{"mixed.example", "MiXeD.example", false},
		{"a.example.", "a.example", false},
	} {
		got := dnsZoneMatches(&api.Zone{Domain: tc.stored}, DNSZonesModel{Name: types.StringNull(), Domain: types.StringValue(tc.configured)})
		if got != tc.want {
			t.Errorf("stored %q, configured %q: expected %v, found %v", tc.stored, tc.configured, tc.want, got)
		}
	}
}
