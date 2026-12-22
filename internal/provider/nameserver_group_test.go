package provider

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var nsObjAttrs = map[string]attr.Type{
	"ip":      types.StringType,
	"ns_type": types.StringType,
	"port":    types.Int32Type,
}

func Test_nameserverGroupAPIToTerraform(t *testing.T) {

	cases := []struct {
		resource *api.NameserverGroup
		expected NameserverGroupModel
	}{
		{
			resource: &api.NameserverGroup{
				Description: "Test",
				Domains:     []string{},
				Enabled:     false,
				Groups:      []string{},
				Id:          "c1",
				Name:        "DNS",
				Nameservers: []api.Nameserver{
					{
						Ip:     "8.8.8.8",
						NsType: api.NameserverNsTypeUdp,
						Port:   53,
					},
				},
				Primary:              false,
				SearchDomainsEnabled: false,
			},
			expected: NameserverGroupModel{
				Id:                   types.StringValue("c1"),
				Name:                 types.StringValue("DNS"),
				Description:          types.StringValue("Test"),
				Groups:               types.ListValueMust(types.StringType, []attr.Value{}),
				Domains:              types.ListValueMust(types.StringType, []attr.Value{}),
				Enabled:              types.BoolValue(false),
				Primary:              types.BoolValue(false),
				SearchDomainsEnabled: types.BoolValue(false),
				Nameservers: types.ListValueMust(types.ObjectType{
					AttrTypes: nsObjAttrs,
				}, []attr.Value{
					types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{
						"ip":      types.StringValue("8.8.8.8"),
						"ns_type": types.StringValue("udp"),
						"port":    types.Int32Value(53),
					}),
				}),
			},
		},
		{
			resource: &api.NameserverGroup{
				Description: "",
				Domains:     []string{"google.com"},
				Enabled:     true,
				Groups:      []string{"g1", "g2"},
				Id:          "c2",
				Name:        "second",
				Nameservers: []api.Nameserver{
					{
						Ip:     "1.1.1.1",
						NsType: api.NameserverNsTypeUdp,
						Port:   5353,
					},
				},
				Primary:              true,
				SearchDomainsEnabled: true,
			},
			expected: NameserverGroupModel{
				Id:                   types.StringValue("c2"),
				Name:                 types.StringValue("second"),
				Description:          types.StringValue(""),
				Groups:               types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g2")}),
				Domains:              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("google.com")}),
				Enabled:              types.BoolValue(true),
				Primary:              types.BoolValue(true),
				SearchDomainsEnabled: types.BoolValue(true),
				Nameservers: types.ListValueMust(types.ObjectType{
					AttrTypes: nsObjAttrs,
				}, []attr.Value{
					types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{
						"ip":      types.StringValue("1.1.1.1"),
						"ns_type": types.StringValue("udp"),
						"port":    types.Int32Value(5353),
					}),
				}),
			},
		},
	}

	for _, c := range cases {
		var out NameserverGroupModel
		outDiag := nameserverGroupAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_nameserverGroupTerraformToAPI(t *testing.T) {
	cases := []struct {
		input       *NameserverGroupModel
		expected    api.NameserverGroupRequest
		expectError bool
	}{
		{
			input: &NameserverGroupModel{
				Id:                   types.StringValue("c2"),
				Name:                 types.StringValue("second"),
				Description:          types.StringValue(""),
				Groups:               types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g2")}),
				Domains:              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("google.com")}),
				Enabled:              types.BoolValue(true),
				Primary:              types.BoolValue(false),
				SearchDomainsEnabled: types.BoolValue(false),
				Nameservers: types.ListValueMust(types.ObjectType{
					AttrTypes: nsObjAttrs,
				}, []attr.Value{
					types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{
						"ip":      types.StringValue("1.1.1.1"),
						"ns_type": types.StringValue("udp"),
						"port":    types.Int32Value(5353),
					}),
				}),
			},
			expected: api.NameserverGroupRequest{
				Description: "",
				Domains:     []string{"google.com"},
				Enabled:     true,
				Groups:      []string{"g1", "g2"},
				Name:        "second",
				Nameservers: []api.Nameserver{
					{
						Ip:     "1.1.1.1",
						NsType: api.NameserverNsTypeUdp,
						Port:   5353,
					},
				},
				Primary:              false,
				SearchDomainsEnabled: false,
			},
		},
	}

	for _, c := range cases {
		out, outDiag := nameserverGroupTerraformToAPI(context.Background(), c.input)
		if outDiag.HasError() && !c.expectError {
			t.Fatalf("Expected no error diagnostics, found %d errors: %#v", outDiag.ErrorsCount(), outDiag)
		} else if !outDiag.HasError() && c.expectError {
			t.Fatal("Expected error diagnostics, found no errors")
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_nameserverDomainProblem(t *testing.T) {
	for d, ok := range map[string]bool{
		"example.com":          true,
		"test-example.com":     true,
		"test-example.com.":    true,
		"company.internal":     true,
		"company.internal-dns": true,
		"lan":                  true, // single-label match domains
		"consul":               true,
		"svc.cluster.local":    true,
		"_tcp.example.com":     true,
		"bücher.example":       true, // the server converts it to punycode to check it
		"ABCD1234EFGH5678.gr7.eu-central-1.eks.amazonaws.com": true,
		"company,name.internal-dns":                           false,
		"*.example.com":                                       false,
		"":                                                    false,
		"-bad.example":                                        false,
		"a..b":                                                false,
		// Plain ASCII labels are limited to 63 characters; the server does not
		// limit the whole name, although the API spec says 255.
		strings.Repeat("a", 64) + ".example": false,
		strings.Repeat("a", 63) + ".example": true,
		longDomain():                         true,
		longDomain() + ".":                   true,
		longDomain() + ".d":                  true,
	} {
		if got := nameserverDomainProblem(d) == ""; got != ok {
			t.Errorf("%q: expected valid %v, found %v (%s)", d, ok, got, nameserverDomainProblem(d))
		}
	}
}

// longDomain is a valid 255-character match domain of 63-character labels.
func longDomain() string {
	label := strings.Repeat("a", 63)
	return label + "." + label + "." + label + "." + strings.Repeat("b", 61) + ".c"
}

// Test_nameserverGroup_nsTypeCase: NetBird reads ns_type regardless of case
// and answers "udp" (#236 review), so the request sends lower case, and the
// read keeps the planned or stored spelling where it names the same type.
func Test_nameserverGroup_nsTypeCase(t *testing.T) {
	ctx := context.Background()
	list := func(types_ ...string) types.List {
		var elems []attr.Value
		for _, v := range types_ {
			elems = append(elems, types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{
				"ip": types.StringValue("8.8.8.8"), "ns_type": types.StringValue(v), "port": types.Int32Value(53),
			}))
		}
		return types.ListValueMust(types.ObjectType{AttrTypes: nsObjAttrs}, elems)
	}
	model := func(nameservers types.List) *NameserverGroupModel {
		return &NameserverGroupModel{
			Name: types.StringValue("n"), Description: types.StringValue(""), Groups: types.ListNull(types.StringType),
			Domains: types.ListNull(types.StringType), Enabled: types.BoolValue(true), Primary: types.BoolValue(true),
			SearchDomainsEnabled: types.BoolValue(false), Nameservers: nameservers,
		}
	}
	req, d := nameserverGroupTerraformToAPI(ctx, model(list("UDP", "Udp")))
	if d.HasError() {
		t.Fatal(d)
	}
	for i, ns := range req.Nameservers {
		if ns.NsType != api.NameserverNsTypeUdp {
			t.Errorf("nameserver %d: expected the request to send udp, found %q", i, ns.NsType)
		}
	}
	answer := &api.NameserverGroup{Id: "g", Name: "n", Groups: []string{}, Domains: []string{}, Enabled: true, Primary: true,
		Nameservers: []api.Nameserver{{Ip: "8.8.8.8", NsType: "udp", Port: 53}, {Ip: "8.8.8.8", NsType: "udp", Port: 53}, {Ip: "8.8.8.8", NsType: "udp", Port: 53}}}
	for name, tc := range map[string]struct {
		prior types.List
		want  []string
	}{
		"planned spellings kept":          {list("UDP", "Udp", "udp"), []string{"UDP", "Udp", "udp"}},
		"another type takes the server's": {list("tcp", "UDP"), []string{"udp", "UDP", "udp"}},
		"an import has none":              {types.ListNull(types.ObjectType{AttrTypes: nsObjAttrs}), []string{"udp", "udp", "udp"}},
	} {
		data := model(tc.prior)
		if d := nameserverGroupAPIToTerraform(ctx, answer, data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		var got []string
		for _, e := range data.Nameservers.Elements() {
			v, _ := e.(types.Object).Attributes()["ns_type"].(types.String)
			got = append(got, v.ValueString())
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: expected %q, found %q", name, tc.want, got)
		}
	}
}

// Test_nameserverGroup_nsTypeValidator: ns_type accepts udp in any case, as
// NetBird does, and refuses any other type at plan.
func Test_nameserverGroup_nsTypeValidator(t *testing.T) {
	var resp resource.SchemaResponse
	(&NameserverGroup{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	nested, ok := resp.Schema.Attributes["nameservers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("nameservers is not a nested list")
	}
	nsType, ok := nested.NestedObject.Attributes["ns_type"].(schema.StringAttribute)
	if !ok {
		t.Fatal("ns_type is not a string")
	}
	for value, want := range map[string]bool{"udp": true, "UDP": true, "Udp": true, "tcp": false, "": false} {
		accepted := true
		for _, v := range nsType.Validators {
			accepted = accepted && validatorAccepts(v, value)
		}
		if accepted != want {
			t.Errorf("ns_type %q: accepted %t, expected %t", value, accepted, want)
		}
	}
}
