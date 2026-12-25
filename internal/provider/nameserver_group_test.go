package provider

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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

// How many nameservers a group may hold is for the management server to decide:
// releases that cap the list reject a longer one on apply. The schema only rules
// out the empty list, which no server accepts.
func Test_nameserverGroupSchemaNameserverCount(t *testing.T) {
	ctx := context.Background()

	var schemaResp resource.SchemaResponse
	(&NameserverGroup{}).Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("Schema returned errors: %v", schemaResp.Diagnostics)
	}

	nameservers, ok := schemaResp.Schema.Attributes["nameservers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("Expected nameservers to be a list nested attribute, got %T", schemaResp.Schema.Attributes["nameservers"])
	}

	cases := []struct {
		count int
		valid bool
	}{
		{count: 0, valid: false},
		{count: 1, valid: true},
		{count: 3, valid: true},
		{count: 4, valid: true},
		{count: 16, valid: true},
	}

	for _, c := range cases {
		elems := make([]attr.Value, c.count)
		for i := range elems {
			elems[i] = types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{
				"ip":      types.StringValue(fmt.Sprintf("10.0.0.%d", i+1)),
				"ns_type": types.StringValue("udp"),
				"port":    types.Int32Value(53),
			})
		}

		req := validator.ListRequest{
			Path:        path.Root("nameservers"),
			ConfigValue: types.ListValueMust(types.ObjectType{AttrTypes: nsObjAttrs}, elems),
		}
		var resp validator.ListResponse
		for _, v := range nameservers.Validators {
			v.ValidateList(ctx, req, &resp)
		}

		if resp.Diagnostics.HasError() == c.valid {
			t.Errorf("Expected valid=%t for %d nameservers, found diagnostics: %v", c.valid, c.count, resp.Diagnostics)
		}
	}
}

// Test_addNameserverGroupError: only the older servers' refusal of more than
// three nameservers is explained; any other error stays as NetBird words it.
func Test_addNameserverGroupError(t *testing.T) {
	limit := &netbird.APIError{StatusCode: 422, Message: "the list of nameservers should be 1 or 3, got 4"}
	other := &netbird.APIError{StatusCode: 422, Message: "group id g not found"}
	for name, tc := range map[string]struct {
		err       error
		count     int
		explained bool
	}{
		"four refused by an older server": {limit, 4, true},
		"four refused for another reason": {other, 4, false},
		"another number":                  {limit, 5, false},
		"a duplicate name like the message": {&netbird.APIError{StatusCode: 422,
			Message: "nameserver group with name the list of nameservers should be 1 or 3, got 4 already exist"}, 4, false},
		"three":         {other, 3, false},
		"an empty list": {&netbird.APIError{StatusCode: 422, Message: "the list of nameservers should be 1 or 3, got 0"}, 0, false},
	} {
		var diags diag.Diagnostics
		addNameserverGroupError(&diags, "Error creating nameserverGroup", tc.err, tc.count)
		if len(diags) != 1 || diags[0].Summary() != "Error creating nameserverGroup" || !strings.Contains(diags[0].Detail(), tc.err.Error()) {
			t.Fatalf("%s: expected one error with NetBird's message, found %v", name, diags)
		}
		if got := strings.Contains(diags[0].Detail(), "NetBird before 0.86 accepts at most three nameservers"); got != tc.explained {
			t.Errorf("%s: expected the limit explained %t, found %q", name, tc.explained, diags[0].Detail())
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

// Test_nameserverGroup_nsTypeRule: ns_type takes udp in any case, as NetBird
// does. Another type is not refused by the configuration, which
// ignore_changes cannot override: the final plan warns (ModifyPlan), and
// Create and Update refuse it (nameserverGroupPlanProblems).
func Test_nameserverGroup_nsTypeRule(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&NameserverGroup{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	nested, ok := sch.Schema.Attributes["nameservers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("nameservers is not a nested list")
	}
	if nsType, ok := nested.NestedObject.Attributes["ns_type"].(schema.StringAttribute); !ok || len(nsType.Validators) != 0 {
		t.Errorf("ns_type should have no validator, found %+v", nested.NestedObject.Attributes["ns_type"])
	}
	for value, want := range map[string]bool{"udp": true, "UDP": true, "Udp": true, "tcp": false, "tls": false, "": false} {
		data := NameserverGroupModel{Nameservers: types.ListValueMust(types.ObjectType{AttrTypes: nsObjAttrs}, []attr.Value{
			types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{"ip": types.StringValue("8.8.8.8"), "ns_type": types.StringValue(value), "port": types.Int32Value(53)}),
		})}
		problems := nameserverGroupPlanProblems(data)
		if problems.HasError() == want {
			t.Errorf("ns_type %q: problems %v, expected accepted %t", value, problems, want)
		}
		if !want && (len(problems) != 1 || value != "" && strings.Contains(problems[0].Detail(), value)) {
			t.Errorf("ns_type %q: expected one problem that does not repeat the value, found %v", value, problems)
		}
		// The plan only warns.
		plan := tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
		full := data
		full.Id, full.Name, full.Description = types.StringUnknown(), types.StringValue("n"), types.StringValue("")
		full.Groups, full.Domains = types.ListValueMust(types.StringType, nil), types.ListValueMust(types.StringType, nil)
		full.Enabled, full.Primary, full.SearchDomainsEnabled = types.BoolValue(true), types.BoolValue(true), types.BoolValue(false)
		if d := plan.Set(ctx, &full); d.HasError() {
			t.Fatal(d)
		}
		resp := resource.ModifyPlanResponse{Plan: plan}
		(&NameserverGroup{}).ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: plan}, &resp)
		if resp.Diagnostics.HasError() || (resp.Diagnostics.WarningsCount() == 1) == want {
			t.Errorf("ns_type %q: plan diagnostics %v", value, resp.Diagnostics)
		}
	}
	unknown := NameserverGroupModel{Nameservers: types.ListValueMust(types.ObjectType{AttrTypes: nsObjAttrs}, []attr.Value{
		types.ObjectValueMust(nsObjAttrs, map[string]attr.Value{"ip": types.StringValue("8.8.8.8"), "ns_type": types.StringUnknown(), "port": types.Int32Value(53)}),
	})}
	if d := nameserverGroupPlanProblems(unknown); d.HasError() {
		t.Errorf("a type known only at apply passes, found %v", d)
	}
}
