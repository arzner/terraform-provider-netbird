package provider

import (
	"context"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_postureCheckAPIToTerraform(t *testing.T) {
	cases := []struct {
		resource *api.PostureCheck
		expected PostureCheckModel
	}{
		{
			resource: &api.PostureCheck{
				Id:          "pc1",
				Description: valPtr("PC"),
				Name:        "PC",
				Checks: api.Checks{
					GeoLocationCheck: &api.GeoLocationCheck{
						Action: api.GeoLocationCheckActionAllow,
						Locations: []api.Location{
							{
								CityName:    valPtr(api.CityName("Cairo")),
								CountryCode: api.CountryCode("EG"),
							},
						},
					},
					NbVersionCheck: &api.MinVersionCheck{
						MinVersion: "0.40.0",
					},
					OsVersionCheck: &api.OSVersionCheck{
						Android: &api.MinVersionCheck{
							MinVersion: "0.0.1",
						},
						Darwin: &api.MinVersionCheck{
							MinVersion: "0.0.2",
						},
						Ios: &api.MinVersionCheck{
							MinVersion: "0.0.3",
						},
						Linux: &api.MinKernelVersionCheck{
							MinKernelVersion: "0.0.4",
						},
						Windows: &api.MinKernelVersionCheck{
							MinKernelVersion: "0.0.5",
						},
					},
					PeerNetworkRangeCheck: &api.PeerNetworkRangeCheck{
						Action: api.PeerNetworkRangeCheckActionAllow,
						Ranges: []string{"1.1.1.1/24"},
					},
					ProcessCheck: &api.ProcessCheck{
						Processes: []api.Process{
							{
								LinuxPath:   valPtr("/linux"),
								MacPath:     valPtr("/mac"),
								WindowsPath: valPtr("C:\\windows"),
							},
						},
					},
				},
			},
			expected: PostureCheckModel{
				Id:                  types.StringValue("pc1"),
				Name:                types.StringValue("PC"),
				Description:         types.StringValue("PC"),
				NetbirdVersionCheck: types.ObjectValueMust(map[string]attr.Type{"min_version": types.StringType}, map[string]attr.Value{"min_version": types.StringValue("0.40.0")}),
				OSVersionCheck: types.ObjectValueMust(map[string]attr.Type{
					"android_min_version":        types.StringType,
					"ios_min_version":            types.StringType,
					"darwin_min_version":         types.StringType,
					"linux_min_kernel_version":   types.StringType,
					"windows_min_kernel_version": types.StringType,
				}, map[string]attr.Value{
					"android_min_version":        types.StringValue("0.0.1"),
					"darwin_min_version":         types.StringValue("0.0.2"),
					"ios_min_version":            types.StringValue("0.0.3"),
					"linux_min_kernel_version":   types.StringValue("0.0.4"),
					"windows_min_kernel_version": types.StringValue("0.0.5"),
				}),
				GeoLocationCheck: types.ObjectValueMust(map[string]attr.Type{
					"locations": types.ListType{
						ElemType: types.ObjectType{
							AttrTypes: map[string]attr.Type{
								"country_code": types.StringType,
								"city_name":    types.StringType,
							},
						},
					},
					"action": types.StringType,
				}, map[string]attr.Value{
					"action": types.StringValue("allow"),
					"locations": types.ListValueMust(types.ObjectType{
						AttrTypes: map[string]attr.Type{
							"country_code": types.StringType,
							"city_name":    types.StringType,
						},
					}, []attr.Value{
						types.ObjectValueMust(map[string]attr.Type{
							"country_code": types.StringType,
							"city_name":    types.StringType,
						}, map[string]attr.Value{
							"country_code": types.StringValue("EG"),
							"city_name":    types.StringValue("Cairo"),
						}),
					}),
				}),
				PeerNetworkRangeCheck: types.ObjectValueMust(map[string]attr.Type{
					"ranges": types.ListType{ElemType: types.StringType},
					"action": types.StringType,
				}, map[string]attr.Value{
					"action": types.StringValue("allow"),
					"ranges": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("1.1.1.1/24")}),
				}),
				CertificateCheck: types.ObjectNull(certificateCheckTypes),
				ProcessCheck: types.ListValueMust(types.ObjectType{
					AttrTypes: map[string]attr.Type{
						"linux_path":   types.StringType,
						"mac_path":     types.StringType,
						"windows_path": types.StringType,
					},
				}, []attr.Value{
					types.ObjectValueMust(map[string]attr.Type{
						"linux_path":   types.StringType,
						"mac_path":     types.StringType,
						"windows_path": types.StringType,
					}, map[string]attr.Value{
						"linux_path":   types.StringValue("/linux"),
						"mac_path":     types.StringValue("/mac"),
						"windows_path": types.StringValue("C:\\windows"),
					}),
				}),
			},
		},
	}

	for _, c := range cases {
		var out PostureCheckModel
		outDiag := postureCheckAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_postureCheckTerraformToAPI(t *testing.T) {
	cases := []struct {
		resource PostureCheckModel
		expected api.PostureCheckUpdate
	}{
		{
			resource: PostureCheckModel{
				Id:                  types.StringValue("pc1"),
				Name:                types.StringValue("PC"),
				Description:         types.StringValue("desc"),
				NetbirdVersionCheck: types.ObjectValueMust(map[string]attr.Type{"min_version": types.StringType}, map[string]attr.Value{"min_version": types.StringValue("0.40.0")}),
				OSVersionCheck: types.ObjectValueMust(map[string]attr.Type{
					"android_min_version":        types.StringType,
					"ios_min_version":            types.StringType,
					"darwin_min_version":         types.StringType,
					"linux_min_kernel_version":   types.StringType,
					"windows_min_kernel_version": types.StringType,
				}, map[string]attr.Value{
					"android_min_version":        types.StringValue("0.0.1"),
					"darwin_min_version":         types.StringValue("0.0.2"),
					"ios_min_version":            types.StringValue("0.0.3"),
					"linux_min_kernel_version":   types.StringValue("0.0.4"),
					"windows_min_kernel_version": types.StringValue("0.0.5"),
				}),
				GeoLocationCheck: types.ObjectValueMust(map[string]attr.Type{
					"locations": types.ListType{
						ElemType: types.ObjectType{
							AttrTypes: map[string]attr.Type{
								"country_code": types.StringType,
								"city_name":    types.StringType,
							},
						},
					},
					"action": types.StringType,
				}, map[string]attr.Value{
					"action": types.StringValue("allow"),
					"locations": types.ListValueMust(types.ObjectType{
						AttrTypes: map[string]attr.Type{
							"country_code": types.StringType,
							"city_name":    types.StringType,
						},
					}, []attr.Value{
						types.ObjectValueMust(map[string]attr.Type{
							"country_code": types.StringType,
							"city_name":    types.StringType,
						}, map[string]attr.Value{
							"country_code": types.StringValue("EG"),
							"city_name":    types.StringValue("Cairo"),
						}),
					}),
				}),
				PeerNetworkRangeCheck: types.ObjectValueMust(map[string]attr.Type{
					"ranges": types.ListType{ElemType: types.StringType},
					"action": types.StringType,
				}, map[string]attr.Value{
					"action": types.StringValue("allow"),
					"ranges": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("1.1.1.1/24")}),
				}),
				ProcessCheck: types.ListValueMust(types.ObjectType{
					AttrTypes: map[string]attr.Type{
						"linux_path":   types.StringType,
						"mac_path":     types.StringType,
						"windows_path": types.StringType,
					},
				}, []attr.Value{
					types.ObjectValueMust(map[string]attr.Type{
						"linux_path":   types.StringType,
						"mac_path":     types.StringType,
						"windows_path": types.StringType,
					}, map[string]attr.Value{
						"linux_path":   types.StringValue("/linux"),
						"mac_path":     types.StringValue("/mac"),
						"windows_path": types.StringValue("C:\\windows"),
					}),
				}),
			},
			expected: api.PostureCheckUpdate{
				Name:        "PC",
				Description: "desc",
				Checks: &api.Checks{
					GeoLocationCheck: &api.GeoLocationCheck{
						Action: api.GeoLocationCheckActionAllow,
						Locations: []api.Location{
							{
								CityName:    valPtr(api.CityName("Cairo")),
								CountryCode: api.CountryCode("EG"),
							},
						},
					},
					NbVersionCheck: &api.MinVersionCheck{
						MinVersion: "0.40.0",
					},
					OsVersionCheck: &api.OSVersionCheck{
						Android: &api.MinVersionCheck{
							MinVersion: "0.0.1",
						},
						Darwin: &api.MinVersionCheck{
							MinVersion: "0.0.2",
						},
						Ios: &api.MinVersionCheck{
							MinVersion: "0.0.3",
						},
						Linux: &api.MinKernelVersionCheck{
							MinKernelVersion: "0.0.4",
						},
						Windows: &api.MinKernelVersionCheck{
							MinKernelVersion: "0.0.5",
						},
					},
					PeerNetworkRangeCheck: &api.PeerNetworkRangeCheck{
						Action: api.PeerNetworkRangeCheckActionAllow,
						Ranges: []string{"1.1.1.1/24"},
					},
					ProcessCheck: &api.ProcessCheck{
						Processes: []api.Process{
							{
								LinuxPath:   valPtr("/linux"),
								MacPath:     valPtr("/mac"),
								WindowsPath: valPtr("C:\\windows"),
							},
						},
					},
				},
			},
		},
	}
	for _, c := range cases {
		out, outDiag := postureCheckTerraformToAPI(context.Background(), c.resource)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

// testCA is a self-signed CA certificate generated for these tests only.
const testCA = `-----BEGIN CERTIFICATE-----
MIIBeDCCAR+gAwIBAgIUbVMLmIqAuteDlEQUDfd5iMJAfSowCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdC1jYTAeFw0yNjExMjMwMDQ5MzhaFw0zNjExMjAwMDQ5
MzhaMBIxEDAOBgNVBAMMB3Rlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AATGdKgpSbpqD+cbCE+LWu2wRBtEi672f5US6h7C3HiC6zrXgf/3suI8K71gjDNk
/PQUR8r+drGoYxjHRwAueX0Eo1MwUTAdBgNVHQ4EFgQUqR6CJEmfM+G+PT88BhEO
qL0yDcEwHwYDVR0jBBgwFoAUqR6CJEmfM+G+PT88BhEOqL0yDcEwDwYDVR0TAQH/
BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiA+VGZp9DLD/8XFE98j3rjs3SlJB9Yp
6TUxqyKStiP7UgIgT5fOC2lAESn76SY3QJZWHhor9Jz7gkI1pHZQTSX91xE=
-----END CERTIFICATE-----`

func Test_postureCheck_certificateCheck(t *testing.T) {
	ctx := context.Background()
	var data PostureCheckModel
	pc := &api.PostureCheck{Id: "pc", Name: "n", Checks: api.Checks{CertificateCheck: &api.CertificateCheck{CaCertificates: []string{testCA}}}}
	if d := postureCheckAPIToTerraform(ctx, pc, &data); d.HasError() {
		t.Fatal(d)
	}
	var cas []string
	if list, ok := data.CertificateCheck.Attributes()["ca_certificates"].(types.List); ok {
		list.ElementsAs(ctx, &cas, false)
	}
	if !reflect.DeepEqual(cas, []string{testCA}) {
		t.Fatalf("read: expected the CA, found %v", cas)
	}
	req, d := postureCheckTerraformToAPI(ctx, data)
	if d.HasError() {
		t.Fatal(d)
	}
	if req.Checks.CertificateCheck == nil || !reflect.DeepEqual(req.Checks.CertificateCheck.CaCertificates, []string{testCA}) {
		t.Fatalf("request: expected the CA, found %+v", req.Checks.CertificateCheck)
	}

	var none PostureCheckModel
	if d := postureCheckAPIToTerraform(ctx, &api.PostureCheck{Id: "pc"}, &none); d.HasError() {
		t.Fatal(d)
	}
	if !none.CertificateCheck.IsNull() {
		t.Fatalf("expected a null certificate_check, found %v", none.CertificateCheck)
	}

	headered := strings.Replace(testCA, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1)
	for value, ok := range map[string]bool{
		testCA:                  true,
		testCA + "\n" + testCA2: true, // a bundle in one entry, as the server accepts
		"not pem":               false,
		headered:                false, // the server skips blocks with headers
		strings.Replace(testCA, "CERTIFICATE", "PRIVATE KEY", 2): false,
	} {
		var resp validator.StringResponse
		pemCertificate{}.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue(value)}, &resp)
		if !resp.Diagnostics.HasError() != ok {
			t.Errorf("%.40q: expected valid %v, found %v", value, ok, resp.Diagnostics)
		}
	}
}

// testCA2 is a second throwaway self-signed CA certificate.
const testCA2 = `-----BEGIN CERTIFICATE-----
MIIBfjCCASOgAwIBAgIUa3WBCD19m4Og/dqAc334JsCoJt8wCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJdGVzdC1jYS0yMB4XDTI2MTEyMzAxMDQxOFoXDTM2MTEyMDAx
MDQxOFowFDESMBAGA1UEAwwJdGVzdC1jYS0yMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEhtlBx76BmQWeLFbBwqxhE8bso7BuH5L5wiGZvhQqWGNSiQb95h2qHzml
f3Dgd/yspVst/C5ayLw+1//UyaRol6NTMFEwHQYDVR0OBBYEFFHWklhBtvZ9ZyjV
p8jGsD1Es9CHMB8GA1UdIwQYMBaAFFHWklhBtvZ9ZyjVp8jGsD1Es9CHMA8GA1Ud
EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhALe7vCuw92lO6HYp+YWm2L+D
wdrqKbLKWHOBGlPsd9YzAiEA9vh+KQAkkSTOur5yLsIQmUkVPaWSE/6lBGiaZLKF
prM=
-----END CERTIFICATE-----`

func Test_postureCheck_certificateCheckRequiresCAs(t *testing.T) {
	ctx := context.Background()
	r := &PostureCheck{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	certType, ok := typ.AttributeTypes["certificate_check"].(tftypes.Object)
	if !ok {
		t.Fatal("certificate_check is not an object")
	}
	listType := tftypes.List{ElementType: tftypes.String}
	for name, tc := range map[string]struct {
		block     tftypes.Value
		wantError bool
	}{
		"no block":         {block: tftypes.NewValue(certType, nil)},
		"block with a CA":  {block: tftypes.NewValue(certType, map[string]tftypes.Value{"ca_certificates": tftypes.NewValue(listType, []tftypes.Value{tftypes.NewValue(tftypes.String, testCA)})})},
		"block without CA": {block: tftypes.NewValue(certType, map[string]tftypes.Value{"ca_certificates": tftypes.NewValue(listType, nil)}), wantError: true},
	} {
		t.Run(name, func(t *testing.T) {
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["certificate_check"] = tc.block
			var resp resource.ValidateConfigResponse
			r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}}, &resp)
			if resp.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("expected error %v, found %v", tc.wantError, resp.Diagnostics)
			}
		})
	}
}

// Test_postureCheck_requiredFields: the fields NetBird's validation requires
// (management/server/posture, v0.84.1 and v0.85.2) are found in the final plan
// when a present block of the final plan leaves them out, and so are versions
// and ranges NetBird does not parse, without showing the value. The plan
// only warns, and Create and Update refuse before writing; a value known
// only at apply passes, and a destroy is not checked.
func Test_postureCheck_requiredFields(t *testing.T) {
	ctx := context.Background()
	r := &PostureCheck{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	// block is a check block with the given attributes, the others null.
	block := func(name string, set map[string]tftypes.Value) tftypes.Value {
		bt, ok := typ.AttributeTypes[name].(tftypes.Object)
		if !ok {
			t.Fatalf("%s is not an object", name)
		}
		values := map[string]tftypes.Value{}
		for n, at := range bt.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		for n, v := range set {
			values[n] = v
		}
		return tftypes.NewValue(bt, values)
	}
	processType, ok := typ.AttributeTypes["process_check"].(tftypes.List)
	if !ok {
		t.Fatal("process_check is not a list")
	}
	processObj, ok := processType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a process is not an object")
	}
	process := func(set map[string]tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range processObj.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		for n, v := range set {
			values[n] = v
		}
		return tftypes.NewValue(processObj, values)
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	ranges := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{str("10.0.0.0/8")})
	geoType, _ := typ.AttributeTypes["geo_location_check"].(tftypes.Object)
	locType, _ := geoType.AttributeTypes["locations"].(tftypes.List)
	locObj, _ := locType.ElementType.(tftypes.Object)
	locations := tftypes.NewValue(locType, []tftypes.Value{tftypes.NewValue(locObj, map[string]tftypes.Value{
		"country_code": str("DE"), "city_name": tftypes.NewValue(tftypes.String, nil),
	})})
	version := block("netbird_version_check", map[string]tftypes.Value{"min_version": str("0.40.0")})
	for name, tc := range map[string]struct {
		blocks  map[string]tftypes.Value
		wantErr string // a part of the error, empty for none
		leak    string // a value the diagnostics must not show
	}{
		"no check at all": {wantErr: "at least one check"},
		"version check":   {blocks: map[string]tftypes.Value{"netbird_version_check": version}},
		"version check without min_version": {
			blocks:  map[string]tftypes.Value{"netbird_version_check": block("netbird_version_check", nil)},
			wantErr: "min_version",
		},
		"version check with min_version known at apply": {
			blocks: map[string]tftypes.Value{"netbird_version_check": block("netbird_version_check", map[string]tftypes.Value{"min_version": unknown})},
		},
		"os check with one OS": {
			blocks: map[string]tftypes.Value{"os_version_check": block("os_version_check", map[string]tftypes.Value{"linux_min_kernel_version": str("5.10")})},
		},
		"os check without an OS": {
			blocks:  map[string]tftypes.Value{"os_version_check": block("os_version_check", nil)},
			wantErr: "at least one OS",
		},
		"os check with an OS known at apply": {
			blocks: map[string]tftypes.Value{"os_version_check": block("os_version_check", map[string]tftypes.Value{"ios_min_version": unknown})},
		},
		"geo check": {
			blocks: map[string]tftypes.Value{"geo_location_check": block("geo_location_check", map[string]tftypes.Value{"action": str("allow"), "locations": locations})},
		},
		"geo check without action": {
			blocks:  map[string]tftypes.Value{"geo_location_check": block("geo_location_check", map[string]tftypes.Value{"locations": locations})},
			wantErr: "geo_location_check needs action",
		},
		"geo check without locations": {
			blocks:  map[string]tftypes.Value{"geo_location_check": block("geo_location_check", map[string]tftypes.Value{"action": str("deny")})},
			wantErr: "geo_location_check needs locations",
		},
		"geo check with locations known at apply": {
			blocks: map[string]tftypes.Value{"geo_location_check": block("geo_location_check", map[string]tftypes.Value{
				"action": str("deny"), "locations": tftypes.NewValue(locType, tftypes.UnknownValue)})},
		},
		"network check": {
			blocks: map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{"action": str("allow"), "ranges": ranges})},
		},
		"network check without action": {
			blocks:  map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{"ranges": ranges})},
			wantErr: "peer_network_range_check needs action",
		},
		"network check without ranges": {
			blocks:  map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{"action": str("allow")})},
			wantErr: "peer_network_range_check needs ranges",
		},
		"network check with action known at apply": {
			blocks: map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{"action": unknown, "ranges": ranges})},
		},
		"process with a path": {
			blocks: map[string]tftypes.Value{"process_check": tftypes.NewValue(processType, []tftypes.Value{process(map[string]tftypes.Value{"linux_path": str("/usr/bin/x")})})},
		},
		"process without a path": {
			blocks: map[string]tftypes.Value{"process_check": tftypes.NewValue(processType, []tftypes.Value{
				process(map[string]tftypes.Value{"linux_path": str("/usr/bin/x")}), process(map[string]tftypes.Value{"mac_path": str("")}),
			})},
			wantErr: "process_check[1] needs a path",
		},
		"empty path next to a path": {
			blocks: map[string]tftypes.Value{"process_check": tftypes.NewValue(processType, []tftypes.Value{
				process(map[string]tftypes.Value{"linux_path": str("/usr/bin/x"), "mac_path": str("")}),
			})},
			wantErr: "process_check[0].mac_path is empty: leave the path out for no path",
		},
		"process with a path known at apply": {
			blocks: map[string]tftypes.Value{"process_check": tftypes.NewValue(processType, []tftypes.Value{process(map[string]tftypes.Value{"windows_path": unknown})})},
		},
		"checks known at apply": {
			blocks: map[string]tftypes.Value{"process_check": tftypes.NewValue(processType, tftypes.UnknownValue)},
		},
		"version NetBird does not parse": {
			blocks:  map[string]tftypes.Value{"netbird_version_check": block("netbird_version_check", map[string]tftypes.Value{"min_version": str("bad!1")})},
			wantErr: "netbird_version_check.min_version is not a version", leak: "bad!1",
		},
		"version with a prefix and a prerelease": {
			blocks: map[string]tftypes.Value{"netbird_version_check": block("netbird_version_check", map[string]tftypes.Value{"min_version": str("v0.40.0-rc.1")})},
		},
		"OS version NetBird does not parse": {
			blocks:  map[string]tftypes.Value{"os_version_check": block("os_version_check", map[string]tftypes.Value{"windows_min_kernel_version": str("10.0 ")})},
			wantErr: "os_version_check.windows_min_kernel_version is not a version", leak: "10.0 ",
		},
		"range NetBird does not parse": {
			blocks: map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{
				"action": str("allow"), "ranges": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{str("10.0.0.0/8"), str("10.0.0.300/8")})})},
			wantErr: "peer_network_range_check.ranges[1] is not a CIDR", leak: "10.0.0.300",
		},
		"range with host bits": {
			blocks: map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{
				"action": str("allow"), "ranges": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{str("10.0.0.1/8"), str("fd00::/8")})})},
		},
		"range known at apply": {
			blocks: map[string]tftypes.Value{"peer_network_range_check": block("peer_network_range_check", map[string]tftypes.Value{
				"action": str("allow"), "ranges": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{unknown})})},
		},
	} {
		t.Run(name, func(t *testing.T) {
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["name"] = str("pc")
			for n, v := range tc.blocks {
				values[n] = v
			}
			planned := tftypes.NewValue(typ, values)
			var resp resource.ModifyPlanResponse
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
			}, &resp)
			// The plan never fails on these rules, also for a create: the
			// refresh before a destroy may plan one for a replaced posture
			// check.
			got := diagText(resp.Diagnostics)
			if resp.Diagnostics.HasError() || tc.wantErr != "" && (resp.Diagnostics.WarningsCount() == 0 || !strings.Contains(got, tc.wantErr)) {
				t.Errorf("create plan: expected only a warning %q, found %v", tc.wantErr, resp.Diagnostics)
			}
			if tc.wantErr == "" && len(resp.Diagnostics) > 0 {
				t.Errorf("create plan: expected no diagnostics, found %v", resp.Diagnostics)
			}
			// The message names the attribute, not its value, which may be
			// sensitive.
			if tc.leak != "" && strings.Contains(got, tc.leak) {
				t.Errorf("the diagnostics show the value %q: %q", tc.leak, got)
			}
			existing := tftypes.NewValue(typ, values)
			var uresp resource.ModifyPlanResponse
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
				State:  tfsdk.State{Schema: sch.Schema, Raw: existing},
			}, &uresp)
			if uresp.Diagnostics.HasError() {
				t.Errorf("update plan: expected no error, found %v", uresp.Diagnostics)
			}
			if tc.wantErr != "" && (uresp.Diagnostics.WarningsCount() == 0 || !strings.Contains(diagText(uresp.Diagnostics), tc.wantErr)) {
				t.Errorf("update plan: expected a warning %q, found %v", tc.wantErr, uresp.Diagnostics)
			}
			// Create refuses it before writing: the resource has no client,
			// so reaching the API would panic.
			if tc.wantErr != "" {
				var cresp resource.CreateResponse
				r.Create(ctx, resource.CreateRequest{
					Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
					Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
				}, &cresp)
				if !cresp.Diagnostics.HasError() || !strings.Contains(diagText(cresp.Diagnostics), tc.wantErr) {
					t.Errorf("create: expected error %q, found %v", tc.wantErr, cresp.Diagnostics)
				}
			}
			// And Update refuses it before writing: the resource has no
			// client, so reaching the API would panic.
			if tc.wantErr != "" {
				var aresp resource.UpdateResponse
				r.Update(ctx, resource.UpdateRequest{
					Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
					Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
					State:  tfsdk.State{Schema: sch.Schema, Raw: existing},
				}, &aresp)
				if !aresp.Diagnostics.HasError() || !strings.Contains(diagText(aresp.Diagnostics), tc.wantErr) {
					t.Errorf("update: expected error %q, found %v", tc.wantErr, aresp.Diagnostics)
				}
			}
			// A destroy is not checked, whatever the configuration says.
			var dresp resource.ModifyPlanResponse
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
				State:  tfsdk.State{Schema: sch.Schema, Raw: planned},
			}, &dresp)
			if dresp.Diagnostics.HasError() {
				t.Errorf("destroy: expected no error, found %v", dresp.Diagnostics)
			}
		})
	}
}

// Test_postureCheck_versionLike: a value without a version in it is refused
// without showing the value, which may be sensitive; one with a version in it
// passes, as with the regexp validator it replaces.
func Test_postureCheck_versionLike(t *testing.T) {
	for value, wantErr := range map[string]bool{"0.40.0": false, "v1.2.3-rc.1": false, "x1.2y": false, "secret§": true, "": true} {
		var resp validator.StringResponse
		versionLike{}.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("netbird_version_check").AtName("min_version"), ConfigValue: types.StringValue(value),
		}, &resp)
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: expected an error %v, found %v", value, wantErr, resp.Diagnostics)
		}
		if got := diagText(resp.Diagnostics); wantErr && value != "" && strings.Contains(got, value) {
			t.Errorf("%q: the message shows the value: %s", value, got)
		}
	}
}

// Test_postureCheck_postureCountryCode: a country code that is not two letters is
// refused without showing the value, which may be sensitive.
func Test_postureCheck_postureCountryCode(t *testing.T) {
	for value, wantErr := range map[string]bool{"DE": false, "de": false, "D§": true, "DEU§": true, "": true} {
		var resp validator.StringResponse
		postureCountryCode{}.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("geo_location_check").AtName("locations").AtListIndex(0).AtName("country_code"), ConfigValue: types.StringValue(value),
		}, &resp)
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: expected an error %v, found %v", value, wantErr, resp.Diagnostics)
		}
		if got := diagText(resp.Diagnostics); wantErr && value != "" && strings.Contains(got, value) {
			t.Errorf("%q: the message shows the value: %s", value, got)
		}
	}
}

// Test_postureCheck_oneOfQuiet: a value that is not allowed is refused, and
// the message names the allowed values but not the given one, which may be
// sensitive.
func Test_postureCheck_oneOfQuiet(t *testing.T) {
	for value, wantErr := range map[string]bool{"allow": false, "deny": false, "secret§": true, "Allow": true, "": true} {
		var resp validator.StringResponse
		oneOfQuiet{"allow", "deny"}.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("geo_location_check").AtName("action"), ConfigValue: types.StringValue(value),
		}, &resp)
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: expected an error %v, found %v", value, wantErr, resp.Diagnostics)
		}
		got := diagText(resp.Diagnostics)
		if wantErr && (value != "" && strings.Contains(got, value) || !strings.Contains(got, `"allow" "deny"`)) {
			t.Errorf("%q: expected the allowed values and not the value, found %s", value, got)
		}
	}
}

// Test_postureCheck_emptyPathWarning: NetBird accepts an empty process path
// and an empty city (#244), so their warnings say the provider stops the
// apply, while a rule NetBird itself enforces says NetBird would refuse the
// posture check.
func Test_postureCheck_emptyPathWarning(t *testing.T) {
	ctx := context.Background()
	r := &PostureCheck{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	processType, _ := typ.AttributeTypes["process_check"].(tftypes.List)
	processObj, _ := processType.ElementType.(tftypes.Object)
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["name"] = str("pc")
	values["process_check"] = tftypes.NewValue(processType, []tftypes.Value{
		tftypes.NewValue(processObj, map[string]tftypes.Value{"linux_path": str("/a"), "mac_path": str(""), "windows_path": tftypes.NewValue(tftypes.String, nil)}),
		tftypes.NewValue(processObj, map[string]tftypes.Value{"linux_path": tftypes.NewValue(tftypes.String, nil), "mac_path": tftypes.NewValue(tftypes.String, nil), "windows_path": tftypes.NewValue(tftypes.String, nil)}),
	})
	geoType, _ := typ.AttributeTypes["geo_location_check"].(tftypes.Object)
	locationsType, _ := geoType.AttributeTypes["locations"].(tftypes.List)
	locationType, _ := locationsType.ElementType.(tftypes.Object)
	values["geo_location_check"] = tftypes.NewValue(geoType, map[string]tftypes.Value{
		"action": str("allow"),
		"locations": tftypes.NewValue(locationsType, []tftypes.Value{
			tftypes.NewValue(locationType, map[string]tftypes.Value{"country_code": str("DE"), "city_name": str("")}),
		}),
	})
	planned := tftypes.NewValue(typ, values)
	var resp resource.ModifyPlanResponse
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
		Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
		State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
	}, &resp)
	var empty, emptyCity, noPath string
	for _, d := range resp.Diagnostics {
		switch d.Summary() {
		case emptyProcessPath:
			empty = d.Detail()
		case emptyCityName:
			emptyCity = d.Detail()
		case "Path required in process_check":
			noPath = d.Detail()
		}
	}
	if !strings.Contains(empty, "The provider stops the apply before writing this posture check.") || strings.Contains(empty, "NetBird would refuse") {
		t.Errorf("empty path: expected the provider's stop, found %q", empty)
	}
	if !strings.Contains(emptyCity, "The provider stops the apply before writing this posture check.") || strings.Contains(emptyCity, "NetBird would refuse") {
		t.Errorf("empty city: expected the provider's stop, found %q", emptyCity)
	}
	if !strings.Contains(noPath, "NetBird would refuse") {
		t.Errorf("no path: expected NetBird's refusal, found %q", noPath)
	}
}
