// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// pluralSingular pairs each plural data source with the singular one whose
// attributes its items have.
var pluralSingular = map[string][2]func() datasource.DataSource{
	"policies":          {NewPoliciesDataSource, NewPolicyDataSource},
	"networks":          {NewNetworksDataSource, NewNetworkDataSource},
	"network_resources": {NewNetworkResourcesDataSource, NewNetworkResourceDataSource},
	"routes":            {NewRoutesDataSource, NewRouteDataSource},
	"setup_keys":        {NewSetupKeysDataSource, NewSetupKeyDataSource},
	"posture_checks":    {NewPostureChecksDataSource, NewPostureCheckDataSource},
	"nameserver_groups": {NewNameserverGroupsDataSource, NewNameserverGroupDataSource},
	"dns_zones":         {NewDNSZonesDataSource, NewDNSZoneDataSource},
}

// Test_pluralItemsMatchSingular: an item of a plural data source has exactly
// the type of its singular data source, blocks included, so the singular
// mapping fills it and the two cannot drift apart.
func Test_pluralItemsMatchSingular(t *testing.T) {
	ctx := context.Background()
	itemsAttr := map[string]string{"policies": "policies", "networks": "networks", "network_resources": "resources", "routes": "routes",
		"setup_keys": "setup_keys", "posture_checks": "posture_checks", "nameserver_groups": "nameserver_groups", "dns_zones": "zones"}
	for name, pair := range pluralSingular {
		t.Run(name, func(t *testing.T) {
			var plural, singular datasource.SchemaResponse
			pair[0]().Schema(ctx, datasource.SchemaRequest{}, &plural)
			pair[1]().Schema(ctx, datasource.SchemaRequest{}, &singular)
			if d := plural.Schema.ValidateImplementation(ctx); d.HasError() {
				t.Fatalf("invalid schema: %v", d)
			}
			obj, ok := plural.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			list, ok := obj.AttributeTypes[itemsAttr[name]].(tftypes.List)
			if !ok {
				t.Fatalf("%s is not a list", itemsAttr[name])
			}
			if want := singular.Schema.Type().TerraformType(ctx); !list.ElementType.Equal(want) {
				t.Errorf("item type %s differs from the singular data source's %s", list.ElementType, want)
			}
		})
	}
}

// pluralRead reads a plural data source against a stub that answers every
// GET with body, with config holding the given values.
func pluralRead(t *testing.T, d datasource.DataSource, body string, values map[string]tftypes.Value) (datasource.ReadResponse, []string) {
	t.Helper()
	ctx := context.Background()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))
	var cr datasource.ConfigureResponse
	withConfigure, ok := d.(datasource.DataSourceWithConfigure)
	if !ok {
		t.Fatal("the data source has no Configure")
	}
	withConfigure.Configure(ctx, datasource.ConfigureRequest{ProviderData: &providerData{client: client}}, &cr)
	var sch datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	raw := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		raw[n] = tftypes.NewValue(at, nil)
	}
	for k, v := range values {
		raw[k] = v
	}
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, raw)}}, &resp)
	return resp, paths
}

// stateIDs is the ids attribute of a plural data source's state.
func stateIDs(t *testing.T, resp datasource.ReadResponse) string {
	t.Helper()
	var ids []string
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), pathRoot("ids"), &ids)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("read failed: %v", resp.Diagnostics)
	}
	return strings.Join(ids, ",")
}

func Test_pluralDataSources_read(t *testing.T) {
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	boolean := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	policies := `[
	  {"id":"p3","name":"web","enabled":true,"rules":[]},
	  {"id":"p1","name":"web","enabled":false,"rules":[]},
	  {"id":"p2","name":"Cafe\u0301","enabled":true,"rules":[]}]`
	networks := `[
	  {"id":"n2","name":"lan","routers":[],"resources":[],"policies":[],"routing_peers_count":0},
	  {"id":"n1","name":"lan","routers":[],"resources":[],"policies":[],"routing_peers_count":0},
	  {"id":"n3","name":"dmz","routers":[],"resources":[],"policies":[],"routing_peers_count":0}]`
	resources := `[
	  {"id":"r2","name":"db","type":"host","address":"10.0.0.2/32","enabled":true,"groups":[]},
	  {"id":"r1","name":"web","type":"domain","address":"example.com","enabled":true,"groups":[]},
	  {"id":"r3","name":"lan","type":"subnet","address":"10.0.0.0/24","enabled":false,"groups":[]}]`
	routes := `[
	  {"id":"t2","network_id":"office","enabled":true,"groups":["g2","g1"],"peer_groups":["g2","g1"],"metric":9999,"masquerade":true,"keep_route":false,"network_type":"IPv4","description":""},
	  {"id":"t1","network_id":"office","enabled":false,"groups":["g1"],"peer_groups":["g1"],"metric":9999,"masquerade":true,"keep_route":false,"network_type":"IPv4","description":""},
	  {"id":"t3","network_id":"lab","enabled":true,"groups":["g1"],"peer_groups":["g1"],"metric":9999,"masquerade":true,"keep_route":false,"network_type":"IPv4","description":""}]`
	for name, tc := range map[string]struct {
		ds      func() datasource.DataSource
		body    string
		values  map[string]tftypes.Value
		wantIDs string
		wantErr string
	}{
		"policies by name, sorted":       {NewPoliciesDataSource, policies, map[string]tftypes.Value{"name": str("web")}, "p1,p3", ""},
		"policies by name in NFC":        {NewPoliciesDataSource, policies, map[string]tftypes.Value{"name": str("Café")}, "p2", ""},
		"policies by both filters":       {NewPoliciesDataSource, policies, map[string]tftypes.Value{"name": str("web"), "enabled": boolean(true)}, "p3", ""},
		"policies matching nothing":      {NewPoliciesDataSource, policies, map[string]tftypes.Value{"name": str("none")}, "", ""},
		"policies without a filter":      {NewPoliciesDataSource, policies, nil, "", "No selector"},
		"networks by name, sorted":       {NewNetworksDataSource, networks, map[string]tftypes.Value{"name": str("lan")}, "n1,n2", ""},
		"networks matching nothing":      {NewNetworksDataSource, networks, map[string]tftypes.Value{"name": str("none")}, "", ""},
		"resources of a network, sorted": {NewNetworkResourcesDataSource, resources, map[string]tftypes.Value{"network_id": str("net1")}, "r1,r2,r3", ""},
		"resources by type":              {NewNetworkResourcesDataSource, resources, map[string]tftypes.Value{"network_id": str("net1"), "type": str("host")}, "r2", ""},
		"resources by enabled":           {NewNetworkResourcesDataSource, resources, map[string]tftypes.Value{"network_id": str("net1"), "enabled": boolean(true)}, "r1,r2", ""},
		"resources matching nothing":     {NewNetworkResourcesDataSource, resources, map[string]tftypes.Value{"network_id": str("net1"), "name": str("none")}, "", ""},
		"routes by network_id, sorted":   {NewRoutesDataSource, routes, map[string]tftypes.Value{"network_id": str("office")}, "t1,t2", ""},
		"routes by enabled":              {NewRoutesDataSource, routes, map[string]tftypes.Value{"enabled": boolean(true)}, "t2,t3", ""},
		"routes without a filter":        {NewRoutesDataSource, routes, nil, "", "No selector"},
	} {
		t.Run(name, func(t *testing.T) {
			resp, _ := pluralRead(t, tc.ds(), tc.body, tc.values)
			if tc.wantErr != "" {
				if !strings.Contains(diagText(resp.Diagnostics), tc.wantErr) {
					t.Fatalf("expected %q, found %v", tc.wantErr, resp.Diagnostics)
				}
				return
			}
			if got := stateIDs(t, resp); got != tc.wantIDs {
				t.Errorf("expected ids %q, found %q", tc.wantIDs, got)
			}
		})
	}
}

// The items carry the singular data source's mapping: a network resource
// knows its network, and a route's lists are sorted as netbird_route sorts
// them (#76).
func Test_pluralDataSources_items(t *testing.T) {
	ctx := context.Background()
	resp, paths := pluralRead(t, NewNetworkResourcesDataSource(),
		`[{"id":"r1","name":"web","type":"domain","address":"example.com","enabled":true,"groups":[]}]`,
		map[string]tftypes.Value{"network_id": tftypes.NewValue(tftypes.String, "net1")})
	var networkID string
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, pathRoot("resources").AtListIndex(0).AtName("network_id"), &networkID)...)
	if resp.Diagnostics.HasError() || networkID != "net1" || len(paths) != 1 || paths[0] != "/api/networks/net1/resources" {
		t.Errorf("expected the resource in net1 read from its network, found %q after %v (%v)", networkID, paths, resp.Diagnostics)
	}

	resp, _ = pluralRead(t, NewRoutesDataSource(),
		`[{"id":"t1","network_id":"office","enabled":true,"groups":["g2","g1"],"peer_groups":["g2","g1"],"metric":9999,"masquerade":true,"keep_route":false,"network_type":"IPv4","description":""}]`,
		map[string]tftypes.Value{"network_id": tftypes.NewValue(tftypes.String, "office")})
	var groups []string
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, pathRoot("routes").AtListIndex(0).AtName("groups"), &groups)...)
	if resp.Diagnostics.HasError() || strings.Join(groups, ",") != "g1,g2" {
		t.Errorf("expected the route's groups sorted, found %v (%v)", groups, resp.Diagnostics)
	}
}

func pathRoot(name string) path.Path { return path.Root(name) }

func Test_pluralDataSources_read2(t *testing.T) {
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	boolean := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	keys := `[
	  {"id":"k3","name":"ci","type":"reusable","revoked":false,"key":"SECRET****","auto_groups":[],"expires":"2030-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","last_used":"0001-01-01T00:00:00Z"},
	  {"id":"k1","name":"ci","type":"one-off","revoked":false,"key":"SECRET****","auto_groups":[],"expires":"2030-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","last_used":"0001-01-01T00:00:00Z"},
	  {"id":"k2","name":"ci","type":"reusable","revoked":true,"key":"SECRET****","auto_groups":[],"expires":"2030-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","last_used":"0001-01-01T00:00:00Z"}]`
	checks := `[
	  {"id":"c2","name":"version","checks":{"nb_version_check":{"min_version":"0.40.0"}}},
	  {"id":"c1","name":"geo","checks":{"geo_location_check":{"action":"allow","locations":[{"country_code":"DE"}]}}},
	  {"id":"c3","name":"both","checks":{"nb_version_check":{"min_version":"0.40.0"},"geo_location_check":{"action":"deny","locations":[{"country_code":"US"}]}}}]`
	nameservers := `[
	  {"id":"s2","name":"corp","enabled":true,"groups":["g1"],"nameservers":[{"ip":"1.1.1.1","ns_type":"udp","port":53}],"domains":[],"primary":true,"search_domains_enabled":false,"description":""},
	  {"id":"s1","name":"corp","enabled":false,"groups":["g1"],"nameservers":[{"ip":"1.1.1.1","ns_type":"udp","port":53}],"domains":[],"primary":true,"search_domains_enabled":false,"description":""}]`
	zones := `[
	  {"id":"z2","name":"corp","domain":"b.corp","enabled":true,"enable_search_domain":false,"distribution_groups":["g1"],"records":[]},
	  {"id":"z1","name":"corp","domain":"a.corp","enabled":true,"enable_search_domain":false,"distribution_groups":["g1"],"records":[]}]`
	for name, tc := range map[string]struct {
		ds      func() datasource.DataSource
		body    string
		values  map[string]tftypes.Value
		wantIDs string
		wantErr string
	}{
		"setup keys by name, sorted":       {NewSetupKeysDataSource, keys, map[string]tftypes.Value{"name": str("ci")}, "k1,k2,k3", ""},
		"setup keys by type":               {NewSetupKeysDataSource, keys, map[string]tftypes.Value{"name": str("ci"), "type": str("reusable")}, "k2,k3", ""},
		"setup keys by revoked":            {NewSetupKeysDataSource, keys, map[string]tftypes.Value{"revoked": boolean(true)}, "k2", ""},
		"setup keys matching nothing":      {NewSetupKeysDataSource, keys, map[string]tftypes.Value{"name": str("none")}, "", ""},
		"setup keys without a filter":      {NewSetupKeysDataSource, keys, nil, "", "No selector"},
		"posture checks by name":           {NewPostureChecksDataSource, checks, map[string]tftypes.Value{"name": str("geo")}, "c1", ""},
		"posture checks by check, sorted":  {NewPostureChecksDataSource, checks, map[string]tftypes.Value{"check": str("netbird_version_check")}, "c2,c3", ""},
		"posture checks by both":           {NewPostureChecksDataSource, checks, map[string]tftypes.Value{"name": str("both"), "check": str("geo_location_check")}, "c3", ""},
		"posture checks matching nothing":  {NewPostureChecksDataSource, checks, map[string]tftypes.Value{"check": str("process_check")}, "", ""},
		"posture checks without a filter":  {NewPostureChecksDataSource, checks, nil, "", "No selector"},
		"nameserver groups by name":        {NewNameserverGroupsDataSource, nameservers, map[string]tftypes.Value{"name": str("corp")}, "s1,s2", ""},
		"nameserver groups by enabled":     {NewNameserverGroupsDataSource, nameservers, map[string]tftypes.Value{"name": str("corp"), "enabled": boolean(false)}, "s1", ""},
		"nameserver groups without filter": {NewNameserverGroupsDataSource, nameservers, nil, "", "No selector"},
		"dns zones by name, sorted":        {NewDNSZonesDataSource, zones, map[string]tftypes.Value{"name": str("corp")}, "z1,z2", ""},
		"dns zones by domain":              {NewDNSZonesDataSource, zones, map[string]tftypes.Value{"name": str("corp"), "domain": str("b.corp")}, "z2", ""},
		"dns zones without a filter":       {NewDNSZonesDataSource, zones, nil, "", "No selector"},
	} {
		t.Run(name, func(t *testing.T) {
			resp, _ := pluralRead(t, tc.ds(), tc.body, tc.values)
			if tc.wantErr != "" {
				if !strings.Contains(diagText(resp.Diagnostics), tc.wantErr) {
					t.Fatalf("expected %q, found %v", tc.wantErr, resp.Diagnostics)
				}
				return
			}
			if got := stateIDs(t, resp); got != tc.wantIDs {
				t.Errorf("expected ids %q, found %q", tc.wantIDs, got)
			}
		})
	}
}

// netbird_setup_keys does not show the key value: its items are those of
// netbird_setup_key, which has no key attribute, whatever the server sends.
func Test_setupKeysDataSource_noKeyValue(t *testing.T) {
	var sch datasource.SchemaResponse
	NewSetupKeysDataSource().Schema(context.Background(), datasource.SchemaRequest{}, &sch)
	obj, ok := sch.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	list, ok := obj.AttributeTypes["setup_keys"].(tftypes.List)
	if !ok {
		t.Fatal("setup_keys is not a list")
	}
	item, ok := list.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("an item is not an object")
	}
	if _, has := item.AttributeTypes["key"]; has {
		t.Error("an item has a key attribute")
	}
	resp, _ := pluralRead(t, NewSetupKeysDataSource(),
		`[{"id":"k1","name":"ci","type":"reusable","key":"SECRET-VALUE","auto_groups":[],"expires":"2030-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","last_used":"0001-01-01T00:00:00Z"}]`,
		map[string]tftypes.Value{"name": tftypes.NewValue(tftypes.String, "ci")})
	if strings.Contains(resp.State.Raw.String(), "SECRET") {
		t.Error("the state holds the key value")
	}
}
