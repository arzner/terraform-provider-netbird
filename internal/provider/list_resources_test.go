// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// listFixtures are the objects the stub NetBird server lists, by API path,
// in no order: the list resources sort them by ID.
func listFixtures() map[string]any {
	str := func(s string) *string { return &s }
	yes, no := true, false
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	issued := func(s api.GroupIssued) *api.GroupIssued { return &s }
	return map[string]any{
		"/api/groups": []api.Group{
			{Id: "g2", Name: "web", Issued: issued(api.GroupIssuedApi), Peers: []api.PeerMinimum{{Id: "p2", Name: "b"}, {Id: "p1", Name: "a"}}, PeersCount: 2,
				Resources: []api.Resource{}},
			{Id: "g1", Name: "sync", Issued: issued(api.GroupIssuedJwt), Peers: []api.PeerMinimum{}, Resources: []api.Resource{{Id: "r1", Type: api.ResourceTypeHost}}, ResourcesCount: 1},
		},
		"/api/peers": []api.Peer{
			{Id: "p2", Name: "b", Ip: "100.64.0.2", DnsLabel: "b.netbird.cloud", Hostname: "b", SshEnabled: true, LoginExpirationEnabled: true,
				Groups: []api.GroupMinimum{{Id: "g2", Name: "web"}}, ExtraDnsLabels: []string{}, CreatedAt: when, LastLogin: when, LastSeen: when, UserId: "u1"},
			{Id: "p1", Name: "a", Ip: "100.64.0.1", Ipv6: str("fd00::1"), DnsLabel: "a.netbird.cloud", Hostname: "a", InactivityExpirationEnabled: true,
				Groups: []api.GroupMinimum{{Id: "g2", Name: "web"}}, ExtraDnsLabels: []string{"x"}, CreatedAt: when, LastLogin: when, LastSeen: when},
		},
		"/api/users": []api.User{
			{Id: "u2", Name: "ci", Role: "admin", Status: api.UserStatusActive, IsServiceUser: &yes, IsCurrent: &no, Issued: str("api"), AutoGroups: []string{}},
			{Id: "u1", Name: "Ann", Email: "ann@example.com", Role: "owner", Status: api.UserStatusActive, IsServiceUser: &no, IsCurrent: &no, Issued: str("api"),
				AutoGroups: []string{"g2", "g1"}, LastLogin: &when},
		},
		"/api/policies": []api.Policy{
			{Id: str("pol2"), Name: "ssh", Enabled: true, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
				Id: str("rule1"), Name: "ssh", Action: api.PolicyRuleActionAccept, Bidirectional: false, Enabled: true, Protocol: api.PolicyRuleProtocolTcp,
				Ports: &[]string{"22"}, Sources: &[]api.GroupMinimum{{Id: "g2", Name: "web"}}, Destinations: &[]api.GroupMinimum{{Id: "g1", Name: "sync"}},
			}}},
			{Id: str("pol1"), Name: "all", Description: str("everything"), Enabled: false, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
				Id: str("rule2"), Name: "all", Action: api.PolicyRuleActionAccept, Bidirectional: true, Enabled: true, Protocol: api.PolicyRuleProtocolAll,
				Sources: &[]api.GroupMinimum{{Id: "g1", Name: "sync"}}, Destinations: &[]api.GroupMinimum{{Id: "g1", Name: "sync"}},
			}}},
		},
		"/api/setup-keys": []api.SetupKey{
			{Id: "k2", Name: "ci", Type: "reusable", Key: "SECRET****", AutoGroups: []string{"g2", "g1"}, Expires: when, UpdatedAt: when, LastUsed: when, UsedTimes: 3, State: "valid", Valid: true},
			{Id: "k1", Name: "once", Type: "one-off", Key: "SECRET****", AutoGroups: []string{}, Expires: when, UpdatedAt: when, UsageLimit: 1, State: "valid", Valid: true, Revoked: true},
		},
	}
}

// listStub is a NetBird server that lists the fixtures and gets each by ID.
func listStub(t *testing.T, fixtures map[string]any, seen ...func(*http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, f := range seen {
			f(r)
		}
		w.Header().Set("Content-Type", "application/json")
		notFound := func() {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
		if r.Method != http.MethodGet {
			notFound()
			return
		}
		if r.URL.Path == "/api/accounts" {
			_, _ = io.WriteString(w, `[{"id":"a1"}]`)
			return
		}
		if body, ok := fixtures[r.URL.Path]; ok {
			out, _ := json.Marshal(body)
			_, _ = w.Write(out)
			return
		}
		i := strings.LastIndex(r.URL.Path, "/")
		body, ok := fixtures[r.URL.Path[:i]]
		id := r.URL.Path[i+1:]
		if !ok {
			notFound()
			return
		}
		var items []map[string]any
		raw, _ := json.Marshal(body)
		_ = json.Unmarshal(raw, &items)
		for _, item := range items {
			if item["id"] == id {
				out, _ := json.Marshal(item)
				_, _ = w.Write(out)
				return
			}
		}
		notFound()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// listAll lists a type through the provider's server and returns the results.
func listAll(t *testing.T, server tfprotov6.ProviderServer, schema *tfprotov6.GetProviderSchemaResponse, typeName string, config map[string]tftypes.Value, includeResource bool) []tfprotov6.ListResourceResult {
	t.Helper()
	return listLimited(t, server, schema, typeName, config, includeResource, 100)
}

func listLimited(t *testing.T, server tfprotov6.ProviderServer, schema *tfprotov6.GetProviderSchemaResponse, typeName string, config map[string]tftypes.Value, includeResource bool, limit int64) []tfprotov6.ListResourceResult {
	t.Helper()
	ls, ok := server.(tfprotov6.ListResourceServer)
	if !ok {
		t.Fatal("the provider's server serves no list resources")
	}
	sch, ok := schema.ListResourceSchemas[typeName]
	if !ok {
		t.Fatalf("no list resource %s", typeName)
	}
	var cfg *tfprotov6.DynamicValue
	if config == nil {
		dv, err := tfprotov6.NewDynamicValue(sch.ValueType(), tftypes.NewValue(sch.ValueType(), nil))
		if err != nil {
			t.Fatal(err)
		}
		cfg = &dv
	} else {
		cfg = protocolValue(t, sch.ValueType(), config)
	}
	stream, err := ls.ListResource(context.Background(), &tfprotov6.ListResourceRequest{
		TypeName: typeName, Config: cfg, IncludeResource: includeResource, Limit: limit,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []tfprotov6.ListResourceResult
	for r := range stream.Results {
		out = append(out, r)
	}
	return out
}

func errorDiags(diags []*tfprotov6.Diagnostic) string {
	var out []string
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			out = append(out, d.Summary+": "+d.Detail)
		}
	}
	return strings.Join(out, "; ")
}

// Test_listResources_importedAlike: a listed object is what an import of it
// by its identity reads, so the configuration Terraform generates from it
// plans no changes (#210). Each result goes through the provider's server as
// in `terraform query`, and is imported and read as Terraform does with the
// generated import block.
func Test_listResources_importedAlike(t *testing.T) {
	ctx := context.Background()
	srv := listStub(t, listFixtures())
	server, schema := configuredServer(t, srv.URL)
	want := map[string]string{
		"netbird_group": "g1,g2", "netbird_peer": "p1,p2", "netbird_user": "u1,u2",
		"netbird_policy": "pol1,pol2", "netbird_setup_key": "k1,k2",
	}
	if len(schema.ListResourceSchemas) != len(want) {
		t.Errorf("expected %d list resources, found %d", len(want), len(schema.ListResourceSchemas))
	}
	for typeName, wantIDs := range want {
		t.Run(typeName, func(t *testing.T) {
			if len(resourceIdentities[typeName]) != 1 {
				t.Fatalf("%s has no identity of one part", typeName)
			}
			stateType := schema.ResourceSchemas[typeName].ValueType()
			results := listAll(t, server, schema, typeName, nil, true)
			var ids []string
			for _, result := range results {
				if msg := errorDiags(result.Diagnostics); msg != "" || result.Identity == nil || result.Resource == nil {
					t.Fatalf("incomplete result: %s", msg)
				}
				identity, err := result.Identity.IdentityData.Unmarshal(identityType(typeName))
				if err != nil {
					t.Fatal(err)
				}
				var parts map[string]tftypes.Value
				var id string
				if err := identity.As(&parts); err != nil || parts["id"].As(&id) != nil {
					t.Fatalf("identity %v", identity)
				}
				ids = append(ids, id)
				if result.DisplayName == "" {
					t.Errorf("%s: no display name", id)
				}

				imported, err := server.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: typeName, Identity: result.Identity})
				if err != nil || errorDiags(imported.Diagnostics) != "" || len(imported.ImportedResources) != 1 {
					t.Fatalf("%s: import: %v %s", id, err, errorDiags(imported.Diagnostics))
				}
				read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
					TypeName: typeName, CurrentState: imported.ImportedResources[0].State, CurrentIdentity: imported.ImportedResources[0].Identity,
				})
				if err != nil || errorDiags(read.Diagnostics) != "" {
					t.Fatalf("%s: read: %v %s", id, err, errorDiags(read.Diagnostics))
				}
				listedState, err := result.Resource.Unmarshal(stateType)
				if err != nil {
					t.Fatal(err)
				}
				readState, err := read.NewState.Unmarshal(stateType)
				if err != nil {
					t.Fatal(err)
				}
				if !listedState.Equal(readState) {
					diffs, _ := listedState.Diff(readState)
					t.Errorf("%s: the listed object is not what an import reads: %v", id, diffs)
				}
				readIdentity, err := read.NewIdentity.IdentityData.Unmarshal(identityType(typeName))
				if err != nil || !readIdentity.Equal(identity) {
					t.Errorf("%s: the import names %v, the list %v", id, readIdentity, identity)
				}
			}
			if got := strings.Join(ids, ","); got != wantIDs {
				t.Errorf("expected %s, found %s", wantIDs, got)
			}
		})
	}
}

// resultIDs are the IDs the results name, the errors among them, and the
// warnings of the results Terraform leaves out (warnings, no identity).
func resultIDs(t *testing.T, typeName string, results []tfprotov6.ListResourceResult) (ids, errs, leftOut string) {
	t.Helper()
	var idList, errList, leftList []string
	for _, r := range results {
		if msg := errorDiags(r.Diagnostics); msg != "" {
			errList = append(errList, msg)
			continue
		}
		if r.Identity == nil {
			for _, d := range r.Diagnostics {
				leftList = append(leftList, d.Summary+": "+d.Detail)
			}
			continue
		}
		identity, err := r.Identity.IdentityData.Unmarshal(identityType(typeName))
		if err != nil {
			t.Fatal(err)
		}
		var parts map[string]tftypes.Value
		var id string
		if err := identity.As(&parts); err != nil || parts["id"].As(&id) != nil {
			t.Fatalf("identity %v", identity)
		}
		idList = append(idList, id)
	}
	return strings.Join(idList, ","), strings.Join(errList, "; "), strings.Join(leftList, "; ")
}

// Test_listResources_filters: each list resource filters as the NetBird API
// does, by the API where the client can ask it.
func Test_listResources_filters(t *testing.T) {
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	boolean := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	var peerQuery string
	srv := listStub(t, listFixtures(), func(r *http.Request) {
		if r.URL.Path == "/api/peers" {
			peerQuery = r.URL.Query().Encode()
		}
	})
	server, schema := configuredServer(t, srv.URL)
	for name, tc := range map[string]struct {
		typeName  string
		config    map[string]tftypes.Value
		wantIDs   string
		wantQuery string // of the peers listing
	}{
		"groups by name":              {"netbird_group", map[string]tftypes.Value{"name": str("web")}, "g2", ""},
		"groups by issued":            {"netbird_group", map[string]tftypes.Value{"issued": str("jwt")}, "g1", ""},
		"groups by both, none":        {"netbird_group", map[string]tftypes.Value{"name": str("web"), "issued": str("jwt")}, "", ""},
		"groups unfiltered":           {"netbird_group", map[string]tftypes.Value{}, "g1,g2", ""},
		"peers unfiltered":            {"netbird_peer", map[string]tftypes.Value{}, "p1,p2", ""},
		"service users":               {"netbird_user", map[string]tftypes.Value{"is_service_user": boolean(true)}, "u2", ""},
		"regular users":               {"netbird_user", map[string]tftypes.Value{"is_service_user": boolean(false)}, "u1", ""},
		"users without a config":      {"netbird_user", nil, "u1,u2", ""},
		"policies without a config":   {"netbird_policy", nil, "pol1,pol2", ""},
		"setup keys without a config": {"netbird_setup_key", nil, "k1,k2", ""},
	} {
		t.Run(name, func(t *testing.T) {
			peerQuery = ""
			ids, errs, _ := resultIDs(t, tc.typeName, listAll(t, server, schema, tc.typeName, tc.config, false))
			if errs != "" {
				t.Fatal(errs)
			}
			if ids != tc.wantIDs {
				t.Errorf("expected %q, found %q", tc.wantIDs, ids)
			}
			if peerQuery != tc.wantQuery {
				t.Errorf("expected the peers listed with %q, found %q", tc.wantQuery, peerQuery)
			}
		})
	}
}

// Test_listResources_limitAndResource: a list stops at Terraform's limit,
// the first IDs first, and leaves the resource object out unless asked for.
func Test_listResources_limitAndResource(t *testing.T) {
	server, schema := configuredServer(t, listStub(t, listFixtures()).URL)
	results := listLimited(t, server, schema, "netbird_group", nil, false, 1)
	if ids, errs, _ := resultIDs(t, "netbird_group", results); ids != "g1" || errs != "" {
		t.Errorf("expected g1 alone, found %q (%s)", ids, errs)
	}
	for _, r := range results {
		if r.Resource != nil {
			t.Error("a resource object without include_resource")
		}
		if r.DisplayName != "sync" {
			t.Errorf("expected the group's name shown, found %q", r.DisplayName)
		}
	}
}

// Test_listResources_refusesDecomposedID: a listed object holding an ID not
// in NFC is refused as a read of it is (#203), without the ID shown. It is
// left out with a warning, and the other objects are listed: Terraform
// stops a query at the first error.
func Test_listResources_refusesDecomposedID(t *testing.T) {
	for name, tc := range map[string]struct {
		groups          []api.Group
		includeResource bool
		want            string // the attribute the warning names
	}{
		"the group's ID": {
			groups: []api.Group{{Id: decomposed, Name: "x", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}, {Id: "g1", Name: "y", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}},
			want:   "in id of the resource identity netbird_group",
		},
		"a peer ID of the group": {
			groups:          []api.Group{{Id: "g0", Name: "x", Peers: []api.PeerMinimum{{Id: decomposed}}, Resources: []api.Resource{}}, {Id: "g1", Name: "y", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}},
			includeResource: true,
			want:            "in peers[",
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": tc.groups}).URL)
			results := listAll(t, server, schema, "netbird_group", nil, tc.includeResource)
			ids, errs, left := resultIDs(t, "netbird_group", results)
			if ids != "g1" || errs != "" || !strings.Contains(left, "Listed object left out: ID not in Unicode normal form C") || !strings.Contains(left, tc.want) {
				t.Fatalf("expected g1 listed and %q left out, found %q (%s) (%s)", tc.want, ids, errs, left)
			}
			for _, r := range results {
				if r.Identity != nil {
					continue
				}
				if r.Resource != nil || r.DisplayName != "" {
					t.Error("a left out result keeps what it named")
				}
				for _, d := range r.Diagnostics {
					if strings.Contains(d.Detail, decomposed) || d.Attribute != nil || d.Severity != tfprotov6.DiagnosticSeverityWarning {
						t.Errorf("the warning spells the ID, points into the list block or is no warning: %+v", d)
					}
				}
			}
		})
	}
}

// Test_listResources_noConfig: a request without a config is refused, not
// read against a schema the framework lacks.
func Test_listResources_noConfig(t *testing.T) {
	server, _ := configuredServer(t, listStub(t, listFixtures()).URL)
	ls, ok := server.(tfprotov6.ListResourceServer)
	if !ok {
		t.Fatal("the provider's server serves no list resources")
	}
	stream, err := ls.ListResource(context.Background(), &tfprotov6.ListResourceRequest{TypeName: "netbird_group", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var errs []string
	for r := range stream.Results {
		errs = append(errs, errorDiags(r.Diagnostics))
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "Missing list configuration") {
		t.Errorf("expected the request refused, found %v", errs)
	}
}

// Test_listResources_peerFilters: NetBird matches peer filters with SQL
// LIKE in what it stores, so its answer is only narrowed: the provider
// matches the name as a literal substring in NFC, and the IP and MAC
// address exactly. The name is not sent, as NetBird compares it as stored.
func Test_listResources_peerFilters(t *testing.T) {
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v6 := "fd00::a"
	peer := func(id, name, ip, mac, netIP string) api.Peer {
		return api.Peer{Id: id, Name: name, Ip: ip, DnsLabel: id + ".netbird.cloud", Groups: []api.GroupMinimum{}, ExtraDnsLabels: []string{},
			CreatedAt: when, LastLogin: when, LastSeen: when, NetworkAddresses: &[]api.NetworkAddress{{Mac: mac, NetIp: netIP}}}
	}
	peers := []api.Peer{
		peer("p1", "office_1", "100.64.0.1", "5a:ff:ef:37:42:e9", "172.20.0.20/16"),
		peer("p2", "office-1", "100.64.0.10", "02:42:ac:14:00:20", "172.20.0.3/16"),
		peer("p3", "Jose\u0301 laptop", "100.64.0.3", "aa:bb:cc:dd:ee:ff", "10.0.0.3/24"),
	}
	peers[2].Ipv6 = &v6
	var query string
	srv := listStub(t, map[string]any{"/api/peers": peers}, func(r *http.Request) {
		if r.URL.Path == "/api/peers" {
			query = r.URL.Query().Encode()
		}
	})
	server, schema := configuredServer(t, srv.URL)
	for name, tc := range map[string]struct {
		config    map[string]tftypes.Value
		wantIDs   string
		wantQuery string
	}{
		"name as a literal":     {map[string]tftypes.Value{"name": str("office_1")}, "p1", ""},
		"name in NFC":           {map[string]tftypes.Value{"name": str("Jos\u00e9")}, "p3", ""},
		"name with case":        {map[string]tftypes.Value{"name": str("Office")}, "", ""},
		"name, a wildcard":      {map[string]tftypes.Value{"name": str("%")}, "", ""},
		"ip exactly":            {map[string]tftypes.Value{"ip": str("100.64.0.1")}, "p1", "ip=100.64.0.1"},
		"ip, a wildcard":        {map[string]tftypes.Value{"ip": str("%")}, "", "ip=%25"},
		"ipv6, canonical":       {map[string]tftypes.Value{"ip": str("FD00:0::A")}, "p3", "ip=fd00%3A%3Aa"},
		"mac exactly, any case": {map[string]tftypes.Value{"mac": str("5A:FF:EF:37:42:E9")}, "p1", "mac=5a%3Aff%3Aef%3A37%3A42%3Ae9"},
		"mac, not an address":   {map[string]tftypes.Value{"mac": str("20")}, "", "mac=20"},
		"mac and name, both":    {map[string]tftypes.Value{"mac": str("02:42:ac:14:00:20"), "name": str("office")}, "p2", "mac=02%3A42%3Aac%3A14%3A00%3A20"},
		"no filter, every peer": {map[string]tftypes.Value{}, "p1,p2,p3", ""},
	} {
		t.Run(name, func(t *testing.T) {
			query = ""
			ids, errs, _ := resultIDs(t, "netbird_peer", listAll(t, server, schema, "netbird_peer", tc.config, true))
			if errs != "" {
				t.Fatal(errs)
			}
			if ids != tc.wantIDs || query != tc.wantQuery {
				t.Errorf("expected %q after %q, found %q after %q", tc.wantIDs, tc.wantQuery, ids, query)
			}
		})
	}
}

// Test_listResources_groupAll: the group All, which NetBird refuses to
// change, is not listed, also by issued = "api".
func Test_listResources_groupAll(t *testing.T) {
	issued := api.GroupIssuedApi
	groups := []api.Group{
		{Id: "g0", Name: "All", Issued: &issued, Peers: []api.PeerMinimum{}, Resources: []api.Resource{}},
		{Id: "g1", Name: "web", Issued: &issued, Peers: []api.PeerMinimum{}, Resources: []api.Resource{}},
	}
	server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": groups}).URL)
	for _, config := range []map[string]tftypes.Value{nil, {"issued": tftypes.NewValue(tftypes.String, "api")}, {"name": tftypes.NewValue(tftypes.String, "All")}} {
		ids, errs, _ := resultIDs(t, "netbird_group", listAll(t, server, schema, "netbird_group", config, false))
		want := "g1"
		if config["name"].IsKnown() && !config["name"].IsNull() {
			want = ""
		}
		if ids != want || errs != "" {
			t.Errorf("%v: expected %q, found %q (%s)", config, want, ids, errs)
		}
	}
}

// listedResource is a result's resource object.
func listedResource(t *testing.T, schema *tfprotov6.GetProviderSchemaResponse, typeName string, r tfprotov6.ListResourceResult) tftypes.Value {
	t.Helper()
	v, err := r.Resource.Unmarshal(schema.ResourceSchemas[typeName].ValueType())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// valueAt is the value at a path of an object.
func valueAt(t *testing.T, v tftypes.Value, path *tftypes.AttributePath) tftypes.Value {
	t.Helper()
	got, _, err := tftypes.WalkAttributePath(v, path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	value, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("%s: %T", path, got)
	}
	return value
}

func warningTexts(r tfprotov6.ListResourceResult) string {
	var out []string
	for _, d := range r.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityWarning {
			out = append(out, d.Summary+": "+d.Detail)
		}
	}
	return strings.Join(out, "; ")
}

// Test_listResources_validated: NetBird can hold values the resource's own
// validation refuses, which would make the generated configuration invalid.
// An optional attribute that fails is left out of the listed object with a
// warning (left out, it keeps NetBird's value, #214); an object whose
// required attribute fails is left out of the results.
func Test_listResources_validated(t *testing.T) {
	str := func(s string) *string { return &s }
	no := false
	ssh := map[string][]string{"g1": {"root"}, "": {"nobody"}}
	fixtures := map[string]any{
		"/api/users": []api.User{
			{Id: "u1", Name: "Ann", Email: "ann@example.com", Role: "unknown", Status: api.UserStatusActive, IsServiceUser: &no, IsCurrent: &no, Issued: str("api"), AutoGroups: []string{}},
		},
		"/api/policies": []api.Policy{
			{Id: str("pol1"), Name: "web", Enabled: true, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
				Id: str("r1"), Name: "web", Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolTcp,
				Ports: &[]string{"00080"}, Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}},
			}}},
			{Id: str("pol2"), Name: "ssh", Enabled: false, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
				Id: str("r2"), Name: "ssh", Action: api.PolicyRuleActionAccept, Enabled: false, Protocol: api.PolicyRuleProtocolNetbirdSsh,
				AuthorizedGroups: &ssh, Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}},
			}}},
		},
		"/api/setup-keys": []api.SetupKey{
			{Id: "k1", Name: "", Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true},
			{Id: "k2", Name: "ci", Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true},
		},
	}
	server, schema := configuredServer(t, listStub(t, fixtures).URL)
	attr := tftypes.NewAttributePath

	t.Run("an optional attribute left out", func(t *testing.T) {
		for _, tc := range []struct {
			typeName, id string
			path         *tftypes.AttributePath
			warning      string
		}{
			{"netbird_user", "u1", attr().WithAttributeName("role"), "Generated configuration leaves out role"},
			{"netbird_policy", "pol1", attr().WithAttributeName("rule").WithElementKeyInt(0).WithAttributeName("ports"), "Generated configuration leaves out rule[0].ports"},
			{"netbird_policy", "pol2", attr().WithAttributeName("rule").WithElementKeyInt(0).WithAttributeName("authorized_groups"), "Generated configuration leaves out rule[0].authorized_groups"},
		} {
			found := false
			for _, r := range listAll(t, server, schema, tc.typeName, nil, true) {
				if errorDiags(r.Diagnostics) != "" {
					t.Fatal(errorDiags(r.Diagnostics))
				}
				if r.Identity == nil || r.DisplayName == "" {
					continue
				}
				v := listedResource(t, schema, tc.typeName, r)
				if id := valueAt(t, v, attr().WithAttributeName("id")); !id.Equal(tftypes.NewValue(tftypes.String, tc.id)) {
					continue
				}
				found = true
				if got := valueAt(t, v, tc.path); !got.IsNull() {
					t.Errorf("%s: expected %s left out, found %v", tc.id, tc.path, got)
				}
				if w := warningTexts(r); !strings.Contains(w, tc.warning) || !strings.Contains(w, "keeps the value NetBird holds") {
					t.Errorf("%s: expected a warning %q, found %q", tc.id, tc.warning, w)
				}
			}
			if !found {
				t.Errorf("%s not listed", tc.id)
			}
		}
	})

	t.Run("a required attribute leaves the object out", func(t *testing.T) {
		ids, errs, left := resultIDs(t, "netbird_setup_key", listAll(t, server, schema, "netbird_setup_key", nil, true))
		if ids != "k2" || errs != "" || !strings.Contains(left, "Listed object left out: NetBird holds a value the resource refuses") || !strings.Contains(left, "in name") {
			t.Errorf("expected k1 left out by its name, found %q (%s) (%s)", ids, errs, left)
		}
	})

	t.Run("identities alone are not validated", func(t *testing.T) {
		ids, errs, left := resultIDs(t, "netbird_setup_key", listAll(t, server, schema, "netbird_setup_key", nil, false))
		if ids != "k1,k2" || errs != "" || left != "" {
			t.Errorf("expected k1,k2, found %q (%s) (%s)", ids, errs, left)
		}
	})
}

// Test_listResources_jsonNames: Terraform's generator writes a string that
// holds a JSON array or object as jsonencode(...), which re-encodes it. A
// listed object whose string would change so is listed with a warning that
// gives the literal to write instead.
func Test_listResources_jsonNames(t *testing.T) {
	keys := []api.SetupKey{
		{Id: "k1", Name: `["api", "prod"]`, Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true},
		{Id: "k2", Name: `["api","prod"]`, Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true},
		{Id: "k3", Name: `ci`, Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true},
	}
	server, schema := configuredServer(t, listStub(t, map[string]any{"/api/setup-keys": keys}).URL)
	warned := map[string]string{}
	for _, r := range listAll(t, server, schema, "netbird_setup_key", nil, true) {
		if errorDiags(r.Diagnostics) != "" {
			t.Fatal(errorDiags(r.Diagnostics))
		}
		warned[r.DisplayName] = warningTexts(r)
	}
	if w := warned[`["api", "prod"]`]; !strings.Contains(w, "Generated configuration changes name") || !strings.Contains(w, `name = "[\"api\", \"prod\"]"`) {
		t.Errorf("expected a warning with the literal, found %q", w)
	}
	if w := warned[`["api","prod"]`] + warned["ci"]; w != "" {
		t.Errorf("expected no warning for names written as they are, found %q", w)
	}
}

func Test_jsonWrittenAlike(t *testing.T) {
	for s, want := range map[string]bool{
		`ci`: true, `"ci"`: true, `42`: true, `null`: true, `true`: true, `{`: true,
		`["api","prod"]`: true, `{"a":1,"b":[2]}`: true, `[]`: true, `{}`: true,
		`["api", "prod"]`: false, `{"b":1,"a":2}`: false, `{"a":1,"a":2}`: false,
		`[1.0]`: false, `[1e3]`: false, `[-0]`: false, `["<"]`: false, `["\u003c"]`: true, ` []`: false,
	} {
		if got := jsonWrittenAlike(s); got != want {
			t.Errorf("%s: expected %v, found %v", s, want, got)
		}
	}
}

// Test_listResources_lazyAndLimited: objects are mapped one at a time, so
// one that cannot be mapped is left out with a warning and the others are
// listed, and nothing past the limit is mapped. A limit of 0 asks NetBird
// for nothing.
func Test_listResources_lazyAndLimited(t *testing.T) {
	str := func(s string) *string { return &s }
	ambiguous := map[string][]string{"Caf\u00e9": {"a"}, "Cafe\u0301": {"b"}}
	policy := func(id string, groups *map[string][]string) api.Policy {
		return api.Policy{Id: str(id), Name: id, Enabled: false, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
			Id: str("r" + id), Name: id, Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			AuthorizedGroups: groups, Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}},
		}}}
	}
	requests := 0
	srv := listStub(t, map[string]any{"/api/policies": []api.Policy{policy("p2", nil), policy("p1", &ambiguous), policy("p3", &ambiguous)}}, func(r *http.Request) {
		if r.URL.Path == "/api/policies" {
			requests++
		}
	})
	server, schema := configuredServer(t, srv.URL)
	for name, tc := range map[string]struct {
		include       bool
		limit         int64
		wantIDs, left string
		leftOut       int
	}{
		"identities, unmapped":     {false, 100, "p1,p2,p3", "", 0},
		"one left out, one listed": {true, 1, "p2", "Listed netbird_policy left out", 1},
		"two left out, one listed": {true, 100, "p2", "Listed netbird_policy left out", 2},
		"a limit of 0, no listing": {true, 0, "", "", 0},
		"identities to the limit":  {false, 2, "p1,p2", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			requests = 0
			ids, errs, left := resultIDs(t, "netbird_policy", listLimited(t, server, schema, "netbird_policy", nil, tc.include, tc.limit))
			if ids != tc.wantIDs || errs != "" || !strings.Contains(left, tc.left) || (tc.left == "") != (left == "") {
				t.Errorf("expected %q, left out %q, found %q (%s) (%s)", tc.wantIDs, tc.left, ids, errs, left)
			}
			if tc.limit == 0 && requests != 0 {
				t.Errorf("a limit of 0 listed policies %d times", requests)
			}
			if strings.Count(left, "Listed netbird_policy left out") != tc.leftOut {
				t.Errorf("expected the objects left out one each, found %s", left)
			}
		})
	}
}
