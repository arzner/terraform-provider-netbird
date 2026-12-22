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

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	resourceschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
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
			want:   " left out: ID not in Unicode normal form C",
		},
		"a peer ID of the group": {
			groups:          []api.Group{{Id: "g0", Name: "x", Peers: []api.PeerMinimum{{Id: decomposed}}, Resources: []api.Resource{}}, {Id: "g1", Name: "y", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}},
			includeResource: true,
			want:            " left out: string not in Unicode normal form C in peers[0].id",
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": tc.groups}).URL)
			results := listAll(t, server, schema, "netbird_group", nil, tc.includeResource)
			ids, errs, left := resultIDs(t, "netbird_group", results)
			if ids != "g1" || errs != "" || !strings.Contains(left, tc.want) {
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
			ids, errs, _ := resultIDs(t, "netbird_peer", listAll(t, server, schema, "netbird_peer", tc.config, false))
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

func warningTexts(r tfprotov6.ListResourceResult) string {
	var out []string
	for _, d := range r.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityWarning {
			out = append(out, d.Summary+": "+d.Detail)
		}
	}
	return strings.Join(out, "; ")
}

// Test_listResources_leftOut: where the provider cannot tell that the
// configuration generated for a listed object is safe, the object is left
// out with a warning that names it and says to import it by hand. It is not
// repaired: an optional attribute nulled would clear a value NetBird holds
// (policy ports, #214). Left out are objects the resource's own validation
// refuses (a role NetBird does not know, a port "00080" or "+80"), objects
// with an attribute written so that it does not read back (a map key "for"),
// and objects whose name, which forces replacement, is valid JSON.
func Test_listResources_leftOut(t *testing.T) {
	str := func(s string) *string { return &s }
	no := false
	policy := func(id string, ports []string, groups map[string][]string) api.Policy {
		rule := api.PolicyRule{Id: str("r" + id), Name: id, Action: api.PolicyRuleActionAccept, Enabled: true, Protocol: api.PolicyRuleProtocolTcp,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}}}
		if ports != nil {
			rule.Ports = &ports
		}
		if groups != nil {
			rule.Protocol = api.PolicyRuleProtocolNetbirdSsh
			rule.AuthorizedGroups = &groups
		}
		return api.Policy{Id: str(id), Name: id, Enabled: true, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{rule}}
	}
	key := func(id, name string) api.SetupKey {
		return api.SetupKey{Id: id, Name: name, Type: "reusable", AutoGroups: []string{}, State: "valid", Valid: true}
	}
	user := func(id, role string) api.User {
		return api.User{Id: id, Name: id, Email: id + "@example.com", Role: role, Status: api.UserStatusActive, IsServiceUser: &no, IsCurrent: &no, Issued: str("api"), AutoGroups: []string{}}
	}
	fixtures := map[string]any{
		"/api/users": []api.User{user("u1", "unknown"), user("u2", "admin")},
		"/api/policies": []api.Policy{
			policy("pol1", []string{"00080"}, nil),
			policy("pol2", []string{"+80"}, nil),
			policy("pol3", nil, map[string][]string{"": {"nobody"}}),
			policy("pol4", nil, map[string][]string{"for": {"root"}}),
			policy("pol5", []string{"80"}, nil),
			policy("pol6", nil, map[string][]string{"in": {"root"}, "g1": {"root"}}),
		},
		"/api/setup-keys": []api.SetupKey{
			key("k1", ""), key("k2", "null "), key("k3", " 42"), key("k4", `{"for":1}`), key("k5", "ci"),
		},
	}
	server, schema := configuredServer(t, listStub(t, fixtures).URL)
	for _, tc := range []struct {
		typeName, wantIDs string
		wantLeft          []string
	}{
		{"netbird_user", "u2", []string{`Listed netbird_user "u1" (u1) left out: NetBird holds a value in role the resource refuses`}},
		{"netbird_policy", "pol5,pol6", []string{
			`Listed netbird_policy "pol1" (pol1) left out: NetBird holds a value in rule[0].ports the resource refuses`,
			`Listed netbird_policy "pol2" (pol2) left out: NetBird holds a value in rule[0].ports the resource refuses`,
			`Listed netbird_policy "pol3" (pol3) left out: NetBird holds a value in rule[0].authorized_groups the resource refuses`,
			`Listed netbird_policy "pol4" (pol4) left out: Terraform would write rule[0].authorized_groups so that it does not read back`,
		}},
		{"netbird_setup_key", "k5", []string{
			`Listed netbird_setup_key "" (k1) left out: NetBird holds a value in name the resource refuses`,
			`Listed netbird_setup_key "null " (k2) left out: name is JSON, and a changed name replaces the object`,
			`Listed netbird_setup_key " 42" (k3) left out: name is JSON, and a changed name replaces the object`,
			`Listed netbird_setup_key "{\"for\":1}" (k4) left out: name is JSON, and a changed name replaces the object`,
		}},
	} {
		t.Run(tc.typeName, func(t *testing.T) {
			results := listAll(t, server, schema, tc.typeName, nil, true)
			ids, errs, left := resultIDs(t, tc.typeName, results)
			if ids != tc.wantIDs || errs != "" {
				t.Errorf("expected %q, found %q (%s)", tc.wantIDs, ids, errs)
			}
			for _, w := range tc.wantLeft {
				if !strings.Contains(left, w) {
					t.Errorf("expected the warning %q, found %q", w, left)
				}
			}
			if n := strings.Count(left, "left out of the results"); n != len(tc.wantLeft) {
				t.Errorf("expected %d objects left out, found %d: %s", len(tc.wantLeft), n, left)
			}
			for _, r := range results {
				if r.Identity == nil && (r.Resource != nil || r.DisplayName != "") {
					t.Error("a left out result keeps what it named")
				}
				if w := warningTexts(r); r.Identity != nil && w != "" {
					t.Errorf("a listed object with warnings: %s", w)
				}
			}
			ids, errs, left = resultIDs(t, tc.typeName, listAll(t, server, schema, tc.typeName, nil, false))
			if strings.Count(ids, ",")+1 != len(strings.Split(tc.wantIDs, ","))+len(tc.wantLeft) || errs != "" || left != "" {
				t.Errorf("expected every identity listed without the resource, found %q (%s) (%s)", ids, errs, left)
			}
		})
	}
}

// Test_listResources_jsonNames: Terraform's generator writes a string that
// is valid JSON, other than a lone number, bool or string, as jsonencode()
// of its value, which can encode another string. A listed object whose
// string would change so, where a change only updates it, is listed with a
// warning that gives the literal to write instead. Terraform merges
// warnings that share a summary, so each names its object and attribute.
func Test_listResources_jsonNames(t *testing.T) {
	group := func(id, name string) api.Group {
		return api.Group{Id: id, Name: name, Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}
	}
	groups := []api.Group{
		group("g1", `["api", "prod"]`), group("g2", `{"b": 1, "a": [2]}`), group("g3", `["api","prod"]`),
		group("g4", `42`), group("g5", `"quoted"`), group("g6", `web`), group("g7", `{"for":1}`), group("g8", `{"null":1}`),
	}
	server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": groups}).URL)
	results := listAll(t, server, schema, "netbird_group", nil, true)
	ids, errs, left := resultIDs(t, "netbird_group", results)
	if ids != "g1,g2,g3,g4,g5,g6,g8" || errs != "" {
		t.Errorf("expected all but g7 listed, found %q (%s)", ids, errs)
	}
	if w := `Listed netbird_group "{\"for\":1}" (g7) left out: Terraform would write name so that it does not parse`; !strings.Contains(left, w) || strings.Count(left, "left out of the results") != 1 {
		t.Errorf("expected the warning %q alone, found %q", w, left)
	}
	warned := map[string][]*tfprotov6.Diagnostic{}
	summaries := map[string]bool{}
	for _, r := range results {
		if r.Identity == nil {
			continue
		}
		for _, d := range r.Diagnostics {
			warned[r.DisplayName] = append(warned[r.DisplayName], d)
			if summaries[d.Summary] {
				t.Errorf("two warnings share the summary %q", d.Summary)
			}
			summaries[d.Summary] = true
		}
	}
	for name, want := range map[string]string{
		`["api", "prod"]`:    `name = "[\"api\", \"prod\"]"`,
		`{"b": 1, "a": [2]}`: `name = "{\"b\": 1, \"a\": [2]}"`,
	} {
		w := warned[name]
		if len(w) != 1 || !strings.Contains(w[0].Summary, `netbird_group "`) || !strings.Contains(w[0].Summary, "write name as a string") || !strings.Contains(w[0].Detail, want) {
			t.Errorf("%s: expected one warning with the literal %s, found %+v", name, want, w)
		}
	}
	for _, name := range []string{`["api","prod"]`, `42`, `"quoted"`, `web`, `{"null":1}`} {
		if w := warned[name]; len(w) != 0 {
			t.Errorf("%s: expected no warning for a name written as it is, found %+v", name, w)
		}
	}
}

// Test_replacingStrings: replacingStrings names every string attribute
// whose change replaces the object, of the resources listed, so a JSON
// string there leaves the object out.
func Test_replacingStrings(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	lp, ok := p.(provider.ProviderWithListResources)
	if !ok {
		t.Fatal("the provider has no list resources")
	}
	listed := map[string]bool{}
	for _, newList := range lp.ListResources(ctx) {
		var meta resource.MetadataResponse
		newList().Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		listed[meta.TypeName] = true
	}
	for _, newResource := range p.Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		if !listed[meta.TypeName] {
			continue
		}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		found := map[string]bool{}
		replacingStringsIn(ctx, "", sch.Schema.Attributes, sch.Schema.Blocks, found)
		for name := range found {
			if !replacingStrings[meta.TypeName][name] {
				t.Errorf("%s: %s replaces the object, and is not in replacingStrings", meta.TypeName, name)
			}
		}
		for name := range replacingStrings[meta.TypeName] {
			if !found[name] {
				t.Errorf("%s: %s is in replacingStrings, and does not replace the object", meta.TypeName, name)
			}
		}
	}
}

// replacingStringsIn collects the string attributes with a plan modifier
// that replaces the object, by their path as attributePathText writes it
// (the elements of a list as [0]: only the first ones are compared).
func replacingStringsIn(ctx context.Context, prefix string, attrs map[string]resourceschema.Attribute, blocks map[string]resourceschema.Block, found map[string]bool) {
	for name, a := range attrs {
		switch a := a.(type) {
		case resourceschema.StringAttribute:
			for _, m := range a.PlanModifiers {
				if strings.Contains(m.Description(ctx), "destroy and recreate") || strings.Contains(m.Description(ctx), "replace") {
					found[prefix+name] = true
				}
			}
		case resourceschema.SingleNestedAttribute:
			replacingStringsIn(ctx, prefix+name+".", a.Attributes, nil, found)
		case resourceschema.ListNestedAttribute:
			replacingStringsIn(ctx, prefix+name+"[0].", a.NestedObject.Attributes, nil, found)
		case resourceschema.SetNestedAttribute, resourceschema.MapNestedAttribute:
			panic("Test_replacingStrings does not walk " + name)
		}
	}
	for name, b := range blocks {
		switch b := b.(type) {
		case resourceschema.ListNestedBlock:
			replacingStringsIn(ctx, prefix+name+"[0].", b.NestedObject.Attributes, b.NestedObject.Blocks, found)
		case resourceschema.SingleNestedBlock:
			replacingStringsIn(ctx, prefix+name+".", b.Attributes, b.Blocks, found)
		default:
			panic("Test_replacingStrings does not walk " + name)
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
		"one left out, one listed": {true, 1, "p2", `Listed netbird_policy "p1" (p1) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 1] (the key)`, 1},
		"two left out, one listed": {true, 100, "p2", `Listed netbird_policy "p3" (p3) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 1] (the key)`, 2},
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
			if strings.Contains(left, "import the object by hand") {
				t.Errorf("ambiguous keys fail the read too, and an import by hand is advised: %s", left)
			}
			if strings.Count(left, "left out: string not in Unicode normal form C") != tc.leftOut {
				t.Errorf("expected the objects left out one each, found %s", left)
			}
		})
	}
}

// Test_listResources_nonNFC: Terraform holds every string in NFC, so a
// listed object holding a string or map key that is not would be generated
// in another spelling, which the next update writes to NetBird: an SSH local
// user name with a Kelvin sign becomes another login. Such an object is left
// out, checked on what the API returned (the mapping turns map keys into
// NFC), with one warning for each string, which names the object and the
// field. Two objects of one name get warnings of their own, and the values
// under a key not in NFC are checked too, the key named by its place. An
// object whose read fails too (an ID not in NFC) is not to be imported by
// hand, for any of its fields, and the read's refusal of such an ID adds no
// second warning for the field.
func Test_listResources_nonNFC(t *testing.T) {
	str := func(s string) *string { return &s }
	policy := func(id, name string, groups map[string][]string, src, dst *api.Resource) api.Policy {
		rule := api.PolicyRule{Id: str("r" + id), Name: name, Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolNetbirdSsh,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}}, SourceResource: src, DestinationResource: dst}
		if groups != nil {
			rule.AuthorizedGroups = &groups
		} else {
			rule.Protocol = api.PolicyRuleProtocolTcp
		}
		return api.Policy{Id: str(id), Name: name, SourcePostureChecks: []string{}, Rules: []api.PolicyRule{rule}}
	}
	peer := func(id string) *api.Resource { return &api.Resource{Id: id, Type: api.ResourceTypePeer} }
	fixtures := map[string]any{
		"/api/policies": []api.Policy{
			policy("pol1", "kelvin", map[string][]string{"g1": {"\u212Aate"}}, nil, nil),
			policy("pol2", "same", nil, peer("Cafe\u0301"), peer("Jose\u0301")),
			policy("pol3", "same", nil, peer("Cafe\u0301"), peer("Jose\u0301")),
			policy("pol4", "kate", map[string][]string{"g1": {"Kate"}}, nil, nil),
			policy("pol5", "keys", map[string][]string{"Cafe\u0301": {"Jose\u0301", "\u212Aate"}, "Cote\u0301": {"user2"}, "g1": {"Jos\u00e9"}}, nil, nil),
		},
		"/api/groups": []api.Group{
			{Id: "g1", Name: "Jose\u0301", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}},
			{Id: "g2", Name: "Jos\u00e9", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}},
		},
	}
	server, schema := configuredServer(t, listStub(t, fixtures).URL)
	for _, tc := range []struct {
		typeName, wantIDs string
		wantLeft          []string
	}{
		{"netbird_policy", "pol4", []string{
			`Listed netbird_policy "kelvin" (pol1) left out: string not in Unicode normal form C in rules[0].authorized_groups.g1[0]`,
			`Listed netbird_policy "same" (pol2) left out: string not in Unicode normal form C in rules[0].destinationResource.id`,
			`Listed netbird_policy "same" (pol2) left out: string not in Unicode normal form C in rules[0].sourceResource.id`,
			`Listed netbird_policy "same" (pol3) left out: string not in Unicode normal form C in rules[0].destinationResource.id`,
			`Listed netbird_policy "same" (pol3) left out: string not in Unicode normal form C in rules[0].sourceResource.id`,
			`Listed netbird_policy "keys" (pol5) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 1] (the key)`,
			`Listed netbird_policy "keys" (pol5) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 1][0]`,
			`Listed netbird_policy "keys" (pol5) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 1][1]`,
			`Listed netbird_policy "keys" (pol5) left out: string not in Unicode normal form C in rules[0].authorized_groups[key 2] (the key)`,
		}},
		{"netbird_group", "g2", []string{
			`Listed netbird_group "Jose\u0301" (g1) left out: string not in Unicode normal form C in name`,
		}},
	} {
		t.Run(tc.typeName, func(t *testing.T) {
			results := listAll(t, server, schema, tc.typeName, nil, true)
			ids, errs, _ := resultIDs(t, tc.typeName, results)
			if ids != tc.wantIDs || errs != "" {
				t.Errorf("expected %q, found %q (%s)", tc.wantIDs, ids, errs)
			}
			var summaries []string
			for _, r := range results {
				if r.Identity != nil {
					continue
				}
				for _, d := range r.Diagnostics {
					summaries = append(summaries, d.Summary)
					// An object whose read fails gets no advice to import it.
					readable := !strings.Contains(d.Summary, `"same"`) && !strings.Contains(d.Summary, `"keys"`)
					if strings.Contains(d.Detail, "Or import the object by hand") != readable || !strings.Contains(d.Detail, "correct the") ||
						strings.Contains(d.Detail, "\u212A") || strings.Contains(d.Detail, "e\u0301") {
						t.Errorf("the warning spells the string or gives the wrong advice: %s", d.Detail)
					}
				}
			}
			if got, want := strings.Join(summaries, "\n"), strings.Join(tc.wantLeft, "\n"); got != want {
				t.Errorf("expected the warnings\n%s\nfound\n%s", want, got)
			}
			if ids, _, left := resultIDs(t, tc.typeName, listAll(t, server, schema, tc.typeName, nil, false)); strings.Count(ids, ",") != len(results)-1 || left != "" {
				t.Errorf("expected every identity listed without the resource, found %q (%s)", ids, left)
			}
		})
	}
}

// Test_leftOut_summaries: a result the protocol server leaves out keeps
// warnings whose summaries name the object and the attribute, so Terraform,
// which merges warnings that share a summary, shows each.
func Test_leftOut_summaries(t *testing.T) {
	at := func(steps ...tftypes.AttributePathStep) *tftypes.AttributePath {
		return tftypes.NewAttributePathWithSteps(steps)
	}
	diags := []*tfprotov6.Diagnostic{
		{Severity: tfprotov6.DiagnosticSeverityError, Summary: "ID not in Unicode normal form C",
			Attribute: at(tftypes.AttributeName("rule"), tftypes.ElementKeyInt(0), tftypes.AttributeName("source_resource"), tftypes.AttributeName("id"))},
		{Severity: tfprotov6.DiagnosticSeverityError, Summary: "ID not in Unicode normal form C",
			Attribute: at(tftypes.AttributeName("rule"), tftypes.ElementKeyInt(0), tftypes.AttributeName("destination_resource"), tftypes.AttributeName("id"))},
	}
	seen := map[string]bool{}
	for _, label := range []string{objectLabel("netbird_policy", "pol1", "same"), objectLabel("netbird_policy", "pol2", "same")} {
		for _, d := range leftOut(tfprotov6.ListResourceResult{}, label, diags, correctInNetBird).Diagnostics {
			if seen[d.Summary] || d.Attribute != nil || d.Severity != tfprotov6.DiagnosticSeverityWarning || !strings.Contains(d.Detail, correctInNetBird) {
				t.Errorf("a warning merged, pointing into the list block or without advice: %+v", d)
			}
			seen[d.Summary] = true
		}
	}
	for _, want := range []string{
		`Listed netbird_policy "same" (pol1) left out: ID not in Unicode normal form C in rule[0].source_resource.id`,
		`Listed netbird_policy "same" (pol2) left out: ID not in Unicode normal form C in rule[0].destination_resource.id`,
	} {
		if !seen[want] {
			t.Errorf("expected the summary %q, found %v", want, seen)
		}
	}
}

// Test_listResources_refusalAlone: an object left out keeps only the
// refusal, not warnings that say to edit a block that is not generated; a
// nested attribute's literal is given as the assignment in its block.
func Test_listResources_refusalAlone(t *testing.T) {
	str := func(s string) *string { return &s }
	policy := func(id, name, description, ruleName, ruleDescription string) api.Policy {
		return api.Policy{Id: str(id), Name: name, Description: str(description), SourcePostureChecks: []string{}, Rules: []api.PolicyRule{{
			Id: str("r" + id), Name: ruleName, Description: str(ruleDescription), Action: api.PolicyRuleActionAccept, Protocol: api.PolicyRuleProtocolTcp,
			Sources: &[]api.GroupMinimum{{Id: "g1"}}, Destinations: &[]api.GroupMinimum{{Id: "g1"}},
		}}}
	}
	fixtures := map[string]any{"/api/policies": []api.Policy{
		policy("pol1", `["omit", 1]`, `["omit", 2]`, `["omit", 3]`, `{"for":1}`),
		policy("pol2", "web", "", "web", `["api", "prod"]`),
	}}
	server, schema := configuredServer(t, listStub(t, fixtures).URL)
	for range 5 {
		results := listAll(t, server, schema, "netbird_policy", nil, true)
		ids, errs, left := resultIDs(t, "netbird_policy", results)
		if ids != "pol2" || errs != "" {
			t.Fatalf("expected pol2 listed, found %q (%s)", ids, errs)
		}
		if n := strings.Count(left, "Listed netbird_policy"); n != 1 || strings.Contains(left, "Generated configuration") || !strings.Contains(left, `left out: Terraform would write rule[0].description so that it does not parse`) ||
			!strings.Contains(left, `in the block rule[0], set description = "{\"for\":1}"`) {
			t.Errorf("expected the refusal alone, found %d: %s", n, left)
		}
		for _, r := range results {
			if r.Identity == nil {
				continue
			}
			if w := warningTexts(r); !strings.Contains(w, `write rule[0].description as a string`) || !strings.HasSuffix(w, `In the generated resource block, in the block rule[0], set description = "[\"api\", \"prod\"]"`) {
				t.Errorf("expected the assignment in the rule's block, found %s", w)
			}
		}
	}
}

// Test_listResources_peerAsRead: NetBird's list of peers names in groups
// also a group that refers to the peer as a resource only, and a read of
// the peer does not, so a listed peer is fetched as a read fetches it before
// it is mapped: what is listed is what an import reads. Peers are fetched
// only for their resource objects, and not past the limit.
func Test_listResources_peerAsRead(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	peer := func(id string, groups ...api.GroupMinimum) api.Peer {
		return api.Peer{Id: id, Name: id, Ip: "100.64.0." + id[1:], DnsLabel: id + ".netbird.cloud", Groups: groups, ExtraDnsLabels: []string{},
			CreatedAt: when, LastLogin: when, LastSeen: when}
	}
	all, ref, member := api.GroupMinimum{Id: "g0", Name: "All"}, api.GroupMinimum{Id: "g1", Name: "reference"}, api.GroupMinimum{Id: "g2", Name: "member"}
	fixtures := map[string]any{
		// p1 is in g1's resources only, p2 a member of g2.
		"/api/peers":    []api.Peer{peer("p1", all, ref), peer("p2", all, member)},
		"/api/peers/p1": peer("p1", all),
		"/api/peers/p2": peer("p2", all, member),
	}
	gets := 0
	srv := listStub(t, fixtures, func(r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/peers/") {
			gets++
		}
	})
	server, schema := configuredServer(t, srv.URL)
	groupsOf := func(r tfprotov6.ListResourceResult) []string {
		v, err := r.Resource.Unmarshal(schema.ResourceSchemas["netbird_peer"].ValueType())
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := tftypes.WalkAttributePath(v, tftypes.NewAttributePath().WithAttributeName("groups"))
		if err != nil {
			t.Fatal(err)
		}
		var elems []tftypes.Value
		if err := got.(tftypes.Value).As(&elems); err != nil { //nolint:forcetypeassert // an attribute is a value
			t.Fatal(err)
		}
		var ids []string
		for _, e := range elems {
			var id string
			_ = e.As(&id)
			ids = append(ids, id)
		}
		return ids
	}
	want := map[string]string{"p1": "g0", "p2": "g0,g2"}
	for _, r := range listAll(t, server, schema, "netbird_peer", nil, true) {
		if r.Identity == nil || r.Resource == nil {
			t.Fatalf("incomplete result: %s", warningTexts(r))
		}
		if got := strings.Join(groupsOf(r), ","); got != want[r.DisplayName] {
			t.Errorf("%s: expected the groups %s a read gives, found %s", r.DisplayName, want[r.DisplayName], got)
		}
	}
	if gets != 2 {
		t.Errorf("expected each peer fetched once, found %d fetches", gets)
	}
	for _, tc := range []struct {
		include bool
		limit   int64
		want    int
	}{{false, 100, 0}, {true, 1, 1}} {
		gets = 0
		listLimited(t, server, schema, "netbird_peer", nil, tc.include, tc.limit)
		if gets != tc.want {
			t.Errorf("include_resource %v, limit %d: expected %d fetches, found %d", tc.include, tc.limit, tc.want, gets)
		}
	}
}

// Test_listResources_peerRefetched: a peer fetched for its resource object
// is matched again, as it can have changed since NetBird listed it: one that
// no longer matches, or is gone, is not listed and does not count toward
// the limit, so two list blocks with disjoint filters cannot list one peer
// twice. The name shown is the fetched one.
func Test_listResources_peerRefetched(t *testing.T) {
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	peer := func(id, name, ip string) api.Peer {
		return api.Peer{Id: id, Name: name, Ip: ip, DnsLabel: id + ".netbird.cloud", Groups: []api.GroupMinimum{}, ExtraDnsLabels: []string{},
			CreatedAt: when, LastLogin: when, LastSeen: when}
	}
	fixtures := map[string]any{
		"/api/peers": []api.Peer{peer("p1", "office-1", "100.64.0.1"), peer("p2", "office_1", "100.64.0.2"), peer("p3", "office-3", "100.64.0.3")},
		// Since listed: p1 renamed and moved, p2 renamed within the
		// filter, p3 deleted.
		"/api/peers/p1": peer("p1", "warehouse", "100.64.0.9"),
		"/api/peers/p2": peer("p2", "office_2", "100.64.0.2"),
	}
	stub := listStub(t, fixtures)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/peers/p3" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
			return
		}
		stub.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	server, schema := configuredServer(t, srv.URL)
	for name, tc := range map[string]struct {
		config  map[string]tftypes.Value
		include bool
		limit   int64
		wantIDs string
		display string
	}{
		"name, at limit 1":      {map[string]tftypes.Value{"name": str("office")}, true, 1, "p2", "office_2"},
		"name, a peer gone":     {map[string]tftypes.Value{"name": str("office")}, true, 100, "p2", "office_2"},
		"old ip":                {map[string]tftypes.Value{"ip": str("100.64.0.1")}, true, 100, "", ""},
		"identities, as listed": {map[string]tftypes.Value{"name": str("office")}, false, 100, "p1,p2,p3", ""},
	} {
		t.Run(name, func(t *testing.T) {
			results := listLimited(t, server, schema, "netbird_peer", tc.config, tc.include, tc.limit)
			ids, errs, left := resultIDs(t, "netbird_peer", results)
			if ids != tc.wantIDs || errs != "" || left != "" {
				t.Errorf("expected %q, found %q (%s) (%s)", tc.wantIDs, ids, errs, left)
			}
			if tc.display != "" && (len(results) != 1 || results[0].DisplayName != tc.display) {
				t.Errorf("expected the fetched name %q shown", tc.display)
			}
		})
	}
}

// Test_listResources_peerFetchFails: a peer the provider could not fetch,
// a busy server or a timeout, is left out with a warning that says to run
// the query again, not to correct the peer in NetBird; the others are
// listed.
func Test_listResources_peerFetchFails(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	peer := func(id string) api.Peer {
		return api.Peer{Id: id, Name: id, Ip: "100.64.0." + id[1:], DnsLabel: id + ".netbird.cloud", Groups: []api.GroupMinimum{}, ExtraDnsLabels: []string{},
			CreatedAt: when, LastLogin: when, LastSeen: when}
	}
	stub := listStub(t, map[string]any{"/api/peers": []api.Peer{peer("p1"), peer("p2")}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/peers/p1" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"message":"busy","code":503}`)
			return
		}
		stub.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	server, schema := configuredServerWith(t, srv.URL, map[string]tftypes.Value{"max_retries": tftypes.NewValue(tftypes.Number, 0)})
	ids, errs, left := resultIDs(t, "netbird_peer", listAll(t, server, schema, "netbird_peer", nil, true))
	if ids != "p2" || errs != "" || !strings.Contains(left, `Listed netbird_peer "p1" (p1) left out`) || !strings.Contains(left, "run the query again") ||
		strings.Contains(left, correctInNetBird) {
		t.Errorf("expected p1 left out to retry and p2 listed, found %q (%s) (%s)", ids, errs, left)
	}
}
