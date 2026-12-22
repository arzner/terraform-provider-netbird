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

// resultIDs are the IDs the results name, and the errors among them.
func resultIDs(t *testing.T, typeName string, results []tfprotov6.ListResourceResult) (string, string) {
	t.Helper()
	var ids, errs []string
	for _, r := range results {
		if msg := errorDiags(r.Diagnostics); msg != "" {
			errs = append(errs, msg)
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
		ids = append(ids, id)
	}
	return strings.Join(ids, ","), strings.Join(errs, "; ")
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
		"peers by the API":            {"netbird_peer", map[string]tftypes.Value{"name": str("a"), "ip": str("100.64"), "mac": str("aa:bb")}, "p1,p2", "ip=100.64&mac=aa%3Abb&name=a"},
		"peers unfiltered":            {"netbird_peer", map[string]tftypes.Value{}, "p1,p2", ""},
		"service users":               {"netbird_user", map[string]tftypes.Value{"is_service_user": boolean(true)}, "u2", ""},
		"regular users":               {"netbird_user", map[string]tftypes.Value{"is_service_user": boolean(false)}, "u1", ""},
		"users without a config":      {"netbird_user", nil, "u1,u2", ""},
		"policies without a config":   {"netbird_policy", nil, "pol1,pol2", ""},
		"setup keys without a config": {"netbird_setup_key", nil, "k1,k2", ""},
	} {
		t.Run(name, func(t *testing.T) {
			peerQuery = ""
			ids, errs := resultIDs(t, tc.typeName, listAll(t, server, schema, tc.typeName, tc.config, false))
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
	if ids, errs := resultIDs(t, "netbird_group", results); ids != "g1" || errs != "" {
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
// in NFC is refused as a read of it is (#203), without the ID shown, and the
// other objects are listed.
func Test_listResources_refusesDecomposedID(t *testing.T) {
	for name, tc := range map[string]struct {
		groups          []api.Group
		includeResource bool
		want            string // the attribute the error names
	}{
		"the group's ID": {
			groups: []api.Group{{Id: decomposed, Name: "x", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}, {Id: "g1", Name: "y", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}},
			want:   "in id of the resource identity netbird_group",
		},
		"a peer ID of the group": {
			groups:          []api.Group{{Id: "g2", Name: "x", Peers: []api.PeerMinimum{{Id: decomposed}}, Resources: []api.Resource{}}, {Id: "g1", Name: "y", Peers: []api.PeerMinimum{}, Resources: []api.Resource{}}},
			includeResource: true,
			want:            "in peers[",
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": tc.groups}).URL)
			results := listAll(t, server, schema, "netbird_group", nil, tc.includeResource)
			ids, errs := resultIDs(t, "netbird_group", results)
			if ids != "g1" || !strings.Contains(errs, "ID not in Unicode normal form C") || !strings.Contains(errs, tc.want) {
				t.Fatalf("expected g1 listed and %q refused, found %q (%s)", tc.want, ids, errs)
			}
			for _, r := range results {
				if errorDiags(r.Diagnostics) == "" {
					continue
				}
				if r.Identity != nil || r.Resource != nil || r.DisplayName != "" {
					t.Error("a refused result keeps what it named")
				}
				for _, d := range r.Diagnostics {
					if strings.Contains(d.Detail, decomposed) || d.Attribute != nil {
						t.Errorf("the error spells the ID or points into the list block: %+v", d)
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
	stream, err := ls.ListResource(context.Background(), &tfprotov6.ListResourceRequest{TypeName: "netbird_group"})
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
