package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_groupRequestResources_ambiguousTypes: a network resource ID NetBird
// holds with different types keeps the typed entries NetBird holds when the
// plan lists it as many times, and is removed when the plan leaves it out;
// any other count is refused, without the ID shown. An ID with one type, also
// held twice, is sent as before (#239).
func Test_groupRequestResources_ambiguousTypes(t *testing.T) {
	ctx := context.Background()
	entry := func(id string, typ api.ResourceType) api.Resource { return api.Resource{Id: id, Type: typ} }
	current := []api.Resource{entry("R", api.ResourceTypeHost), entry("S", api.ResourceTypeSubnet), entry("R", api.ResourceTypeDomain),
		entry("T", api.ResourceTypeHost), entry("T", api.ResourceTypeHost)}
	text := func(rs []api.Resource) string {
		var out []string
		for _, r := range rs {
			out = append(out, r.Id+":"+string(r.Type))
		}
		return strings.Join(out, ",")
	}
	for _, tc := range []struct {
		planned []string
		want    string // or the error
	}{
		{[]string{"R", "R"}, "R:host,R:domain"},
		{[]string{"S", "R", "T", "R"}, "S:subnet,R:host,T:host,R:domain"},
		{[]string{"S"}, "S:subnet"},
		{[]string{}, ""},
		{[]string{"T"}, "T:host"},
		{[]string{"T", "T", "T"}, "T:host,T:host,T:host"},
		{[]string{"R"}, "error: Ambiguous network resource type"},
		{[]string{"R", "R", "R", "S"}, "error: Ambiguous network resource type"},
	} {
		t.Run(strings.Join(tc.planned, ","), func(t *testing.T) {
			planned, d := types.ListValueFrom(ctx, types.StringType, tc.planned)
			if d.HasError() {
				t.Fatal(d)
			}
			got, diags := (&Group{}).groupRequestResources(ctx, planned, current)
			var found string
			if diags.HasError() {
				found = "error: " + diags.Errors()[0].Summary()
				if _, ok := diags.Errors()[0].(diag.DiagnosticWithPath); ok {
					t.Error("the refusal points at resources, whose configuration line Terraform prints with the IDs")
				}
				if strings.Contains(diags.Errors()[0].Detail(), `"R"`) || strings.Contains(fmt.Sprint(diags), "R:") {
					t.Errorf("the refusal shows the ID: %s", diags.Errors()[0].Detail())
				}
				if got != nil {
					t.Error("a refusal with resources to send")
				}
			} else {
				found = text(*got)
			}
			if found != tc.want {
				t.Errorf("expected %s, found %s", tc.want, found)
			}
		})
	}
}

// Test_listResources_groupResourceTypes: the list resource of groups lists
// an ID NetBird holds with two types as many times as NetBird holds it, so
// the configuration generated from it keeps the types on a later update.
func Test_listResources_groupResourceTypes(t *testing.T) {
	groups := []api.Group{{Id: "g1", Name: "mixed", Peers: []api.PeerMinimum{},
		Resources: []api.Resource{{Id: "R", Type: api.ResourceTypeHost}, {Id: "R", Type: api.ResourceTypeDomain}}}}
	server, schema := configuredServer(t, listStub(t, map[string]any{"/api/groups": groups}).URL)
	results := listAll(t, server, schema, "netbird_group", nil, true)
	if len(results) != 1 || results[0].Resource == nil {
		t.Fatalf("expected the group listed, found %d results", len(results))
	}
	v, err := results[0].Resource.Unmarshal(schema.ResourceSchemas["netbird_group"].ValueType())
	if err != nil {
		t.Fatal(err)
	}
	want := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "R"), tftypes.NewValue(tftypes.String, "R")})
	got, _, err := tftypes.WalkAttributePath(v, tftypes.NewAttributePath().WithAttributeName("resources"))
	if err != nil || !want.Equal(got.(tftypes.Value)) { //nolint:forcetypeassert // an attribute is a value
		t.Errorf("expected resources [R, R], found %v (%v)", got, err)
	}
}

// Test_groupRequestResources_keepsHeldTypes: a new resource ID is looked up
// in the networks, and a type found there does not replace the type an ID
// the group holds already is held with, duplicated or not.
func Test_groupRequestResources_keepsHeldTypes(t *testing.T) {
	ctx := context.Background()
	srv := listStub(t, map[string]any{
		"/api/networks":              []api.Network{{Id: "n1", Name: "n"}},
		"/api/networks/n1/resources": []api.NetworkResource{{Id: "T", Type: api.NetworkResourceTypeDomain}, {Id: "N", Type: api.NetworkResourceTypeSubnet}},
	})
	current := []api.Resource{{Id: "T", Type: api.ResourceTypeHost}, {Id: "T", Type: api.ResourceTypeHost}}
	planned, d := types.ListValueFrom(ctx, types.StringType, []string{"T", "T", "N"})
	if d.HasError() {
		t.Fatal(d)
	}
	got, diags := (&Group{client: netbird.New(srv.URL, "token")}).groupRequestResources(ctx, planned, current)
	if diags.HasError() {
		t.Fatal(diags)
	}
	var out []string
	for _, r := range *got {
		out = append(out, r.Id+":"+string(r.Type))
	}
	if s := strings.Join(out, ","); s != "T:host,T:host,N:subnet" {
		t.Errorf("expected T:host,T:host,N:subnet, found %s", s)
	}
}
