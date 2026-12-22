package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_postureCheck_listOrder: the resource reads the four lists in the
// server's order exactly, also against a prior holding the same elements in
// another order, and the data sources sorted (#237).
func Test_postureCheck_listOrder(t *testing.T) {
	ctx := context.Background()
	z, a := "/z", "/a"
	pc := &api.PostureCheck{Id: "pc", Name: "n", Checks: api.Checks{
		GeoLocationCheck:      &api.GeoLocationCheck{Action: "allow", Locations: []api.Location{{CountryCode: "US"}, {CountryCode: "DE"}}},
		PeerNetworkRangeCheck: &api.PeerNetworkRangeCheck{Action: "deny", Ranges: []string{"10.2.0.0/16", "10.1.0.0/16"}},
		CertificateCheck:      &api.CertificateCheck{CaCertificates: []string{testCA2, testCA}},
		ProcessCheck:          &api.ProcessCheck{Processes: []api.Process{{LinuxPath: &z}, {LinuxPath: &a}}},
	}}
	// str is the string at the end of a path of attribute names and
	// indexes, "" when a step does not fit.
	str := func(v attr.Value, steps ...any) string {
		for _, step := range steps {
			switch st := step.(type) {
			case string:
				o, ok := v.(types.Object)
				if !ok {
					return ""
				}
				v = o.Attributes()[st]
			case int:
				l, ok := v.(types.List)
				if !ok || len(l.Elements()) <= st {
					return ""
				}
				v = l.Elements()[st]
			}
		}
		s, _ := v.(types.String)
		return s.ValueString()
	}
	first := func(data PostureCheckModel) []string {
		return []string{
			str(data.ProcessCheck, 0, "linux_path"),
			str(data.GeoLocationCheck, "locations", 0, "country_code"),
			str(data.PeerNetworkRangeCheck, "ranges", 0),
			str(data.CertificateCheck, "ca_certificates", 0),
		}
	}
	serverFirst := []string{"/z", "US", "10.2.0.0/16", testCA2}
	sortedFirst := []string{"/a", "DE", "10.1.0.0/16", min(testCA, testCA2)}
	for name, tc := range map[string]struct {
		order postureCheckListOrder
		want  []string
	}{
		"resource":    {serverOrderList, serverFirst},
		"data source": {sortedList, sortedFirst},
	} {
		t.Run(name, func(t *testing.T) {
			var data PostureCheckModel
			if d := postureCheckAPIToTerraformOrdered(ctx, pc, &data, tc.order); d.HasError() {
				t.Fatal(d)
			}
			got := first(data)
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("list %d: expected %.20q first, found %.20q", i, tc.want[i], got[i])
				}
			}
		})
	}
	// As an import and a refresh read it: the server's order, also when
	// the state holds the same elements sorted (an earlier version's).
	var imported PostureCheckModel
	if d := postureCheckAPIToTerraform(ctx, pc, &imported); d.HasError() {
		t.Fatal(d)
	}
	if got := first(imported); got[0] != "/z" || got[1] != "US" || got[2] != "10.2.0.0/16" || got[3] != testCA2 {
		t.Errorf("import: expected the server's order, found %.20q", got)
	}
	var refreshed PostureCheckModel
	if d := postureCheckAPIToTerraformOrdered(ctx, pc, &refreshed, sortedList); d.HasError() {
		t.Fatal(d)
	}
	if d := postureCheckAPIToTerraform(ctx, pc, &refreshed); d.HasError() {
		t.Fatal(d)
	}
	if got := first(refreshed); got[0] != "/z" || got[1] != "US" || got[2] != "10.2.0.0/16" || got[3] != testCA2 {
		t.Errorf("refresh of a sorted state: expected the server's order, found %.20q", got)
	}
}

// Test_postureCheck_guardInOrder: the check for changes after the plan
// compares a posture check's ranges and CA certificates in order, so a server
// list that is a permutation of the state or the plan is a change, and one
// whose every index holds the state's or the plan's list is not (#237).
func Test_postureCheck_guardInOrder(t *testing.T) {
	ctx := context.Background()
	strs := func(values ...string) types.List {
		elems := make([]attr.Value, len(values))
		for i, v := range values {
			elems[i] = types.StringValue(v)
		}
		return types.ListValueMust(types.StringType, elems)
	}
	for name, tc := range map[string]struct {
		before, planned, now types.List
		stale, staleAnyOrder bool
	}{
		"the plan":                      {strs("a", "c"), strs("a", "b"), strs("a", "b"), false, false},
		"the state":                     {strs("a", "c"), strs("a", "b"), strs("a", "c"), false, false},
		"the state reordered":           {strs("a", "c"), strs("a", "b"), strs("c", "a"), true, false},
		"the plan reordered, duplicate": {strs("c", "c"), strs("c", "b"), strs("b", "c"), true, false},
		"a third value":                 {strs("c", "a"), strs("b", "a"), strs("d", "a"), true, true},
		// Each index holds the state's or the planned value: the write
		// loses nothing.
		"the state and the plan by index": {strs("c", "a", "b"), strs("c", "d", "d"), strs("c", "d", "b"), false, true},
		"an index the plan adds":          {strs("a", "c"), strs("a", "b", "c"), strs("a", "b", "c"), false, false},
		"an index the plan drops":         {strs("a", "b", "c"), strs("a", "b"), strs("a", "b", "c"), false, false},
		"an index the server adds":        {strs("a", "c"), strs("a", "b"), strs("a", "b", "d"), true, true},
		"an index the server drops":       {strs("a", "b", "c"), strs("a", "b", "d"), strs("a", "b"), true, true},
		"null on the server":              {strs("a"), strs("a"), types.ListNull(types.StringType), true, true},
		// A list the plan adds or removes compares by index too: a prefix
		// of it holds the planned or the prior values, a permutation does
		// not (#241 review round 3).
		"null in the state, a prefix":  {types.ListNull(types.StringType), strs("a", "b"), strs("a"), false, true},
		"null in the state, reordered": {types.ListNull(types.StringType), strs("a", "b"), strs("b", "a"), true, false},
		"null in the plan, a prefix":   {strs("a", "b"), types.ListNull(types.StringType), strs("a"), false, true},
		"null in the plan, reordered":  {strs("a", "b"), types.ListNull(types.StringType), strs("b", "a"), true, false},
		"null in the plan, a third":    {strs("a", "b"), types.ListNull(types.StringType), strs("c"), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := isStaleInOrder(ctx, tc.before, tc.planned, tc.now); got != tc.stale {
				t.Errorf("in order: expected stale %v, found %v", tc.stale, got)
			}
			if got := isStale(ctx, tc.before, tc.planned, nil, tc.now); got != tc.staleAnyOrder {
				t.Errorf("any order: expected stale %v, found %v", tc.staleAnyOrder, got)
			}
		})
	}
	// The options name the schema's ranges and CA certificates.
	var sch resource.SchemaResponse
	(&PostureCheck{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	for _, key := range postureCheckGuardOptions.orderedStrings {
		parts := strings.Split(key, ".")
		p := path.Root(parts[0])
		for _, part := range parts[1:] {
			p = p.AtName(part)
		}
		if _, d := sch.Schema.AttributeAtPath(ctx, p); d.HasError() {
			t.Errorf("%s is not an attribute: %v", key, d)
		}
	}
}
