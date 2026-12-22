package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func rangeList(values ...string) types.List {
	elems := make([]attr.Value, len(values))
	for i, v := range values {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func listStrings(l types.List) []string {
	var out []string
	for _, e := range l.Elements() {
		s, _ := e.(types.String)
		out = append(out, s.ValueString())
	}
	return out
}

// Test_postureCheck_keepPrefixSpelling: NetBird returns a range in its
// canonical form, and the read keeps, index by index, the prior spelling of
// the same prefix (#244).
func Test_postureCheck_keepPrefixSpelling(t *testing.T) {
	for name, tc := range map[string]struct {
		prior   types.List
		current []string
		want    string
	}{
		"ipv6 spelling kept":     {rangeList("2001:0DB8:0000::/48", "10.1.0.0/16"), []string{"2001:db8::/48", "10.1.0.0/16"}, "2001:0DB8:0000::/48 10.1.0.0/16"},
		"another prefix":         {rangeList("2001:0DB8:0001::/48"), []string{"2001:db8::/48"}, "2001:db8::/48"},
		"moved to another index": {rangeList("10.1.0.0/16", "2001:0DB8::/48"), []string{"2001:db8::/48", "10.1.0.0/16"}, "2001:db8::/48 10.1.0.0/16"},
		"beyond the prior":       {rangeList("2001:0DB8::/48"), []string{"2001:db8::/48", "2001:db8::/48"}, "2001:0DB8::/48 2001:db8::/48"},
		"prior not a prefix":     {rangeList("x"), []string{"2001:db8::/48"}, "2001:db8::/48"},
		"no prior":               {types.ListNull(types.StringType), []string{"2001:db8::/48"}, "2001:db8::/48"},
		"unknown prior":          {types.ListUnknown(types.StringType), []string{"2001:db8::/48"}, "2001:db8::/48"},
		"ipv4 host bits kept":    {rangeList("10.1.2.3/16"), []string{"10.1.2.3/16"}, "10.1.2.3/16"},
		"mapped ipv4":            {rangeList("::FFFF:10.1.0.0/112"), []string{"::ffff:10.1.0.0/112"}, "::FFFF:10.1.0.0/112"},
	} {
		t.Run(name, func(t *testing.T) {
			got := strings.Join(listStrings(keepPrefixSpelling(tc.prior, rangeList(tc.current...))), " ")
			if got != tc.want {
				t.Errorf("expected %q, found %q", tc.want, got)
			}
		})
	}
	// The resource's read keeps it, the data sources' too where a prior
	// exists; an import, without one, reads the canonical form.
	pc := &api.PostureCheck{Id: "pc", Name: "n", Checks: api.Checks{
		PeerNetworkRangeCheck: &api.PeerNetworkRangeCheck{Action: "allow", Ranges: []string{"2001:db8::/48"}},
	}}
	var imported PostureCheckModel
	if d := postureCheckAPIToTerraform(context.Background(), pc, &imported); d.HasError() {
		t.Fatal(d)
	}
	if got := listStrings(objectListAttr(imported.PeerNetworkRangeCheck, "ranges")); len(got) != 1 || got[0] != "2001:db8::/48" {
		t.Errorf("import: expected the canonical form, found %q", got)
	}
	refreshed := imported
	refreshed.PeerNetworkRangeCheck = types.ObjectValueMust(imported.PeerNetworkRangeCheck.AttributeTypes(context.Background()), map[string]attr.Value{
		"action": types.StringValue("allow"), "ranges": rangeList("2001:0DB8::/48"),
	})
	if d := postureCheckAPIToTerraform(context.Background(), pc, &refreshed); d.HasError() {
		t.Fatal(d)
	}
	if got := listStrings(objectListAttr(refreshed.PeerNetworkRangeCheck, "ranges")); len(got) != 1 || got[0] != "2001:0DB8::/48" {
		t.Errorf("refresh: expected the configured spelling, found %q", got)
	}
}

// Test_postureCheck_guardPrefixes: the check for changes after the plan
// compares ranges as prefixes, so a server holding the planned or the prior
// prefix in its canonical form loses nothing to the write, and another
// prefix is a change (#244).
func Test_postureCheck_guardPrefixes(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&PostureCheck{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	p := path.Root("peer_network_range_check").AtName("ranges")
	for name, tc := range map[string]struct {
		before, planned, now types.List
		stale                bool
	}{
		"the plan, canonical":       {rangeList("10.1.0.0/16"), rangeList("2001:0DB8:2::/48"), rangeList("2001:db8:2::/48"), false},
		"the state, canonical":      {rangeList("2001:0DB8:1::/48"), rangeList("10.1.0.0/16"), rangeList("2001:db8:1::/48"), false},
		"another prefix":            {rangeList("2001:0DB8:1::/48"), rangeList("2001:0DB8:2::/48"), rangeList("2001:db8:3::/48"), true},
		"canonical, moved":          {rangeList("2001:0DB8:1::/48", "10.1.0.0/16"), rangeList("2001:0DB8:1::/48", "10.1.0.0/16"), rangeList("10.1.0.0/16", "2001:db8:1::/48"), true},
		"ipv4 host bits differ":     {rangeList("10.1.0.0/16"), rangeList("10.1.0.0/16"), rangeList("10.1.2.3/16"), true},
		"not a prefix, same string": {rangeList("x"), rangeList("x"), rangeList("x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			w := leafWalker{ctx: ctx, schema: tfsdk.State{Schema: sch.Schema}, orderedStrings: postureCheckGuardOptions.orderedStrings, prefixes: postureCheckGuardOptions.prefixes}
			w.walk(p, tc.before, tc.planned, tc.planned, tc.now)
			if got := len(w.stale) > 0; got != tc.stale {
				t.Errorf("expected stale %v, found %v", tc.stale, w.stale)
			}
		})
	}
}

// Test_postureCheck_emptyCityName: an empty city is the provider's own rule,
// like an empty process path: NetBird reads it back as left out (#244). The
// message names the index, never the value.
func Test_postureCheck_emptyCityName(t *testing.T) {
	empty, city := "", "Berlin"
	pc := &api.PostureCheck{Id: "pc", Name: "n", Checks: api.Checks{
		GeoLocationCheck: &api.GeoLocationCheck{Action: "allow", Locations: []api.Location{
			{CountryCode: "DE", CityName: &city}, {CountryCode: "DE", CityName: &empty}, {CountryCode: "FR"},
		}},
	}}
	var data PostureCheckModel
	if d := postureCheckAPIToTerraformOrdered(context.Background(), pc, &data, serverOrderList); d.HasError() {
		t.Fatal(d)
	}
	var found []string
	for _, d := range postureCheckPlanProblems(data) {
		if d.Summary() != emptyCityName {
			continue
		}
		found = append(found, d.Detail())
		if strings.Contains(d.Detail(), "Berlin") || strings.Contains(d.Detail(), "DE") {
			t.Errorf("the message names a value: %s", d.Detail())
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], "geo_location_check.locations[1].city_name is empty") {
		t.Errorf("expected one empty city at index 1, found %q", found)
	}
}
