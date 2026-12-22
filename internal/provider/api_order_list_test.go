package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_apiOrderList: a list the server keeps in the order it was given reads
// in the server's order unless prior holds the same elements, whose order it
// keeps; an index then names the element the server holds there (#237).
func Test_apiOrderList(t *testing.T) {
	ctx := context.Background()
	strs := func(values ...string) types.List {
		if values == nil {
			return types.ListNull(types.StringType)
		}
		elems := make([]attr.Value, len(values))
		for i, v := range values {
			elems[i] = types.StringValue(v)
		}
		return types.ListValueMust(types.StringType, elems)
	}
	for name, tc := range map[string]struct {
		prior, current, want types.List
	}{
		"same elements keep the prior order":   {strs("/z", "/a"), strs("/a", "/z"), strs("/z", "/a")},
		"same duplicates keep the prior order": {strs("/c", "/a", "/c"), strs("/a", "/c", "/c"), strs("/c", "/a", "/c")},
		"no prior reads the server's order":    {strs(), strs("/z", "/a"), strs("/z", "/a")},
		"unknown prior":                        {types.ListUnknown(types.StringType), strs("/z", "/a"), strs("/z", "/a")},
		"a changed element":                    {strs("/z", "/a"), strs("/y", "/a"), strs("/y", "/a")},
		"the first of two duplicates":          {strs("/c", "/c"), strs("/a", "/c"), strs("/a", "/c")},
		"an insert":                            {strs("/a", "/c"), strs("/a", "/b", "/c"), strs("/a", "/b", "/c")},
		"a removal":                            {strs("/a", "/b", "/c"), strs("/b", "/d"), strs("/b", "/d")},
		"a duplicate count changed":            {strs("/a", "/a"), strs("/a"), strs("/a")},
		"null current":                         {strs("/a"), strs(), strs()},
		"unknown current":                      {strs("/a"), types.ListUnknown(types.StringType), types.ListUnknown(types.StringType)},
	} {
		t.Run(name, func(t *testing.T) {
			got, d := apiOrderList(ctx, tc.prior, tc.current)
			if d.HasError() {
				t.Fatal(d)
			}
			if !got.Equal(tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_postureCheck_listOrder: the resource reads the four lists in the
// server's order (keeping a prior order of the same elements), the data
// sources sorted, and the check for changes after the plan exactly as the
// server returns them (#237).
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
		"resource":                {apiOrderList, serverFirst},
		"data source":             {sortedList, sortedFirst},
		"changed after plan read": {serverOrderList, serverFirst},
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
	// The resource's own mapping, as an import reads it: the server's
	// order.
	var imported PostureCheckModel
	if d := postureCheckAPIToTerraform(ctx, pc, &imported); d.HasError() {
		t.Fatal(d)
	}
	if got := first(imported); got[0] != "/z" || got[1] != "US" || got[2] != "10.2.0.0/16" || got[3] != testCA2 {
		t.Errorf("import: expected the server's order, found %.20q", got)
	}
	// With a prior holding the same elements in another order, the
	// resource keeps the prior order and the read for the check for
	// changes after the plan keeps the server's.
	var prior PostureCheckModel
	if d := postureCheckAPIToTerraformOrdered(ctx, pc, &prior, sortedList); d.HasError() {
		t.Fatal(d)
	}
	resource, check := prior, prior
	if d := postureCheckAPIToTerraform(ctx, pc, &resource); d.HasError() {
		t.Fatal(d)
	}
	if got := first(resource); got[0] != "/a" || got[1] != "DE" || got[2] != "10.1.0.0/16" {
		t.Errorf("resource: expected the prior order, found %.20q", got)
	}
	if d := postureCheckAPIToTerraformOrdered(ctx, pc, &check, serverOrderList); d.HasError() {
		t.Fatal(d)
	}
	if got := first(check); got[0] != "/z" || got[1] != "US" || got[2] != "10.2.0.0/16" || got[3] != testCA2 {
		t.Errorf("changed after plan read: expected the server's order, found %.20q", got)
	}
}
