package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Test_alignedList: a list the server keeps in the order it was given keeps
// each element at the index of an equal prior element, so ignore_changes on
// one index never moves another element (#237).
func Test_alignedList(t *testing.T) {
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
		"same elements keep the prior order":        {strs("/z", "/a"), strs("/a", "/z"), strs("/z", "/a")},
		"no prior is sorted":                        {strs(), strs("/z", "/a"), strs("/a", "/z")},
		"unknown prior is sorted":                   {types.ListUnknown(types.StringType), strs("/z", "/a"), strs("/a", "/z")},
		"a changed first element stays first":       {strs("/z", "/a"), strs("/y", "/a"), strs("/y", "/a")},
		"a changed last element stays last":         {strs("/a", "/z"), strs("/a", "/y"), strs("/a", "/y")},
		"prior order kept against the server's":     {strs("/a", "/z"), strs("/y", "/a"), strs("/a", "/y")},
		"changed elements fill in the server order": {strs("/a", "/b", "/c"), strs("/x", "/b", "/w"), strs("/x", "/b", "/w")},
		"a duplicate matches one prior element":     {strs("/a", "/a"), strs("/a", "/b"), strs("/a", "/b")},
		"a duplicate added":                         {strs("/a", "/b"), strs("/b", "/b"), strs("/b", "/b")},
		"a removed element closes the gap":          {strs("/x", "/y", "/z"), strs("/x", "/z"), strs("/x", "/z")},
		"an added element follows":                  {strs("/x"), strs("/y", "/x"), strs("/x", "/y")},
		"more changed than free indexes":            {strs("/a"), strs("/c", "/b"), strs("/c", "/b")},
		"null current":                              {strs("/a"), strs(), strs()},
		"unknown current":                           {strs("/a"), types.ListUnknown(types.StringType), types.ListUnknown(types.StringType)},
	} {
		t.Run(name, func(t *testing.T) {
			got, d := alignedList(ctx, tc.prior, tc.current)
			if d.HasError() {
				t.Fatal(d)
			}
			if !got.Equal(tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}

	// Processes, objects compared as a whole, as in the issue.
	procType := map[string]attr.Type{"linux_path": types.StringType, "mac_path": types.StringType, "windows_path": types.StringType}
	proc := func(linux string) attr.Value {
		return types.ObjectValueMust(procType, map[string]attr.Value{
			"linux_path": types.StringValue(linux), "mac_path": types.StringNull(), "windows_path": types.StringNull(),
		})
	}
	procs := func(paths ...string) types.List {
		elems := make([]attr.Value, len(paths))
		for i, p := range paths {
			elems[i] = proc(p)
		}
		return types.ListValueMust(types.ObjectType{AttrTypes: procType}, elems)
	}
	got, d := alignedList(ctx, procs("/z", "/a"), procs("/y", "/a"))
	if d.HasError() {
		t.Fatal(d)
	}
	if want := procs("/y", "/a"); !got.Equal(want) {
		t.Errorf("processes: expected %v, found %v", want, got)
	}
}
