package provider

import (
	"context"
	"math"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_setupKeyAPIToTerraform(t *testing.T) {
	timeNow := time.Now()

	cases := []struct {
		resource *api.SetupKey
		expected SetupKeyModel
	}{
		{
			resource: &api.SetupKey{
				Id:                  "r1",
				AllowExtraDnsLabels: true,
				AutoGroups:          []string{"g1"},
				Ephemeral:           true,
				Expires:             timeNow,
				Key:                 "abc",
				LastUsed:            timeNow,
				Name:                "sk",
				Revoked:             true,
				State:               "active",
				Type:                "reusable",
				UpdatedAt:           timeNow,
				UsageLimit:          0,
				UsedTimes:           1,
				Valid:               true,
			},
			expected: SetupKeyModel{
				Id:                  types.StringValue("r1"),
				Key:                 types.StringNull(), // Key is added only in Create flow, so it's outside this method's scope
				Name:                types.StringValue("sk"),
				State:               types.StringValue("active"),
				Type:                types.StringValue("reusable"),
				AllowExtraDnsLabels: types.BoolValue(true),
				Ephemeral:           types.BoolValue(true),
				Revoked:             types.BoolValue(true),
				Valid:               types.BoolValue(true),
				Expires:             types.StringValue(timeNow.Format(time.RFC3339)),
				LastUsed:            types.StringValue(timeNow.Format(time.RFC3339)),
				UpdatedAt:           types.StringValue(timeNow.Format(time.RFC3339)),
				UsageLimit:          types.Int64Value(0),
				UsedTimes:           types.Int64Value(1),
				AutoGroups:          types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
			},
		},
	}

	for _, c := range cases {
		var out SetupKeyModel
		outDiag := setupKeyAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

// Test_setupKeyUsageBeyondInt32 (#228): NetBird keeps usage_limit and
// used_times as 64-bit integers; the resource and the data sources read a
// value above 2147483647 as it is instead of wrapping it to a negative one.
func Test_setupKeyUsageBeyondInt32(t *testing.T) {
	if math.MaxInt == math.MaxInt32 {
		t.Skip("a 32-bit build holds no larger value")
	}
	ctx := context.Background()
	for _, limit := range []int64{math.MaxInt32 + 1, math.MaxInt64} {
		key := &api.SetupKey{Id: "k1", Type: "reusable", UsageLimit: int(limit), UsedTimes: int(limit - 1), AutoGroups: []string{}}
		var r SetupKeyModel
		if d := setupKeyAPIToTerraform(ctx, key, &r); d.HasError() {
			t.Fatal(d)
		}
		var ds SetupKeyDataSourceModel
		if d := setupKeyDataSourceAPIToTerraform(ctx, key, &ds); d.HasError() {
			t.Fatal(d)
		}
		for name, got := range map[string]types.Int64{
			"resource usage_limit": r.UsageLimit, "data source usage_limit": ds.UsageLimit,
		} {
			if got.ValueInt64() != limit {
				t.Errorf("%s: expected %d, found %d", name, limit, got.ValueInt64())
			}
		}
		for name, got := range map[string]types.Int64{
			"resource used_times": r.UsedTimes, "data source used_times": ds.UsedTimes,
		} {
			if got.ValueInt64() != limit-1 {
				t.Errorf("%s: expected %d, found %d", name, limit-1, got.ValueInt64())
			}
		}
	}
}

// Test_setupKeyUsageLimitSchema (#228): usage_limit accepts every value the
// API client's int holds and refuses the others at plan, which would wrap:
// the 64-bit range in a 64-bit build, the 32-bit one in a 32-bit build (386,
// arm). The ephemeral resource's limit is not negative either.
func Test_setupKeyUsageLimitSchema(t *testing.T) {
	ctx := context.Background()
	lo, hi := int64(math.MinInt64), int64(math.MaxInt64)
	if strconv.IntSize == 32 {
		lo, hi = math.MinInt32, math.MaxInt32
	}
	var rs resource.SchemaResponse
	(&SetupKey{}).Schema(ctx, resource.SchemaRequest{}, &rs)
	var es ephemeral.SchemaResponse
	(&SetupKeyEphemeral{}).Schema(ctx, ephemeral.SchemaRequest{}, &es)
	for name, tc := range map[string]struct {
		attr any
		min  int64
	}{"resource": {rs.Schema.Attributes["usage_limit"], lo}, "ephemeral": {es.Schema.Attributes["usage_limit"], 0}} {
		a, ok := tc.attr.(interface{ Int64Validators() []validator.Int64 })
		if !ok {
			t.Fatalf("%s: usage_limit is not an Int64 attribute", name)
		}
		for _, v := range []int64{math.MinInt64, math.MinInt32 - 1, math.MinInt32, -1, 0, 1, math.MaxInt32, math.MaxInt32 + 1, math.MaxInt64} {
			var resp validator.Int64Response
			for _, val := range a.Int64Validators() {
				val.ValidateInt64(ctx, validator.Int64Request{Path: path.Root("usage_limit"), ConfigValue: types.Int64Value(v)}, &resp)
			}
			if want := v >= tc.min && v <= hi; resp.Diagnostics.HasError() == want {
				t.Errorf("%s, %d-bit build: expected %d accepted %t, found %v", name, strconv.IntSize, v, want, resp.Diagnostics)
			}
		}
	}
}

// expiryContradicts: an imported key's timestamps rule out a configured
// lifetime the key cannot have been created with. It existed by updated_at,
// so its lifetime is at least expires - updated_at.
func Test_expiryContradicts(t *testing.T) {
	updated := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		expires, updatedAt time.Time
		seconds            int32
		want               bool
	}{
		"never expires, unlimited":         {time.Time{}, updated, 0, false},
		"never expires, a lifetime":        {time.Time{}, updated, 1800, true},
		"expires, unlimited":               {updated.Add(time.Hour), updated, 0, true},
		"exactly the lifetime":             {updated.Add(1800 * time.Second), updated, 1800, false},
		"updated after the create":         {updated.Add(1000 * time.Second), updated, 1800, false},
		"expired long ago":                 {updated.Add(-48 * time.Hour), updated, 1800, false},
		"shorter than its history":         {updated.Add(75 * time.Second), updated, 5, true},
		"one second short":                 {updated.Add(1801 * time.Second), updated, 1800, true},
		"no updated_at, cannot be checked": {updated.Add(time.Hour), time.Time{}, 5, false},
	} {
		if got := expiryContradicts(tc.expires, tc.updatedAt, tc.seconds); got != tc.want {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}

// The key existed at the earliest time NetBird reports it at.
func Test_earliest(t *testing.T) {
	a := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	b := a.Add(time.Minute)
	for name, tc := range map[string]struct {
		times []time.Time
		want  time.Time
	}{
		"none":                {nil, time.Time{}},
		"zero only":           {[]time.Time{{}, {}}, time.Time{}},
		"used before updated": {[]time.Time{b, a}, a},
		"never used":          {[]time.Time{b, {}}, b},
	} {
		if got := earliest(tc.times...); !got.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}
