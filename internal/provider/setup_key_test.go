package provider

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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
				UsageLimit:          types.Int32Value(0),
				UsedTimes:           types.Int32Value(1),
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
