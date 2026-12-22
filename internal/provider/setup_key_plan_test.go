package provider

import (
	"context"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// object is the shape of a raw state or plan value. Only its null-ness is read
// by the modifier, so one attribute is enough to make it a value rather than
// nothing.
var rawObject = tftypes.Object{AttributeTypes: map[string]tftypes.Type{"id": tftypes.String}}

func rawNull() tftypes.Value { return tftypes.NewValue(rawObject, nil) }
func rawKnown() tftypes.Value {
	return tftypes.NewValue(rawObject, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "k1")})
}

func Test_expirySecondsPlanModifier(t *testing.T) {
	cases := []struct {
		name        string
		state, plan tftypes.Value
		stateValue  types.Int32
		planValue   types.Int32
		wantReplace bool
	}{
		{
			name:  "creating",
			state: rawNull(), plan: rawKnown(),
			stateValue: types.Int32Null(), planValue: types.Int32Value(1800),
		},
		{
			name:  "destroying",
			state: rawKnown(), plan: rawNull(),
			stateValue: types.Int32Value(1800), planValue: types.Int32Null(),
		},
		{
			name:  "unchanged",
			state: rawKnown(), plan: rawKnown(),
			stateValue: types.Int32Value(1800), planValue: types.Int32Value(1800),
		},
		{
			// The server cannot move an expiry date, so this is a new key.
			name:  "changed",
			state: rawKnown(), plan: rawKnown(),
			stateValue: types.Int32Value(1800), planValue: types.Int32Value(3600),
			wantReplace: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := &planmodifier.Int32Response{PlanValue: c.planValue}
			expirySecondsPlanModifier{}.PlanModifyInt32(context.Background(), planmodifier.Int32Request{
				State:      tfsdk.State{Raw: c.state},
				Plan:       tfsdk.Plan{Raw: c.plan},
				StateValue: c.stateValue,
				PlanValue:  c.planValue,
			}, resp)

			if resp.RequiresReplace != c.wantReplace {
				t.Errorf("RequiresReplace = %v, want %v", resp.RequiresReplace, c.wantReplace)
			}
		})
	}
}

// An imported key has no expiry_seconds in state. A configured value is
// checked against the key's expiry date in the refreshed state: one the key
// cannot have been created with replaces it, since an update cannot send it.
func Test_expirySecondsPlanModifier_imported(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&SetupKey{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	updated := time.Now().UTC().Add(-time.Minute)
	keyState := func(expires time.Time) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "k1")
		values["expires"] = tftypes.NewValue(tftypes.String, expires.Format(time.RFC3339))
		values["updated_at"] = tftypes.NewValue(tftypes.String, updated.Format(time.RFC3339))
		values["last_used"] = tftypes.NewValue(tftypes.String, time.Time{}.Format(time.RFC3339))
		return tftypes.NewValue(typ, values)
	}
	for name, tc := range map[string]struct {
		expires     time.Time
		planValue   types.Int32
		wantReplace bool
	}{
		"left out":                       {time.Time{}, types.Int32Null(), false},
		"consistent lifetime":            {updated.Add(1800 * time.Second), types.Int32Value(1800), false},
		"consistent unlimited":           {time.Time{}, types.Int32Value(0), false},
		"known only at apply":            {updated.Add(1800 * time.Second), types.Int32Unknown(), true},
		"lifetime for a key without one": {time.Time{}, types.Int32Value(1800), true},
		"unlimited for an expiring key":  {updated.Add(time.Hour), types.Int32Value(0), true},
		"shorter than its history":       {updated.Add(75 * time.Second), types.Int32Value(5), true},
	} {
		t.Run(name, func(t *testing.T) {
			state := tfsdk.State{Schema: sch.Schema, Raw: keyState(tc.expires)}
			resp := &planmodifier.Int32Response{PlanValue: tc.planValue}
			expirySecondsPlanModifier{}.PlanModifyInt32(ctx, planmodifier.Int32Request{
				State:      state,
				Plan:       tfsdk.Plan{Schema: sch.Schema, Raw: keyState(tc.expires)},
				StateValue: types.Int32Null(),
				PlanValue:  tc.planValue,
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			if resp.RequiresReplace != tc.wantReplace {
				t.Errorf("RequiresReplace = %v, want %v", resp.RequiresReplace, tc.wantReplace)
			}
		})
	}
}
