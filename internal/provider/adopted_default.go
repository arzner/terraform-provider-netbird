// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// adoptedDefault plans an attribute the configuration leaves out: on create
// as the provider's default, on update as the state holds it, so what
// NetBird has (set in the dashboard, or by an earlier configuration) is kept
// rather than reset (#212). A schema Default would plan the default on every
// update. The changed-after-plan guard compares the adopted value like any
// planned one. An attribute the state holds as null (state from before the
// attribute existed) is planned as the default.
type adoptedDefault struct {
	value attr.Value
	// onCreateOnly plans the value only on create: an existing object whose
	// state holds null (imported, the value cannot be read back) keeps null
	// rather than getting a value that may not be what NetBird holds.
	onCreateOnly bool
}

func adoptBool(v bool) adoptedDefault     { return adoptedDefault{value: types.BoolValue(v)} }
func adoptString(v string) adoptedDefault { return adoptedDefault{value: types.StringValue(v)} }
func adoptInt32(v int32) adoptedDefault   { return adoptedDefault{value: types.Int32Value(v)} }
func adoptInt64(v int64) adoptedDefault   { return adoptedDefault{value: types.Int64Value(v)} }

// adoptInt32OnCreate plans v on create only: see onCreateOnly.
func adoptInt32OnCreate(v int32) adoptedDefault {
	return adoptedDefault{value: types.Int32Value(v), onCreateOnly: true}
}

// adoptEmptyStringList adopts a list of strings, empty on create.
func adoptEmptyStringList() adoptedDefault {
	return adoptedDefault{value: types.ListValueMust(types.StringType, []attr.Value{})}
}

func (m adoptedDefault) Description(context.Context) string {
	return fmt.Sprintf("left out of the configuration, %s on create and the stored value on update", m.value)
}

func (m adoptedDefault) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// planned returns the value to plan, or nil to leave the plan as it is.
func (m adoptedDefault) planned(config, state attr.Value, prior tfsdk.State, plan tfsdk.Plan) attr.Value {
	if !config.IsNull() || plan.Raw.IsNull() {
		return nil // configured, or the resource is destroyed
	}
	if state == nil || state.IsNull() || state.IsUnknown() {
		if m.onCreateOnly && !prior.Raw.IsNull() && state != nil && state.IsNull() {
			return state
		}
		return m.value
	}
	return state
}

func (m adoptedDefault) PlanModifyBool(_ context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.Bool); ok {
		resp.PlanValue = v
	}
}

func (m adoptedDefault) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.String); ok {
		resp.PlanValue = v
	}
}

func (m adoptedDefault) PlanModifyInt32(_ context.Context, req planmodifier.Int32Request, resp *planmodifier.Int32Response) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.Int32); ok {
		resp.PlanValue = v
	}
}

func (m adoptedDefault) PlanModifyInt64(_ context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.Int64); ok {
		resp.PlanValue = v
	}
}

func (m adoptedDefault) PlanModifyList(_ context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.List); ok {
		resp.PlanValue = v
	}
}

func adoptFloat64(v float64) adoptedDefault { return adoptedDefault{value: types.Float64Value(v)} }

func (m adoptedDefault) PlanModifyFloat64(_ context.Context, req planmodifier.Float64Request, resp *planmodifier.Float64Response) {
	if v, ok := m.planned(req.ConfigValue, req.StateValue, req.State, req.Plan).(types.Float64); ok {
		resp.PlanValue = v
	}
}

// adoptNull adopts an attribute that a new object leaves unset (null), for
// values NetBird reads back as absent when there are none.
func adoptNull(t attr.Type) adoptedDefault {
	v, _ := t.ValueFromTerraform(context.Background(), tftypes.NewValue(t.TerraformType(context.Background()), nil))
	return adoptedDefault{value: v}
}
