// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// NetBird stores an empty extra_values map as absent. The read keeps the form
// the plan or the state has: {} stays {}, and with no prior value (an
// import) an absent map is null.
func Test_agentNetworkProviderAPIToTerraform_emptyExtraValues(t *testing.T) {
	ctx := context.Background()
	empty := types.MapValueMust(types.StringType, map[string]attr.Value{})
	full := types.MapValueMust(types.StringType, map[string]attr.Value{"x": types.StringValue("v")})
	for name, tc := range map[string]struct {
		prior  types.Map
		server *map[string]string
		want   types.Map
	}{
		"planned empty, absent":  {empty, nil, empty},
		"planned empty, empty":   {empty, &map[string]string{}, empty},
		"import, absent":         {types.MapNull(types.StringType), nil, types.MapNull(types.StringType)},
		"stored values, absent":  {full, nil, types.MapNull(types.StringType)},
		"planned empty, a value": {empty, &map[string]string{"x": "v"}, full},
	} {
		out := AgentNetworkProviderModel{ExtraValues: tc.prior}
		res := &api.AgentNetworkProvider{Id: "p1", ProviderId: "custom", Name: "n", UpstreamUrl: "u", ExtraValues: tc.server}
		if d := agentNetworkProviderAPIToTerraform(ctx, res, &out); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if !out.ExtraValues.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, out.ExtraValues)
		}
	}
}

// NetBird trims every extra value and drops one that is empty after
// trimming, so such a value is refused at plan time.
func Test_agentNetworkProviderExtraValuesStoredAsWritten(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&AgentNetworkProvider{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	a, ok := sch.Schema.Attributes["extra_values"].(schema.MapAttribute)
	if !ok {
		t.Fatal("extra_values is not a map attribute")
	}
	for value, wantErr := range map[string]bool{"v": false, "a b": false, "": true, " ": true, " v": true, "v\n": true} {
		m := types.MapValueMust(types.StringType, map[string]attr.Value{"k": types.StringValue(value)})
		var resp validator.MapResponse
		for _, v := range a.Validators {
			v.ValidateMap(ctx, validator.MapRequest{Path: path.Root("extra_values"), ConfigValue: m}, &resp)
		}
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: expected error %v, found %v", value, wantErr, resp.Diagnostics)
		}
	}
}
