package provider

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_reverseProxyService_emptyAuthLists (#222): NetBird v0.85.2 answers
// without header_auths when there are none and with a null bearer
// distribution_groups for an empty one (Service.ToAPIResponse, the auth's
// JSON with omitempty in the store). A configured [] is kept as the
// equivalent; a list that held entries, or none at all, reads as null.
func Test_reverseProxyService_emptyAuthLists(t *testing.T) {
	ctx := context.Background()
	groupsOf := func(l types.List) types.Object {
		return types.ObjectValueMust(ReverseProxyBearerAuthModel{}.TFType().AttrTypes, map[string]attr.Value{
			"enabled": types.BoolValue(true), "distribution_groups": l,
		})
	}
	auth := func(headers, groups types.List) types.Object {
		return types.ObjectValueMust(ReverseProxyServiceAuthModel{}.TFType().AttrTypes, map[string]attr.Value{
			"password_auth": types.ObjectNull(ReverseProxyPasswordAuthModel{}.TFType().AttrTypes),
			"pin_auth":      types.ObjectNull(ReverseProxyPinAuthModel{}.TFType().AttrTypes),
			"bearer_auth":   groupsOf(groups),
			"link_auth":     types.ObjectNull(ReverseProxyLinkAuthModel{}.TFType().AttrTypes),
			"header_auths":  headers,
		})
	}
	headerType := ReverseProxyHeaderAuthModel{}.TFType()
	emptyHeaders, nullHeaders := types.ListValueMust(headerType, nil), types.ListNull(headerType)
	header := map[string]attr.Value{}
	for name, typ := range headerType.AttrTypes {
		v, err := typ.ValueFromTerraform(ctx, tftypes.NewValue(typ.TerraformType(ctx), nil))
		if err != nil {
			t.Fatal(err)
		}
		header[name] = v
	}
	header["enabled"], header["header"], header["value"] = types.BoolValue(true), types.StringValue("X-Key"), types.StringValue("v")
	oneHeader := types.ListValueMust(headerType, []attr.Value{types.ObjectValueMust(headerType.AttrTypes, header)})
	emptyGroups, nullGroups := types.ListValueMust(types.StringType, nil), types.ListNull(types.StringType)
	oneGroup := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")})

	// The answer to [] for both, as NetBird gives it on a GET.
	var svc api.Service
	if err := json.Unmarshal([]byte(`{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","targets":[],`+
		`"auth":{"bearer_auth":{"enabled":true,"distribution_groups":null}},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`), &svc); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		priorHeaders, priorGroups, wantHeaders, wantGroups types.List
	}{
		"configured empty lists stay":          {emptyHeaders, emptyGroups, emptyHeaders, emptyGroups},
		"left out stays null":                  {nullHeaders, nullGroups, nullHeaders, nullGroups},
		"entries removed outside read as null": {oneHeader, oneGroup, nullHeaders, nullGroups},
	} {
		data := ReverseProxyServiceModel{Auth: auth(tc.priorHeaders, tc.priorGroups)}
		if d := reverseProxyServiceAPIToTerraform(ctx, &svc, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		attrs := data.Auth.Attributes()
		if got := attrs["header_auths"]; !got.Equal(tc.wantHeaders) {
			t.Errorf("%s: header_auths is %v, expected %v", name, got, tc.wantHeaders)
		}
		bearer, _ := attrs["bearer_auth"].(types.Object)
		if got := bearer.Attributes()["distribution_groups"]; !got.Equal(tc.wantGroups) {
			t.Errorf("%s: distribution_groups is %v, expected %v", name, got, tc.wantGroups)
		}
	}
}
