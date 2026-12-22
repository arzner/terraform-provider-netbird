// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_reverseProxyServiceListsRecorded: recording the service also records
// NetBird's order of its group lists, so a refresh keeps the state's order
// only while NetBird holds the recorded one, and clears the prior value of
// a list, the bearer auth's distribution groups inside auth included, when
// it does not (#254). Without a service the record is removed.
func Test_reverseProxyServiceListsRecorded(t *testing.T) {
	ctx := context.Background()
	svc := func(access, distribution []string) *api.Service {
		return &api.Service{Id: "s1", Name: "s", AccessGroups: &access,
			Auth: api.ServiceAuthConfig{BearerAuth: &api.BearerAuthConfig{Enabled: true, DistributionGroups: &distribution}}}
	}
	private := fakePrivate{}
	if d := saveServiceRead(ctx, private, svc([]string{"g2", "g1"}, []string{"g4", "g3"})); d.HasError() {
		t.Fatal(d)
	}
	if _, ok := private[idListOrderKey]; !ok {
		t.Fatal("no record of the lists' order")
	}
	// The state, as a refresh maps it, holds the lists in another order.
	state := func() ReverseProxyServiceModel {
		var data ReverseProxyServiceModel
		if d := reverseProxyServiceAPIToTerraform(ctx, svc([]string{"g1", "g2"}, []string{"g3", "g4"}), &data); d.HasError() {
			t.Fatal(d)
		}
		return data
	}
	// NetBird holds the recorded order: the state keeps its own.
	data := state()
	if d := readServiceListsInNetBirdOrder(ctx, private, svc([]string{"g2", "g1"}, []string{"g4", "g3"}), &data); d.HasError() {
		t.Fatal(d)
	}
	if data.AccessGroups.IsNull() || objectListAttr(data.Auth, "bearer_auth", "distribution_groups").IsNull() {
		t.Error("a list NetBird holds in the recorded order lost its prior value")
	}
	// Another client reordered both: their prior values are cleared.
	data = state()
	if d := readServiceListsInNetBirdOrder(ctx, private, svc([]string{"g1", "g2"}, []string{"g3", "g4"}), &data); d.HasError() {
		t.Fatal(d)
	}
	if !data.AccessGroups.IsNull() || !objectListAttr(data.Auth, "bearer_auth", "distribution_groups").IsNull() {
		t.Errorf("a reordered list kept its prior value: %v, %v", data.AccessGroups, data.Auth)
	}
	if objectListAttr(data.Auth, "bearer_auth", "distribution_groups").ElementType(ctx) != types.StringType {
		t.Error("the cleared list lost its element type")
	}
	if d := saveServiceRead(ctx, private, nil); d.HasError() {
		t.Fatal(d)
	}
	if _, ok := private[idListOrderKey]; ok {
		t.Error("the record of the lists' order was kept without a service")
	}
}
