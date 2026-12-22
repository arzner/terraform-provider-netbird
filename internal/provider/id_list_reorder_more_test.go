// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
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
	// The state, as a refresh maps it, holds the lists in another order.
	state := func() ReverseProxyServiceModel {
		var data ReverseProxyServiceModel
		if d := reverseProxyServiceAPIToTerraform(ctx, svc([]string{"g1", "g2"}, []string{"g3", "g4"}), &data); d.HasError() {
			t.Fatal(d)
		}
		return data
	}
	data := state()
	private := fakePrivate{}
	if d := saveServiceRead(ctx, private, svc([]string{"g2", "g1"}, []string{"g4", "g3"}), reverseProxyServiceStateIDLists(ctx, &data), tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if _, ok := private[idListOrderKey]; !ok {
		t.Fatal("no record of the lists' order")
	}
	// NetBird holds the recorded order: the state keeps its own.
	if d := readServiceListsInNetBirdOrder(ctx, private, svc([]string{"g2", "g1"}, []string{"g4", "g3"}), &data, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if data.AccessGroups.IsNull() || objectListAttr(data.Auth, "bearer_auth", "distribution_groups").IsNull() {
		t.Error("a list NetBird holds in the recorded order lost its prior value")
	}
	// Another client reordered both: their prior values are cleared.
	data = state()
	if d := readServiceListsInNetBirdOrder(ctx, private, svc([]string{"g1", "g2"}, []string{"g3", "g4"}), &data, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if !data.AccessGroups.IsNull() || !objectListAttr(data.Auth, "bearer_auth", "distribution_groups").IsNull() {
		t.Errorf("a reordered list kept its prior value: %v, %v", data.AccessGroups, data.Auth)
	}
	if objectListAttr(data.Auth, "bearer_auth", "distribution_groups").ElementType(ctx) != types.StringType {
		t.Error("the cleared list lost its element type")
	}
	// A state written in another order since the record (by an older
	// provider version) is read in NetBird's order.
	data = state()
	data.AccessGroups = testStringList("g2", "g1")
	if d := readServiceListsInNetBirdOrder(ctx, private, svc([]string{"g2", "g1"}, []string{"g4", "g3"}), &data, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if !data.AccessGroups.IsNull() || objectListAttr(data.Auth, "bearer_auth", "distribution_groups").IsNull() {
		t.Errorf("expected only access_groups in NetBird's order, found %v, %v", data.AccessGroups, data.Auth)
	}
	if d := saveServiceRead(ctx, private, nil, nil, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	if _, ok := private[idListOrderKey]; ok {
		t.Error("the record of the lists' order was kept without a service")
	}
}

// Test_serviceListOrder (#254): the record of the order of the service's
// group lists is trusted only where it agrees with the state's order and with
// the record of the service: an older provider version refreshes the record
// of the service, keeping the state's order, and leaves that of the lists
// as it was.
func Test_serviceListOrder(t *testing.T) {
	ctx := context.Background()
	access, distribution := path.Root("access_groups"), path.Root("auth").AtName("bearer_auth").AtName("distribution_groups")
	svc := func(access, distribution []string) *api.Service {
		return &api.Service{Id: "s1", Name: "s", AccessGroups: &access,
			Auth: api.ServiceAuthConfig{BearerAuth: &api.BearerAuthConfig{Enabled: true, DistributionGroups: &distribution}}}
	}
	prior := []idListOrder{{access, []string{"g1", "g2"}}, {distribution, []string{"g3", "g4"}}}
	private := fakePrivate{}
	if d := saveServiceRead(ctx, private, svc([]string{"g1", "g2"}, []string{"g3", "g4"}), prior, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	read, d := serviceReadOf(ctx, private)
	if d.HasError() || read == nil {
		t.Fatal("no record of the service", d)
	}
	record, d := serviceListOrder(ctx, private, read, prior, tfsdk.State{})
	if d.HasError() || len(record) != 2 || !record[access.String()].bound || !record[distribution.String()].bound {
		t.Fatalf("expected both lists recorded and bound, found %v %v", record, d)
	}
	// An older version refreshed the service after another client reordered
	// access_groups: the record of the service holds the new order, that of
	// the lists the old one.
	older := fakePrivate{idListOrderKey: private[idListOrderKey]}
	if d := saveServiceRead(ctx, older, svc([]string{"g2", "g1"}, []string{"g3", "g4"}), prior, tfsdk.State{}); d.HasError() {
		t.Fatal(d)
	}
	older[idListOrderKey] = private[idListOrderKey]
	read, _ = serviceReadOf(ctx, older)
	record, _ = serviceListOrder(ctx, older, read, prior, tfsdk.State{})
	if record[access.String()].bound || !record[distribution.String()].bound {
		t.Errorf("expected only distribution_groups bound, found %v", record)
	}
	var diags diag.Diagnostics
	if !idListsChangedAfterRecord(record, "reverse proxy service", reverseProxyServiceIDLists(svc([]string{"g2", "g1"}, []string{"g3", "g4"})), prior, &diags) ||
		len(diags) != 1 || diags[0].Summary() != "Reverse proxy service not recorded" {
		t.Errorf("expected the update to ask for a refresh, found %v", diags)
	}
	// Without a record of the service, no list is bound, but each still
	// guards the update.
	record, _ = serviceListOrder(ctx, private, nil, prior, tfsdk.State{})
	if len(record) != 2 || record[access.String()].bound || record[distribution.String()].bound {
		t.Errorf("expected both lists recorded and not bound without the service, found %v", record)
	}
}
