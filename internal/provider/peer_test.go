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

func Test_peerAPIToTerraform(t *testing.T) {
	timeNow := time.Now()

	cases := []struct {
		resource *api.Peer
		expected PeerModel
	}{
		{
			resource: &api.Peer{
				CityName:       "Cairo",
				ConnectionIp:   "1.2.3.4",
				CountryCode:    "EG",
				ExtraDnsLabels: []string{},
				GeonameId:      1234,
				Hostname:       "ip-1-2-3-4",
				Groups:         []api.GroupMinimum{},
				Id:             "p1",
				Ip:             "100.1.2.3",
				KernelVersion:  "6.8.0",
				LastLogin:      timeNow,
				LastSeen:       timeNow,
				CreatedAt:      time.Date(2026, 1, 2, 3, 4, 5, 477782000, time.UTC),
				Ephemeral:      true,
				Name:           "ip-1-2-3-4",
				Os:             "Ubuntu 22.04",
				SerialNumber:   "1234",
				UserId:         "12345-abc",
				Version:        "0.41.0",
			},
			expected: PeerModel{
				Id:                          types.StringValue("p1"),
				Name:                        types.StringValue("ip-1-2-3-4"),
				Ip:                          types.StringValue("100.1.2.3"),
				ConnectionIp:                types.StringValue("1.2.3.4"),
				Connected:                   types.BoolValue(false),
				LastSeen:                    types.StringValue(timeNow.Format(time.RFC3339)),
				CreatedAt:                   types.StringValue("2026-01-02T03:04:05.477782Z"),
				Ephemeral:                   types.BoolValue(true),
				Os:                          types.StringValue("Ubuntu 22.04"),
				KernelVersion:               types.StringValue("6.8.0"),
				GeonameId:                   types.Int32Value(1234),
				Version:                     types.StringValue("0.41.0"),
				Groups:                      types.ListValueMust(types.StringType, []attr.Value{}),
				SshEnabled:                  types.BoolValue(false),
				InactivityExpirationEnabled: types.BoolValue(false),
				ApprovalRequired:            types.BoolValue(false),
				DnsLabel:                    types.StringValue(""),
				UserId:                      types.StringValue("12345-abc"),
				Hostname:                    types.StringValue("ip-1-2-3-4"),
				UiVersion:                   types.StringValue(""),
				LoginExpirationEnabled:      types.BoolValue(false),
				LoginExpired:                types.BoolValue(false),
				LastLogin:                   types.StringValue(timeNow.Format(time.RFC3339)),
				CountryCode:                 types.StringValue("EG"),
				CityName:                    types.StringValue("Cairo"),
				SerialNumber:                types.StringValue("1234"),
				ExtraDnsLabels:              types.ListValueMust(types.StringType, []attr.Value{}),
				LocalFlags:                  types.ObjectNull(peerLocalFlagsAttrTypes()),
				NetworkAddresses:            types.ListValueMust(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}, []attr.Value{}),
			},
		},
		{
			resource: &api.Peer{
				CityName:                    "Berlin",
				ConnectionIp:                "1.2.3.5",
				CountryCode:                 "DE",
				ExtraDnsLabels:              []string{"test.example.local"},
				GeonameId:                   1234,
				Hostname:                    "ip-1-2-3-5",
				Groups:                      []api.GroupMinimum{{Id: "g1"}, {Id: "g2"}},
				Id:                          "p2",
				Ip:                          "100.1.2.4",
				KernelVersion:               "6.8.0",
				LastLogin:                   timeNow,
				LastSeen:                    timeNow,
				CreatedAt:                   time.Date(2026, 1, 2, 3, 4, 5, 477782000, time.UTC),
				Name:                        "ip-1-2-3-5",
				Os:                          "Ubuntu 22.04",
				SerialNumber:                "1234",
				UserId:                      "12345-abc",
				Version:                     "0.41.0",
				ApprovalRequired:            true,
				Connected:                   true,
				DnsLabel:                    "test",
				InactivityExpirationEnabled: true,
				LoginExpirationEnabled:      true,
				LoginExpired:                true,
				SshEnabled:                  true,
				UiVersion:                   "0.41.0",
			},
			expected: PeerModel{
				Id:                          types.StringValue("p2"),
				Name:                        types.StringValue("ip-1-2-3-5"),
				Ip:                          types.StringValue("100.1.2.4"),
				ConnectionIp:                types.StringValue("1.2.3.5"),
				Connected:                   types.BoolValue(true),
				LastSeen:                    types.StringValue(timeNow.Format(time.RFC3339)),
				CreatedAt:                   types.StringValue("2026-01-02T03:04:05.477782Z"),
				Ephemeral:                   types.BoolValue(false),
				Os:                          types.StringValue("Ubuntu 22.04"),
				KernelVersion:               types.StringValue("6.8.0"),
				GeonameId:                   types.Int32Value(1234),
				Version:                     types.StringValue("0.41.0"),
				Groups:                      types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g2")}),
				SshEnabled:                  types.BoolValue(true),
				InactivityExpirationEnabled: types.BoolValue(true),
				ApprovalRequired:            types.BoolValue(true),
				DnsLabel:                    types.StringValue("test"),
				UserId:                      types.StringValue("12345-abc"),
				Hostname:                    types.StringValue("ip-1-2-3-5"),
				UiVersion:                   types.StringValue("0.41.0"),
				LoginExpirationEnabled:      types.BoolValue(true),
				LoginExpired:                types.BoolValue(true),
				LastLogin:                   types.StringValue(timeNow.Format(time.RFC3339)),
				CountryCode:                 types.StringValue("DE"),
				CityName:                    types.StringValue("Berlin"),
				SerialNumber:                types.StringValue("1234"),
				ExtraDnsLabels:              types.ListValueMust(types.StringType, []attr.Value{types.StringValue("test.example.local")}),
				LocalFlags:                  types.ObjectNull(peerLocalFlagsAttrTypes()),
				NetworkAddresses:            types.ListValueMust(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}, []attr.Value{}),
			},
		},
	}

	for _, c := range cases {
		var out PeerModel
		outDiag := peerAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

// Test_peerReportedAPIToTerraform maps what the agent reports and the server
// decides: a flag the server does not report (NetBird 0.84 has no ML-KEM
// flags) is null, and the interfaces keep the server's order.
func Test_peerReportedAPIToTerraform(t *testing.T) {
	yes, no := true, false
	reason := "pending"
	peer := &api.Peer{
		DisapprovalReason: &reason,
		LocalFlags:        &api.PeerLocalFlags{BlockInbound: &yes, RosenpassEnabled: &no, ServerSshAllowed: &yes},
		NetworkAddresses:  &[]api.NetworkAddress{{NetIp: "10.0.0.2/24", Mac: "aa:bb"}, {NetIp: "192.168.1.5/24", Mac: "cc:dd"}},
	}
	var data PeerModel
	if d := peerReportedAPIToTerraform(peer, &data); d.HasError() {
		t.Fatal(d)
	}
	if data.DisapprovalReason.ValueString() != "pending" {
		t.Errorf("disapproval_reason: found %s", data.DisapprovalReason)
	}
	flags := data.LocalFlags.Attributes()
	for name, want := range map[string]types.Bool{
		"block_inbound": types.BoolValue(true), "rosenpass_enabled": types.BoolValue(false),
		"server_ssh_allowed": types.BoolValue(true), "pq_mlkem_enabled": types.BoolNull(),
	} {
		if !flags[name].Equal(want) {
			t.Errorf("local_flags.%s: expected %s, found %s", name, want, flags[name])
		}
	}
	if len(flags) != len(peerLocalFlags) {
		t.Errorf("local_flags: expected %d flags, found %d", len(peerLocalFlags), len(flags))
	}
	address := func(netIP, mac string) attr.Value {
		return types.ObjectValueMust(peerNetworkAddressAttrTypes, map[string]attr.Value{
			"net_ip": types.StringValue(netIP), "mac": types.StringValue(mac)})
	}
	want := types.ListValueMust(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes},
		[]attr.Value{address("10.0.0.2/24", "aa:bb"), address("192.168.1.5/24", "cc:dd")})
	if !data.NetworkAddresses.Equal(want) {
		t.Errorf("network_addresses: expected %s, found %s", want, data.NetworkAddresses)
	}

	// An approved peer without reported settings or interfaces.
	if d := peerReportedAPIToTerraform(&api.Peer{}, &data); d.HasError() {
		t.Fatal(d)
	}
	if !data.DisapprovalReason.IsNull() || !data.LocalFlags.IsNull() || data.NetworkAddresses.IsNull() || len(data.NetworkAddresses.Elements()) != 0 {
		t.Errorf("expected null reason and flags and no interfaces, found %s %s %s", data.DisapprovalReason, data.LocalFlags, data.NetworkAddresses)
	}
}
