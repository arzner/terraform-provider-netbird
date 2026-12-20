// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func Test_canonicalPrefix(t *testing.T) {
	for _, tc := range []struct {
		value string
		ipv6  bool
		ok    bool
	}{
		{"fd00:1234:5678::/64", true, true},
		{"FD00:1234:5678::/64", true, false},
		{"fd00:1234:5678:0::/64", true, false},
		{"fd00:1234:5678::1/64", true, false},
		{"100.64.0.0/10", true, false},
		{"::ffff:100.64.0.0/106", true, false},
		{"not-a-prefix", true, false},
		{"100.64.0.0/10", false, true},
		{"100.64.0.1/10", false, false},
		{"fd00::/64", false, false},
	} {
		var resp validator.StringResponse
		canonicalPrefix{ipv6: tc.ipv6}.ValidateString(context.Background(),
			validator.StringRequest{ConfigValue: types.StringValue(tc.value)}, &resp)
		if ok := !resp.Diagnostics.HasError(); ok != tc.ok {
			t.Errorf("%q (ipv6 %v): expected valid %v, found %v %v", tc.value, tc.ipv6, tc.ok, ok, resp.Diagnostics)
		}
	}
	var resp validator.StringResponse
	canonicalPrefix{ipv6: true}.ValidateString(context.Background(), validator.StringRequest{ConfigValue: types.StringNull()}, &resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("null must be accepted")
	}
}

func Test_canonicalAddress(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"fd00:1234:5678::7", true},
		{"FD00:1234:5678::7", false},
		{"fd00:1234:5678:0:0::7", false},
		{"fd00::1%eth0", false},
		{"100.64.0.7", false},
		{"::ffff:100.64.0.7", false},
		{"fd00::/64", false},
	} {
		var resp validator.StringResponse
		canonicalAddress{ipv6: true}.ValidateString(context.Background(),
			validator.StringRequest{ConfigValue: types.StringValue(tc.value)}, &resp)
		if ok := !resp.Diagnostics.HasError(); ok != tc.ok {
			t.Errorf("%q: expected valid %v, found %v %v", tc.value, tc.ok, ok, resp.Diagnostics)
		}
	}
}

// Test_canonicalAddress_ipv4: the peer's ip takes dotted IPv4 only, as the
// API documents it; an IPv4-mapped IPv6 form is refused, not stored as written.
func Test_canonicalAddress_ipv4(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"100.64.0.7", true},
		{"100.64.0.07", false},
		{"::ffff:100.64.0.7", false},
		{"fd00::7", false},
		{"100.64.0.0/10", false},
	} {
		var resp validator.StringResponse
		canonicalAddress{}.ValidateString(context.Background(),
			validator.StringRequest{ConfigValue: types.StringValue(tc.value)}, &resp)
		if ok := !resp.Diagnostics.HasError(); ok != tc.ok {
			t.Errorf("%q: expected valid %v, found %v %v", tc.value, tc.ok, ok, resp.Diagnostics)
		}
	}
}

func Test_peerIPv6Request(t *testing.T) {
	cur := "fd00::7"
	if got := peerIPv6Request(types.StringNull(), &cur); got != nil {
		t.Errorf("null plan: expected nil, found %v", *got)
	}
	if got := peerIPv6Request(types.StringUnknown(), &cur); got != nil {
		t.Errorf("unknown plan: expected nil, found %v", *got)
	}
	if got := peerIPv6Request(types.StringValue("fd00::7"), &cur); got != nil {
		t.Errorf("same address: expected nil, found %v", *got)
	}
	if got := peerIPv6Request(types.StringValue("fd00::8"), &cur); got == nil || *got != "fd00::8" {
		t.Errorf("new address: expected fd00::8, found %v", got)
	}
	if got := peerIPv6Request(types.StringValue("fd00::8"), nil); got == nil || *got != "fd00::8" {
		t.Errorf("no current address: expected fd00::8, found %v", got)
	}
}

func Test_configuredOnly(t *testing.T) {
	if got := configuredOnly(types.StringValue("fd00::7"), types.StringNull()); !got.IsNull() {
		t.Errorf("left out of the configuration: expected null, found %v", got)
	}
	// ignore_changes keeps the live address in the plan while HCL says otherwise.
	if got := configuredOnly(types.StringValue("fd00::7"), types.StringValue("fd00::9")); got.ValueString() != "fd00::7" {
		t.Errorf("configured: expected the planned value, found %v", got)
	}
}
