package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// spellingTarget is an HTTP target on one shared endpoint (peer a, port 80,
// path /), with the options given and every other option null.
func spellingTarget(t *testing.T, enabled bool, opts map[string]string) ReverseProxyServiceTargetModel {
	t.Helper()
	attrs := map[string]attr.Value{}
	optionTypes := ReverseProxyTargetOptionsModel{}.TFType().AttrTypes
	for name, typ := range optionTypes {
		v, err := typ.ValueFromTerraform(context.Background(), tftypes.NewValue(typ.TerraformType(context.Background()), nil))
		if err != nil {
			t.Fatal(err)
		}
		attrs[name] = v
	}
	for name, v := range opts {
		attrs[name] = types.StringValue(v)
	}
	return ReverseProxyServiceTargetModel{
		TargetId: types.StringValue("a"), TargetType: types.StringValue("peer"), Host: types.StringNull(),
		Port: types.Int64Value(80), Protocol: types.StringValue("http"), Path: types.StringValue("/"),
		Enabled: types.BoolValue(enabled), AccessAction: types.StringValue("inherit"),
		Options: types.ObjectValueMust(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes, attrs),
	}
}

func spellingList(t *testing.T, targets ...ReverseProxyServiceTargetModel) types.List {
	t.Helper()
	l, d := types.ListValueFrom(context.Background(), ReverseProxyServiceTargetModel{}.TFType(), targets)
	if d.HasError() {
		t.Fatal(d)
	}
	return l
}

func optionValues(t *testing.T, l types.List, name string) []string {
	t.Helper()
	var models []ReverseProxyServiceTargetModel
	if d := l.ElementsAs(context.Background(), &models, false); d.HasError() {
		t.Fatal(d)
	}
	var out []string
	for _, m := range models {
		v, _ := m.Options.Attributes()[name].(types.String)
		out = append(out, v.ValueString())
	}
	return out
}

// Test_preserveTargetPlanValues_sharedEndpointSpelling (#137, case 1):
// targets that share their endpoint pair with none, so they used to take the
// server's spelling and show a diff on every plan. A stored target that means
// the same as the live one at the position it ends up at keeps its spelling;
// any other keeps the server's value.
func Test_preserveTargetPlanValues_sharedEndpointSpelling(t *testing.T) {
	ctx := context.Background()
	tgt := func(enabled bool, timeout string) ReverseProxyServiceTargetModel {
		return spellingTarget(t, enabled, map[string]string{"request_timeout": timeout})
	}
	for name, tc := range map[string]struct {
		stored, live []ReverseProxyServiceTargetModel
		want         []string
	}{
		"same order, Go's spelling on the server": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "2m0s"), tgt(false, "1m30s")},
			[]string{"2m", "90s"},
		},
		"reversed on the server, the stored order routes alike": {
			[]ReverseProxyServiceTargetModel{tgt(false, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(false, "1m30s"), tgt(false, "2m0s")},
			[]string{"2m", "90s"},
		},
		"a duration changed outside Terraform": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "3m0s"), tgt(false, "1m30s")},
			[]string{"3m0s", "90s"}, // the unchanged target keeps its spelling
		},
		"a reversed order that routes differently keeps the server's": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(true, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "1m30s"), tgt(true, "2m0s")},
			[]string{"1m30s", "2m0s"},
		},
	} {
		got, d := preserveTargetPlanValues(ctx, spellingList(t, tc.stored...), spellingList(t, tc.live...))
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if g := optionValues(t, got, "request_timeout"); !slices.Equal(g, tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, g)
		}
	}
}

// Test_swapsRouting_sessionIdleTimeout (#137, case 2): two enabled HTTP
// targets on one endpoint that differ only in session_idle_timeout route
// alike in either order, as NetBird does not send it to the proxy for an HTTP
// target; a difference in an option the proxy gets is a change in routing.
func Test_swapsRouting_sessionIdleTimeout(t *testing.T) {
	swap := map[int]int{0: 1, 1: 0}
	live := []ReverseProxyServiceTargetModel{
		spellingTarget(t, true, map[string]string{"session_idle_timeout": "1m0s"}),
		spellingTarget(t, true, map[string]string{"session_idle_timeout": "2m0s"}),
	}
	if swapsRouting(live, swap) {
		t.Error("targets that differ only in session_idle_timeout count as a change in routing")
	}
	got, d := preserveTargetPlanValues(context.Background(), spellingList(t, live[1], live[0]), spellingList(t, live...))
	if d.HasError() {
		t.Fatal(d)
	}
	if g := optionValues(t, got, "session_idle_timeout"); !slices.Equal(g, []string{"2m0s", "1m0s"}) {
		t.Errorf("expected the stored order, found %v", g)
	}
	live = []ReverseProxyServiceTargetModel{
		spellingTarget(t, true, map[string]string{"request_timeout": "1m0s"}),
		spellingTarget(t, true, map[string]string{"request_timeout": "2m0s"}),
	}
	if !swapsRouting(live, swap) {
		t.Error("targets that differ in request_timeout route alike in either order")
	}
}

// Test_servedAt_unservedOptions pins the options the routing check leaves out
// to NetBird v0.85.2's proxy mapping of an HTTP target: targetOptionsToProto
// in management/internals/modules/reverseproxy/service/service.go (called by
// Service.buildPathMappings) sends skip_tls_verify, path_rewrite,
// custom_headers, direct_upstream and request_timeout, and not
// session_idle_timeout, which only l4TargetOptionsToProto sends. On a NetBird
// bump, check that mapping again and update unservedOptions and this test.
func Test_servedAt_unservedOptions(t *testing.T) {
	if !slices.Equal(unservedOptions, []string{"session_idle_timeout"}) {
		t.Fatalf("unservedOptions is %v; check it against NetBird's targetOptionsToProto", unservedOptions)
	}
	served := servedAt(spellingTarget(t, true, map[string]string{"session_idle_timeout": "1m0s", "request_timeout": "2m0s"}), routePath)
	attrs := served.Options.Attributes()
	if !attrs["session_idle_timeout"].IsNull() {
		t.Error("session_idle_timeout is part of what the proxy serves")
	}
	if attrs["request_timeout"].IsNull() {
		t.Error("request_timeout, which NetBird sends to the proxy, is left out")
	}
}

// Test_swapsRouting_hostSpelling (#137, case 3): NetBird builds one upstream
// URL for "fd00::1" and "[fd00::1]", so two subnet targets on one endpoint
// with those hosts route alike in either order; another address does not.
func Test_swapsRouting_hostSpelling(t *testing.T) {
	subnet := func(host string) ReverseProxyServiceTargetModel {
		tgt := spellingTarget(t, true, nil)
		tgt.TargetType, tgt.Host = types.StringValue("subnet"), types.StringValue(host)
		return tgt
	}
	swap := map[int]int{0: 1, 1: 0}
	for _, pair := range [][2]string{{"fd00::1", "[fd00::1]"}, {"FD00:0::1", "fd00::1"}, {"10.0.0.5", "[10.0.0.5]"}} {
		if swapsRouting([]ReverseProxyServiceTargetModel{subnet(pair[0]), subnet(pair[1])}, swap) {
			t.Errorf("hosts %q and %q count as a change in routing", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{{"fd00::1", "fd00::2"}, {"backend.lan", "[backend.lan]"}} {
		if !swapsRouting([]ReverseProxyServiceTargetModel{subnet(pair[0]), subnet(pair[1])}, swap) {
			t.Errorf("hosts %q and %q route alike in either order", pair[0], pair[1])
		}
	}
	for host, want := range map[string]string{"[fd00::1]": "fd00::1", "FD00:0::1": "fd00::1", "10.0.0.5": "10.0.0.5", "backend.lan": "backend.lan"} {
		if got := upstreamHost(host); got != want {
			t.Errorf("upstreamHost(%q) is %q, expected %q", host, got, want)
		}
	}
}
