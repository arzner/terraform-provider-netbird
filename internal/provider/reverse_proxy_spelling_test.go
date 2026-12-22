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

// Test_swapsRouting_hostSpelling (#137, case 3): NetBird strips the brackets
// of a host and keeps its spelling, so "fd00::1" and "[fd00::1]" route alike
// in either order, and so do "backend" and "[backend]"; another spelling of
// one IPv6 address does not, as the proxy sends it as the Host header.
func Test_swapsRouting_hostSpelling(t *testing.T) {
	for host, want := range map[string]string{"[fd00::1]": "fd00::1", "FD00:0::1": "FD00:0::1", "10.0.0.5": "10.0.0.5", "[backend]": "backend", "backend": "backend"} {
		if got := upstreamHost(host); got != want {
			t.Errorf("upstreamHost(%q) is %q, expected %q", host, got, want)
		}
	}
}

// Test_swapsRouting_routingCases are the routing cases of the #226 review
// (two enabled HTTP subnet targets on path /, reversed on the server): a
// reversal that routes alike keeps the stored order, any other is a change.
// Test_ReverseProxyService_RoutingOrder runs them against NetBird.
func Test_swapsRouting_routingCases(t *testing.T) {
	subnet := func(host string, port int64, protocol string, opts map[string]attr.Value) ReverseProxyServiceTargetModel {
		tgt := spellingTarget(t, true, nil)
		tgt.TargetType, tgt.Host, tgt.Port, tgt.Protocol = types.StringValue("subnet"), types.StringValue(host), types.Int64Value(port), types.StringValue(protocol)
		attrs := tgt.Options.Attributes()
		for k, v := range opts {
			attrs[k] = v
		}
		tgt.Options = types.ObjectValueMust(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes, attrs)
		if opts == nil {
			tgt.Options = types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes)
		}
		return tgt
	}
	str, yes := types.StringValue, types.BoolValue(true)
	direct := map[string]attr.Value{"direct_upstream": yes}
	headers := func(v string) map[string]attr.Value {
		return map[string]attr.Value{"custom_headers": types.MapValueMust(types.StringType, map[string]attr.Value{"X-Review": str(v)})}
	}
	const mapped, expanded = "::ffff:172.18.0.5", "0000:0000:0000:0000:0000:ffff:ac12:0005"
	for _, tc := range []struct {
		name       string
		first      ReverseProxyServiceTargetModel
		second     ReverseProxyServiceTargetModel
		wantChange bool
	}{
		{"mappedIPv6", subnet(expanded, 8080, "http", direct), subnet(mapped, 8080, "http", direct), true},
		{"mappedDefault", subnet(expanded, 80, "http", direct), subnet(mapped, 80, "http", direct), true},
		{"IPv6", subnet("FD00:0::1", 8080, "http", nil), subnet("fd00::1", 8080, "http", nil), true},
		{"bracketIPv6", subnet("["+mapped+"]", 8080, "http", direct), subnet(mapped, 8080, "http", direct), false},
		{"hostname", subnet("[backend]", 8080, "http", direct), subnet("backend", 8080, "http", direct), false},
		{"hostDefault", subnet("[backend]", 0, "http", direct), subnet("backend", 0, "http", direct), false},
		{"sessionSetUnset", subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("2m0s")}), subnet("backend", 8080, "http", nil), false},
		{"sessionSetZero", subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("2m0s")}), subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("0s")}), false},
		{"sessionBoth", subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("2m0s")}), subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("1m30s")}), false},
		{"sessionWithDirect", subnet("backend", 8080, "http", map[string]attr.Value{"direct_upstream": yes, "session_idle_timeout": str("2m0s")}), subnet("backend", 8080, "http", direct), false},
		{"requestTimeout", subnet("backend", 8080, "http", map[string]attr.Value{"request_timeout": str("2m0s")}), subnet("backend", 8080, "http", map[string]attr.Value{"request_timeout": str("1m30s")}), true},
		{"sessionVersusDefault", subnet("backend", 8080, "http", map[string]attr.Value{"session_idle_timeout": str("2m0s"), "skip_tls_verify": types.BoolValue(false)}), subnet("backend", 8080, "http", nil), false},
		{"sessionAndTimeout", subnet("backend", 8080, "http", map[string]attr.Value{"request_timeout": str("2m0s"), "session_idle_timeout": str("1m0s")}), subnet("backend", 8080, "http", map[string]attr.Value{"request_timeout": str("2m0s")}), false},
		{"differentPort", subnet("backend", 8080, "http", nil), subnet("backend", 8081, "http", nil), true},
		{"direct", subnet("backend", 8080, "http", direct), subnet("backend", 8080, "http", nil), true},
		{"pathRewrite", subnet("backend", 8080, "http", map[string]attr.Value{"path_rewrite": str("preserve")}), subnet("backend", 8080, "http", nil), true},
		{"skipTLS", subnet("backend", 8080, "https", map[string]attr.Value{"skip_tls_verify": yes}), subnet("backend", 8080, "https", nil), true},
		{"headers", subnet("backend", 8080, "http", headers("one")), subnet("backend", 8080, "http", headers("two")), true},
		{"differentHost", subnet("fd00::1", 8080, "http", nil), subnet("fd00::2", 8080, "http", nil), true},
	} {
		if got := swapsRouting([]ReverseProxyServiceTargetModel{tc.first, tc.second}, map[int]int{0: 1, 1: 0}); got != tc.wantChange {
			t.Errorf("%s: swapsRouting is %t, expected %t", tc.name, got, tc.wantChange)
		}
	}
}
