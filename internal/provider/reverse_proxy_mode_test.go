package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// modeTarget is a peer target on port 5001 with every option null; change
// adjusts its attributes and options before the object is built, and an
// options value it sets is kept as it is.
func modeTarget(change func(attrs, opts map[string]attr.Value)) attr.Value {
	ctx := context.Background()
	optsType := ReverseProxyTargetOptionsModel{}.TFType()
	opts := map[string]attr.Value{}
	for n, at := range optsType.AttrTypes {
		opts[n] = nullOf(at.ValueType(ctx))
	}
	targetType := ReverseProxyServiceTargetModel{}.TFType()
	attrs := map[string]attr.Value{}
	for n, at := range targetType.AttrTypes {
		attrs[n] = nullOf(at.ValueType(ctx))
	}
	attrs["target_id"] = types.StringValue("peer1")
	attrs["target_type"] = types.StringValue("peer")
	attrs["port"] = types.Int64Value(5001)
	attrs["protocol"] = types.StringValue("tcp")
	if change != nil {
		change(attrs, opts)
	}
	if attrs["options"].IsNull() {
		attrs["options"] = types.ObjectValueMust(optsType.AttrTypes, opts)
	}
	return types.ObjectValueMust(targetType.AttrTypes, attrs)
}

func modeTargets(targets ...attr.Value) types.List {
	return types.ListValueMust(ReverseProxyServiceTargetModel{}.TFType(), targets)
}

// modeAuth is an auth object with every method null; change sets some.
func modeAuth(change func(attrs map[string]attr.Value)) types.Object {
	ctx := context.Background()
	authType := ReverseProxyServiceAuthModel{}.TFType()
	attrs := map[string]attr.Value{}
	for n, at := range authType.AttrTypes {
		attrs[n] = nullOf(at.ValueType(ctx))
	}
	if change != nil {
		change(attrs)
	}
	return types.ObjectValueMust(authType.AttrTypes, attrs)
}

func enabledMethod(typ types.ObjectType, enabled attr.Value) types.Object {
	attrs := map[string]attr.Value{}
	for n, at := range typ.AttrTypes {
		attrs[n] = nullOf(at.ValueType(context.Background()))
	}
	attrs["enabled"] = enabled
	return types.ObjectValueMust(typ.AttrTypes, attrs)
}

// Every rule the server applies to auth and targets by mode (v0.84.1,
// v0.83.2: validateHTTPTarget, validateTCPUDPMode, validateTLSMode,
// validateL4Target), each at the attribute it concerns; settings another mode
// accepts, values not known yet and an unknown mode pass.
func Test_modeSettingProblems(t *testing.T) {
	target := func(change func(attrs, opts map[string]attr.Value)) types.List {
		return modeTargets(modeTarget(change))
	}
	option := func(name string, v attr.Value) types.List {
		return target(func(_, opts map[string]attr.Value) { opts[name] = v })
	}
	password := modeAuth(func(a map[string]attr.Value) {
		a["password_auth"] = enabledMethod(ReverseProxyPasswordAuthModel{}.TFType(), types.BoolValue(true))
	})
	allAuth := modeAuth(func(a map[string]attr.Value) {
		a["password_auth"] = enabledMethod(ReverseProxyPasswordAuthModel{}.TFType(), types.BoolValue(true))
		a["pin_auth"] = enabledMethod(ReverseProxyPinAuthModel{}.TFType(), types.BoolValue(true))
		a["bearer_auth"] = enabledMethod(ReverseProxyBearerAuthModel{}.TFType(), types.BoolValue(true))
		a["link_auth"] = enabledMethod(ReverseProxyLinkAuthModel{}.TFType(), types.BoolValue(true))
		a["header_auths"] = types.ListValueMust(ReverseProxyHeaderAuthModel{}.TFType(), []attr.Value{
			enabledMethod(ReverseProxyHeaderAuthModel{}.TFType(), types.BoolValue(false)),
			enabledMethod(ReverseProxyHeaderAuthModel{}.TFType(), types.BoolValue(true)),
		})
	})
	disabledAuth := modeAuth(func(a map[string]attr.Value) {
		a["password_auth"] = enabledMethod(ReverseProxyPasswordAuthModel{}.TFType(), types.BoolValue(false))
		a["pin_auth"] = enabledMethod(ReverseProxyPinAuthModel{}.TFType(), types.BoolUnknown())
		a["link_auth"] = enabledMethod(ReverseProxyLinkAuthModel{}.TFType(), types.BoolValue(true))
	})
	headers := types.MapValueMust(types.StringType, map[string]attr.Value{"X-A": types.StringValue("b")})
	targetsAt := path.Root("targets")
	opt := func(name string) path.Path { return targetsAt.AtListIndex(0).AtName("options").AtName(name) }
	type found struct {
		summary string
		at      path.Path
	}
	for name, tc := range map[string]struct {
		mode    string
		auth    types.Object
		targets types.List
		want    []found
	}{
		"tcp plain":    {"tcp", modeAuth(nil), target(nil), nil},
		"mode unknown": {"", allAuth, option("proxy_protocol", types.BoolValue(true)), nil},
		"tcp auth": {"tcp", allAuth, target(nil), []found{
			{"Auth needs HTTP", path.Root("auth").AtName("password_auth").AtName("enabled")},
			{"Auth needs HTTP", path.Root("auth").AtName("pin_auth").AtName("enabled")},
			{"Auth needs HTTP", path.Root("auth").AtName("bearer_auth").AtName("enabled")},
			{"Auth needs HTTP", path.Root("auth").AtName("header_auths").AtListIndex(1).AtName("enabled")},
		}},
		"tls password":         {"tls", password, target(nil), []found{{"Auth needs HTTP", path.Root("auth").AtName("password_auth").AtName("enabled")}}},
		"udp disabled or link": {"udp", disabledAuth, target(nil), nil},
		"http auth":            {"http", allAuth, target(func(a, _ map[string]attr.Value) { a["protocol"] = types.StringValue("http") }), nil},
		"tcp two targets": {"tcp", modeAuth(nil), modeTargets(modeTarget(nil), modeTarget(nil)), []found{
			{"L4 services take one target", targetsAt},
		}},
		"tls no targets":    {"tls", modeAuth(nil), modeTargets(), []found{{"L4 services take one target", targetsAt}}},
		"http two targets":  {"http", modeAuth(nil), modeTargets(modeTarget(nil), modeTarget(nil)), nil},
		"targets unknown":   {"tcp", modeAuth(nil), types.ListUnknown(ReverseProxyServiceTargetModel{}.TFType()), nil},
		"udp port 0":        {"udp", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["port"] = types.Int64Value(0) }), []found{{"L4 targets need a port", targetsAt.AtListIndex(0).AtName("port")}}},
		"http port 0":       {"http", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["port"] = types.Int64Value(0) }), nil},
		"tcp port unknown":  {"tcp", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["port"] = types.Int64Unknown() }), nil},
		"tls path":          {"tls", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["path"] = types.StringValue("/api") }), []found{{"Target path needs HTTP", targetsAt.AtListIndex(0).AtName("path")}}},
		"tcp root path":     {"tcp", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["path"] = types.StringValue("/") }), nil},
		"tcp empty path":    {"tcp", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["path"] = types.StringValue("") }), nil},
		"http path":         {"http", modeAuth(nil), target(func(a, _ map[string]attr.Value) { a["path"] = types.StringValue("/api") }), nil},
		"udp proxy":         {"udp", modeAuth(nil), option("proxy_protocol", types.BoolValue(true)), []found{{"PROXY protocol needs TCP or TLS", opt("proxy_protocol")}}},
		"http proxy":        {"http", modeAuth(nil), option("proxy_protocol", types.BoolValue(true)), []found{{"PROXY protocol needs TCP or TLS", opt("proxy_protocol")}}},
		"tcp proxy":         {"tcp", modeAuth(nil), option("proxy_protocol", types.BoolValue(true)), nil},
		"tls proxy":         {"tls", modeAuth(nil), option("proxy_protocol", types.BoolValue(true)), nil},
		"udp proxy false":   {"udp", modeAuth(nil), option("proxy_protocol", types.BoolValue(false)), nil},
		"udp proxy unknown": {"udp", modeAuth(nil), option("proxy_protocol", types.BoolUnknown()), nil},
		"tcp skip tls":      {"tcp", modeAuth(nil), option("skip_tls_verify", types.BoolValue(true)), []found{{"Target option needs HTTP", opt("skip_tls_verify")}}},
		"tcp skip tls off":  {"tcp", modeAuth(nil), option("skip_tls_verify", types.BoolValue(false)), nil},
		"http skip tls":     {"http", modeAuth(nil), option("skip_tls_verify", types.BoolValue(true)), nil},
		"udp path rewrite":  {"udp", modeAuth(nil), option("path_rewrite", types.StringValue("preserve")), []found{{"Target option needs HTTP", opt("path_rewrite")}}},
		"http path rewrite": {"http", modeAuth(nil), option("path_rewrite", types.StringValue("preserve")), nil},
		"tls headers":       {"tls", modeAuth(nil), option("custom_headers", headers), []found{{"Target option needs HTTP", opt("custom_headers")}}},
		"tls no headers":    {"tls", modeAuth(nil), option("custom_headers", types.MapValueMust(types.StringType, map[string]attr.Value{})), nil},
		"http headers":      {"http", modeAuth(nil), option("custom_headers", headers), nil},
		"options unknown": {"udp", modeAuth(nil), target(func(a, _ map[string]attr.Value) {
			a["options"] = types.ObjectUnknown(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes)
		}), nil},
	} {
		var got []found
		for _, d := range modeSettingProblems(tc.auth, tc.targets, tc.mode) {
			wp, ok := d.(diag.DiagnosticWithPath)
			if !ok || d.Severity() != diag.SeverityError {
				t.Errorf("%s: expected only errors with a path, found %v", name, d)
				continue
			}
			got = append(got, found{d.Summary(), wp.Path()})
		}
		if !slices.EqualFunc(got, tc.want, func(a, b found) bool { return a.summary == b.summary && a.at.Equal(b.at) }) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}

// A replacement (-replace, a tainted service) deletes the current service
// before it creates the new one, so its create plan must refuse what the
// server refuses for the new mode: a TCP service with proxy_protocol
// replaced by a UDP one is refused there. A plan against the current service
// may be a -replace whose new service has another mode, so it only warns.
func Test_reverseProxyService_replacementPlanChecksModeSettings(t *testing.T) {
	ctx := context.Background()
	r := &ReverseProxyService{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	targets, err := modeTargets(modeTarget(func(_, opts map[string]attr.Value) {
		opts["proxy_protocol"] = types.BoolValue(true)
	})).ToTerraformValue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := modeAuth(nil).ToTerraformValue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	build := func(mode string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "s1")
		values["name"] = tftypes.NewValue(tftypes.String, "svc")
		values["domain"] = tftypes.NewValue(tftypes.String, "svc.example")
		values["mode"] = tftypes.NewValue(tftypes.String, mode)
		values["listen_port"] = tftypes.NewValue(tftypes.Number, 0)
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["private"] = tftypes.NewValue(tftypes.Bool, false)
		values["targets"] = targets
		values["auth"] = auth
		return tftypes.NewValue(typ, values)
	}
	at := path.Root("targets").AtListIndex(0).AtName("options").AtName("proxy_protocol")
	for name, tc := range map[string]struct {
		state tftypes.Value
		want  diag.Severity
	}{
		"replacement":     {tftypes.NewValue(typ, nil), diag.SeverityError},
		"current service": {build("tcp"), diag.SeverityWarning},
	} {
		req := resource.ModifyPlanRequest{
			Config: tfsdk.Config{Schema: sch.Schema, Raw: build("udp")},
			Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: build("udp")},
			State:  tfsdk.State{Schema: sch.Schema, Raw: tc.state},
		}
		resp := resource.ModifyPlanResponse{Plan: req.Plan}
		r.ModifyPlan(ctx, req, &resp)
		found := false
		for _, d := range resp.Diagnostics {
			if wp, ok := d.(diag.DiagnosticWithPath); ok && d.Summary() == "PROXY protocol needs TCP or TLS" && wp.Path().Equal(at) {
				found = d.Severity() == tc.want
			}
		}
		if !found {
			t.Errorf("%s: expected the proxy_protocol problem as %v at %s, found %v", name, tc.want, at, resp.Diagnostics)
		}
		if tc.want == diag.SeverityError && len(resp.Diagnostics.Errors()) != 1 {
			t.Errorf("%s: expected exactly one error, found %v", name, resp.Diagnostics)
		}
		if tc.want == diag.SeverityWarning && resp.Diagnostics.HasError() {
			t.Errorf("%s: expected no error, which would stop a -replace before its create plan, found %v", name, resp.Diagnostics)
		}
	}
}

// A -replace (or replace_triggered_by) plans against the current service
// first, with ignore_changes applied to the configuration, and then plans the
// new service from the configuration as written (Terraform v1.17:
// NodeAbstractResourceInstance.plan). A TCP service with ignore_changes =
// [mode] replaced by an HTTP service that blocks "/" passes both: the first
// pass sees the stored mode and only warns about the access action.
func Test_reverseProxyService_replacePlansWithIgnoredMode(t *testing.T) {
	ctx := context.Background()
	r := &ReverseProxyService{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	target := func(protocol, action string) tftypes.Value {
		v, err := modeTargets(modeTarget(func(a, _ map[string]attr.Value) {
			a["protocol"] = types.StringValue(protocol)
			a["port"] = types.Int64Value(8080)
			if action != "" {
				a["access_action"] = types.StringValue(action)
			}
		})).ToTerraformValue(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	auth, err := modeAuth(nil).ToTerraformValue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	build := func(mode string, port any, targets tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "s1")
		values["name"] = tftypes.NewValue(tftypes.String, "svc")
		values["domain"] = tftypes.NewValue(tftypes.String, "svc.example")
		values["mode"] = tftypes.NewValue(tftypes.String, mode)
		values["listen_port"] = tftypes.NewValue(tftypes.Number, port)
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["private"] = tftypes.NewValue(tftypes.Bool, false)
		values["targets"] = targets
		values["auth"] = auth
		return tftypes.NewValue(typ, values)
	}
	state := build("tcp", 15437, target("tcp", "inherit"))
	written := build("http", nil, target("http", "block"))
	ignored := build("tcp", nil, target("http", "block"))
	for name, tc := range map[string]struct {
		state, config tftypes.Value
	}{
		"against the current service": {state, ignored},
		"the new service":             {tftypes.NewValue(typ, nil), written},
	} {
		req := resource.ModifyPlanRequest{
			Config: tfsdk.Config{Schema: sch.Schema, Raw: tc.config},
			Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tc.config},
			State:  tfsdk.State{Schema: sch.Schema, Raw: tc.state},
		}
		resp := resource.ModifyPlanResponse{Plan: req.Plan}
		r.ModifyPlan(ctx, req, &resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: expected the replacement to plan, found %v", name, resp.Diagnostics)
		}
	}
}
