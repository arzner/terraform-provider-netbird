// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Test_ReverseProxyService_legacyStatePlan plans through the provider server,
// as Terraform does with -refresh=false, against state written before private
// and access_groups existed (both null). An unchanged configuration stays a
// no-op, so the service is not rewritten; a real change leaves both unknown,
// so the update sends the live values instead of none.
func Test_ReverseProxyService_legacyStatePlan(t *testing.T) {
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&ReverseProxyService{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	object := func(v map[string]tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		for n, x := range v {
			values[n] = x
		}
		return tftypes.NewValue(typ, values)
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	dynamic := func(v tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(typ, v)
		if err != nil {
			t.Fatal(err)
		}
		return &d
	}
	targetsType, ok := typ.AttributeTypes["targets"].(tftypes.List)
	if !ok {
		t.Fatal("targets is not a list")
	}
	targetType, ok := targetsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a target is not an object")
	}
	target := func(v map[string]tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range targetType.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		for n, x := range v {
			values[n] = x
		}
		return tftypes.NewValue(targetsType, []tftypes.Value{tftypes.NewValue(targetType, values)})
	}
	authType, ok := typ.AttributeTypes["auth"].(tftypes.Object)
	if !ok {
		t.Fatal("auth is not an object")
	}
	emptyAuth := map[string]tftypes.Value{}
	for n, at := range authType.AttributeTypes {
		emptyAuth[n] = tftypes.NewValue(at, nil)
	}
	configuredTarget := map[string]tftypes.Value{
		"target_id": str("peer1"), "target_type": str("peer"),
		"port": tftypes.NewValue(tftypes.Number, 8080), "protocol": str("http"),
	}
	priorTarget := map[string]tftypes.Value{"host": str("100.64.0.5"), "path": str("/"), "enabled": tftypes.NewValue(tftypes.Bool, true)}
	for k, v := range configuredTarget {
		priorTarget[k] = v
	}
	configured := map[string]tftypes.Value{
		"name": str("svc"), "domain": str("svc.example"), "mode": str("http"),
		"targets": target(configuredTarget), "auth": tftypes.NewValue(authType, emptyAuth),
	}
	boolean := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	// State as 0.1.0 wrote it: every attribute it knew, the new ones null.
	prior := map[string]tftypes.Value{
		"id": str("s1"), "proxy_cluster": str("example"), "enabled": boolean(true),
		"pass_host_header": boolean(false), "rewrite_redirects": boolean(false),
		"listen_port": tftypes.NewValue(tftypes.Number, 0), "port_auto_assigned": boolean(false),
	}
	for k, v := range configured {
		prior[k] = v
	}
	prior["targets"] = target(priorTarget)

	for name, tc := range map[string]struct {
		rename      bool
		wantUnknown bool
		noMode      bool // state from before mode, configuration without it
		emptyMode   bool // mode stored as "" by an older read, left out
		unknownName bool // the new name is known only at apply
		private     bool // made private with a group
		direct      bool // a target with direct_upstream = true
	}{
		"renamed, empty mode, direct upstream": {rename: true, wantUnknown: true, emptyMode: true, direct: true},
		"name unknown, empty mode":             {rename: true, emptyMode: true, unknownName: true},
		"made private, empty mode":             {emptyMode: true, private: true},
		"renamed, empty mode":                  {rename: true, wantUnknown: true, emptyMode: true},
		"unchanged":                            {},
		"renamed":                              {rename: true, wantUnknown: true},
		"renamed, no mode":                     {rename: true, wantUnknown: true, noMode: true},
	} {
		t.Run(name, func(t *testing.T) {
			config := map[string]tftypes.Value{}
			proposed := map[string]tftypes.Value{}
			for k, v := range configured {
				config[k] = v
			}
			for k, v := range prior {
				proposed[k] = v
			}
			prior := prior
			if tc.emptyMode {
				empty := map[string]tftypes.Value{}
				for k, v := range prior {
					empty[k] = v
				}
				empty["mode"] = str("")
				delete(config, "mode")
				proposed["mode"] = str("")
				prior = empty
			}
			if tc.noMode {
				noMode := map[string]tftypes.Value{}
				for k, v := range prior {
					noMode[k] = v
				}
				delete(noMode, "mode")
				delete(config, "mode")
				delete(proposed, "mode")
				prior = noMode
			}
			if tc.rename {
				config["name"], proposed["name"] = str("svc2"), str("svc2")
			}
			if tc.direct {
				optsType, ok := targetType.AttributeTypes["options"].(tftypes.Object)
				if !ok {
					t.Fatal("options is not an object")
				}
				opts := map[string]tftypes.Value{}
				for n, at := range optsType.AttributeTypes {
					opts[n] = tftypes.NewValue(at, nil)
				}
				opts["direct_upstream"] = boolean(true)
				withOpts := func(base map[string]tftypes.Value) tftypes.Value {
					m := map[string]tftypes.Value{}
					for k, v := range base {
						m[k] = v
					}
					m["options"] = tftypes.NewValue(optsType, opts)
					return target(m)
				}
				config["targets"] = withOpts(configuredTarget)
				proposed["targets"] = withOpts(priorTarget)
			}
			if tc.unknownName {
				unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
				config["name"], proposed["name"] = unknown, unknown
			}
			if tc.private {
				groups := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{str("g1")})
				config["private"], proposed["private"] = boolean(true), boolean(true)
				config["access_groups"], proposed["access_groups"] = groups, groups
			}
			if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
				t.Fatal(err)
			}
			valid, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "netbird_reverse_proxy_service", Config: dynamic(object(config)),
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range valid.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatalf("configuration: %s: %s", d.Summary, d.Detail)
				}
			}
			resp, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "netbird_reverse_proxy_service",
				PriorState:       dynamic(object(prior)),
				ProposedNewState: dynamic(object(proposed)),
				Config:           dynamic(object(config)),
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatalf("plan: %s: %s", d.Summary, d.Detail)
				}
				if tc.direct && d.Severity == tfprotov6.DiagnosticSeverityWarning {
					// A stored "" is HTTP, where direct_upstream applies.
					t.Errorf("unexpected warning for an HTTP service: %s: %s", d.Summary, d.Detail)
				}
			}
			planned, err := resp.PlannedState.Unmarshal(typ)
			if err != nil {
				t.Fatal(err)
			}
			var attrs map[string]tftypes.Value
			if err := planned.As(&attrs); err != nil {
				t.Fatal(err)
			}
			if !tc.rename && !tc.private && !planned.Equal(object(prior)) {
				t.Errorf("an unchanged plan must equal the prior state, found %v", planned)
			}
			switch {
			case tc.emptyMode && tc.unknownName:
				// The plan may write nothing: the mode stays unknown.
				if attrs["mode"].IsKnown() {
					t.Errorf("mode: expected unknown while the plan may not write, found %v", attrs["mode"])
				}
				return
			case tc.emptyMode && !attrs["mode"].Equal(str("http")):
				t.Errorf("mode: a stored empty mode must plan as http, found %v", attrs["mode"])
			}
			if tc.private {
				return
			}
			if tc.noMode && attrs["mode"].IsKnown() {
				// Null would be planned, and the update's "http" would not
				// match it.
				t.Errorf("mode: a null stored mode must stay unknown, found %v", attrs["mode"])
			}
			for _, a := range []string{"private", "access_groups"} {
				if got := !attrs[a].IsKnown(); got != tc.wantUnknown {
					t.Errorf("%s: expected unknown %v, found %v", a, tc.wantUnknown, attrs[a])
				}
			}
		})
	}
}

// Test_ReverseProxyService_legacyStateApply applies a rename through the
// provider's server, as Terraform does, from a state without the record of
// the service (written by an older provider version) and a plan made with
// -refresh=false: the update refuses before the PUT and asks for a plan with
// refresh. After a refresh, which records the service, it goes through and
// records the service again.
func Test_ReverseProxyService_legacyStateApply(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/accounts" {
			_, _ = io.WriteString(w, `[{"id":"a1"}]`)
			return
		}
		name := "svc"
		if r.Method == http.MethodPut {
			puts++
		}
		if puts > 0 {
			name = "svc2"
		}
		_, _ = io.WriteString(w, `{"id":"s1","name":"`+name+`","domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
			`"pass_host_header":false,"rewrite_redirects":false,"private":false,"listen_port":0,"port_auto_assigned":false,"proxy_cluster":"example",`+
			`"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,"access_action":"inherit",`+
			`"host":"100.64.0.5","path":"/","options":{}}],"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
	}))
	defer srv.Close()
	server, _ := configuredServer(t, srv.URL)
	dynamic := func(v tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(p.typ, v)
		if err != nil {
			t.Fatal(err)
		}
		return &d
	}
	target := hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5"), path: hostOf("/")}
	prior := p.service("http", true, target)
	config := p.set(p.service("http", false, hostTarget{id: "peer1", targetType: "peer", path: hostOf("/"), action: "inherit"}),
		"name", tftypes.NewValue(tftypes.String, "svc2"))
	apply := func(prior tftypes.Value, private []byte) *tfprotov6.ApplyResourceChangeResponse {
		t.Helper()
		plan, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName: "netbird_reverse_proxy_service", PriorState: dynamic(prior), PriorPrivate: private,
			ProposedNewState: dynamic(p.proposed(prior, config)), Config: dynamic(config),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range plan.Diagnostics {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				t.Fatalf("plan: %s: %s", d.Summary, d.Detail)
			}
		}
		resp, err := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName: "netbird_reverse_proxy_service", PriorState: dynamic(prior), PlannedState: plan.PlannedState,
			Config: dynamic(config), PlannedPrivate: plan.PlannedPrivate,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// -refresh=false from the older state: refused, nothing written.
	resp := apply(prior, nil)
	if puts != 0 || len(resp.Diagnostics) == 0 || resp.Diagnostics[0].Summary != "Reverse proxy service not recorded" ||
		!strings.Contains(resp.Diagnostics[0].Detail, "refresh") {
		t.Fatalf("expected a refusal asking for a refresh before any write, found %d PUTs and %v", puts, resp.Diagnostics)
	}

	// A refresh records the service; the plan made from it applies.
	read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "netbird_reverse_proxy_service", CurrentState: dynamic(prior)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(read.Private), serviceReadKey) {
		t.Fatalf("expected the refresh to record the service, found %s and %v", read.Private, read.Diagnostics)
	}
	refreshed, err := read.NewState.Unmarshal(p.typ)
	if err != nil {
		t.Fatal(err)
	}
	resp = apply(refreshed, read.Private)
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("apply: %s: %s", d.Summary, d.Detail)
		}
	}
	var private map[string][]byte // the framework's private state: keys to base64 values
	if err := json.Unmarshal(resp.Private, &private); err != nil {
		t.Fatal(err)
	}
	if puts != 1 || !strings.Contains(string(private[serviceReadKey]), `"name":"svc2"`) {
		t.Errorf("expected one PUT and the service read back after it recorded, found %d PUTs and %s", puts, private[serviceReadKey])
	}
}
