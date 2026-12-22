package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_reverseProxyService_lookedUpHostRefused: NetBird replaces the host of
// a peer, host or domain target with the address it looks up, in every mode
// and also with direct_upstream (replaceHostByLookup, v0.85.2 and v0.84.1),
// so a configured one is never used and the configuration refuses it. A
// subnet target keeps its host, and a type not known yet is not judged.
func Test_reverseProxyService_lookedUpHostRefused(t *testing.T) {
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		mode    string
		target  hostTarget
		refused bool
	}{
		"peer":                      {"http", hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5")}, true},
		"peer with direct_upstream": {"http", hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5"), direct: directOf(true)}, true},
		"peer, tcp":                 {"tcp", hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5"), protocol: "tcp"}, true},
		"host":                      {"http", hostTarget{id: "res1", targetType: "host", host: hostOf("10.0.0.5")}, true},
		"domain":                    {"http", hostTarget{id: "res1", targetType: "domain", host: hostOf("db.lan")}, true},
		"peer, host empty":          {"http", hostTarget{id: "peer1", targetType: "peer", host: hostOf("")}, true},
		"peer, host left out":       {"http", hostTarget{id: "peer1", targetType: "peer"}, false},
		"peer, host not known yet":  {"http", hostTarget{id: "peer1", targetType: "peer", unknownHost: true}, false},
		"subnet":                    {"http", hostTarget{id: "res1", targetType: "subnet", host: hostOf("10.0.0.5")}, false},
		"type not known yet":        {"http", hostTarget{id: "res1", unknownType: true, host: hostOf("10.0.0.5")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			var found []string
			for _, d := range p.validate(p.public(p.service(tc.mode, false, tc.target))) {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					found = append(found, diagnosticAt(d))
				}
			}
			refused := len(found) == 1 && found[0] == "Host not used @ targets[0].host"
			if refused != tc.refused || (!tc.refused && len(found) > 0) {
				t.Errorf("expected refused %t, found %v", tc.refused, found)
			}
		})
	}
}

// Test_reverseProxyService_lookedUpHostNotSent: the request leaves the host
// of a peer, host or domain target out, NetBird looks it up anyway; a state
// from before this change may still hold a configured one, and an address
// read back is not one to send either.
func Test_reverseProxyService_lookedUpHostNotSent(t *testing.T) {
	ctx := context.Background()
	for targetType, sent := range map[string]bool{"peer": false, "host": false, "domain": false, "subnet": true} {
		target := ReverseProxyServiceTargetModel{
			TargetId: types.StringValue("t1"), TargetType: types.StringValue(targetType), Host: types.StringValue("10.0.0.5"),
			Port: types.Int64Value(8080), Protocol: types.StringValue("http"), Path: types.StringNull(),
			Enabled: types.BoolValue(true), AccessAction: types.StringNull(),
			Options: types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes),
		}
		targets, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), []ReverseProxyServiceTargetModel{target})
		if d.HasError() {
			t.Fatal(d)
		}
		data := ReverseProxyServiceModel{
			Name: types.StringValue("s"), Domain: types.StringValue("s.example"), Targets: targets,
			Auth:               types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes),
			AccessRestrictions: types.ObjectNull(ReverseProxyAccessRestrictionsModel{}.TFType().AttrTypes),
			AccessGroups:       types.ListNull(types.StringType),
		}
		req, d := reverseProxyServiceTerraformToAPI(ctx, &data)
		if d.HasError() {
			t.Fatal(d)
		}
		if got := (*req.Targets)[0].Host != nil; got != sent {
			t.Errorf("%s: expected the host sent %t, found %v", targetType, sent, (*req.Targets)[0].Host)
		}
	}
}

// Test_reverseProxyService_readRecordsLookedUpHost: a read records the
// address NetBird reports for a peer target, not a host a state from before
// this change holds, so the state shows what the proxy uses.
func Test_reverseProxyService_readRecordsLookedUpHost(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
			`"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,"host":"100.64.0.5"}],`+
			`"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
	state := p.service("http", true, hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5")})
	resp := resource.ReadResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
	r.Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: p.schema, Raw: state}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var host types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("targets").AtListIndex(0).AtName("host"), &host)...)
	if host.ValueString() != "100.64.0.5" {
		t.Errorf("expected the address NetBird uses, found %q", host.ValueString())
	}
}

// Test_reverseProxyService_upgradedHostPlansUnknown: a state from before
// this change may hold a configured host on a peer target. Once host is
// taken out of the configuration, an update planned without a refresh
// (-refresh=false) must not promise that stale host: the update reads the
// address NetBird uses back.
func Test_reverseProxyService_upgradedHostPlansUnknown(t *testing.T) {
	p := newHostPlanner(t)
	state := p.service("http", true, hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5")})
	config := p.set(p.service("http", false, hostTarget{id: "peer1", targetType: "peer"}),
		"name", tftypes.NewValue(tftypes.String, "renamed"))
	checkPlanDiagnostics(t, p.validatedPlan(state, config, config), nil)
	ctx := context.Background()
	dynamic := func(v tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(p.typ, v)
		if err != nil {
			t.Fatal(err)
		}
		return &d
	}
	resp, err := p.server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "netbird_reverse_proxy_service", PriorState: dynamic(state),
		ProposedNewState: dynamic(p.proposed(state, config)), Config: dynamic(config),
	})
	if err != nil {
		t.Fatal(err)
	}
	planned, err := resp.PlannedState.Unmarshal(p.typ)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := tftypes.WalkAttributePath(planned, tftypes.NewAttributePath().WithAttributeName("targets").WithElementKeyInt(0).WithAttributeName("host"))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := host.(tftypes.Value); !ok || v.IsKnown() {
		t.Errorf("expected the host planned unknown, found %v", host)
	}
}

// Test_reverseProxyService_hostOfUnknownTypeRefusedWhenNoTypeTakesIt: with
// target_type not known at plan time, a known host is refused when no type
// could take it. A peer, host or domain target takes no host at all, so the
// host check reads it as a subnet target's, for each mode the service may
// have (modeChecks): one known mode refuses it with "Host not usable", and
// with the mode unknown the candidate check refuses it when every mode does.
func Test_reverseProxyService_hostOfUnknownTypeRefusedWhenNoTypeTakesIt(t *testing.T) {
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		mode    string // "unknown" for a mode not known at plan time
		private bool
		host    string
		refused bool
	}{
		"empty host":                        {mode: "http", host: "", refused: true},
		"empty host, tcp":                   {mode: "tcp", host: "", refused: true},
		"usable host":                       {mode: "http", host: "10.0.0.5"},
		"zoned host, http":                  {mode: "http", host: "fe80::1%eth0", refused: true},
		"zoned host, tcp":                   {mode: "tcp", host: "fe80::1%eth0"},
		"zoned host, mode unknown":          {mode: "unknown", host: "fe80::1%eth0"},
		"zoned host, private, mode unknown": {mode: "unknown", private: true, host: "fe80::1%eth0", refused: true},
		"host with a port, mode unknown":    {mode: "unknown", host: "10.0.0.5:80"}, // an L4 subnet target only needs a host
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			target := hostTarget{id: "res1", unknownType: true, host: hostOf(tc.host)}
			config := p.public(p.service(tc.mode, false, target))
			if tc.private {
				config = p.private(p.service(tc.mode, false, target))
			}
			want := map[string]int(nil)
			switch {
			case tc.refused && tc.mode == "unknown" && !tc.private:
				want = map[string]int{"No mode accepts this service @ mode": hostError}
			case tc.refused:
				want = map[string]int{"Host not usable @ targets[0].host": hostError}
			}
			checkPlanDiagnostics(t, p.validatedPlan(tftypes.NewValue(p.typ, nil), config, config), want)
		})
	}
}

// Test_reverseProxyService_createRefusesLookedUpHost: a target_type known
// only at apply may turn out peer, host or domain while the plan holds a
// host: NetBird would answer with the looked-up address, which contradicts
// the plan, so Create stops before it sends anything.
func Test_reverseProxyService_createRefusesLookedUpHost(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	writes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
		}
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
	plan := p.public(p.service("http", false, hostTarget{id: "peer1", targetType: "peer", host: hostOf("10.0.0.5")}))
	resp := resource.CreateResponse{State: tfsdk.State{Schema: p.schema, Raw: tftypes.NewValue(p.typ, nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan}}, &resp)
	if writes != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Host not used" {
		t.Errorf("expected the create refused before any write, found %d writes and %v", writes, resp.Diagnostics)
	}
}

// Test_reverseProxyService_keptHostOfAnotherTarget: ignore_changes =
// [targets[0].host] keeps the address of the current peer while the target
// moves to another peer. NetBird answers with the new peer's address, which
// contradicts the plan. The plan warns (it may be the first plan of a
// -replace, whose new service takes the configuration as written), and the
// update refuses before the PUT.
func Test_reverseProxyService_keptHostOfAnotherTarget(t *testing.T) {
	p := newHostPlanner(t)
	state := p.service("http", true, hostTarget{id: "peerA", targetType: "peer", host: hostOf("100.64.0.5")})
	kept := p.service("http", false, hostTarget{id: "peerB", targetType: "peer", host: hostOf("100.64.0.5")})
	written := p.service("http", false, hostTarget{id: "peerB", targetType: "peer"})
	checkPlanDiagnostics(t, p.validatedPlan(state, written, kept), map[string]int{"Host kept from another target @ targets[0].host": hostWarning})
	// The same peer keeps its address: nothing to warn about.
	same := p.service("http", false, hostTarget{id: "peerA", targetType: "peer", host: hostOf("100.64.0.5"), port: 8081})
	for _, d := range p.validatedPlan(state, p.service("http", false, hostTarget{id: "peerA", targetType: "peer", port: 8081}), same) {
		if d.Summary == "Host kept from another target" {
			t.Errorf("expected no warning for the same target, found %s", d.Detail)
		}
	}

	ctx := context.Background()
	for name, tc := range map[string]struct {
		planned hostTarget
		refused bool
	}{
		"another peer":                   {hostTarget{id: "peerB", targetType: "peer", host: hostOf("100.64.0.5")}, true},
		"same peer, another address now": {hostTarget{id: "peerA", targetType: "peer", host: hostOf("100.64.0.9"), port: 8081}, true},
		"same peer, same address":        {hostTarget{id: "peerA", targetType: "peer", host: hostOf("100.64.0.5"), port: 8081}, false},
		"another peer, host not kept":    {hostTarget{id: "peerB", targetType: "peer", unknownHost: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target, host, port := "peerA", "100.64.0.5", "8080"
				if r.Method == http.MethodPut {
					puts++
					target, host = tc.planned.id, "100.64.0.7"
					if tc.planned.id == "peerA" {
						host = "100.64.0.5"
					}
					if tc.planned.port != 0 {
						port = strconv.Itoa(tc.planned.port)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
					`"targets":[{"target_id":"`+target+`","target_type":"peer","port":`+port+`,"protocol":"http","enabled":true,"host":"`+host+`"}],`+
					`"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			plan := p.service("http", true, tc.planned)
			state := refreshedServiceState(t, r, p.schema, state)
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			recordedUpdate(t, r, ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused {
				if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Host kept from another target" {
					t.Errorf("expected the update refused before the PUT, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if puts != 1 || resp.Diagnostics.HasError() {
				t.Errorf("expected the update sent once, found %d PUTs and %v", puts, resp.Diagnostics)
			}
		})
	}
}

// Test_reverseProxyService_unknownModeAndTypeCandidates: with mode and
// target_type both unknown, the checks have to hold together for one
// candidate. A path needs HTTP, and a zoned host only an L4 subnet target
// takes: no single mode takes both, so the plan fails. Each alone passes.
func Test_reverseProxyService_unknownModeAndTypeCandidates(t *testing.T) {
	p := newHostPlanner(t)
	none := tftypes.NewValue(p.typ, nil)
	for name, tc := range map[string]struct {
		target hostTarget
		want   map[string]int
	}{
		"path and zoned host": {hostTarget{id: "res1", unknownType: true, host: hostOf("fe80::1%eth0"), path: hostOf("/api")},
			map[string]int{"No mode accepts this service @ mode": hostError}},
		"zoned host only": {hostTarget{id: "res1", unknownType: true, host: hostOf("fe80::1%eth0")}, nil},
		"path only":       {hostTarget{id: "res1", unknownType: true, host: hostOf("10.0.0.5"), path: hostOf("/api")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			config := p.public(p.service("unknown", false, tc.target))
			checkPlanDiagnostics(t, p.validatedPlan(none, config, config), tc.want)
		})
	}
}

// Test_reverseProxyService_keptModeDoesNotDecideUnknownType: a replacement
// with ignore_changes = [mode] plans against the current HTTP service first,
// with the HTTP mode kept, while the configuration as written sets TCP and
// leaves target_type unknown. A zoned subnet host that TCP takes is no
// error on that plan, and the create plan in TCP passes.
func Test_reverseProxyService_keptModeDoesNotDecideUnknownType(t *testing.T) {
	p := newHostPlanner(t)
	state := p.service("http", true, hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")})
	target := hostTarget{id: "res1", unknownType: true, host: hostOf("fe80::1%eth0"), protocol: "tcp"}
	kept, written := p.public(p.service("http", false, target)), p.public(p.service("tcp", false, target))
	checkPlanDiagnostics(t, p.validatedPlan(state, written, kept), map[string]int{"Host not usable @ targets[0].host": hostWarning})
	checkPlanDiagnostics(t, p.validatedPlan(tftypes.NewValue(p.typ, nil), written, written), nil)
}

// Test_reverseProxyService_keptHostLookedUp: a kept host for a target the
// live service does not have yet is checked against the address NetBird
// will look up for it, read by ID before the PUT: two host resources may
// share an address. A different address, or a lookup that fails, stops the
// update before anything is written.
func Test_reverseProxyService_keptHostLookedUp(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	state := p.service("http", true, hostTarget{id: "res1", targetType: "host", host: hostOf("10.0.0.5")})
	for name, tc := range map[string]struct {
		planned        hostTarget
		resource, peer string // the looked-up answers; "" fails the lookup
		refused        string // the error summary, "" when sent
	}{
		"host resource, same address":    {planned: hostTarget{id: "res2", targetType: "host", host: hostOf("10.0.0.5")}, resource: `{"id":"res2","type":"host","address":"10.0.0.5/32","name":"r","enabled":true,"groups":[]}`},
		"host resource, another address": {planned: hostTarget{id: "res2", targetType: "host", host: hostOf("10.0.0.5")}, resource: `{"id":"res2","type":"host","address":"10.0.0.9/32","name":"r","enabled":true,"groups":[]}`, refused: "Host kept from another target"},
		"domain resource, same domain":   {planned: hostTarget{id: "res2", targetType: "domain", host: hostOf("db.lan")}, resource: `{"id":"res2","type":"domain","address":"db.lan","name":"r","enabled":true,"groups":[]}`},
		"host resource, lookup fails":    {planned: hostTarget{id: "res2", targetType: "host", host: hostOf("10.0.0.5")}, refused: "Could not check the kept host"},
		"peer, same address":             {planned: hostTarget{id: "peer2", targetType: "peer", host: hostOf("10.0.0.5")}, peer: `{"id":"peer2","ip":"10.0.0.5"}`},
		"peer, another address":          {planned: hostTarget{id: "peer2", targetType: "peer", host: hostOf("10.0.0.5")}, peer: `{"id":"peer2","ip":"100.64.0.8"}`, refused: "Host kept from another target"},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			writes := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method != http.MethodGet:
					writes++
					_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
						`"targets":[{"target_id":"`+tc.planned.id+`","target_type":"`+tc.planned.targetType+`","port":8080,"protocol":"http","enabled":true,"host":"`+*tc.planned.host+`"}],`+
						`"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
				case r.URL.Path == "/api/reverse-proxies/services/s1":
					_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
						`"targets":[{"target_id":"res1","target_type":"host","port":8080,"protocol":"http","enabled":true,"host":"10.0.0.5"}],`+
						`"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
				case r.URL.Path == "/api/networks" && tc.resource != "":
					_, _ = io.WriteString(w, `[{"id":"net1","name":"n","resources":["res1","res2"],"routers":[],"policies":[],"routing_peers_count":0}]`)
				case r.URL.Path == "/api/networks/net1/resources/res2" && tc.resource != "":
					_, _ = io.WriteString(w, tc.resource)
				case r.URL.Path == "/api/peers/peer2" && tc.peer != "":
					_, _ = io.WriteString(w, tc.peer)
				default:
					http.Error(w, `{"message":"unavailable","code":500}`, http.StatusInternalServerError)
				}
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			plan := p.service("http", true, tc.planned)
			state := refreshedServiceState(t, r, p.schema, state)
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			recordedUpdate(t, r, ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused != "" {
				if writes != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != tc.refused {
					t.Errorf("expected %q before any write, found %d writes and %v", tc.refused, writes, resp.Diagnostics)
				}
				return
			}
			if writes != 1 || resp.Diagnostics.HasError() {
				t.Errorf("expected the update sent once, found %d writes and %v", writes, resp.Diagnostics)
			}
		})
	}
}
