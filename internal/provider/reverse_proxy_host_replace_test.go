package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
)

// hostPlanner plans netbird_reverse_proxy_service through the provider
// server, as Terraform does, for the host checks of ModifyPlan.
type hostPlanner struct {
	t          *testing.T
	server     tfprotov6.ProviderServer
	schema     schema.Schema
	typ        tftypes.Object
	targetType tftypes.Object
	optsType   tftypes.Object
	authType   tftypes.Object
}

func newHostPlanner(t *testing.T) hostPlanner {
	t.Helper()
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&ReverseProxyService{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	targetsType, ok := typ.AttributeTypes["targets"].(tftypes.List)
	if !ok {
		t.Fatal("targets is not a list")
	}
	targetType, ok := targetsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a target is not an object")
	}
	optsType, ok := targetType.AttributeTypes["options"].(tftypes.Object)
	if !ok {
		t.Fatal("options is not an object")
	}
	authType, ok := typ.AttributeTypes["auth"].(tftypes.Object)
	if !ok {
		t.Fatal("auth is not an object")
	}
	return hostPlanner{t: t, server: server, schema: sch.Schema, typ: typ, targetType: targetType, optsType: optsType, authType: authType}
}

// hostTarget is one target as a test case writes it: nil or "" leaves a value
// out, and unknownType or unknownHost makes it one not known at plan time. A
// stored target without action has "inherit"; protocol defaults to http.
type hostTarget struct {
	id, targetType string
	host           *string
	direct         *bool
	port           int
	unknownType    bool
	unknownID      bool
	unknownHost    bool
	path           *string
	action         string
	protocol       string
	proxyProtocol  *bool
	disabled       bool
	headers        map[string]string
	skipTLSVerify  bool
	pathRewrite    string
	zeroPort       bool
	requestTimeout string
	sessionIdle    string
	unknownAction  bool
}

func hostOf(s string) *string { return &s }

func directOf(b bool) *bool { return &b }

// target is the configured target; stored adds what the server reports for
// values the configuration leaves out.
func (p hostPlanner) target(tg hostTarget, stored bool) tftypes.Value {
	values := map[string]tftypes.Value{}
	for n, at := range p.targetType.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	port := tg.port
	if port == 0 && !tg.zeroPort {
		port = 8080
	}
	values["target_id"] = tftypes.NewValue(tftypes.String, tg.id)
	values["target_type"] = tftypes.NewValue(tftypes.String, tg.targetType)
	if tg.unknownType {
		values["target_type"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	if tg.unknownID {
		values["target_id"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	values["port"] = tftypes.NewValue(tftypes.Number, port)
	values["protocol"] = tftypes.NewValue(tftypes.String, "http")
	if tg.protocol != "" {
		values["protocol"] = tftypes.NewValue(tftypes.String, tg.protocol)
	}
	if tg.path != nil {
		values["path"] = tftypes.NewValue(tftypes.String, *tg.path)
	}
	if tg.host != nil {
		values["host"] = tftypes.NewValue(tftypes.String, *tg.host)
	}
	if tg.unknownHost {
		values["host"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	if tg.disabled {
		values["enabled"] = tftypes.NewValue(tftypes.Bool, false)
	}
	if tg.direct != nil || tg.proxyProtocol != nil || tg.headers != nil || tg.skipTLSVerify || tg.pathRewrite != "" ||
		tg.requestTimeout != "" || tg.sessionIdle != "" {
		opts := map[string]tftypes.Value{}
		for n, at := range p.optsType.AttributeTypes {
			opts[n] = tftypes.NewValue(at, nil)
		}
		if tg.direct != nil {
			opts["direct_upstream"] = tftypes.NewValue(tftypes.Bool, *tg.direct)
		}
		if tg.proxyProtocol != nil {
			opts["proxy_protocol"] = tftypes.NewValue(tftypes.Bool, *tg.proxyProtocol)
		}
		if tg.headers != nil {
			headers := map[string]tftypes.Value{}
			for k, v := range tg.headers {
				headers[k] = tftypes.NewValue(tftypes.String, v)
			}
			opts["custom_headers"] = tftypes.NewValue(p.optsType.AttributeTypes["custom_headers"], headers)
		}
		if tg.skipTLSVerify {
			opts["skip_tls_verify"] = tftypes.NewValue(tftypes.Bool, true)
		}
		if tg.pathRewrite != "" {
			opts["path_rewrite"] = tftypes.NewValue(tftypes.String, tg.pathRewrite)
		}
		if tg.requestTimeout != "" {
			opts["request_timeout"] = tftypes.NewValue(tftypes.String, tg.requestTimeout)
		}
		if tg.sessionIdle != "" {
			opts["session_idle_timeout"] = tftypes.NewValue(tftypes.String, tg.sessionIdle)
		}
		values["options"] = tftypes.NewValue(p.optsType, opts)
	}
	if stored {
		values["enabled"] = tftypes.NewValue(tftypes.Bool, !tg.disabled)
		values["access_action"] = tftypes.NewValue(tftypes.String, "inherit")
	}
	if tg.action != "" {
		values["access_action"] = tftypes.NewValue(tftypes.String, tg.action)
	}
	if tg.unknownAction {
		values["access_action"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	return tftypes.NewValue(p.targetType, values)
}

// service is a configuration (stored false) or a state of the service. A
// configuration with mode "" leaves the mode out; with "unknown" the mode is
// not known at plan time.
func (p hostPlanner) service(mode string, stored bool, targets ...hostTarget) tftypes.Value {
	values := map[string]tftypes.Value{}
	for n, at := range p.typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	auth := map[string]tftypes.Value{}
	for n, at := range p.authType.AttributeTypes {
		auth[n] = tftypes.NewValue(at, nil)
	}
	list := make([]tftypes.Value, len(targets))
	for i, tg := range targets {
		list[i] = p.target(tg, stored)
	}
	values["name"] = tftypes.NewValue(tftypes.String, "svc")
	values["domain"] = tftypes.NewValue(tftypes.String, "svc.example")
	switch mode {
	case "":
	case "unknown":
		values["mode"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	default:
		values["mode"] = tftypes.NewValue(tftypes.String, mode)
	}
	values["targets"] = tftypes.NewValue(p.typ.AttributeTypes["targets"], list)
	values["auth"] = tftypes.NewValue(p.authType, auth)
	if stored {
		values["id"] = tftypes.NewValue(tftypes.String, "s1")
		values["proxy_cluster"] = tftypes.NewValue(tftypes.String, "example")
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["private"] = tftypes.NewValue(tftypes.Bool, false)
		values["pass_host_header"] = tftypes.NewValue(tftypes.Bool, false)
		values["rewrite_redirects"] = tftypes.NewValue(tftypes.Bool, false)
		values["port_auto_assigned"] = tftypes.NewValue(tftypes.Bool, false)
		values["access_groups"] = tftypes.NewValue(p.typ.AttributeTypes["access_groups"], []tftypes.Value{})
		if mode != "http" {
			values["listen_port"] = tftypes.NewValue(tftypes.Number, 15439)
		}
	}
	return tftypes.NewValue(p.typ, values)
}

// private makes a configuration or state of the service private, with one
// access group.
func (p hostPlanner) private(service tftypes.Value) tftypes.Value {
	var values map[string]tftypes.Value
	if err := service.As(&values); err != nil {
		p.t.Fatal(err)
	}
	values["private"] = tftypes.NewValue(tftypes.Bool, true)
	values["access_groups"] = tftypes.NewValue(p.typ.AttributeTypes["access_groups"],
		[]tftypes.Value{tftypes.NewValue(tftypes.String, "g1")})
	return tftypes.NewValue(p.typ, values)
}

// proposed is Terraform's proposed new state (objchange.ProposedNew): the
// configuration, with the prior value wherever a computed attribute is left
// out, in the service and in each target that has a prior one at its index.
func (p hostPlanner) proposed(prior, config tftypes.Value) tftypes.Value {
	if prior.IsNull() {
		return config
	}
	merge := func(typ tftypes.Object, prior, config tftypes.Value, skip string) map[string]tftypes.Value {
		var pv, cv map[string]tftypes.Value
		if err := prior.As(&pv); err != nil {
			p.t.Fatal(err)
		}
		if err := config.As(&cv); err != nil {
			p.t.Fatal(err)
		}
		out := map[string]tftypes.Value{}
		for n := range typ.AttributeTypes {
			out[n] = cv[n]
			// Only computed attributes are null in these configurations
			// while the prior state holds a value.
			if n != skip && cv[n].IsNull() {
				out[n] = pv[n]
			}
		}
		return out
	}
	root := merge(p.typ, prior, config, "")
	var priorTargets, configTargets []tftypes.Value
	var pv, cv map[string]tftypes.Value
	if err := prior.As(&pv); err != nil {
		p.t.Fatal(err)
	}
	if err := config.As(&cv); err != nil {
		p.t.Fatal(err)
	}
	if err := pv["targets"].As(&priorTargets); err != nil {
		p.t.Fatal(err)
	}
	if err := cv["targets"].As(&configTargets); err != nil {
		p.t.Fatal(err)
	}
	targets := make([]tftypes.Value, len(configTargets))
	for i, ct := range configTargets {
		targets[i] = ct
		if i < len(priorTargets) {
			// options is not computed: left out, it is planned null.
			targets[i] = tftypes.NewValue(p.targetType, merge(p.targetType, priorTargets[i], ct, "options"))
		}
	}
	root["targets"] = tftypes.NewValue(p.typ.AttributeTypes["targets"], targets)
	return tftypes.NewValue(p.typ, root)
}

// plan runs one PlanResourceChange and returns its diagnostics.
func (p hostPlanner) plan(prior, config tftypes.Value) []*tfprotov6.Diagnostic {
	p.t.Helper()
	ctx := context.Background()
	dynamic := func(v tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(p.typ, v)
		if err != nil {
			p.t.Fatal(err)
		}
		return &d
	}
	resp, err := p.server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:   "netbird_reverse_proxy_service",
		PriorState: dynamic(prior),
		// As Terraform sends it: the proposal holds the configuration's
		// write-only values, which the plan returns as null.
		ProposedNewState: dynamic(p.proposed(prior, config)),
		Config:           dynamic(config),
	})
	if err != nil {
		p.t.Fatal(err)
	}
	if resp.PlannedState != nil {
		planned, err := resp.PlannedState.Unmarshal(p.typ)
		if err != nil {
			p.t.Fatal(err)
		}
		checkWriteOnlyNull(p.t, planned)
	}
	return resp.Diagnostics
}

// validatedPlan is what Terraform reports for a plan: the validation of the
// configuration as written and, when that passes, the plan.
func (p hostPlanner) validatedPlan(prior, written, config tftypes.Value) []*tfprotov6.Diagnostic {
	p.t.Helper()
	diags := p.validate(written)
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			return diags
		}
	}
	return append(diags, p.plan(prior, config)...)
}

const (
	noHostProblem = iota
	hostWarning
	hostError
)

// checkHostDiagnostics compares a plan's diagnostics with want, the host
// diagnostic expected per target index (a missing index is none). Every
// "Host not usable" must sit at a target's host, once per target, and the
// plan must raise no other error: an unrelated failure would stop it before
// the host check and pass for "no host problem".
func checkHostDiagnostics(t *testing.T, diags []*tfprotov6.Diagnostic, want map[int]int) {
	t.Helper()
	got := map[int]int{}
	for _, d := range diags {
		if d.Summary != "Host not usable" {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				t.Errorf("unexpected error %s: %s (%s)", d.Summary, d.Detail, d.Attribute)
			}
			continue
		}
		index := -1
		if d.Attribute != nil {
			if steps := d.Attribute.Steps(); len(steps) == 3 {
				key, isKey := steps[1].(tftypes.ElementKeyInt)
				if steps[0] == tftypes.AttributeName("targets") && isKey && steps[2] == tftypes.AttributeName("host") {
					index = int(key)
				}
			}
		}
		if _, twice := got[index]; index < 0 || twice {
			t.Errorf("expected one host diagnostic per target, at its host, found another at %s: %s", d.Attribute, d.Detail)
			continue
		}
		got[index] = hostWarning
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			got[index] = hostError
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("expected host diagnostics %v by target (1 warning, 2 error), found %v", want, got)
	}
}

// Test_ReverseProxyService_replacePlansWithIgnoredTargetValue runs both
// plans of a replacement (-replace, replace_triggered_by) through the
// provider server. Terraform plans against the current service first, with
// ignore_changes applied to the configuration, and only then plans the new
// service from the configuration as written (Terraform v1.17:
// NodeAbstractResourceInstance.plan). A target value that ignore_changes
// keeps from the current service can make the host unusable on the first
// plan only: that plan must warn rather than stop the replacement, and the
// second one must pass.
func Test_ReverseProxyService_replacePlansWithIgnoredTargetValue(t *testing.T) {
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		mode string
		// modeLeftOut leaves the mode out of the configuration, so the new
		// service has the stored HTTP mode too.
		modeLeftOut bool
		// state is the current target, written the configured one, and
		// ignored the configuration as the first plan sees it.
		state, written, ignored hostTarget
	}{
		// ignore_changes = [targets[0].target_type]: the stored subnet
		// type with the new target's left-out host.
		"target_type kept": {
			mode:    "http",
			state:   hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5")},
			written: hostTarget{id: "peer1", targetType: "peer"},
			ignored: hostTarget{id: "peer1", targetType: "subnet"},
		},
		"target_type kept, tcp": {
			mode:    "tcp",
			state:   hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5")},
			written: hostTarget{id: "peer1", targetType: "peer"},
			ignored: hostTarget{id: "peer1", targetType: "subnet"},
		},
		// ignore_changes = [targets[0].host]: a loopback subnet host, which
		// the server takes without direct_upstream, with the new
		// direct_upstream.
		// The mode is left out: a TCP service, which ignore_changes = [mode]
		// could hide, takes that host for a subnet target, so the warning
		// would come from the mode alone
		// (Test_ReverseProxyService_replacePlansWithKeptActionOrMode).
		"host kept": {
			mode: "http", modeLeftOut: true,
			state:   hostTarget{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(false)},
			written: hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5"), direct: directOf(true)},
			ignored: hostTarget{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true)},
		},
		// ignore_changes = [targets[0].options]: the stored direct_upstream
		// with a new host that only a target without it takes.
		"direct_upstream kept": {
			mode:    "http",
			state:   hostTarget{id: "peer1", targetType: "peer", host: hostOf("192.168.10.5"), direct: directOf(true)},
			written: hostTarget{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(false)},
			ignored: hostTarget{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			state := p.service(tc.mode, true, tc.state)
			configMode := tc.mode
			if tc.modeLeftOut {
				configMode = ""
			}
			first := p.plan(state, p.service(configMode, false, tc.ignored))
			checkHostDiagnostics(t, first, map[int]int{0: hostWarning})
			for _, d := range first {
				if d.Summary != "Host not usable" {
					continue
				}
				if !strings.Contains(d.Detail, "a replacement checks") || !strings.Contains(d.Detail, "ignore_changes") ||
					!strings.Contains(d.Detail, "stops at apply before sending the update") {
					t.Errorf("expected the warning to say what a replacement and an update do, found %q", d.Detail)
				}
			}
			second := p.plan(tftypes.NewValue(p.typ, nil), p.service(tc.mode, false, tc.written))
			checkHostDiagnostics(t, second, nil)
		})
	}
}

// Test_ReverseProxyService_hostProblemOfConfigurationStaysError: only a
// host problem that depends on a value the current target has too can come
// from ignore_changes. One the configuration causes by itself stays an error:
// on a create plan, where the check's values differ from the current
// target's, where every value in their place fails as well, and for a target
// the current service does not have. Values not known at plan time are not
// taken for stored ones.
func Test_ReverseProxyService_hostProblemOfConfigurationStaysError(t *testing.T) {
	p := newHostPlanner(t)
	peer := hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}
	subnet := hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5")}
	const warning, failure = hostWarning, hostError
	for name, tc := range map[string]struct {
		mode string
		// modeLeftOut leaves the mode out of the configuration of an
		// existing service, so a replacement has the stored HTTP mode too.
		modeLeftOut bool
		state       []hostTarget // nil for a create plan
		config      []hostTarget
		want        map[int]int // by target index; a missing one is none
	}{
		"new service, subnet without a host": {
			mode: "http", config: []hostTarget{{id: "res1", targetType: "subnet"}}, want: map[int]int{0: failure},
		},
		"new tcp service, subnet without a host": {
			mode: "tcp", config: []hostTarget{{id: "res1", targetType: "subnet"}}, want: map[int]int{0: failure},
		},
		// The type and the left-out host both differ from the current
		// target's, so ignore_changes kept neither.
		"peer changed to a subnet without a host": {
			mode: "http", state: []hostTarget{peer},
			config: []hostTarget{{id: "res1", targetType: "subnet"}}, want: map[int]int{0: failure},
		},
		"tcp, peer changed to a subnet with an empty host": {
			mode: "tcp", state: []hostTarget{peer},
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("")}}, want: map[int]int{0: failure},
		},
		// The stored type, but an HTTP service refuses this host for every
		// type once direct_upstream is set. With the mode configured, which
		// ignore_changes may keep, a TCP subnet target could take it
		// (Test_ReverseProxyService_replacePlansWithKeptActionOrMode).
		"stored type, new direct_upstream and loopback host": {
			mode: "http", modeLeftOut: true, state: []hostTarget{peer},
			config: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true)}},
			want:   map[int]int{0: failure},
		},
		// A subnet target of a TCP service takes that host, so there the
		// problem depends on the stored type.
		"tcp, stored type, new direct_upstream and loopback host": {
			mode: "tcp", state: []hostTarget{peer},
			config: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true)}},
			want:   map[int]int{0: warning},
		},
		// The host taken out of the same subnet target: the plan keeps the
		// one it has (adoptOmittedHosts), so there is no host problem.
		"stored subnet type, host left out": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", port: 8081}},
		},
		"tcp, stored subnet type, host left out": {
			mode: "tcp", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", port: 8081}},
		},
		// Another target in that place: its host is not adopted, and a
		// subnet target needs one. A warning, as the stored type may be one
		// ignore_changes keeps (#145); the update refuses it before the PUT.
		"another subnet target, host left out": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res9", targetType: "subnet", port: 8081}}, want: map[int]int{0: warning},
		},
		// A cluster target of an L4 service: NetBird checks no host for it
		// (validateL4Target), so the host is no problem at all (#144).
		"tcp, stored cluster type, host with a port": {
			mode:   "tcp",
			state:  []hostTarget{{id: "cluster.example", targetType: "cluster", host: hostOf("10.0.0.5"), direct: directOf(true)}},
			config: []hostTarget{{id: "cluster.example", targetType: "cluster", host: hostOf("10.0.0.5:8443"), direct: directOf(true)}},
		},
		// The stored type with a new host only a subnet target is refused.
		"stored subnet type, new zoned host": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}}, want: map[int]int{0: warning},
		},
		// The current service has one target: the second has no stored
		// value to come from.
		"second target without a stored one": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{subnet, {id: "res2", targetType: "subnet", port: 8081}}, want: map[int]int{1: failure},
		},
		// Each target is compared with the one at its own index, as
		// ignore_changes addresses them.
		"another target has the stored type": {
			mode: "http", state: []hostTarget{peer, subnet},
			config: []hostTarget{{id: "res2", targetType: "subnet", port: 8081}, subnet}, want: map[int]int{0: failure},
		},
		// Not known at plan time: the host check waits, as before.
		"host unknown": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", unknownHost: true, port: 8081}},
		},
		"host unknown, new service": {
			mode: "http", config: []hostTarget{{id: "res1", targetType: "subnet", unknownHost: true}},
		},
		"type unknown, subnet stored": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", unknownType: true, port: 8081}},
		},
		// An unknown type is still checked for what every type of an HTTP
		// service refuses.
		"type unknown, direct_upstream and loopback host": {
			mode: "http", modeLeftOut: true, state: []hostTarget{peer},
			config: []hostTarget{{id: "peer1", unknownType: true, host: hostOf("127.0.0.1"), direct: directOf(true)}},
			want:   map[int]int{0: failure},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			prior := tftypes.NewValue(p.typ, nil)
			if tc.state != nil {
				prior = p.service(tc.mode, true, tc.state...)
			}
			configMode := tc.mode
			if tc.modeLeftOut {
				configMode = ""
			}
			checkHostDiagnostics(t, p.plan(prior, p.service(configMode, false, tc.config...)), tc.want)
		})
	}
}

// Test_reverseProxyService_updateRefusesHostBeforeWrite: the plan only warns
// about a host problem that depends on a value the current target has too,
// and cannot check a host known only at apply, so Update checks the hosts of
// its request and stops before the PUT. The server is not left to refuse
// them: it quotes the host in its answer and its log, and for a cluster
// target of an L4 service (an imported one) it validates no host at all. The
// diagnostic names the reason, never the host.
func Test_reverseProxyService_updateRefusesHostBeforeWrite(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	const secret = "s3cr3t"
	for name, tc := range map[string]struct {
		mode    string
		target  hostTarget
		refused bool
		summary string // "Host not usable" when empty
	}{
		// What the plan has when the configuration leaves the host out.
		"http subnet, host left out": {
			mode: "http", target: hostTarget{id: "res1", targetType: "subnet", unknownHost: true}, refused: true,
		},
		"tcp subnet, host left out": {
			mode: "tcp", target: hostTarget{id: "res1", targetType: "subnet", unknownHost: true}, refused: true,
		},
		"http subnet, URL with credentials": {
			mode:   "http",
			target: hostTarget{id: "res1", targetType: "subnet", host: hostOf("https://user:" + secret + "@db.lan:5432")}, refused: true,
		},
		"http subnet, zoned address": {
			mode: "http", target: hostTarget{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}, refused: true,
		},
		// The request leaves the host of a peer target out: NetBird uses
		// the peer's address (#51), and the configuration refuses a host
		// there (lookedUpHostProblems), so the update is sent.
		// A host planned for a peer target can only come from ignore_changes,
		// and NetBird uses the peer's address instead (#51), so the answer
		// would contradict the plan: refused before the PUT.
		"http peer, direct_upstream and loopback": {
			mode:    "http",
			target:  hostTarget{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true)},
			refused: true, summary: "Host kept from another target",
		},
		// NetBird takes any host for a cluster target of an L4 service
		// (validateL4Target), so the update sends it (#144).
		"tcp cluster, host with a port": {
			mode:   "tcp",
			target: hostTarget{id: "cluster.example", targetType: "cluster", host: hostOf(secret + ".example:8443"), direct: directOf(true)},
		},
		// What the server takes is sent.
		"http subnet, host": {
			mode: "http", target: hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5")},
		},
		"tcp subnet, loopback and direct_upstream": {
			mode: "tcp", target: hostTarget{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true)},
		},
		"http peer, host left out": {
			mode: "http", target: hostTarget{id: "peer1", targetType: "peer", unknownHost: true},
		},
		"http peer, loopback without direct_upstream": {
			mode: "http", target: hostTarget{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1")},
			refused: true, summary: "Host kept from another target",
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			requests := map[string]int{}
			port := ""
			if tc.mode != "http" {
				port = `"listen_port":15439,`
			}
			// The live service on a GET; a PUT is answered as NetBird does,
			// with the targets it was sent.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// A peer looked up for a kept host is no read of the service.
				if !strings.HasPrefix(r.URL.Path, "/api/peers/") {
					requests[r.Method]++
				}
				targets := json.RawMessage(`[]`)
				if r.Method == http.MethodPut {
					var sent struct {
						Targets json.RawMessage `json:"targets"`
					}
					if err := json.NewDecoder(r.Body).Decode(&sent); err != nil || sent.Targets == nil {
						t.Errorf("expected a request with targets, found %v", err)
						return
					}
					targets = sent.Targets
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, fmt.Sprintf(`{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":%q,%s`+
					`"targets":%s,"auth":{},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`, tc.mode, port, targets))
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			state := p.service(tc.mode, true, hostTarget{id: tc.target.id, targetType: tc.target.targetType, host: hostOf("192.168.10.5")})
			plan := p.service(tc.mode, true, tc.target)
			// The state a plan starts from: refreshed against the stub. Its
			// read is not one of the update's requests.
			state = refreshedServiceState(t, r, p.schema, state)
			private := recordOf(t, r, ctx)
			clear(requests)
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.update(ctx, resource.UpdateRequest{
				Plan:   tfsdk.Plan{Schema: p.schema, Raw: plan},
				Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State:  tfsdk.State{Schema: p.schema, Raw: state},
			}, private, &resp)
			summary := tc.summary
			if summary == "" {
				summary = "Host not usable"
			}
			var hostErrors []diag.Diagnostic
			for _, d := range resp.Diagnostics.Errors() {
				if d.Summary() == summary {
					hostErrors = append(hostErrors, d)
				}
			}
			if !tc.refused {
				if resp.Diagnostics.HasError() || requests[http.MethodPut] != 1 {
					t.Errorf("expected the update sent once and applied, found %v and %v", requests, resp.Diagnostics)
				}
				return
			}
			if len(hostErrors) != 1 || len(resp.Diagnostics.Errors()) != 1 {
				t.Fatalf("expected one error, about the host, found %v", resp.Diagnostics)
			}
			at, ok := hostErrors[0].(diag.DiagnosticWithPath)
			if !ok || at.Path().String() != "targets[0].host" {
				t.Errorf("expected the error at targets[0].host, found %v", hostErrors[0])
			}
			if requests[http.MethodPut] != 0 || requests[http.MethodPost] != 0 || requests[http.MethodDelete] != 0 {
				t.Errorf("expected no write, found %v", requests)
			}
			if requests[http.MethodGet] != 1 {
				t.Errorf("expected the live service read once, found %v", requests)
			}
			for _, d := range resp.Diagnostics {
				if text := d.Summary() + d.Detail(); strings.Contains(text, secret) || tc.target.host != nil && strings.Contains(text, *tc.target.host) {
					t.Errorf("the refused host must not be repeated: %s", text)
				}
			}
		})
	}
}
