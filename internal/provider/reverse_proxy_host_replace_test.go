package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// hostPlanner plans netbird_reverse_proxy_service through the provider
// server, as Terraform does, for the host checks of ModifyPlan.
type hostPlanner struct {
	t          *testing.T
	server     tfprotov6.ProviderServer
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
	return hostPlanner{t: t, server: server, typ: typ, targetType: targetType, optsType: optsType, authType: authType}
}

// hostTarget is one target as a test case writes it: nil leaves a value out,
// and unknownType or unknownHost makes it one not known at plan time.
type hostTarget struct {
	id, targetType string
	host           *string
	direct         *bool
	port           int
	unknownType    bool
	unknownHost    bool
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
	if port == 0 {
		port = 8080
	}
	values["target_id"] = tftypes.NewValue(tftypes.String, tg.id)
	values["target_type"] = tftypes.NewValue(tftypes.String, tg.targetType)
	if tg.unknownType {
		values["target_type"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	values["port"] = tftypes.NewValue(tftypes.Number, port)
	values["protocol"] = tftypes.NewValue(tftypes.String, "http")
	if tg.host != nil {
		values["host"] = tftypes.NewValue(tftypes.String, *tg.host)
	}
	if tg.unknownHost {
		values["host"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	if tg.direct != nil {
		opts := map[string]tftypes.Value{}
		for n, at := range p.optsType.AttributeTypes {
			opts[n] = tftypes.NewValue(at, nil)
		}
		opts["direct_upstream"] = tftypes.NewValue(tftypes.Bool, *tg.direct)
		values["options"] = tftypes.NewValue(p.optsType, opts)
	}
	if stored {
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["access_action"] = tftypes.NewValue(tftypes.String, "inherit")
	}
	return tftypes.NewValue(p.targetType, values)
}

// service is a configuration (stored false) or a state of the service.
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
	values["mode"] = tftypes.NewValue(tftypes.String, mode)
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
		TypeName:         "netbird_reverse_proxy_service",
		PriorState:       dynamic(prior),
		ProposedNewState: dynamic(p.proposed(prior, config)),
		Config:           dynamic(config),
	})
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.Diagnostics
}

// hostDiagnostics picks the "Host not usable" diagnostics by target index.
func hostDiagnostics(diags []*tfprotov6.Diagnostic) map[int]*tfprotov6.Diagnostic {
	out := map[int]*tfprotov6.Diagnostic{}
	for _, d := range diags {
		if d.Summary != "Host not usable" || d.Attribute == nil {
			continue
		}
		for i := 0; i < 4; i++ {
			at := tftypes.NewAttributePath().WithAttributeName("targets").WithElementKeyInt(i).WithAttributeName("host")
			if d.Attribute.Equal(at) {
				out[i] = d
			}
		}
	}
	return out
}

func errorsOf(diags []*tfprotov6.Diagnostic) []string {
	var out []string
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			out = append(out, d.Summary+": "+d.Detail)
		}
	}
	return out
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
		"host kept": {
			mode:    "http",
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
			first := p.plan(state, p.service(tc.mode, false, tc.ignored))
			if errs := errorsOf(first); len(errs) > 0 {
				t.Errorf("against the current service: expected the plan to go on to the new service, found %v", errs)
			}
			d := hostDiagnostics(first)[0]
			if d == nil || d.Severity != tfprotov6.DiagnosticSeverityWarning {
				t.Fatalf("against the current service: expected a warning about the host, found %v", first)
			}
			if !strings.Contains(d.Detail, "a replacement checks") || !strings.Contains(d.Detail, "ignore_changes") {
				t.Errorf("expected the warning to say what a replacement and an update do, found %q", d.Detail)
			}
			second := p.plan(tftypes.NewValue(p.typ, nil), p.service(tc.mode, false, tc.written))
			if errs := errorsOf(second); len(errs) > 0 {
				t.Errorf("the new service: expected the replacement to plan, found %v", errs)
			}
			if d := hostDiagnostics(second)[0]; d != nil {
				t.Errorf("the new service: expected no host diagnostic, found %s", d.Detail)
			}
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
	const none, warning, failure = 0, 1, 2
	for name, tc := range map[string]struct {
		mode   string
		state  []hostTarget // nil for a create plan
		config []hostTarget
		want   map[int]int // by target index; a missing one is none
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
		// type once direct_upstream is set.
		"stored type, new direct_upstream and loopback host": {
			mode: "http", state: []hostTarget{peer},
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
		// The plain update that cannot be told from the first plan of a
		// -replace: the stored subnet type, the host taken out. The server
		// refuses it (Test_ReverseProxyService_HostUpdateRefusedByServer).
		"stored subnet type, host left out": {
			mode: "http", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", port: 8081}}, want: map[int]int{0: warning},
		},
		"tcp, stored subnet type, host left out": {
			mode: "tcp", state: []hostTarget{subnet},
			config: []hostTarget{{id: "res1", targetType: "subnet", port: 8081}}, want: map[int]int{0: warning},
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
			mode: "http", state: []hostTarget{peer},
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
			diags := p.plan(prior, p.service(tc.mode, false, tc.config...))
			found := hostDiagnostics(diags)
			for i := range tc.config {
				got := none
				if d := found[i]; d != nil && d.Severity == tfprotov6.DiagnosticSeverityError {
					got = failure
				} else if d != nil {
					got = warning
				}
				if got != tc.want[i] {
					t.Errorf("target %d: expected %d (0 none, 1 warning, 2 error), found %d in %v", i, tc.want[i], got, diags)
				}
			}
		})
	}
}
