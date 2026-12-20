package provider

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// set returns a configuration or state of the service with one top-level
// attribute replaced.
func (p hostPlanner) set(service tftypes.Value, name string, value tftypes.Value) tftypes.Value {
	var values map[string]tftypes.Value
	if err := service.As(&values); err != nil {
		p.t.Fatal(err)
	}
	values[name] = value
	return tftypes.NewValue(p.typ, values)
}

func (p hostPlanner) public(service tftypes.Value) tftypes.Value {
	return p.set(service, "private", tftypes.NewValue(tftypes.Bool, false))
}

func (p hostPlanner) noGroups(service tftypes.Value) tftypes.Value {
	return p.set(service, "access_groups", tftypes.NewValue(p.typ.AttributeTypes["access_groups"], []tftypes.Value{}))
}

// Test_ReverseProxyService_replacePlansWithKeptPrivate runs both plans of a
// replacement (-replace, replace_triggered_by) of a private service through
// the provider server. With ignore_changes = [private] the first plan, against
// the current service, sees private = true while the new service is public
// as written: a problem that only a private service has must be a warning
// there, and the create plan of the public service must pass.
func Test_ReverseProxyService_replacePlansWithKeptPrivate(t *testing.T) {
	p := newHostPlanner(t)
	peer := hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}
	bypass := hostTarget{id: "peer1", targetType: "peer", action: "bypass"}
	loopback := hostTarget{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true), protocol: "tcp"}
	for name, tc := range map[string]struct {
		// writtenMode is the new service's mode; the first plan sees the
		// stored HTTP mode, kept by ignore_changes when it differs.
		writtenMode string
		// noGroups writes access_groups = [] in the new configuration.
		noGroups bool
		written  []hostTarget
		want     map[string]int // on the first plan
	}{
		"bypass": {
			written: []hostTarget{bypass},
			want:    map[string]int{"Bypass not allowed on a private service @ targets[0].access_action": hostWarning},
		},
		"no access groups": {
			noGroups: true,
			written:  []hostTarget{peer},
			want:     map[string]int{"Access groups required @ access_groups": hostWarning},
		},
		// ignore_changes = [private, mode]: neither the kept private nor
		// the kept HTTP mode rules out the public TCP service, which takes
		// a loopback direct upstream for a subnet target.
		"tcp subnet with a loopback direct upstream, mode kept too": {
			writtenMode: "tcp",
			written:     []hostTarget{loopback},
			want:        map[string]int{"Host not usable @ targets[0].host": hostWarning},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			writtenMode := "http"
			if tc.writtenMode != "" {
				writtenMode = tc.writtenMode
			}
			state := p.private(p.service("http", true, peer))
			// The first plan: the stored private (and mode) put back.
			ignored := p.private(p.service("http", false, tc.written...))
			written := p.public(p.service(writtenMode, false, tc.written...))
			if tc.noGroups {
				ignored, written = p.noGroups(ignored), p.noGroups(written)
			}
			first := p.plan(state, ignored)
			checkPlanDiagnostics(t, first, tc.want)
			for _, d := range first {
				if key := diagnosticAt(d); tc.want[key] == hostWarning && !strings.Contains(d.Detail, "replacement") {
					t.Errorf("expected the warning to say what a replacement does, found %q", d.Detail)
				}
			}
			checkPlanDiagnostics(t, p.plan(tftypes.NewValue(p.typ, nil), written), nil)
		})
	}
}

// Test_ReverseProxyService_privateProblemOfConfigurationStaysError: a
// private = true that the current service does not have cannot come from
// ignore_changes, so what it causes stays an error, and so does what a
// private service of the configuration has on its create plan.
func Test_ReverseProxyService_privateProblemOfConfigurationStaysError(t *testing.T) {
	p := newHostPlanner(t)
	peer := hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}
	bypass := hostTarget{id: "peer1", targetType: "peer", action: "bypass"}
	t.Run("made private, bypass", func(t *testing.T) {
		p.t = t
		state := p.public(p.service("http", true, peer))
		checkPlanDiagnostics(t, p.plan(state, p.private(p.service("http", false, bypass))),
			map[string]int{"Bypass not allowed on a private service @ targets[0].access_action": hostError})
	})
	t.Run("new private service, bypass", func(t *testing.T) {
		p.t = t
		checkPlanDiagnostics(t, p.plan(tftypes.NewValue(p.typ, nil), p.private(p.service("http", false, bypass))),
			map[string]int{"Bypass not allowed on a private service @ targets[0].access_action": hostError})
	})
	// A mode not known at plan time is checked at apply, unless no mode
	// accepts the known settings: then the create, after a replacement has
	// deleted the current service, would fail whatever the mode is. HTTP
	// refuses the zoned subnet host, every L4 mode the block action.
	t.Run("new service, mode unknown, no mode accepts it", func(t *testing.T) {
		p.t = t
		zonedBlock := hostTarget{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0"), action: "block"}
		checkPlanDiagnostics(t, p.plan(tftypes.NewValue(p.typ, nil), p.public(p.service("unknown", false, zonedBlock))),
			map[string]int{"No mode accepts this service @ mode": hostError})
	})
	t.Run("new service, mode unknown, an L4 mode accepts it", func(t *testing.T) {
		p.t = t
		zoned := hostTarget{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}
		checkPlanDiagnostics(t, p.plan(tftypes.NewValue(p.typ, nil), p.public(p.service("unknown", false, zoned))), nil)
	})
	t.Run("new service, mode unknown, HTTP accepts it", func(t *testing.T) {
		p.t = t
		block := hostTarget{id: "peer1", targetType: "peer", action: "block"}
		checkPlanDiagnostics(t, p.plan(tftypes.NewValue(p.typ, nil), p.public(p.service("unknown", false, block))), nil)
	})
	// A private service made so by the configuration is HTTP only: a kept
	// HTTP mode is not compared with TCP (#159).
	t.Run("made private, http mode kept, subnet with a zoned host", func(t *testing.T) {
		p.t = t
		state := p.public(p.service("http", true, peer))
		zoned := hostTarget{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}
		checkPlanDiagnostics(t, p.plan(state, p.private(p.service("http", false, zoned))),
			map[string]int{"Host not usable @ targets[0].host": hostError})
	})
}
