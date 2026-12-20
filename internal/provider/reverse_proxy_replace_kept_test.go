package provider

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// diagnosticAt is a diagnostic's summary and attribute, written like
// "Duplicate target path @ targets[1].path".
func diagnosticAt(d *tfprotov6.Diagnostic) string {
	var b strings.Builder
	if d.Attribute != nil {
		for _, step := range d.Attribute.Steps() {
			switch s := step.(type) {
			case tftypes.AttributeName:
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(string(s))
			case tftypes.ElementKeyInt:
				fmt.Fprintf(&b, "[%d]", int64(s))
			}
		}
	}
	return d.Summary + " @ " + b.String()
}

// checkPlanDiagnostics compares a plan's errors with the errors of want and
// requires each warning of want; other warnings may be there. The values of
// want are hostWarning or hostError.
func checkPlanDiagnostics(t *testing.T, diags []*tfprotov6.Diagnostic, want map[string]int) {
	t.Helper()
	errs, warnings := map[string]int{}, map[string]bool{}
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			errs[diagnosticAt(d)] = hostError
		} else {
			warnings[diagnosticAt(d)] = true
		}
	}
	var found []string
	for _, d := range diags {
		found = append(found, fmt.Sprintf("%s: %s (%s)", d.Severity, diagnosticAt(d), d.Detail))
	}
	wantErrs := map[string]int{}
	for k, v := range want {
		if v == hostError {
			wantErrs[k] = v
		} else if !warnings[k] {
			t.Errorf("expected the warning %q, found %v", k, found)
		}
	}
	if !maps.Equal(errs, wantErrs) {
		t.Errorf("expected the errors %v, found %v", wantErrs, found)
	}
}

// Test_ReverseProxyService_replacePlansWithKeptActionOrMode runs both plans
// of a replacement (-replace, replace_triggered_by) through the provider
// server. Terraform plans against the current service first, with
// ignore_changes applied to the configuration, and only then plans the new
// service from the configuration as written (Terraform v1.17:
// NodeAbstractResourceInstance.plan). An access_action, a path or a mode
// that ignore_changes keeps from the current service can make a target
// check fail on the first plan only: that plan must warn rather than stop
// the replacement, and the second one must pass.
func Test_ReverseProxyService_replacePlansWithKeptActionOrMode(t *testing.T) {
	p := newHostPlanner(t)
	peer := func(path, action string) hostTarget {
		t := hostTarget{id: "peer1", targetType: "peer", action: action}
		if path != "" {
			t.path = hostOf(path)
		}
		return t
	}
	for name, tc := range map[string]struct {
		// mode is the stored one; ignoredMode and writtenMode are the
		// configured ones as the first and the second plan see them, the
		// stored mode when empty. Without mode, the service is HTTP and
		// both configurations leave the mode out, so a kept mode cannot
		// explain a warning.
		mode, ignoredMode, writtenMode string
		private                        bool // configured private, with a group
		statePrivate                   bool // the current service is private
		// state holds the current targets, written the configured ones, and
		// ignored the configuration as the first plan sees it.
		state, written, ignored []hostTarget
		want                    map[string]int // on the first plan
	}{
		// ignore_changes = [targets[0].access_action]: the stored block with
		// a new path that only inherit takes.
		"access_action kept, path not canonical": {
			state:   []hostTarget{peer("/admin", "block")},
			written: []hostTarget{peer("/api;v1", "inherit")},
			ignored: []hostTarget{peer("/api;v1", "block")},
			want:    map[string]int{"Path not usable with an access action @ targets[0].path": hostWarning},
		},
		// ignore_changes = [targets[0].path]: the stored path, which the
		// current inherit takes, with a new action.
		"path kept, new action": {
			state:   []hostTarget{peer("/a//b", "inherit")},
			written: []hostTarget{peer("/api", "bypass")},
			ignored: []hostTarget{peer("/a//b", "bypass")},
			want:    map[string]int{"Path not usable with an access action @ targets[0].path": hostWarning},
		},
		// ignore_changes = [targets[0].access_action]: the stored bypass
		// makes the paths strict, and both new targets share one.
		"access_action kept, two targets on one path": {
			state:   []hostTarget{peer("/", "bypass"), {id: "peer2", targetType: "peer", path: hostOf("/x")}},
			written: []hostTarget{peer("/x", "inherit"), {id: "peer2", targetType: "peer", path: hostOf("/x"), action: "inherit"}},
			ignored: []hostTarget{peer("/x", "bypass"), {id: "peer2", targetType: "peer", path: hostOf("/x"), action: "inherit"}},
			want:    map[string]int{"Duplicate target path @ targets[1].path": hostWarning},
		},
		// ignore_changes = [targets[1].path]: the stored path of the second
		// target is the new path of the first, which blocks.
		"path kept, two targets on one path": {
			state:   []hostTarget{peer("/a", "inherit"), {id: "peer2", targetType: "peer", path: hostOf("/x")}},
			written: []hostTarget{peer("/x", "block"), {id: "peer2", targetType: "peer", path: hostOf("/y"), action: "inherit"}},
			ignored: []hostTarget{peer("/x", "block"), {id: "peer2", targetType: "peer", path: hostOf("/x"), action: "inherit"}},
			want:    map[string]int{"Duplicate target path @ targets[1].path": hostWarning},
		},
		// ignore_changes = [targets[0].access_action]: the stored bypass on
		// a service the configuration makes private.
		"access_action kept, private": {
			private: true,
			state:   []hostTarget{peer("/", "bypass")},
			written: []hostTarget{peer("/", "inherit")},
			ignored: []hostTarget{peer("/", "bypass")},
			want:    map[string]int{"Bypass not allowed on a private service @ targets[0].access_action": hostWarning},
		},
		// ignore_changes = [mode]: the stored HTTP mode with a new UDP
		// service's subnet target, whose zoned host only HTTP refuses.
		"http mode kept, udp subnet with a zoned host": {
			mode: "http", writtenMode: "udp",
			state:   []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			written: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0"), protocol: "udp"}},
			ignored: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0"), protocol: "udp"}},
			want:    map[string]int{"Host not usable @ targets[0].host": hostWarning},
		},
		// ignore_changes = [mode]: HTTP refuses a loopback direct upstream
		// for every target type, a TCP service takes it for a subnet target.
		"http mode kept, tcp subnet with a loopback direct upstream": {
			mode: "http", writtenMode: "tcp",
			state: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			written: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			ignored: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			want: map[string]int{"Host not usable @ targets[0].host": hostWarning},
		},
		// ignore_changes = [mode, targets[0].target_type]: the stored peer
		// type as well, which no mode takes that host for, while the TCP
		// service's subnet target does.
		"http mode and peer type kept, tcp subnet with a loopback direct upstream": {
			mode: "http", writtenMode: "tcp",
			state: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			written: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			ignored: []hostTarget{{id: "res1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			want: map[string]int{"Host not usable @ targets[0].host": hostWarning},
		},
		// The same from a private service: the replacement leaves private
		// out, so it is public and may be TCP, whatever the current service
		// is.
		"private http mode kept, public tcp subnet with a loopback direct upstream": {
			mode: "http", writtenMode: "tcp", statePrivate: true,
			state: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			written: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			ignored: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true),
				protocol: "tcp"}},
			want: map[string]int{"Host not usable @ targets[0].host": hostWarning},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			mode, ignoredMode, writtenMode := tc.mode, tc.ignoredMode, tc.writtenMode
			if mode == "" {
				mode = "http"
			} else {
				if ignoredMode == "" {
					ignoredMode = mode
				}
				if writtenMode == "" {
					writtenMode = mode
				}
			}
			state := p.service(mode, true, tc.state...)
			if tc.statePrivate {
				state = p.private(state)
			}
			ignored, written := p.service(ignoredMode, false, tc.ignored...), p.service(writtenMode, false, tc.written...)
			if tc.private {
				ignored, written = p.private(ignored), p.private(written)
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

// Test_ReverseProxyService_actionProblemOfConfigurationStaysError: only a
// problem that depends on an access_action, path or mode the current service
// has too can come from ignore_changes. One the configuration causes by
// itself stays an error.
func Test_ReverseProxyService_actionProblemOfConfigurationStaysError(t *testing.T) {
	p := newHostPlanner(t)
	at := func(id, path, action string) hostTarget {
		return hostTarget{id: id, targetType: "peer", path: hostOf(path), action: action}
	}
	for name, tc := range map[string]struct {
		// configMode is the configured mode; "" leaves it out, "unknown"
		// is one not known at plan time.
		mode, configMode string
		private          bool
		madePrivate      bool         // private configured on a public service
		state, config    []hostTarget // state nil for a create plan
		want             map[string]int
	}{
		"new service, block on a path not canonical": {
			mode: "http", configMode: "http",
			config: []hostTarget{at("peer1", "/api;v1", "block")},
			want:   map[string]int{"Path not usable with an access action @ targets[0].path": hostError},
		},
		// Action and path both differ from the current target's.
		"new action on a new path not canonical": {
			mode: "http", configMode: "",
			state:  []hostTarget{at("peer1", "/admin", "inherit")},
			config: []hostTarget{at("peer1", "/api;v1", "block")},
			want:   map[string]int{"Path not usable with an access action @ targets[0].path": hostError},
		},
		"new action, two new targets on one path": {
			mode: "http", configMode: "",
			state:  []hostTarget{at("peer1", "/a", "inherit"), at("peer2", "/b", "inherit")},
			config: []hostTarget{at("peer1", "/x", "block"), at("peer2", "/x", "")},
			want:   map[string]int{"Duplicate target path @ targets[1].path": hostError},
		},
		// The private = true of a private service may be kept by
		// ignore_changes for a public replacement, so only a warning; a
		// private replacement's create plan and an in-place update refuse
		// it (Test_ReverseProxyService_privateProblemOfConfigurationStaysError
		// has the service made private).
		"new bypass on a private service": {
			mode: "http", configMode: "", private: true,
			state:  []hostTarget{at("peer1", "/", "inherit")},
			config: []hostTarget{at("peer1", "/", "bypass")},
			want:   map[string]int{"Bypass not allowed on a private service @ targets[0].access_action": hostWarning},
		},
		// The current target has neither: the second target has no stored
		// value to come from.
		"second target without a stored one": {
			mode: "http", configMode: "",
			state:  []hostTarget{at("peer1", "/", "inherit")},
			config: []hostTarget{at("peer1", "/", "inherit"), at("peer2", "/a;b", "block")},
			want:   map[string]int{"Path not usable with an access action @ targets[1].path": hostError},
		},
		// With the mode left out a replacement is an HTTP service, so the
		// stored HTTP mode is the new service's as well.
		"http mode left out, subnet with a zoned host": {
			mode: "http", configMode: "",
			state:  []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError},
		},
		"http mode left out, stored type, new direct_upstream and loopback host": {
			mode: "http", configMode: "",
			state:  []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			config: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("127.0.0.1"), direct: directOf(true)}},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError},
		},
		// Every mode refuses a subnet target without a host.
		"http mode kept, new subnet target without a host": {
			mode: "http", configMode: "http",
			state:  []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			config: []hostTarget{{id: "res1", targetType: "subnet"}},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError},
		},
		// A private service is HTTP only, so neither ignore_changes = [mode]
		// nor a mode not known yet can stand for one that takes the host:
		// the replacement's create would fail after the delete.
		"made private, http mode kept, subnet with a zoned host": {
			mode: "http", configMode: "http", madePrivate: true,
			state:  []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError},
		},
		// Private is HTTP, so every check of the mode applies to a new
		// service whose mode is not known yet.
		"new private service, mode unknown, proxy_protocol": {
			mode: "http", configMode: "unknown", private: true,
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5"), proxyProtocol: directOf(true)}},
			want:   map[string]int{"PROXY protocol needs TCP or TLS @ targets[0].options.proxy_protocol": hostError},
		},
		"new private service, mode unknown, tcp target protocol": {
			mode: "http", configMode: "unknown", private: true,
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5"), protocol: "tcp"}},
			want:   map[string]int{"HTTP targets need http or https @ targets[0].protocol": hostError},
		},
		"new private service, mode unknown, subnet with a zoned host": {
			mode: "http", configMode: "unknown", private: true,
			config: []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")}},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError},
		},
		// The HTTP mode configured, which ignore_changes may keep, but every
		// L4 mode refuses block, and the appended target has no stored
		// action or path.
		"http mode configured, appended block on a path not canonical": {
			mode: "http", configMode: "http",
			state:  []hostTarget{at("peer1", "/", "inherit")},
			config: []hostTarget{at("peer1", "/", "inherit"), at("peer2", "/new//path", "block")},
			want:   map[string]int{"Path not usable with an access action @ targets[1].path": hostError},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			prior := tftypes.NewValue(p.typ, nil)
			if tc.state != nil {
				prior = p.service(tc.mode, true, tc.state...)
			}
			config := p.service(tc.configMode, false, tc.config...)
			if tc.state == nil && tc.configMode == "" {
				config = p.service(tc.mode, false, tc.config...)
			}
			if tc.private || tc.madePrivate {
				config = p.private(config)
			}
			if tc.private && tc.state != nil {
				prior = p.private(prior)
			}
			checkPlanDiagnostics(t, p.plan(prior, config), tc.want)
		})
	}
}
