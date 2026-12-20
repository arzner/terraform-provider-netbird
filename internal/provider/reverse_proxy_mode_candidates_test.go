package provider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// modeProblem changes a new public service with one peer target so that
// some mode may refuse it.
type modeProblem struct {
	name   string
	change func(targets []hostTarget, listenPort *int) []hostTarget
}

// modeProblems has a problem for every mode-dependent check of the plan
// (modeChecks), and some that no mode or every mode accepts.
var modeProblems = []modeProblem{
	{"zoned subnet host", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].id, ts[0].targetType, ts[0].host = "res1", "subnet", hostOf("fe80::1%eth0")
		return ts
	}},
	{"loopback direct upstream of a subnet target", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].id, ts[0].targetType, ts[0].host, ts[0].direct = "res1", "subnet", hostOf("127.0.0.1"), directOf(true)
		return ts
	}},
	{"subnet target without a host", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].id, ts[0].targetType = "res1", "subnet"
		return ts
	}},
	{"block", func(ts []hostTarget, _ *int) []hostTarget { ts[0].action = "block"; return ts }},
	{"bypass on a path not canonical", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].action, ts[0].path = "bypass", hostOf("/a;b")
		return ts
	}},
	{"path", func(ts []hostTarget, _ *int) []hostTarget { ts[0].path = hostOf("/api"); return ts }},
	{"proxy_protocol", func(ts []hostTarget, _ *int) []hostTarget { ts[0].proxyProtocol = directOf(true); return ts }},
	{"skip_tls_verify", func(ts []hostTarget, _ *int) []hostTarget { ts[0].skipTLSVerify = true; return ts }},
	{"path_rewrite", func(ts []hostTarget, _ *int) []hostTarget { ts[0].pathRewrite = "preserve"; return ts }},
	{"custom header", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].headers = map[string]string{"X-Env": "test"}
		return ts
	}},
	{"Host custom header", func(ts []hostTarget, _ *int) []hostTarget {
		ts[0].headers = map[string]string{"Host": "backend.example"}
		return ts
	}},
	{"disabled target", func(ts []hostTarget, _ *int) []hostTarget { ts[0].disabled = true; return ts }},
	{"tcp target protocol", func(ts []hostTarget, _ *int) []hostTarget { ts[0].protocol = "tcp"; return ts }},
	{"two targets", func(ts []hostTarget, _ *int) []hostTarget {
		return append(ts, hostTarget{id: "peer2", targetType: "peer", path: hostOf("/b")})
	}},
	{"listen port", func(ts []hostTarget, port *int) []hostTarget { *port = 15500; return ts }},
}

// Test_reverseProxyService_unknownModeMatchesKnownModes: a new service whose
// mode is not known at plan time must fail its plan exactly when the plan of
// the same service fails in every mode: the candidate check (noModeAccepts)
// runs the very checks the plan runs for a known mode. Every problem and
// every pair of problems is tried, so a check that one side skips for a mode
// shows up next to a problem only that mode accepts.
func Test_reverseProxyService_unknownModeMatchesKnownModes(t *testing.T) {
	p := newHostPlanner(t)
	build := func(mode string, problems ...modeProblem) tftypes.Value {
		targets := []hostTarget{{id: "peer1", targetType: "peer"}}
		port := 0
		for _, pr := range problems {
			targets = pr.change(targets, &port)
		}
		svc := p.public(p.service(mode, false, targets...))
		if port != 0 {
			svc = p.set(svc, "listen_port", tftypes.NewValue(tftypes.Number, port))
		}
		return svc
	}
	errorsOf := func(diags []*tfprotov6.Diagnostic) []string {
		var out []string
		for _, d := range diags {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				out = append(out, diagnosticAt(d))
			}
		}
		return out
	}
	var cases [][]modeProblem
	for i := range modeProblems {
		cases = append(cases, []modeProblem{modeProblems[i]})
		for j := i + 1; j < len(modeProblems); j++ {
			cases = append(cases, []modeProblem{modeProblems[i], modeProblems[j]})
		}
	}
	none := tftypes.NewValue(p.typ, nil)
	for _, problems := range cases {
		var names []string
		for _, pr := range problems {
			names = append(names, pr.name)
		}
		t.Run(strings.Join(names, " + "), func(t *testing.T) {
			p.t = t
			everyModeRefuses := true
			var accepted []string
			for _, mode := range plannedModes {
				if len(errorsOf(p.plan(none, build(mode, problems...)))) == 0 {
					everyModeRefuses = false
					accepted = append(accepted, mode)
				}
			}
			unknown := errorsOf(p.plan(none, build("unknown", problems...)))
			if everyModeRefuses != (len(unknown) > 0) {
				t.Errorf("every mode refuses it: %t (accepted by %v), but the plan with the mode not known has errors %v",
					everyModeRefuses, accepted, unknown)
			}
		})
	}
}

// Test_reverseProxyService_unknownModeReplacementWithHostHeader is the
// reported replacement through the provider server: a private HTTP service
// with ignore_changes = [private, mode], replaced by a public service whose
// mode is not known at plan time, with a bypass target and a Host custom
// header. HTTP refuses the header, every L4 mode the bypass and any custom
// header, so the create plan must fail, before the current service is
// deleted.
func Test_reverseProxyService_unknownModeReplacementWithHostHeader(t *testing.T) {
	p := newHostPlanner(t)
	target := hostTarget{id: "res1", targetType: "subnet", host: hostOf("192.168.10.5"), action: "bypass",
		headers: map[string]string{"Host": "backend.example"}}
	state := p.private(p.service("http", true, hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}))
	create := p.plan(tftypes.NewValue(p.typ, nil), p.public(p.service("unknown", false, target)))
	checkPlanDiagnostics(t, create, map[string]int{
		"Custom header not usable @ targets[0].options.custom_headers": hostError,
		"No mode accepts this service @ mode":                          hostError,
	})
	// The first plan refuses the header as well: no mode takes it.
	first := p.plan(state, p.private(p.service("http", false, target)))
	checkPlanDiagnostics(t, first, map[string]int{
		"Custom header not usable @ targets[0].options.custom_headers":       hostError,
		"Bypass not allowed on a private service @ targets[0].access_action": hostWarning,
	})
}

func Test_customHeadersProblem(t *testing.T) {
	many := map[string]string{}
	for i := range maxCustomHeaders + 1 {
		many[fmt.Sprintf("X-H%d", i)] = "v"
	}
	for name, tc := range map[string]struct {
		headers map[string]string
		refused bool
	}{
		"plain":                   {map[string]string{"X-Env": "test", "Authorization": "secret"}, false},
		"Host":                    {map[string]string{"Host": "backend.example"}, true},
		"host in lower case":      {map[string]string{"host": "backend.example"}, true},
		"hop-by-hop":              {map[string]string{"Connection": "close"}, true},
		"set by the proxy":        {map[string]string{"X-Forwarded-For": "10.0.0.1"}, true},
		"not a header name":       {map[string]string{"X Env": "test"}, true},
		"name too long":           {map[string]string{strings.Repeat("X", maxCustomHeaderNameLen+1): "v"}, true},
		"value too long":          {map[string]string{"X-Env": strings.Repeat("v", maxCustomHeaderValLen+1)}, true},
		"line break in the value": {map[string]string{"X-Env": "a\r\nX-Other: b"}, true},
		"names differ in case":    {map[string]string{"X-Env": "a", "x-env": "b"}, true},
		"too many":                {many, true},
	} {
		elements := map[string]attr.Value{}
		for k, v := range tc.headers {
			elements[k] = types.StringValue(v)
		}
		problem := customHeadersProblem(types.MapValueMust(types.StringType, elements))
		if (problem != "") != tc.refused {
			t.Errorf("%s: expected refused %t, found %q", name, tc.refused, problem)
		}
		for k, v := range tc.headers {
			// Short names such as "host" also occur in the fixed wording.
			if len(k) > 4 && strings.Contains(problem, k) || len(v) > 2 && strings.Contains(problem, v) {
				t.Errorf("%s: the problem must not repeat a header: %q", name, problem)
			}
		}
	}
}
