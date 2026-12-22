package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_reverseProxyService_clusterTarget: a target_type = "cluster" target
// points at a proxy cluster, its target_id the cluster's address (v0.85.2,
// v0.84.1, v0.83.2 alike). NetBird keeps its host (no lookup) and requires
// direct_upstream in every mode (validateTargetReferences); an HTTP service
// also requires a host that passes the direct upstream rules
// (validateClusterTarget), while TCP, UDP and TLS check no host
// (validateL4Target).
func Test_reverseProxyService_clusterTarget(t *testing.T) {
	p := newHostPlanner(t)
	cluster := func(host *string, direct *bool, protocol string) hostTarget {
		return hostTarget{id: "eu.proxy.example", targetType: "cluster", host: host, direct: direct, protocol: protocol}
	}
	for name, tc := range map[string]struct {
		mode   string
		target hostTarget
		want   map[string]int
	}{
		"http, host and direct_upstream": {mode: "http", target: cluster(hostOf("10.0.0.5"), directOf(true), "")},
		"http, no direct_upstream": {mode: "http", target: cluster(hostOf("10.0.0.5"), nil, ""),
			want: map[string]int{"Cluster target needs direct_upstream @ targets[0].options.direct_upstream": hostError}},
		"tcp, direct_upstream false": {mode: "tcp", target: cluster(hostOf("10.0.0.5"), directOf(false), "tcp"),
			want: map[string]int{"Cluster target needs direct_upstream @ targets[0].options.direct_upstream": hostError}},
		"http, no host": {mode: "http", target: cluster(nil, directOf(true), ""),
			want: map[string]int{"Host not usable @ targets[0].host": hostError}},
		"http, loopback host": {mode: "http", target: cluster(hostOf("127.0.0.1"), directOf(true), ""),
			want: map[string]int{"Host not usable @ targets[0].host": hostError}},
		"http, host with a port": {mode: "http", target: cluster(hostOf("10.0.0.5:80"), directOf(true), ""),
			want: map[string]int{"Host not usable @ targets[0].host": hostError}},
		"tcp, loopback host":    {mode: "tcp", target: cluster(hostOf("127.0.0.1"), directOf(true), "tcp")},
		"udp, loopback host":    {mode: "udp", target: cluster(hostOf("127.0.0.1"), directOf(true), "udp")},
		"tls, loopback host":    {mode: "tls", target: cluster(hostOf("127.0.0.1"), directOf(true), "tcp")},
		"tcp, host with a port": {mode: "tcp", target: cluster(hostOf("10.0.0.5:80"), directOf(true), "tcp")},
		"tcp, no host":          {mode: "tcp", target: cluster(nil, directOf(true), "tcp")},
		// A type known only at apply: a cluster target takes an empty host
		// on a TCP service, so the plan goes on.
		"tcp, type unknown, empty host, direct_upstream": {mode: "tcp",
			target: hostTarget{id: "eu.proxy.example", unknownType: true, host: hostOf(""), direct: directOf(true), protocol: "tcp"}},
		"tcp, type unknown, empty host, no direct_upstream": {mode: "tcp",
			target: hostTarget{id: "eu.proxy.example", unknownType: true, host: hostOf(""), protocol: "tcp"},
			want:   map[string]int{"Host not usable @ targets[0].host": hostError}},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			config := p.public(p.service(tc.mode, false, tc.target))
			if tc.mode == "tls" {
				config = p.set(config, "listen_port", tftypes.NewValue(tftypes.Number, 15443))
			}
			diags := p.validatedPlan(tftypes.NewValue(p.typ, nil), config, config)
			checkPlanDiagnostics(t, diags, tc.want)
			// NetBird requires direct_upstream on a cluster target in
			// every mode, so the L4 "no effect" warning would be one the
			// configuration could not act on.
			for _, d := range diags {
				if d.Summary == "direct_upstream has no effect in this mode" {
					t.Errorf("unexpected warning on a cluster target: %s", diagnosticAt(d))
				}
			}
		})
	}
}

// Test_reverseProxyService_updateClusterTarget runs Update against a stub
// that reads the PUT it gets: a cluster target's host goes out as planned,
// and one without direct_upstream (an imported service, say) is refused
// before the PUT, as NetBird would refuse it quoting the host. A host the
// plan still holds unknown is refused too: the request would leave it out
// and NetBird would store none.
func Test_reverseProxyService_updateClusterTarget(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		mode    string
		target  hostTarget
		refused string
	}{
		"tcp, host with a port": {mode: "tcp", target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("secret.example:8443"), direct: directOf(true), protocol: "tcp"}},
		"udp, host":             {mode: "udp", target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.8"), direct: directOf(true), protocol: "udp"}},
		"tls, loopback host":    {mode: "tls", target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("127.0.0.1"), direct: directOf(true), protocol: "tcp"}},
		"no direct_upstream": {mode: "tcp", target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("secret.example"), protocol: "tcp"},
			refused: "Cluster target needs direct_upstream"},
		"host not known": {mode: "tcp", target: hostTarget{id: "eu.proxy.example", targetType: "cluster", unknownHost: true, direct: directOf(true), protocol: "tcp"},
			refused: "Host not known"},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			var sent []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targets := `[]`
				if r.Method == http.MethodPut {
					var req struct {
						Targets json.RawMessage `json:"targets"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Error(err)
					}
					if err := json.Unmarshal(req.Targets, &sent); err != nil {
						t.Error(err)
					}
					targets = string(req.Targets)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"`+tc.mode+`","listen_port":15439,`+
					`"terminated":false,"targets":`+targets+`,"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			state := p.service(tc.mode, true)
			plan := p.service(tc.mode, true, tc.target)
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			recordedUpdate(t, r, ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused == "" {
				if resp.Diagnostics.HasError() || len(sent) != 1 {
					t.Fatalf("expected the update sent once, found %v and %v", sent, resp.Diagnostics)
				}
				if host, _ := sent[0]["host"].(string); host != *tc.target.host {
					t.Errorf("expected the PUT to carry host %q, found %v", *tc.target.host, sent[0]["host"])
				}
				return
			}
			if sent != nil || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != tc.refused {
				t.Fatalf("expected %q before the PUT, found PUT %v and %v", tc.refused, sent, resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Detail(), "secret") {
					t.Errorf("the host must not be repeated: %s", d.Detail())
				}
			}
		})
	}
}

// Test_reverseProxyService_omittedHostAdopted: a configuration that leaves
// the host of a subnet or cluster target out plans the host the same target
// has, so an update does not send an empty one. The same target is the one
// with the same target_type and target_id at any position (#221), where that
// pair occurs once among the current targets and once in the configuration:
// several targets of one cluster or subnet share it, and taking a host by
// position would move a backend to another path. With the pair repeated the
// plan warns ("Host needed", at the index only) and leaves the host unknown:
// the plan may be the first one of a replacement, which plans against the
// current targets, and an in-place update refuses it before writing
// (Test_reverseProxyService_updateRefusesAmbiguousHost). Any other target plans "", as NetBird answers
// for no host; explicit "" is kept; a target_id or target_type not known yet
// plans the host unknown where it could still be adopted. A peer target's
// host stays the address NetBird looks up (unknown).
func Test_reverseProxyService_omittedHostAdopted(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	cluster := func(path, host string, port int) hostTarget {
		tg := hostTarget{id: "eu.proxy.example", targetType: "cluster", direct: directOf(true), path: hostOf(path), port: port}
		if host != "" {
			tg.host = hostOf(host)
		}
		return tg
	}
	tcpCluster := func(id, host string) hostTarget {
		tg := hostTarget{id: id, targetType: "cluster", direct: directOf(true), protocol: "tcp"}
		if host != "" {
			tg.host = hostOf(host)
		}
		return tg
	}
	subnet := func(path, host string) hostTarget {
		tg := hostTarget{id: "res1", targetType: "subnet", path: hostOf(path)}
		if host != "" {
			tg.host = hostOf(host)
		}
		return tg
	}
	type want struct {
		host    *string // nil: not known
		refused bool    // "Host needed" warned at this index
	}
	known := func(h string) want { return want{host: hostOf(h)} }
	unknown := want{}
	for name, tc := range map[string]struct {
		mode           string
		create         bool
		stored, config []hostTarget
		want           map[int]want
	}{
		"tcp cluster, same target": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{tcpCluster("eu.proxy.example", "")},
			want:   map[int]want{0: known("10.0.0.8")}},
		"tcp cluster, another cluster": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{tcpCluster("us.proxy.example", "")},
			want:   map[int]want{0: known("")}},
		"tcp cluster, explicit empty host": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{func() hostTarget { tg := tcpCluster("eu.proxy.example", ""); tg.host = hostOf(""); return tg }()},
			want:   map[int]want{0: known("")}},
		"tcp cluster, created without a host": {mode: "tcp", create: true,
			config: []hostTarget{tcpCluster("eu.proxy.example", "")},
			want:   map[int]want{0: known("")}},
		"udp cluster, created without a host": {mode: "udp", create: true,
			config: []hostTarget{func() hostTarget { tg := tcpCluster("eu.proxy.example", ""); tg.protocol = "udp"; return tg }()},
			want:   map[int]want{0: known("")}},
		// The type changes, the ID stays: another target.
		"subnet to cluster, same ID": {mode: "tcp",
			stored: []hostTarget{{id: "eu.proxy.example", targetType: "subnet", host: hostOf("10.0.0.8"), protocol: "tcp"}},
			config: []hostTarget{tcpCluster("eu.proxy.example", "")},
			want:   map[int]want{0: known("")}},
		// Each target its own host, not the first one's.
		"two clusters, the second keeps its own host": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8"), tcpCluster("us.proxy.example", "10.0.0.9")},
			config: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8"), tcpCluster("us.proxy.example", "")},
			want:   map[int]want{1: known("10.0.0.9")}},
		// #221: a target keeps its host wherever it moves.
		"two clusters, reordered": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8"), tcpCluster("us.proxy.example", "10.0.0.9")},
			config: []hostTarget{tcpCluster("us.proxy.example", ""), tcpCluster("eu.proxy.example", "")},
			want:   map[int]want{0: known("10.0.0.9"), 1: known("10.0.0.8")}},
		"a subnet moved behind a new cluster": {mode: "http",
			stored: []hostTarget{subnet("/a", "192.168.10.5")},
			config: []hostTarget{cluster("/c", "192.168.10.7", 0), subnet("/a", "")},
			want:   map[int]want{1: known("192.168.10.5")}},
		"tcp cluster, target_id not known, the cluster at another index": {mode: "tcp",
			stored: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5"), protocol: "tcp"}, tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{func() hostTarget { tg := tcpCluster("", ""); tg.unknownID = true; return tg }()},
			want:   map[int]want{0: unknown}},
		"single target, port changed": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 8080)},
			config: []hostTarget{cluster("/a", "", 8081)},
			want:   map[int]want{0: known("192.168.10.5")}},
		// Round 2: several targets of one cluster share type and ID, so a
		// position says nothing.
		"one cluster on two paths, reordered": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0), cluster("/b", "192.168.10.6", 0)},
			config: []hostTarget{cluster("/b", "", 0), cluster("/a", "", 0)},
			want:   map[int]want{0: {refused: true}, 1: {refused: true}}},
		"one cluster on two paths, the first removed": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0), cluster("/b", "192.168.10.6", 0)},
			config: []hostTarget{cluster("/b", "", 0)},
			want:   map[int]want{0: {refused: true}}},
		"one cluster, a target inserted in front": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0)},
			config: []hostTarget{cluster("/c", "192.168.10.7", 0), cluster("/a", "", 0)},
			want:   map[int]want{1: {refused: true}}},
		"one subnet on two paths, reordered": {mode: "http",
			stored: []hostTarget{subnet("/a", "192.168.10.5"), subnet("/b", "192.168.10.6")},
			config: []hostTarget{subnet("/b", ""), subnet("/a", "")},
			want:   map[int]want{0: {refused: true}, 1: {refused: true}}},
		"one cluster on two paths, hosts set": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0), cluster("/b", "192.168.10.6", 0)},
			config: []hostTarget{cluster("/b", "192.168.10.6", 0), cluster("/a", "192.168.10.5", 0)},
			want:   map[int]want{0: known("192.168.10.6"), 1: known("192.168.10.5")}},
		// Not known yet: adopted or not once known, so unknown for now.
		"tcp cluster, target_id not known": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{func() hostTarget { tg := tcpCluster("", ""); tg.unknownID = true; return tg }()},
			want:   map[int]want{0: unknown}},
		"tcp cluster, target_type not known": {mode: "tcp",
			stored: []hostTarget{tcpCluster("eu.proxy.example", "10.0.0.8")},
			config: []hostTarget{func() hostTarget { tg := tcpCluster("eu.proxy.example", ""); tg.unknownType = true; return tg }()},
			want:   map[int]want{0: unknown}},
		"tcp cluster, target_id not known, a peer before": {mode: "tcp",
			stored: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5"), protocol: "tcp"}},
			config: []hostTarget{func() hostTarget { tg := tcpCluster("", ""); tg.unknownID = true; return tg }()},
			want:   map[int]want{0: known("")}},
		// Round 4: a target_id not known yet may repeat another target's
		// pair, which the final plan refuses to adopt from: the host stays
		// unknown wherever that can happen, at a new index and next to it.
		"one cluster, a new target whose target_id is not known": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0)},
			config: []hostTarget{cluster("/a", "192.168.10.5", 0), func() hostTarget { tg := cluster("/b", "", 0); tg.unknownID = true; return tg }()},
			want:   map[int]want{1: unknown}},
		"one cluster, a neighbour whose target_id is not known": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0)},
			config: []hostTarget{func() hostTarget { tg := cluster("/b", "192.168.10.6", 0); tg.unknownID = true; return tg }(), cluster("/a", "", 0)},
			want:   map[int]want{1: unknown}},
		"one cluster, a neighbour of another type whose target_id is not known": {mode: "http",
			stored: []hostTarget{cluster("/a", "192.168.10.5", 0)},
			config: []hostTarget{cluster("/a", "", 0), func() hostTarget {
				tg := subnet("/b", "192.168.10.6")
				tg.unknownID = true
				return tg
			}()},
			want: map[int]want{0: known("192.168.10.5")}},
		"tcp cluster created, target_id not known": {mode: "tcp", create: true,
			config: []hostTarget{func() hostTarget { tg := tcpCluster("", ""); tg.unknownID = true; return tg }()},
			want:   map[int]want{0: known("")}},
		"peer": {mode: "http",
			stored: []hostTarget{{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}},
			config: []hostTarget{{id: "peer1", targetType: "peer"}},
			want:   map[int]want{0: unknown}},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			state := tftypes.NewValue(p.typ, nil)
			if !tc.create {
				state = p.service(tc.mode, true, tc.stored...)
			}
			config := p.set(p.service(tc.mode, false, tc.config...), "name", tftypes.NewValue(tftypes.String, "renamed"))
			if tc.mode == "tcp" || tc.mode == "udp" {
				config = p.set(config, "listen_port", tftypes.NewValue(tftypes.Number, 15470))
				if !tc.create {
					state = p.set(state, "listen_port", tftypes.NewValue(tftypes.Number, 15470))
				}
			}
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
			refused := map[int]bool{}
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Errorf("unexpected error: %s: %s", d.Summary, d.Detail)
					continue
				}
				if d.Summary != "Host needed" || d.Attribute == nil {
					continue
				}
				if strings.Contains(d.Detail, "192.168") {
					t.Errorf("the hosts must not be repeated: %s", d.Detail)
				}
				if steps := d.Attribute.Steps(); len(steps) > 1 {
					if i, ok := steps[1].(tftypes.ElementKeyInt); ok {
						refused[int(i)] = true
					}
				}
			}
			for i, w := range tc.want {
				if w.refused != refused[i] {
					t.Errorf("targets[%d]: expected refused %v, found %v", i, w.refused, resp.Diagnostics)
				}
			}
			planned, err := resp.PlannedState.Unmarshal(p.typ)
			if err != nil {
				t.Fatal(err)
			}
			for i, w := range tc.want {
				v, _, err := tftypes.WalkAttributePath(planned, tftypes.NewAttributePath().WithAttributeName("targets").WithElementKeyInt(i).WithAttributeName("host"))
				if err != nil {
					t.Fatal(err)
				}
				host, _ := v.(tftypes.Value)
				var got string
				switch {
				case w.refused:
					if host.IsKnown() {
						t.Errorf("targets[%d]: expected the host planned unknown, found %v", i, host)
					}
				case w.host != nil:
					if !host.IsKnown() || host.IsNull() || host.As(&got) != nil || got != *w.host {
						t.Errorf("targets[%d]: expected host %q planned, found %v", i, *w.host, host)
					}
				default:
					if host.IsKnown() {
						t.Errorf("targets[%d]: expected the host planned unknown, found %v", i, host)
					}
				}
			}
		})
	}
}

// Test_reverseProxyService_updateRefusesAmbiguousHost: an in-place update
// whose configuration leaves out the host of targets that share
// target_type and target_id stops before the PUT with the plan's warning as
// an error, at the indices only: nothing tells which current
// target each one is, and taking a host by position would move a backend
// to another path.
func Test_reverseProxyService_updateRefusesAmbiguousHost(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targets := `[]`
		if r.Method == http.MethodPut {
			puts++
			var req struct {
				Targets json.RawMessage `json:"targets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			targets = string(req.Targets)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http",`+
			`"terminated":false,"targets":`+targets+`,"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
	cluster := func(path string, host *string, unknownHost bool) hostTarget {
		return hostTarget{id: "eu.proxy.example", targetType: "cluster", direct: directOf(true), path: hostOf(path), host: host, unknownHost: unknownHost}
	}
	subnet := func(path string, host *string, unknownHost bool) hostTarget {
		return hostTarget{id: "res1", targetType: "subnet", path: hostOf(path), host: host, unknownHost: unknownHost}
	}
	for name, tc := range map[string]struct {
		state, config, plan tftypes.Value
		want                []string
	}{
		"reordered": {
			state:  p.service("http", true, cluster("/a", hostOf("192.168.10.5"), false), cluster("/b", hostOf("192.168.10.6"), false)),
			config: p.service("http", false, cluster("/b", nil, false), cluster("/a", nil, false)),
			plan:   p.service("http", true, cluster("/b", nil, true), cluster("/a", nil, true)),
			want:   []string{"targets[0].host", "targets[1].host"},
		},
		// Round 4: hosts that ignore_changes keeps are known in the plan, so
		// they are not left out, whatever the configuration says.
		"hosts kept by ignore_changes": {
			state:  p.service("http", true, cluster("/a", hostOf("192.168.10.5"), false), cluster("/b", hostOf("192.168.10.6"), false)),
			config: p.service("http", false, cluster("/a", nil, false), cluster("/b", nil, false)),
			plan:   p.service("http", true, cluster("/a", hostOf("192.168.10.5"), false), cluster("/b", hostOf("192.168.10.6"), false)),
		},
		// ignore_changes keeps targets[0]'s subnet type and ID in the plan,
		// while the configuration names a host target: the plan's targets
		// are the ones judged.
		"type and ID kept by ignore_changes": {
			state:  p.service("http", true, subnet("/a", hostOf("192.168.10.5"), false), subnet("/b", hostOf("192.168.10.6"), false)),
			config: p.service("http", false, hostTarget{id: "res2", targetType: "host"}),
			plan:   p.service("http", true, subnet("", nil, true)),
			want:   []string{"targets[0].host"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts = 0
			state, config, plan := tc.state, tc.config, tc.plan
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			recordedUpdate(t, r, ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: config},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if wantPuts := map[bool]int{true: 0, false: 1}[len(tc.want) > 0]; puts != wantPuts {
				t.Errorf("expected %d PUTs, found %d", wantPuts, puts)
			}
			at := map[string]bool{}
			for _, d := range resp.Diagnostics.Errors() {
				wp, ok := d.(diag.DiagnosticWithPath)
				if d.Summary() != "Host needed" || !ok {
					t.Errorf("unexpected error: %s: %s", d.Summary(), d.Detail())
					continue
				}
				if strings.Contains(d.Detail(), "192.168") {
					t.Errorf("the hosts must not be repeated: %s", d.Detail())
				}
				at[wp.Path().String()] = true
			}
			for _, w := range tc.want {
				if !at[w] {
					t.Errorf("expected Host needed at %s, found %v", w, resp.Diagnostics)
				}
			}
			if len(at) != len(tc.want) {
				t.Errorf("expected Host needed at %v only, found %v", tc.want, at)
			}
		})
	}
}
