package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_reverseProxyService_updateGuardsChangedAfterPlan runs Update against a
// stub whose live service changed after the plan in one way or another. A
// settable value that is neither the one the plan was made from nor the
// planned one stops the update before the PUT; what NetBird resolves (the
// looked-up host of a peer target) and a change the server already made to
// the planned value do not. Targets pair by their endpoint, not by index.
func Test_reverseProxyService_updateGuardsChangedAfterPlan(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	target := func(id, host string, port int) string {
		return `{"target_id":"` + id + `","target_type":"peer","port":` + itoa(port) + `,"protocol":"http","enabled":true,` +
			`"access_action":"inherit","host":"` + host + `","path":"/` + id + `"}`
	}
	stored := []hostTarget{
		{id: "peer1", targetType: "peer", host: hostOf("100.64.0.1"), path: hostOf("/peer1")},
		{id: "peer2", targetType: "peer", host: hostOf("100.64.0.2"), path: hostOf("/peer2")},
	}
	for name, tc := range map[string]struct {
		live    string
		refused []string // the stale paths named, nil when sent
	}{
		"unchanged": {live: serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080))},
		"name already the planned one": {
			live: serviceJSON("renamed", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)),
		},
		"pass_host_header changed": {
			live:    serviceJSON("svc", "true", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)),
			refused: []string{"pass_host_header"},
		},
		"a target's port changed": {
			live:    serviceJSON("svc", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 9090)),
			refused: []string{"targets"},
		},
		"targets answered in another order": {
			live: serviceJSON("svc", "false", target("peer2", "100.64.0.2", 8080)+","+target("peer1", "100.64.0.1", 8080)),
		},
		"a peer moved to another address": {
			live: serviceJSON("svc", "false", target("peer1", "100.64.0.9", 8080)+","+target("peer2", "100.64.0.2", 8080)),
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					puts++
					_, _ = io.WriteString(w, serviceJSON("renamed", "false", target("peer1", "100.64.0.1", 8080)+","+target("peer2", "100.64.0.2", 8080)))
					return
				}
				_, _ = io.WriteString(w, tc.live)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			state := p.set(p.service("http", true, stored...), "proxy_cluster", tftypes.NewValue(tftypes.String, "example"))
			// An update plans the host the configuration leaves out unknown.
			planned := []hostTarget{stored[0], stored[1]}
			for i := range planned {
				planned[i].host, planned[i].unknownHost = nil, true
			}
			plan := p.set(p.set(p.service("http", true, planned...), "proxy_cluster", tftypes.NewValue(tftypes.String, "example")),
				"name", tftypes.NewValue(tftypes.String, "renamed"))
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.Update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused == nil {
				if puts != 1 || resp.Diagnostics.HasError() {
					t.Errorf("expected the update sent, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Reverse proxy service changed after the plan" {
				t.Fatalf("expected the update refused before the PUT, found %d PUTs and %v", puts, resp.Diagnostics)
			}
			for _, want := range tc.refused {
				if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "- "+want) {
					t.Errorf("expected %s named, found %s", want, resp.Diagnostics.Errors()[0].Detail())
				}
			}
		})
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// serviceJSON is a service with a name, pass_host_header and targets.
func serviceJSON(name, passHostHeader, targets string) string {
	return fmt.Sprintf(`{"id":"s1","name":%q,"domain":"svc.example","enabled":true,"mode":"http","terminated":false,`+
		`"pass_host_header":%s,"rewrite_redirects":false,"private":false,"port_auto_assigned":false,"proxy_cluster":"example",`+
		`"targets":[%s],"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`, name, passHostHeader, targets)
}

// refreshedServiceState is state as a refresh against r's server leaves it,
// the state a plan starts from: Update compares the live service with it
// (the changed-after-plan guard), so a fixture state the stub does not hold
// would read as changed after the plan.
func refreshedServiceState(t *testing.T, r *ReverseProxyService, sch schema.Schema, state tftypes.Value) tftypes.Value {
	t.Helper()
	resp := resource.ReadResponse{State: tfsdk.State{Schema: sch, Raw: state}}
	r.Read(context.Background(), resource.ReadRequest{State: tfsdk.State{Schema: sch, Raw: state}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("refresh: %v", resp.Diagnostics)
	}
	return resp.State.Raw
}

// liveTarget is a target of the stub's live service.
type liveTarget struct {
	id, path, action, host, timeout string
	targetType                      string // peer when empty
	direct                          bool
	port                            int
	disabled                        bool
	headers                         map[string]string
}

func liveTargetsJSON(targets ...liveTarget) string {
	var out []string
	for _, t := range targets {
		port := t.port
		if port == 0 {
			port = 8080
		}
		host := t.host
		if host == "" {
			host = "100.64.0.1"
		}
		action := t.action
		if action == "" {
			action = "inherit"
		}
		var opts []string
		if t.timeout != "" {
			opts = append(opts, `"request_timeout":"`+t.timeout+`"`)
		}
		if t.direct {
			opts = append(opts, `"direct_upstream":true`)
		}
		if t.headers != nil {
			h, _ := json.Marshal(t.headers)
			opts = append(opts, `"custom_headers":`+string(h))
		}
		options := ""
		if len(opts) > 0 {
			options = `,"options":{` + strings.Join(opts, ",") + `}`
		}
		targetType := t.targetType
		if targetType == "" {
			targetType = "peer"
		}
		out = append(out, `{"target_id":"`+t.id+`","target_type":"`+targetType+`","port":`+itoa(port)+`,"protocol":"http","enabled":`+
			strconv.FormatBool(!t.disabled)+`,"access_action":"`+action+`","host":"`+host+`","path":"`+t.path+`"`+options+`}`)
	}
	return strings.Join(out, ",")
}

// Test_reverseProxyService_guardComparesTargetsAsNetBirdDoes: the guard
// compares the targets the way the resource and NetBird identify them: the
// target that serves a path is the last enabled one there, so a reversed
// order on a shared path is a change, one across paths is not; access_action
// is NetBird's per path; targets that share an endpoint compare as a group
// of their own; durations compare by length; the legacy mode "" is HTTP; and
// the looked-up host of a peer target is left to the kept-host check.
func Test_reverseProxyService_guardComparesTargetsAsNetBirdDoes(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	at := func(id, path string) hostTarget {
		return hostTarget{id: id, targetType: "peer", host: hostOf("100.64.0.1"), path: hostOf(path), action: "inherit"}
	}
	withTimeout := func(tg hostTarget, timeout string) hostTarget { tg.requestTimeout = timeout; return tg }
	disabled := func(tg hostTarget) hostTarget { tg.disabled = true; return tg }
	withHeaders := func(tg hostTarget, h map[string]string) hostTarget { tg.headers = h; return tg }
	planOf := func(tgs ...hostTarget) []hostTarget {
		// An update plans the computed host unknown.
		out := make([]hostTarget, len(tgs))
		for i, tg := range tgs {
			tg.host, tg.unknownHost = nil, true
			out[i] = tg
		}
		return out
	}
	for name, tc := range map[string]struct {
		mode         string // "" for http
		stored, plan []hostTarget
		live         string
		refused      string // the summary, "" when sent
		stalePath    string // a path the guard must name
		noFreshState bool   // the plan was made without a refresh
		legacyEmpty  bool   // state and plan hold the legacy mode ""
	}{
		"targets on separate paths in another order": {
			stored: []hostTarget{at("peer1", "/a"), at("peer2", "/b")},
			live:   liveTargetsJSON(liveTarget{id: "peer2", path: "/b"}, liveTarget{id: "peer1", path: "/a"}),
		},
		"two enabled targets on one path reversed": {
			stored:  []hostTarget{at("peer1", "/shared"), at("peer2", "/shared")},
			live:    liveTargetsJSON(liveTarget{id: "peer2", path: "/shared"}, liveTarget{id: "peer1", path: "/shared"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets",
		},
		// The last enabled target serves the path: swapping two that share
		// an endpoint changes the timeout it is served with.
		"a group sharing an endpoint in another order": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "1m"), withTimeout(at("peer1", "/dup"), "3m"), at("peer3", "/c")},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "1m0s"},
				liveTarget{id: "peer3", path: "/c"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets (which target serves a path)",
		},
		"a group sharing an endpoint, disabled one reordered": {
			stored: []hostTarget{disabled(withTimeout(at("peer1", "/dup"), "1m")), withTimeout(at("peer1", "/dup"), "3m")},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"},
				liveTarget{id: "peer1", path: "/dup", timeout: "1m0s", disabled: true}),
		},
		// The plan drops /gone and keeps /stay with an explicit action, which
		// NetBird takes; /gone got an action meanwhile, which the PUT drops.
		"a path the plan drops got an action": {
			stored:  []hostTarget{at("peer1", "/stay"), at("peer2", "/gone")},
			plan:    []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/stay"), unknownHost: true, action: "inherit"}},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/stay"}, liveTarget{id: "peer2", path: "/gone", action: "block"}),
			refused: "Reverse proxy service changed after the plan",
		},
		// The same with the dropped path's target disabled: it serves
		// nothing, so only the action of the path tells.
		"a path the plan drops got an action, its target disabled": {
			stored:  []hostTarget{at("peer1", "/stay"), disabled(at("peer2", "/gone"))},
			plan:    []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/stay"), unknownHost: true, action: "inherit"}},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/stay"}, liveTarget{id: "peer2", path: "/gone", action: "block", disabled: true}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[1].access_action",
		},
		// The action of each target, not only of the first one on a path.
		"the second target on a path got an action": {
			stored:  []hostTarget{disabled(at("peer1", "/p")), at("peer2", "/p")},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/p", disabled: true}, liveTarget{id: "peer2", path: "/p", action: "block"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[1].access_action",
		},
		// Round 3. A left-out action exempts that leaf only: the disabled
		// member's timeout changed and the PUT would restore it.
		"a group with left-out actions, a member's timeout changed": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "2m"), disabled(withTimeout(at("peer1", "/dup"), "1m"))},
			plan: []hostTarget{
				{id: "peer1", targetType: "peer", path: hostOf("/dup"), unknownHost: true, unknownAction: true, requestTimeout: "2m"},
				{id: "peer1", targetType: "peer", path: hostOf("/dup"), unknownHost: true, unknownAction: true, requestTimeout: "1m", disabled: true},
			},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "2m0s"},
				liveTarget{id: "peer1", path: "/dup", timeout: "4m0s", disabled: true}),
			refused: "Reverse proxy service changed after the plan",
		},
		// A target the plan removes must hold its prior values: the removal
		// would discard the action it got meanwhile.
		"a removed target got an action": {
			stored:  []hostTarget{at("peer1", "/p"), disabled(at("peer2", "/p"))},
			plan:    []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit"}},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/p"}, liveTarget{id: "peer2", path: "/p", action: "block", disabled: true}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[1].access_action",
		},
		// The plan moves the path from A to B and raises B's timeout; the
		// server made the switch only. Each target holds its own prior or
		// planned values.
		"the serving target switched, its timeout not yet": {
			stored: []hostTarget{withTimeout(at("peer1", "/p"), "1m"), disabled(withTimeout(at("peer2", "/p"), "2m"))},
			plan: []hostTarget{
				{id: "peer1", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit", requestTimeout: "1m", disabled: true},
				{id: "peer2", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit", requestTimeout: "3m"},
			},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/p", timeout: "1m0s", disabled: true},
				liveTarget{id: "peer2", path: "/p", timeout: "2m0s"}),
		},
		// Targets sharing an endpoint: each member holds its prior or planned
		// values, leaf by leaf, not the group as a whole.
		"a group sharing an endpoint, the plan done in part": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "2m"), disabled(withTimeout(at("peer1", "/dup"), "5m"))},
			plan: []hostTarget{
				{id: "peer1", targetType: "peer", path: hostOf("/dup"), unknownHost: true, action: "inherit", requestTimeout: "3m", pathRewrite: "preserve"},
				{id: "peer1", targetType: "peer", path: hostOf("/dup"), unknownHost: true, action: "inherit", requestTimeout: "5m", disabled: true},
			},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"},
				liveTarget{id: "peer1", path: "/dup", timeout: "5m0s", disabled: true}),
		},
		// Round 4. NetBird hands a path's old action to the first planned
		// target on the path, and only when that one leaves its own out
		// (preserveTargetAccessActions): here B sets inherit and takes
		// the path, so C's omission keeps nothing, and A's block is lost.
		"a removed target's action, the path's first planned target sets its own": {
			stored: []hostTarget{at("peer1", "/p")},
			plan: []hostTarget{
				{id: "peer2", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit"},
				{id: "peer3", targetType: "peer", path: hostOf("/p"), unknownHost: true, unknownAction: true, disabled: true},
			},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/p", action: "block"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[0].access_action",
		},
		// The same with C first: C takes A's action, as the plan leaves it
		// to the server.
		"a removed target's action, the path's first planned target leaves its own out": {
			stored: []hostTarget{at("peer1", "/p")},
			plan: []hostTarget{
				{id: "peer3", targetType: "peer", path: hostOf("/p"), unknownHost: true, unknownAction: true, disabled: true},
				{id: "peer2", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit"},
			},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/p", action: "block"}),
		},
		// A removal the server already made is the plan's own result.
		"a removed target already gone": {
			stored: []hostTarget{at("peer1", "/a"), at("peer2", "/b")},
			plan:   planOf(at("peer1", "/a")),
			live:   liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}),
		},
		// A removed target still there holds its prior values.
		"a removed target still there, changed": {
			stored:  []hostTarget{at("peer1", "/a"), withTimeout(at("peer2", "/b"), "1m")},
			plan:    planOf(at("peer1", "/a")),
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer2", path: "/b", timeout: "4m0s"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[1].options.request_timeout",
		},
		// Of the orders whose every leaf passes, one also keeps the target
		// that serves the path (the last enabled one, 1m in the plan and
		// live): the search must find that one, not stop at the first.
		"a group sharing an endpoint, only one order keeps the serving target": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "1m"), withTimeout(at("peer1", "/dup"), "2m"), withTimeout(at("peer1", "/dup"), "3m")},
			plan:   planOf(withTimeout(at("peer1", "/dup"), "3m"), withTimeout(at("peer1", "/dup"), "1m"), withTimeout(at("peer1", "/dup"), "1m")),
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "1m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"},
				liveTarget{id: "peer1", path: "/dup", timeout: "1m0s"}),
		},
		// Round 5. Prior and planned members of a group are not paired by
		// position: the plan keeps the enabled 2m target and drops the
		// disabled 1m one, whose timeout then changed on the server.
		"a group, the dropped member changed": {
			stored: []hostTarget{disabled(withTimeout(at("peer1", "/dup"), "1m")), withTimeout(at("peer1", "/dup"), "2m")},
			plan:   planOf(withTimeout(at("peer1", "/dup"), "2m")),
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "2m0s", disabled: true},
				liveTarget{id: "peer1", path: "/dup", timeout: "2m0s"}),
			refused: "Reverse proxy service changed after the plan",
		},
		// The same plan raises the survivor to 3m; the server removed only
		// the dropped member, and the survivor still has its 2m.
		"a group, the dropped member already gone": {
			stored: []hostTarget{disabled(withTimeout(at("peer1", "/dup"), "1m")), withTimeout(at("peer1", "/dup"), "2m")},
			plan:   planOf(withTimeout(at("peer1", "/dup"), "3m")),
			live:   liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "2m0s"}),
		},
		// Rule F for a kept target: A keeps /p with its action left out,
		// and B, inserted first on /p with its own, takes the path's
		// action, so A's own action must still be its prior one.
		"a kept target's action, a target inserted first on its path sets its own": {
			stored: []hostTarget{at("peer1", "/p")},
			plan: []hostTarget{
				{id: "peer2", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit", disabled: true},
				{id: "peer1", targetType: "peer", path: hostOf("/p"), unknownHost: true, unknownAction: true},
			},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/p", action: "block"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[1].access_action",
		},
		// A first on /p with its action left out takes the path's action,
		// whatever it is now.
		"a kept target's action, it stays first on its path": {
			stored: []hostTarget{at("peer1", "/p")},
			plan: []hostTarget{
				{id: "peer1", targetType: "peer", path: hostOf("/p"), unknownHost: true, unknownAction: true},
				{id: "peer2", targetType: "peer", path: hostOf("/p"), unknownHost: true, action: "inherit", disabled: true},
			},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/p", action: "block"}),
		},
		// The proxy matches paths by their bytes (target_resolver.go,
		// strings.HasPrefix): one in another Unicode form routes other
		// requests.
		"a path in another Unicode form": {
			stored:  []hostTarget{at("peer1", "/caf\u00e9")},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/cafe\u0301"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[0].path",
		},
		// The plan made after that change shows the path set back; the
		// server still holds the path the plan was made from.
		"a path in another Unicode form, planned back": {
			stored: []hostTarget{at("peer1", "/cafe\u0301")},
			plan:   planOf(at("peer1", "/caf\u00e9")),
			live:   liveTargetsJSON(liveTarget{id: "peer1", path: "/cafe\u0301"}),
		},
		// The host a subnet target is dialled at, by its bytes too.
		"a subnet host in another Unicode form": {
			stored:  []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("caf\u00e9.lan"), path: hostOf("/a"), action: "inherit"}},
			plan:    []hostTarget{{id: "res1", targetType: "subnet", host: hostOf("caf\u00e9.lan"), path: hostOf("/a"), action: "inherit"}},
			live:    liveTargetsJSON(liveTarget{id: "res1", targetType: "subnet", host: "cafe\u0301.lan", path: "/a"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[0].host",
		},
		// Each header on its own.
		"custom headers by key": {
			stored: []hostTarget{withHeaders(at("peer1", "/a"), map[string]string{"X-A": "a1", "X-B": "b1"})},
			plan: []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/a"), unknownHost: true, action: "inherit",
				headers: map[string]string{"X-A": "a2", "X-B": "b2"}}},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "a2", "X-B": "b1"}}),
		},
		// An ID is compared on its bytes: a target ID changed to another
		// Unicode form names another object for NetBird.
		"a target ID in another Unicode form": {
			stored:  []hostTarget{at("caf\u00e9", "/a")},
			live:    liveTargetsJSON(liveTarget{id: "cafe\u0301", path: "/a"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[0].target_id",
		},
		// Two cluster targets on one endpoint with left-out actions: the
		// host one got on the server is no leaf the plan leaves unknown.
		"cluster targets sharing an endpoint, a host changed": {
			stored: []hostTarget{
				{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.1"), direct: directOf(true), path: hostOf("/dup"), action: "inherit"},
				{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.2"), direct: directOf(true), path: hostOf("/dup"), action: "inherit", disabled: true},
			},
			plan: []hostTarget{
				{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.1"), direct: directOf(true), path: hostOf("/dup"), unknownAction: true},
				{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.2"), direct: directOf(true), path: hostOf("/dup"), unknownAction: true, disabled: true},
			},
			live: liveTargetsJSON(
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.1", direct: true, path: "/dup"},
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.9", direct: true, path: "/dup", disabled: true}),
			refused: "Reverse proxy service changed after the plan",
		},
		// More targets on one endpoint than the guard matches by trying every
		// order: refused, as no match can be proven.
		"seven targets sharing an endpoint": {
			stored:  []hostTarget{withTimeout(at("peer1", "/dup"), "1m"), withTimeout(at("peer1", "/dup"), "2m"), withTimeout(at("peer1", "/dup"), "3m"), withTimeout(at("peer1", "/dup"), "4m"), withTimeout(at("peer1", "/dup"), "5m"), withTimeout(at("peer1", "/dup"), "6m"), withTimeout(at("peer1", "/dup"), "7m")},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "1m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "2m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "4m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "5m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "6m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "7m0s"}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets (targets that share an endpoint)",
		},
		// Each option leaf holds its prior or its planned value.
		"options compared one by one": {
			stored: []hostTarget{withTimeout(at("peer1", "/a"), "1m")},
			plan: []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/a"), unknownHost: true, action: "inherit",
				requestTimeout: "2m", pathRewrite: "preserve"}},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"}),
		},
		"another target changes next to a group sharing an endpoint": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "1m"), withTimeout(at("peer1", "/dup"), "3m"), at("peer3", "/c")},
			live: liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "1m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"},
				liveTarget{id: "peer3", path: "/c", disabled: true}),
			refused: "Reverse proxy service changed after the plan", stalePath: "targets[2].enabled",
		},
		"durations by length": {
			stored: []hostTarget{withTimeout(at("peer1", "/dup"), "2m"), withTimeout(at("peer1", "/dup"), "3m")},
			live:   liveTargetsJSON(liveTarget{id: "peer1", path: "/dup", timeout: "2m0s"}, liveTarget{id: "peer1", path: "/dup", timeout: "3m0s"}),
		},
		"the action left out while it changed on the path": {
			stored: []hostTarget{at("peer1", "/p")},
			plan:   []hostTarget{{id: "peer1", targetType: "peer", path: hostOf("/p"), unknownHost: true, port: 8081, unknownAction: true}},
			live:   liveTargetsJSON(liveTarget{id: "peer1", path: "/p", action: "block"}),
		},
		"the legacy mode kept without a refresh": {
			stored:       []hostTarget{at("peer1", "/a")},
			live:         liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}),
			noFreshState: true, legacyEmpty: true,
		},
		// A known planned host (kept by ignore_changes) that is not the
		// address NetBird uses: the kept-host check refuses it (#197); the
		// guard leaves the looked-up host alone.
		"a kept host of a peer that moved": {
			stored:  []hostTarget{at("peer1", "/a")},
			plan:    []hostTarget{at("peer1", "/a")},
			live:    liveTargetsJSON(liveTarget{id: "peer1", path: "/a", host: "100.64.0.9"}),
			refused: "Host kept from another target",
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			mode := "http"
			liveMode := "http"
			if tc.legacyEmpty {
				mode = ""
			}
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				targets := "[" + tc.live + "]"
				if r.Method == http.MethodPut {
					// NetBird answers with the targets it was sent.
					puts++
					var sent struct {
						Targets json.RawMessage `json:"targets"`
					}
					if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
						t.Error(err)
					}
					targets = string(sent.Targets)
				}
				_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"`+liveMode+`","terminated":false,`+
					`"pass_host_header":false,"rewrite_redirects":false,"private":false,"port_auto_assigned":false,"proxy_cluster":"example",`+
					`"targets":`+targets+`,"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			stateValue := func(m string, tgs []hostTarget) tftypes.Value {
				v := p.set(p.public(p.service("http", true, tgs...)), "proxy_cluster", tftypes.NewValue(tftypes.String, "example"))
				return p.set(p.set(v, "access_groups", tftypes.NewValue(p.typ.AttributeTypes["access_groups"], []tftypes.Value{})),
					"mode", tftypes.NewValue(tftypes.String, m))
			}
			// The state the plan was made from: what a refresh read before
			// the change made outside, or, without a refresh (noFreshState),
			// what an earlier version wrote, such as the legacy mode "".
			state := stateValue(mode, tc.stored)
			planned := tc.plan
			if planned == nil {
				planned = planOf(tc.stored...)
			}
			plan := p.set(stateValue(mode, planned), "name", tftypes.NewValue(tftypes.String, "renamed"))
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.Update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused == "" {
				for _, d := range resp.Diagnostics.Errors() {
					t.Errorf("expected the update sent, found %s: %s", d.Summary(), d.Detail())
				}
				if puts != 1 {
					t.Errorf("expected one PUT, found %d", puts)
				}
				return
			}
			if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != tc.refused {
				t.Fatalf("expected %q before the PUT, found %d PUTs and %v", tc.refused, puts, resp.Diagnostics)
			}
			if tc.stalePath != "" && !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "- "+tc.stalePath) {
				t.Errorf("expected %s named, found %s", tc.stalePath, resp.Diagnostics.Errors()[0].Detail())
			}
		})
	}
}

// fakePrivate is a private state for the routing-bytes helpers.
type fakePrivate map[string][]byte

func (f fakePrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return f[key], nil
}

func (f fakePrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	if len(value) == 0 {
		delete(f, key)
	} else {
		f[key] = value
	}
	return nil
}

// Test_reverseProxyService_routingBytes: Terraform keeps state strings in
// NFC, so the routing values NetBird returned in another form are kept in
// the private state and put back, by their bytes, as what the plan was made
// from; a value since changed in the state is left as it is, and a service
// whose values are all in NFC keeps nothing.
func Test_reverseProxyService_routingBytes(t *testing.T) {
	ctx := context.Background()
	model := func(domain, targetPath string) ReverseProxyServiceModel {
		tg := ReverseProxyServiceTargetModel{
			TargetId: types.StringValue("peer1"), TargetType: types.StringValue("peer"), Path: types.StringValue(targetPath),
			Host: types.StringNull(), Port: types.Int64Value(8080), Protocol: types.StringValue("http"),
			Enabled: types.BoolValue(true), AccessAction: types.StringValue("inherit"),
			Options: types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes),
		}
		list, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), []ReverseProxyServiceTargetModel{tg})
		if d.HasError() {
			t.Fatal(d)
		}
		return ReverseProxyServiceModel{Domain: types.StringValue(domain), Targets: list}
	}
	pathOf := func(m ReverseProxyServiceModel) string {
		var targets []ReverseProxyServiceTargetModel
		m.Targets.ElementsAs(ctx, &targets, false)
		return targets[0].Path.ValueString()
	}
	private := fakePrivate{}
	if d := saveRoutingBytes(ctx, private, model("svc.example", "/caf\u00e9"), false); d.HasError() || len(private) != 0 {
		t.Fatalf("expected nothing kept for values in NFC, found %v and %v", private, d)
	}
	d := saveRoutingBytes(ctx, private, model("svc.example", "/cafe\u0301"), true)
	if d.WarningsCount() != 1 || len(private) != 1 {
		t.Fatalf("expected the path kept with one warning, found %v and %v", private, d)
	}
	// The state Terraform hands back holds the path in NFC.
	got, d := withRoutingBytes(ctx, model("svc.example", "/caf\u00e9"), private)
	if d.HasError() || pathOf(got) != "/cafe\u0301" {
		t.Errorf("expected the path put back by its bytes, found %q and %v", pathOf(got), d)
	}
	got, _ = withRoutingBytes(ctx, model("svc.example", "/other"), private)
	if pathOf(got) != "/other" {
		t.Errorf("expected a path changed since to stay, found %q", pathOf(got))
	}
	if d := saveRoutingBytes(ctx, private, model("svc.example", "/caf\u00e9"), false); d.HasError() || len(private) != 0 {
		t.Errorf("expected the key removed once every value is in NFC, found %v", private)
	}
}
