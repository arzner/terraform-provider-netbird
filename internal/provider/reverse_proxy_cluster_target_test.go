package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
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
			checkPlanDiagnostics(t, p.validatedPlan(tftypes.NewValue(p.typ, nil), config, config), tc.want)
		})
	}
}

// Test_reverseProxyService_updateClusterTarget runs Update against a stub: a
// TCP cluster target's host goes out as NetBird takes it, and one without
// direct_upstream (an imported service, say) is refused before the PUT, as
// NetBird would refuse it quoting the host.
func Test_reverseProxyService_updateClusterTarget(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		target  hostTarget
		refused string
	}{
		"host with a port, direct_upstream": {target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("secret.example:8443"), direct: directOf(true), protocol: "tcp"}},
		"no direct_upstream": {target: hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("secret.example"), protocol: "tcp"},
			refused: "Cluster target needs direct_upstream"},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			puts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targets := `[]`
				if r.Method == http.MethodPut {
					puts++
					targets = `[{"target_id":"eu.proxy.example","target_type":"cluster","port":8080,"protocol":"tcp","enabled":true,"host":"` +
						*tc.target.host + `","options":{"direct_upstream":true}}]`
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"tcp","listen_port":15439,`+
					`"terminated":false,"targets":`+targets+`,"auth":{},"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`)
			}))
			defer srv.Close()
			r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
			state := p.service("tcp", true)
			plan := p.service("tcp", true, tc.target)
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.Update(ctx, resource.UpdateRequest{
				Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan},
				State: tfsdk.State{Schema: p.schema, Raw: state},
			}, &resp)
			if tc.refused == "" {
				if puts != 1 || resp.Diagnostics.HasError() {
					t.Errorf("expected the update sent once, found %d PUTs and %v", puts, resp.Diagnostics)
				}
				return
			}
			if puts != 0 || !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != tc.refused {
				t.Fatalf("expected %q before the PUT, found %d PUTs and %v", tc.refused, puts, resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Detail(), "secret") {
					t.Errorf("the host must not be repeated: %s", d.Detail())
				}
			}
		})
	}
}
