//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// routingPlan expects the plan of netbird_reverse_proxy_service.s to update
// it in place, or to be empty.
type routingPlan struct {
	t          *testing.T
	wantChange bool
}

func (r routingPlan) CheckPlan(ctx context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	for _, rc := range req.Plan.ResourceChanges {
		if rc.Address != "netbird_reverse_proxy_service.s" {
			continue
		}
		before, _ := rc.Change.Before.(map[string]any)
		after, _ := rc.Change.After.(map[string]any)
		a, _ := json.Marshal(before["targets"])
		b, _ := json.Marshal(after["targets"])
		r.t.Logf("plan %v, refreshed targets=%s, planned targets=%s", rc.Change.Actions, a, b)
		if r.wantChange {
			testExpectUpdateInPlace(rc.Address).CheckPlan(ctx, req, resp)
		} else {
			plancheck.ExpectEmptyPlan().CheckPlan(ctx, req, resp)
		}
		return
	}
	resp.Error = fmt.Errorf("service absent from plan")
}

// hostEchoBackend starts an nginx container named backend on the NetBird
// network that answers each request with the Host header it got, and returns
// its IP address.
func hostEchoBackend(t *testing.T, env *e2eStack) string {
	t.Helper()
	ctx := context.Background()
	network := env.srv.NetworkName()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image:    "nginx:alpine",
		Networks: []string{network}, NetworkAliases: map[string][]string{network: {"backend"}},
		Cmd:        []string{"sh", "-c", `echo 'server { listen 8080; listen 80; location / { default_type text/plain; return 200 "$http_host"; } }' > /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'`},
		WaitingFor: wait.ForLog("start worker process"),
	}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctr.Terminate(context.Background()) })
	ip, err := ctr.ContainerIP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}

// expectUpstreamHost requests the service through the proxy until the backend
// answers with the Host header expect.
func expectUpstreamHost(t *testing.T, env *e2eStack, domain, expect string) {
	t.Helper()
	var status int
	var body string
	var err error
	for start := time.Now(); time.Since(start) < 15*time.Second; time.Sleep(250 * time.Millisecond) {
		status, body, err = env.proxy.HTTPSGet(context.Background(), domain, "/check", nil)
		if status == 200 && err == nil && body == expect {
			t.Logf("proxy GET, nginx received Host %q", body)
			return
		}
	}
	t.Fatalf("want upstream Host %q, got status %d body %.180q err %v", expect, status, body, err)
}

// Test_ReverseProxyService_RoutingOrder (#137, review of #226): two enabled
// HTTP subnet targets on path /, reversed through the API. A reversal that
// routes alike keeps the stored order and plans nothing; any other plans an
// update that restores the order. Where host0 and host1 are set, the Host
// header the backend gets through the proxy (pass_host_header = false) is
// checked in both orders: NetBird keeps the spelling of an IPv6 address, so
// another spelling is another upstream, and a bracketed host is the bare one.
func Test_ReverseProxyService_RoutingOrder(t *testing.T) {
	ctx := context.Background()
	cluster := testRequireProxyCluster(t)
	env := mustE2E()
	id := e2eResourceSubnetID()
	ip := hostEchoBackend(t, env)
	mapped := "::ffff:" + ip
	expanded := netip.MustParseAddr(mapped).StringExpanded()
	const addr = "netbird_reverse_proxy_service.s"
	type testCase struct {
		name, first, second, opt0, opt1 string
		port                            int
		wantChange                      bool
		host0, host1                    string
	}
	for _, tc := range []testCase{
		{"mappedIPv6", expanded, mapped, "direct_upstream=true", "direct_upstream=true", 8080, true, "[" + expanded + "]:8080", "[" + mapped + "]:8080"},
		{"mappedDefault", expanded, mapped, "direct_upstream=true", "direct_upstream=true", 80, true, "[" + expanded + "]", "[" + mapped + "]"},
		{"IPv6", "FD00:0::1", "fd00::1", "", "", 8080, true, "", ""},
		{"bracketIPv6", "[" + mapped + "]", mapped, "direct_upstream=true", "direct_upstream=true", 8080, false, "[" + mapped + "]:8080", "[" + mapped + "]:8080"},
		{"hostname", "[backend]", "backend", "direct_upstream=true", "direct_upstream=true", 8080, false, "backend:8080", "backend:8080"},
		{"hostDefault", "[backend]", "backend", "direct_upstream=true", "direct_upstream=true", 0, false, "backend", "backend"},
		{"sessionSetUnset", "backend", "backend", `session_idle_timeout="2m"`, "", 8080, false, "", ""},
		{"sessionSetZero", "backend", "backend", `session_idle_timeout="2m"`, `session_idle_timeout="0s"`, 8080, false, "", ""},
		{"sessionBoth", "backend", "backend", `session_idle_timeout="2m"`, `session_idle_timeout="90s"`, 8080, false, "", ""},
		{"sessionWithDirect", "backend", "backend", `direct_upstream=true,session_idle_timeout="2m"`, "direct_upstream=true", 8080, false, "backend:8080", "backend:8080"},
		{"requestTimeout", "backend", "backend", `request_timeout="2m"`, `request_timeout="90s"`, 8080, true, "", ""},
		{"sessionVersusDefault", "backend", "backend", `session_idle_timeout="2m0s"`, "", 8080, false, "", ""},
		{"sessionAndTimeout", "backend", "backend", `request_timeout="2m",session_idle_timeout="1m"`, `request_timeout="2m"`, 8080, false, "", ""},
		{"differentPort", "backend", "backend", "", "", 8080, true, "", ""},
		{"direct", "backend", "backend", "direct_upstream=true", "", 8080, true, "", ""},
		{"pathRewrite", "backend", "backend", `path_rewrite="preserve"`, "", 8080, true, "", ""},
		{"skipTLS", "backend", "backend", "skip_tls_verify=true", "", 8080, true, "", ""},
		{"headers", "backend", "backend", `custom_headers={X-Review="one"}`, `custom_headers={X-Review="two"}`, 8080, true, "", ""},
		{"differentHost", "fd00::1", "fd00::2", "", "", 8080, true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := "r" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			domain := n + "." + cluster.Address
			var svcID string
			target := func(host, opts string, second bool) string {
				port := tc.port
				if tc.name == "differentPort" && second {
					port++
				}
				protocol := "http"
				if tc.name == "skipTLS" {
					protocol = "https"
				}
				if opts != "" {
					opts = ",options={" + opts + "}"
				}
				return fmt.Sprintf(`{target_id=%q, target_type="subnet",host=%q,port=%d,protocol=%q,enabled=true,path="/",access_action="inherit"%s}`, id, host, port, protocol, opts)
			}
			conf := fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
 name=%q
 domain=%q
 mode="http"
 enabled=true
 pass_host_header=false
 auth={}
 targets=[%s,%s]
}`, n, domain, target(tc.first, tc.opt0, false), target(tc.second, tc.opt1, true))
			observe := func(rev bool) {
				svc, err := testClient().ReverseProxyServices.Get(ctx, svcID)
				if err != nil {
					t.Fatal(err)
				}
				if len(svc.Targets) != 2 {
					t.Fatal("target count")
				}
				var m ReverseProxyServiceModel
				if d := reverseProxyServiceAPIToTerraform(ctx, svc, &m); d.HasError() {
					t.Fatal(d)
				}
				var live []ReverseProxyServiceTargetModel
				if d := m.Targets.ElementsAs(ctx, &live, false); d.HasError() {
					t.Fatal(d)
				}
				t.Logf("swapsRouting=%t want=%t", swapsRouting(live, map[int]int{0: 1, 1: 0}), tc.wantChange)
				targets, _ := json.Marshal(svc.Targets)
				t.Logf("NetBird GET reversed=%v %s", rev, targets)
				if tc.host0 != "" {
					want := tc.host1
					if rev {
						want = tc.host0
					}
					expectUpstreamHost(t, env, domain, want)
				}
			}
			resource.Test(t, resource.TestCase{
				PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &svcID),
				Steps: []resource.TestStep{
					{Config: conf, Check: testRecordID(addr, &svcID)},
					{PreConfig: func() {
						observe(false)
						if err := changeServiceOutside(ctx, svcID, func(req *api.ServiceRequest) { slices.Reverse(*req.Targets) }); err != nil {
							t.Fatal(err)
						}
						observe(true)
					}, Config: conf, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{routingPlan{t, tc.wantChange}}}},
				},
			})
		})
	}
}

// Test_ReverseProxyService_SessionIdleTimeoutDrift: a session_idle_timeout
// changed through the API on one of two targets sharing an endpoint shows on
// refresh, the unchanged target keeps its configured spellings, and an
// update restores the configured values, after which the plan is empty.
func Test_ReverseProxyService_SessionIdleTimeoutDrift(t *testing.T) {
	ctx := context.Background()
	cluster := testRequireProxyCluster(t)
	const addr = "netbird_reverse_proxy_service.s"
	n := "d" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	var svcID string
	conf := fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
 name=%[1]q
 domain="%[1]s.%[2]s"
 mode="http"
 auth={}
 targets=[
  {target_id=%[3]q,target_type="subnet",host="backend",port=8080,protocol="http",path="/",options={request_timeout="2m",session_idle_timeout="5m"}},
  {target_id=%[3]q,target_type="subnet",host="backend",port=8080,protocol="http",path="/",options={request_timeout="90s",session_idle_timeout="2m"}}
 ]
}`, n, cluster.Address, e2eResourceSubnetID())
	resource.Test(t, resource.TestCase{
		PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &svcID),
		Steps: []resource.TestStep{
			{Config: conf, Check: testRecordID(addr, &svcID)},
			{PreConfig: func() {
				if err := changeServiceOutside(ctx, svcID, func(req *api.ServiceRequest) {

					(*req.Targets)[0].Options.SessionIdleTimeout = valPtr("7m")
				}); err != nil {
					t.Fatal(err)
				}
			}, RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "targets.0.options.request_timeout", "2m0s"),
				resource.TestCheckResourceAttr(addr, "targets.0.options.session_idle_timeout", "7m0s"),
				resource.TestCheckResourceAttr(addr, "targets.1.options.request_timeout", "90s"),
				resource.TestCheckResourceAttr(addr, "targets.1.options.session_idle_timeout", "2m"))},
			{Config: conf, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{routingPlan{t, true}}}, Check: func(*terraform.State) error {
				svc, err := testClient().ReverseProxyServices.Get(ctx, svcID)
				if err != nil {
					return err
				}
				if *svc.Targets[0].Options.RequestTimeout != "2m0s" || *svc.Targets[0].Options.SessionIdleTimeout != "5m0s" {
					return fmt.Errorf("timeouts did not converge")
				}
				return nil
			}},
			{Config: conf, PlanOnly: true},
		},
	})
}

// Test_ReverseProxyService_SharedEndpointDurationImport: an import of two
// targets sharing an endpoint has no stored spelling to keep, so it reads
// NetBird's 2m0s and 1m30s. The next plan updates them to the configured 2m
// and 90s, and after that apply the plan is empty.
func Test_ReverseProxyService_SharedEndpointDurationImport(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	const addr = "netbird_reverse_proxy_service.s"
	n := "i" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	var svcID string
	conf := fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
 name=%[1]q
 domain="%[1]s.%[2]s"
 mode="http"
 auth={}
 targets=[
  {target_id=%[3]q,target_type="peer",port=8080,protocol="http",path="/",options={request_timeout="2m"}},
  {target_id=%[3]q,target_type="peer",port=8080,protocol="http",path="/",enabled=false,options={request_timeout="90s"}}
 ]
}`, n, cluster.Address, peer)
	resource.Test(t, resource.TestCase{
		PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &svcID),
		Steps: []resource.TestStep{
			{Config: conf, PreConfig: func() {
				svc, err := testClient().ReverseProxyServices.Create(context.Background(), api.ServiceRequest{Name: n, Domain: n + "." + cluster.Address, Enabled: true, Mode: valPtr(api.ServiceRequestModeHttp), Auth: &api.ServiceAuthConfig{}, Targets: &[]api.ServiceTarget{
					{TargetType: "peer", TargetId: peer, Path: valPtr("/"), Port: 8080, Protocol: "http", Enabled: true, Options: &api.ServiceTargetOptions{RequestTimeout: valPtr("2m")}},
					{TargetType: "peer", TargetId: peer, Path: valPtr("/"), Port: 8080, Protocol: "http", Enabled: false, Options: &api.ServiceTargetOptions{RequestTimeout: valPtr("90s")}},
				}})
				if err != nil {
					t.Fatal(err)
				}
				svcID = svc.Id
			}, ResourceName: addr, ImportState: true, ImportStateKind: resource.ImportCommandWithID, ImportStateIdFunc: func(*terraform.State) (string, error) { return svcID, nil }, ImportStatePersist: true, ImportStateCheck: func(states []*terraform.InstanceState) error {
				if len(states) != 1 || states[0].Attributes["targets.0.options.request_timeout"] != "2m0s" || states[0].Attributes["targets.1.options.request_timeout"] != "1m30s" {
					return fmt.Errorf("unexpected import values")
				}
				t.Logf("imported %s %s", states[0].Attributes["targets.0.options.request_timeout"], states[0].Attributes["targets.1.options.request_timeout"])
				return nil
			}},
			{Config: conf, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{routingPlan{t, true}}}},
			{Config: conf, PlanOnly: true},
		},
	})
}
