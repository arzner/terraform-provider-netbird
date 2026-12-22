//go:build e2e

package provider

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// expectServerTargets checks NetBird's targets of the service, in its order,
// as "type host request_timeout".
func expectServerTargets(id *string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		svc, err := testClient().ReverseProxyServices.Get(context.Background(), *id)
		if err != nil {
			return err
		}
		var got []string
		for _, tg := range svc.Targets {
			host, timeout := "", ""
			if tg.Host != nil {
				host = *tg.Host
			}
			if tg.Options != nil && tg.Options.RequestTimeout != nil {
				timeout = *tg.Options.RequestTimeout
			}
			got = append(got, fmt.Sprintf("%s %s %s", tg.TargetType, host, timeout))
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("expected NetBird to hold %q, found %q", want, got)
		}
		return nil
	}
}

// Test_ReverseProxyService_OutsideReorderKeepsValues (#221): a subnet and a
// cluster target whose configuration leaves the host out (#219) and spells
// request_timeout in its own way (#137), reversed through the API. The
// refresh reads them in NetBird's order, each with its own configured
// spelling, so the plan shows the reorder; the apply restores the configured
// order with each target's host kept, not the one at the same index, and the
// plan after it is empty.
func Test_ReverseProxyService_OutsideReorderKeepsValues(t *testing.T) {
	ctx := context.Background()
	cluster := testRequireProxyCluster(t)
	const addr = "netbird_reverse_proxy_service.s"
	n := "o" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	var svcID string
	conf := func(subnetHost, clusterHost string) string {
		return fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
 name=%[1]q
 domain="%[1]s.%[2]s"
 mode="http"
 auth={}
 targets=[
  {target_id=%[3]q,target_type="subnet",%[4]sport=8080,protocol="http",path="/a",options={request_timeout="2m"}},
  {target_id=%[2]q,target_type="cluster",%[5]sport=8080,protocol="http",path="/b",options={direct_upstream=true,request_timeout="90s"}}
 ]
}`, n, cluster.Address, e2eResourceSubnetID(), subnetHost, clusterHost)
	}
	withHosts := conf(`host="backend",`, `host="192.168.10.5",`)
	omitted := conf("", "")
	configured := []string{"subnet backend 2m0s", "cluster 192.168.10.5 1m30s"}
	resource.Test(t, resource.TestCase{
		PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &svcID),
		Steps: []resource.TestStep{
			{Config: withHosts, Check: resource.ComposeTestCheckFunc(testRecordID(addr, &svcID), expectServerTargets(&svcID, configured...))},
			// The hosts left out stay as stored: nothing to plan.
			{Config: omitted, PlanOnly: true},
			{PreConfig: func() {
				if err := changeServiceOutside(ctx, svcID, func(req *api.ServiceRequest) { slices.Reverse(*req.Targets) }); err != nil {
					t.Fatal(err)
				}
			}, RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "targets.0.target_type", "cluster"),
				resource.TestCheckResourceAttr(addr, "targets.0.host", "192.168.10.5"),
				resource.TestCheckResourceAttr(addr, "targets.0.options.request_timeout", "90s"),
				resource.TestCheckResourceAttr(addr, "targets.1.target_type", "subnet"),
				resource.TestCheckResourceAttr(addr, "targets.1.host", "backend"),
				resource.TestCheckResourceAttr(addr, "targets.1.options.request_timeout", "2m"))},
			{Config: omitted, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}},
				Check: resource.ComposeTestCheckFunc(
					expectServerTargets(&svcID, configured...),
					resource.TestCheckResourceAttr(addr, "targets.0.host", "backend"),
					resource.TestCheckResourceAttr(addr, "targets.1.host", "192.168.10.5"))},
			{Config: omitted, PlanOnly: true},
		},
	})
}

// Test_ReverseProxyService_OutsideReorderSharedEndpoint (#221): two targets
// on one endpoint, which only their options tell apart, reversed through the
// API. Each means what a stored target says, so the refresh keeps each one's
// configured spelling in NetBird's order; the apply restores the configured
// order. With the disabled one enabled as well, only the other still means
// what a stored target says and keeps its spelling; the changed one keeps
// NetBird's, and the apply converges too.
func Test_ReverseProxyService_OutsideReorderSharedEndpoint(t *testing.T) {
	ctx := context.Background()
	cluster := testRequireProxyCluster(t)
	const addr = "netbird_reverse_proxy_service.s"
	n := "e" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	var svcID string
	conf := fmt.Sprintf(`resource "netbird_reverse_proxy_service" "s" {
 name=%[1]q
 domain="%[1]s.%[2]s"
 mode="http"
 auth={}
 targets=[
  {target_id=%[3]q,target_type="subnet",host="backend",port=8080,protocol="http",path="/",options={request_timeout="2m"}},
  {target_id=%[3]q,target_type="subnet",host="backend",port=8080,protocol="http",path="/",enabled=false,options={request_timeout="90s"}}
 ]
}`, n, cluster.Address, e2eResourceSubnetID())
	configured := []string{"subnet backend 2m0s", "subnet backend 1m30s"}
	reverse := func(also func([]api.ServiceTarget)) func() {
		return func() {
			if err := changeServiceOutside(ctx, svcID, func(req *api.ServiceRequest) {
				slices.Reverse(*req.Targets)
				if also != nil {
					also(*req.Targets)
				}
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck: func() { testEnsureManagementRunning(t) }, ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &svcID),
		Steps: []resource.TestStep{
			{Config: conf, Check: resource.ComposeTestCheckFunc(testRecordID(addr, &svcID), expectServerTargets(&svcID, configured...))},
			{PreConfig: reverse(nil), RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "targets.0.enabled", "false"),
				resource.TestCheckResourceAttr(addr, "targets.0.options.request_timeout", "90s"),
				resource.TestCheckResourceAttr(addr, "targets.1.enabled", "true"),
				resource.TestCheckResourceAttr(addr, "targets.1.options.request_timeout", "2m"))},
			{Config: conf, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}},
				Check: expectServerTargets(&svcID, configured...)},
			{Config: conf, PlanOnly: true},
			// Reversed, and the disabled target enabled.
			{PreConfig: reverse(func(ts []api.ServiceTarget) { ts[0].Enabled = true }), RefreshState: true, ExpectNonEmptyPlan: true,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "targets.0.enabled", "true"),
					resource.TestCheckResourceAttr(addr, "targets.0.options.request_timeout", "1m30s"),
					resource.TestCheckResourceAttr(addr, "targets.1.enabled", "true"),
					resource.TestCheckResourceAttr(addr, "targets.1.options.request_timeout", "2m"))},
			{Config: conf, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}},
				Check: expectServerTargets(&svcID, configured...)},
			{Config: conf, PlanOnly: true},
		},
	})
}
