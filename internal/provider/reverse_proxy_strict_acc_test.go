//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_ReverseProxyService_StrictChangedAfterPlan runs the review scenarios of
// PR #205 round 6 against NetBird: a change made through the API between plan
// and apply. Under the strict rule the update is refused unless the live
// service is still the one the plan was made from, or already the planned
// result; a refused update writes nothing, which the next read shows.
func Test_ReverseProxyService_StrictChangedAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	ctx := context.Background()
	target := func(p string, port int, extra string) string {
		return fmt.Sprintf(`{ target_id = %q, target_type = "peer", port = %d, protocol = "http", path = %q, %s }`, peer, port, p, extra)
	}
	plain := target("/stay", 8080, `access_action = "inherit"`)
	withHeaders := func(h string) string {
		return target("/p", 8080, `access_action = "inherit", options = { custom_headers = { `+h+` } }`)
	}
	auth := `{ header_auths = [{ header = "X-Example", enabled = true, value = "test-marker" }] }`
	block := api.ServiceTargetAccessAction("block")
	decomposed := "/cafe\u0301"
	type scenario struct {
		before, plan string // the targets
		planAuth     string
		tcp          bool
		drift        func(*api.ServiceRequest) // before the plan
		change       func(*api.ServiceRequest) // between plan and apply
		applied      bool                      // the change is the planned result: the update goes through
		kept         func(*api.Service) error  // after a refusal: the change is still there
	}
	for name, tc := range map[string]scenario{
		// An auto-assigned port pinned to another one: the read holds the
		// real port, which the state keeps as 0.
		"auto-assigned port pinned": {tcp: true, change: func(req *api.ServiceRequest) { req.ListenPort = valPtr(15602) },
			kept: func(svc *api.Service) error {
				if valOr(svc.ListenPort, 0) != 15602 {
					return fmt.Errorf("expected port 15602, found %d", valOr(svc.ListenPort, 0))
				}
				return nil
			}},
		// Two targets on one endpoint; the plan keeps the one with X-A
		// only, and the other lost X-B meanwhile.
		"targets sharing an endpoint, the dropped one changed": {
			before: withHeaders(`X-A = "a", X-B = "b", X-C = "c"`) + "," + withHeaders(`X-A = "a"`), plan: withHeaders(`X-A = "a"`),
			change: func(req *api.ServiceRequest) { delete(*(*req.Targets)[0].Options.CustomHeaders, "X-B") },
			kept: func(svc *api.Service) error {
				if len(svc.Targets) != 2 {
					return fmt.Errorf("expected both targets, found %d", len(svc.Targets))
				}
				return nil
			}},
		// The dropped one is gone, the kept one not yet updated: the plan
		// is done in part.
		"targets sharing an endpoint, the dropped one gone": {
			before: withHeaders(`X-A = "a", X-B = "b", X-C = "c"`) + "," + withHeaders(`X-A = "old"`), plan: withHeaders(`X-A = "a"`),
			change: func(req *api.ServiceRequest) { *req.Targets = (*req.Targets)[1:] },
			kept: func(svc *api.Service) error {
				if len(svc.Targets) != 1 || (*svc.Targets[0].Options.CustomHeaders)["X-A"] != "old" {
					return fmt.Errorf("expected the one target with its old header, found %+v", svc.Targets)
				}
				return nil
			}},
		// The plan adds two targets on /p; the server got only the second,
		// with block.
		"a target added with an action": {
			before: plain, plan: plain + "," + target("/p", 8081, `enabled = false, access_action = "inherit"`) + "," + target("/p", 8082, ""),
			change: func(req *api.ServiceRequest) {
				extra := (*req.Targets)[0]
				extra.Port, extra.Path, extra.AccessAction = 8082, valPtr("/p"), &block
				*req.Targets = append(*req.Targets, extra)
			},
			kept: func(svc *api.Service) error {
				if len(svc.Targets) != 2 || valOr(svc.Targets[1].AccessAction, "") != block {
					return fmt.Errorf("expected the added target with block, found %+v", svc.Targets)
				}
				return nil
			}},
		// The whole plan made through the API, a header auth among it,
		// whose value NetBird answers with "": already the planned result.
		"a header auth added as planned": {
			before: plain, plan: plain, planAuth: auth, applied: true,
			change: func(req *api.ServiceRequest) {
				req.Name += "-next"
				req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Header: "X-Example", Enabled: true, Value: "test-marker"}}
			}},
		// NetBird forwards a custom header's bytes.
		"a custom header in another Unicode form": {
			before: withHeaders(`X-Example = "caf\u00e9"`), plan: withHeaders(`X-Example = "caf\u00e9"`),
			change: func(req *api.ServiceRequest) { (*(*req.Targets)[0].Options.CustomHeaders)["X-Example"] = "cafe\u0301" },
			kept: func(svc *api.Service) error {
				if (*svc.Targets[0].Options.CustomHeaders)["X-Example"] != "cafe\u0301" {
					return fmt.Errorf("expected the decomposed value kept")
				}
				return nil
			}},
		// A path read in another Unicode form; its action set to block
		// after the plan.
		"an action on a path read in another Unicode form": {
			before: plain + "," + target("/café", 8081, ""), plan: plain + "," + target("/café", 8081, ""),
			drift:  func(req *api.ServiceRequest) { (*req.Targets)[1].Path = &decomposed },
			change: func(req *api.ServiceRequest) { (*req.Targets)[1].AccessAction = &block },
			kept: func(svc *api.Service) error {
				if len(svc.Targets) != 2 || valOr(svc.Targets[1].AccessAction, "") != block {
					return fmt.Errorf("expected block kept, found %+v", svc.Targets)
				}
				return nil
			}},
		// Control: the auto-assigned port pinned by the plan, nothing
		// changed meanwhile.
		"auto-assigned port pinned by the plan": {tcp: true, applied: true},
	} {
		t.Run(name, func(t *testing.T) {
			n := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			addr := "netbird_reverse_proxy_service." + n
			var id string
			config := func(update bool) string {
				if tc.tcp {
					port := 0
					if update {
						port = 15603
					}
					return testReverseProxyServiceL4(n, n+"."+cluster.Address, peer, "tcp", port, "")
				}
				name, targets, a := n, tc.before, "{}"
				if update {
					name, targets = n+"-next", tc.plan
					if tc.planAuth != "" {
						a = tc.planAuth
					}
				}
				return fmt.Sprintf(`resource "netbird_reverse_proxy_service" %q {
  name    = %q
  domain  = %q
  targets = [%s]
  auth    = %s
}`, n, name, n+"."+cluster.Address, targets, a)
			}
			checks := []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}
			if tc.change != nil {
				checks = append(checks, serviceChangedOutside{id: &id, change: tc.change})
			}
			update := resource.TestStep{Config: config(true), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: checks},
				PreConfig: func() {
					if tc.drift != nil {
						if err := changeServiceOutside(ctx, id, tc.drift); err != nil {
							t.Fatal(err)
						}
					}
				}}
			steps := []resource.TestStep{{Config: config(false), Check: testRecordID(addr, &id)}}
			if tc.applied {
				update.Check = func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(ctx, id)
					if err != nil {
						return err
					}
					if tc.tcp && valOr(svc.ListenPort, 0) != 15603 || !tc.tcp && svc.Name != n+"-next" {
						return fmt.Errorf("expected the planned service, found %s on %d", svc.Name, valOr(svc.ListenPort, 0))
					}
					return nil
				}
				steps = append(steps, update, resource.TestStep{Config: config(true),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}})
			} else {
				update.ExpectError = regexp.MustCompile(`Reverse proxy service changed after the plan`)
				steps = append(steps, update, resource.TestStep{
					// Nothing was written: the change made outside is still
					// there, and no rename.
					PreConfig: func() {
						svc, err := testClient().ReverseProxyServices.Get(ctx, id)
						if err != nil {
							t.Fatal(err)
						}
						if !tc.tcp && svc.Name != n {
							t.Fatalf("expected no rename, found %s", svc.Name)
						}
						if err := tc.kept(svc); err != nil {
							t.Fatal(err)
						}
					},
					// A new plan starts from the service as it is.
					Config: config(true),
				})
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps:                    steps,
			})
		})
	}
}
