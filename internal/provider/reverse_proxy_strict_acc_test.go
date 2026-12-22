//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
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

// Test_ReverseProxyService_StrictOrders: PR #205 round 7. A list reordered
// through the API between plan and apply (targets, targets sharing an
// endpoint, access groups, allowed countries, bearer groups), with or
// without the rename the plan makes, and with or without a refresh before
// the plan: NetBird's order is compared, so every case is refused, and the
// order stays as it was set.
func Test_ReverseProxyService_StrictOrders(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	ctx := context.Background()
	grp1, grp2 := e2eGroupAllID(), e2eGroupNotAllID()
	target := func(p string, port int, extra string) string {
		return fmt.Sprintf(`{ target_id = %q, target_type = "peer", port = %d, protocol = "http", path = %q, access_action = "inherit", %s }`, peer, port, p, extra)
	}
	a, b := target("/a", 8080, ""), target("/b", 8081, "")
	for _, tc := range []struct {
		kind, targets, other, auth string
		change                     func(*api.ServiceRequest)
		show                       func(*api.Service) string
	}{
		{"targets", a + "," + b, "", "{}", func(r *api.ServiceRequest) { slices.Reverse(*r.Targets) },
			func(s *api.Service) string { return *s.Targets[0].Path + "," + *s.Targets[1].Path }},
		{"shared", target("/a", 8080, `enabled = false, options = { custom_headers = { X = "a" } }`) + "," +
			target("/a", 8080, `enabled = false, options = { custom_headers = { X = "b" } }`) + "," + b, "", "{}",
			func(r *api.ServiceRequest) { ts := *r.Targets; ts[0], ts[1] = ts[1], ts[0] },
			func(s *api.Service) string {
				return (*s.Targets[0].Options.CustomHeaders)["X"] + "," + (*s.Targets[1].Options.CustomHeaders)["X"]
			}},
		{"groups", a, fmt.Sprintf("private = true\n  access_groups = [%q, %q]", grp1, grp2), "{}",
			func(r *api.ServiceRequest) { slices.Reverse(*r.AccessGroups) },
			func(s *api.Service) string { return strings.Join(*s.AccessGroups, ",") }},
		{"restrictions", a, `access_restrictions = { allowed_countries = ["DE", "US"] }`, "{}",
			func(r *api.ServiceRequest) { slices.Reverse(*r.AccessRestrictions.AllowedCountries) },
			func(s *api.Service) string { return strings.Join(*s.AccessRestrictions.AllowedCountries, ",") }},
		{"bearer", a, "", fmt.Sprintf(`{ bearer_auth = { enabled = true, distribution_groups = [%q, %q] } }`, grp1, grp2),
			func(r *api.ServiceRequest) { slices.Reverse(*r.Auth.BearerAuth.DistributionGroups) },
			func(s *api.Service) string { return strings.Join(*s.Auth.BearerAuth.DistributionGroups, ",") }},
	} {
		for _, noRefresh := range []bool{false, true} {
			for _, renamed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, no refresh %t, renamed %t", tc.kind, noRefresh, renamed), func(t *testing.T) {
					n := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
					addr := "netbird_reverse_proxy_service." + n
					var id, external string
					config := func(name string) string {
						return fmt.Sprintf(`resource "netbird_reverse_proxy_service" %q {
  name    = %q
  domain  = %q
  targets = [%s]
  auth    = %s
  %s
}`, n, name, n+"."+cluster.Address, tc.targets, tc.auth, tc.other)
					}
					show := func() (string, error) {
						s, err := testClient().ReverseProxyServices.Get(ctx, id)
						if err != nil {
							return "", err
						}
						return tc.show(s), nil
					}
					reorder := afterPlan(func() error {
						before, err := show()
						if err != nil {
							return err
						}
						if err := changeServiceOutside(ctx, id, func(r *api.ServiceRequest) {
							tc.change(r)
							if renamed {
								r.Name += "-next"
							}
						}); err != nil {
							return err
						}
						if external, err = show(); err != nil {
							return err
						}
						if external == before {
							return fmt.Errorf("the change outside kept the order %s", before)
						}
						return nil
					})
					resource.Test(t, resource.TestCase{
						PreCheck:                 func() { testEnsureManagementRunning(t) },
						ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
						CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
						AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: noRefresh}},
						Steps: []resource.TestStep{
							{Config: config(n), Check: testRecordID(addr, &id)},
							{
								Config:           config(n + "-next"),
								ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(addr), reorder}},
								ExpectError:      regexp.MustCompile(`Reverse proxy service changed after the plan`),
							},
							{
								// Nothing was written: the order set outside stays.
								// Without a refresh the plan stays the refused one;
								// a refreshed plan starts from the service as it is.
								PreConfig: func() {
									now, err := show()
									if err != nil {
										t.Fatal(err)
									}
									if now != external {
										t.Fatalf("expected the order %s kept, found %s", external, now)
									}
								},
								Config: config(n + "-next"), PlanOnly: noRefresh, ExpectNonEmptyPlan: noRefresh,
							},
						},
					})
				})
			}
		}
	}
}

// Test_ReverseProxyService_StrictDuplicateOptions: PR #205 round 7. Two
// targets on one endpoint, the first with an option NetBird answers with in
// another spelling (2m as 2m0s) or leaves out as a default. The record holds
// NetBird's answer, so a rename planned without a refresh and with nothing
// changed applies. With the rename made outside, the live service is
// compared with the request: a default NetBird leaves out matches, the
// duration 2m it answers with as 2m0s does not and is refused, a safe
// refusal.
func Test_ReverseProxyService_StrictDuplicateOptions(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	for _, option := range []string{`request_timeout = "2m"`, `skip_tls_verify = false`, `custom_headers = {}`, `request_timeout = "2m0s"`} {
		for _, renamedOutside := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, renamed outside %t", option, renamedOutside), func(t *testing.T) {
				n := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
				addr := "netbird_reverse_proxy_service." + n
				var id string
				config := func(name string) string {
					return fmt.Sprintf(`resource "netbird_reverse_proxy_service" %[1]q {
  name    = %[2]q
  domain  = %[3]q
  targets = [
    { target_id = %[4]q, target_type = "peer", protocol = "http", port = 8080, path = "/a", access_action = "inherit", options = { %[5]s } },
    { target_id = %[4]q, target_type = "peer", protocol = "http", port = 8080, path = "/a", access_action = "inherit", enabled = false },
  ]
  auth = {}
}`, n, name, n+"."+cluster.Address, peer, option)
				}
				// A refresh of targets sharing an endpoint shows an option
				// NetBird answers with in another way as a change, as before
				// this PR. A default it leaves out matches the request; a
				// duration in another spelling does not.
				spelled := option != `request_timeout = "2m0s"`
				update := resource.TestStep{Config: config(n + "-next"), Check: resource.TestCheckResourceAttr(addr, "name", n+"-next")}
				checks := []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}
				if renamedOutside {
					checks = append(checks, serviceChangedOutside{id: &id, change: func(r *api.ServiceRequest) { r.Name += "-next" }})
					update.ExpectNonEmptyPlan = spelled
					if option == `request_timeout = "2m"` {
						update = resource.TestStep{Config: config(n + "-next"), ExpectError: regexp.MustCompile(`Reverse proxy service changed after the plan`)}
					}
				}
				update.ConfigPlanChecks = resource.ConfigPlanChecks{PreApply: checks}
				resource.Test(t, resource.TestCase{
					PreCheck:                 func() { testEnsureManagementRunning(t) },
					ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
					CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
					AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: !renamedOutside}},
					Steps: []resource.TestStep{
						{Config: config(n), Check: testRecordID(addr, &id), ExpectNonEmptyPlan: renamedOutside && spelled},
						update,
					},
				})
			})
		}
	}
}

// Test_ReverseProxyService_StrictFixedPort: PR #205 round 7. A fixed port
// configured as 0 afterwards stays on the server while the state keeps 0;
// the record holds the real port. A port changed through the API between a
// plan and its apply is refused, with or without a refresh, also when the
// plan keeps the port (0) and renames.
func Test_ReverseProxyService_StrictFixedPort(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	ctx := context.Background()
	for i, tc := range []struct{ refresh, edit, keep bool }{
		{false, true, false}, {true, true, false}, {false, false, false}, {true, true, true}, {false, true, true},
	} {
		t.Run(fmt.Sprintf("refresh %t, edit %t, keep %t", tc.refresh, tc.edit, tc.keep), func(t *testing.T) {
			n := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			addr := "netbird_reverse_proxy_service." + n
			var id string
			port := 16700 + 3*i
			config := func(name string, p int) string {
				c := testReverseProxyServiceL4(n, n+"."+cluster.Address, peer, "tcp", p, `    access_action = "inherit"`)
				return strings.Replace(c, fmt.Sprintf("name        = %q", n), fmt.Sprintf("name        = %q", name), 1)
			}
			onServer := func() (int, error) {
				s, err := testClient().ReverseProxyServices.Get(ctx, id)
				if err != nil {
					return 0, err
				}
				return valOr(s.ListenPort, 0), nil
			}
			checks := []plancheck.PlanCheck{testExpectUpdateInPlace(addr)}
			if tc.edit {
				checks = append(checks, serviceChangedOutside{id: &id, change: func(r *api.ServiceRequest) { r.ListenPort = valPtr(port + 1) }})
			}
			update := resource.TestStep{Config: config(n, port+2), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: checks}}
			if tc.keep {
				update.Config = config(n+"-next", 0)
			}
			if tc.edit {
				update.ExpectError = regexp.MustCompile(`Reverse proxy service changed after the plan`)
			} else {
				update.Check = func(*terraform.State) error {
					if got, err := onServer(); err != nil || got != port+2 {
						return fmt.Errorf("expected port %d, found %d (%v)", port+2, got, err)
					}
					return nil
				}
			}
			steps := []resource.TestStep{
				{Config: config(n, port), Check: testRecordID(addr, &id)},
				{Config: config(n, 0), Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "listen_port", "0"),
					func(*terraform.State) error {
						if got, err := onServer(); err != nil || got != port {
							return fmt.Errorf("expected the fixed port %d kept, found %d (%v)", port, got, err)
						}
						return nil
					})},
				update,
			}
			if tc.edit {
				steps = append(steps, resource.TestStep{
					// Nothing was written: the port set outside stays.
					PreConfig: func() {
						if got, err := onServer(); err != nil || got != port+1 {
							t.Fatalf("expected the port %d kept, found %d (%v)", port+1, got, err)
						}
					},
					Config: update.Config, PlanOnly: true, ExpectNonEmptyPlan: true,
				})
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: !tc.refresh}},
				Steps:                    steps,
			})
		})
	}
}
