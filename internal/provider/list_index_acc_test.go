//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The tests below take values A < B < C of a list NetBird stores in the order
// it was given: the configuration holds [C, A] with ignore_changes on index 0,
// and index 0 is changed outside Terraform to B. Sorting [B, A] on the read
// put A at index 0, which the plan then wrote over B (#243).

// Test_AgentNetworkGuardrail_ModelIndexIgnoreChanges: a guardrail's models
// are read in NetBird's order, so a model changed outside Terraform at an
// ignored index stays there, the next plan is empty, an update keeps it, and
// a reorder by another client after the plan stops the apply (#243).
func Test_AgentNetworkGuardrail_ModelIndexIgnoreChanges(t *testing.T) {
	testE2E(t)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_guardrail." + rName
	config := func(description string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_guardrail" %[1]q {
  name        = %[1]q
  description = %[2]q
  model_allowlist = {
    enabled = true
    models  = ["o4-mini", "gpt-4.1"]
  }
  prompt_capture = {
    enabled    = false
    redact_pii = false
  }

  lifecycle {
    ignore_changes = [model_allowlist.models[0]]
  }
}`, rName, description)
	}
	var id string
	setModels := func(models ...string) error {
		g, err := testAgentNetworkClient().GetGuardrail(context.Background(), id)
		if err != nil {
			return err
		}
		checks := g.Checks
		checks.ModelAllowlist.Models = models
		_, err = testAgentNetworkClient().UpdateGuardrail(context.Background(), id, api.AgentNetworkGuardrailRequest{
			Name: g.Name, Description: &g.Description, Checks: checks,
		})
		return err
	}
	onServer := func(want ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			g, err := testAgentNetworkClient().GetGuardrail(context.Background(), id)
			if err != nil {
				return err
			}
			if got := g.Checks.ModelAllowlist.Models; !slices.Equal(got, want) {
				return fmt.Errorf("models on the server: expected %q, found %q", want, got)
			}
			return nil
		}
	}
	inState := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(address, "model_allowlist.models.#", "2"),
		resource.TestCheckResourceAttr(address, "model_allowlist.models.0", "o3-mini"),
		resource.TestCheckResourceAttr(address, "model_allowlist.models.1", "gpt-4.1"),
	)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			return testCheckGone(testAgentNetworkClient().GetGuardrail, &id)(s)
		},
		Steps: []resource.TestStep{
			{
				Config: config("first"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					// The configured order, which NetBird keeps.
					resource.TestCheckResourceAttr(address, "model_allowlist.models.0", "o4-mini"),
					resource.TestCheckResourceAttr(address, "model_allowlist.models.1", "gpt-4.1"),
					onServer("o4-mini", "gpt-4.1"),
				),
			},
			{
				PreConfig: func() {
					if err := setModels("o3-mini", "gpt-4.1"); err != nil {
						t.Fatal(err)
					}
				},
				RefreshState: true,
				Check:        inState,
			},
			{Config: config("first"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			{
				Config: config("second"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(inState, onServer("o3-mini", "gpt-4.1")),
			},
			// An import reads NetBird's order too, which the state holds.
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{
				// The same models in another order, set by another client
				// after the plan: index 0 no longer holds the model the plan
				// keeps there, so the update stops instead of writing over it.
				Config: config("third"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					afterPlan(func() error { return setModels("gpt-4.1", "o3-mini") }),
				}},
				ExpectError: regexp.MustCompile(`Agent Network guardrail changed after the plan`),
			},
			// The configuration still differs (the description), so the plan
			// after the refresh is not empty.
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: onServer("gpt-4.1", "o3-mini")},
		},
	})
}

// Test_ReverseProxyService_RestrictionIndexIgnoreChanges: the access
// restriction lists are read in NetBird's order, so an entry changed outside
// Terraform at an ignored index stays there, the next plan is empty, an
// update keeps it, and a reorder by another client after the plan stops the
// apply (#243).
func Test_ReverseProxyService_RestrictionIndexIgnoreChanges(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_reverse_proxy_service" %[1]q {
  name   = %[2]q
  domain = "%[1]s.%[3]s"

  targets = [{
    target_id   = %[4]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {}

  access_restrictions = {
    allowed_cidrs     = ["10.3.0.0/16", "10.1.0.0/16"]
    blocked_cidrs     = ["10.3.0.0/16", "10.1.0.0/16"]
    allowed_countries = ["US", "DE"]
    blocked_countries = ["US", "DE"]
  }

  lifecycle {
    ignore_changes = [
      access_restrictions.allowed_cidrs[0],
      access_restrictions.blocked_cidrs[0],
      access_restrictions.allowed_countries[0],
      access_restrictions.blocked_countries[0],
    ]
  }
}`, rName, name, cluster.Address, peerID)
	}
	lists := []string{"allowed_cidrs", "blocked_cidrs", "allowed_countries", "blocked_countries"}
	var id string
	// set sets every list to the cidrs or the countries.
	set := func(cidrs, countries []string) error {
		return changeServiceOutside(context.Background(), id, func(r *api.ServiceRequest) {
			r.AccessRestrictions.AllowedCidrs = &cidrs
			r.AccessRestrictions.BlockedCidrs = &cidrs
			r.AccessRestrictions.AllowedCountries = &countries
			r.AccessRestrictions.BlockedCountries = &countries
		})
	}
	onServer := func(cidrs, countries []string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
			if err != nil {
				return err
			}
			ar := svc.AccessRestrictions
			if ar == nil {
				return fmt.Errorf("no access restrictions on the server")
			}
			for i, got := range []*[]string{ar.AllowedCidrs, ar.BlockedCidrs, ar.AllowedCountries, ar.BlockedCountries} {
				want := cidrs
				if i > 1 {
					want = countries
				}
				if got == nil || !slices.Equal(*got, want) {
					return fmt.Errorf("%s on the server: expected %q, found %v", lists[i], want, got)
				}
			}
			return nil
		}
	}
	inState := func(cidrs, countries []string) resource.TestCheckFunc {
		var checks []resource.TestCheckFunc
		for i, l := range lists {
			want := cidrs
			if i > 1 {
				want = countries
			}
			p := "access_restrictions." + l
			checks = append(checks, resource.TestCheckResourceAttr(address, p+".#", fmt.Sprint(len(want))))
			for j, v := range want {
				checks = append(checks, resource.TestCheckResourceAttr(address, fmt.Sprintf("%s.%d", p, j), v))
			}
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	changedCidrs, changedCountries := []string{"10.2.0.0/16", "10.1.0.0/16"}, []string{"GB", "DE"}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testReverseProxyServiceDestroyed(rName),
		Steps: []resource.TestStep{
			{
				Config: config(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					// The configured order, which NetBird keeps.
					inState([]string{"10.3.0.0/16", "10.1.0.0/16"}, []string{"US", "DE"}),
					onServer([]string{"10.3.0.0/16", "10.1.0.0/16"}, []string{"US", "DE"}),
				),
			},
			{
				PreConfig: func() {
					if err := set(changedCidrs, changedCountries); err != nil {
						t.Fatal(err)
					}
				},
				RefreshState: true,
				Check:        inState(changedCidrs, changedCountries),
			},
			{Config: config(rName), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			{
				Config: config(rName + "-b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					inState(changedCidrs, changedCountries),
					onServer(changedCidrs, changedCountries),
				),
			},
			// An import reads NetBird's order too, which the state holds.
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{
				// The same entries in another order, set by another client
				// after the plan: index 0 no longer holds the entry the plan
				// keeps there, so the update stops instead of writing over it.
				Config: config(rName + "-c"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					afterPlan(func() error {
						return set([]string{"10.1.0.0/16", "10.2.0.0/16"}, []string{"DE", "GB"})
					}),
				}},
				ExpectError: regexp.MustCompile(`Reverse proxy service changed after the plan`),
			},
			// The configuration still differs (the name), so the plan after
			// the refresh is not empty.
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: onServer([]string{"10.1.0.0/16", "10.2.0.0/16"}, []string{"DE", "GB"})},
		},
	})
}
