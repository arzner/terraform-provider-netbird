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

func testAgentNetworkBudgetRuleResource(rName string) string {
	return fmt.Sprintf(`
resource "netbird_agent_network_budget_rule" "%[1]s" {
  name          = "%[1]s"
  target_groups = [%[2]q]

  token_limit = {
    enabled        = true
    user_cap       = 1000000
    window_seconds = 86400
  }
}
`, rName, e2eGroupNotAllID())
}

// Test_AgentNetworkBudgetRule_CRUD creates a rule bound to two groups (in an
// order that does not sort) and a user, updates it into a disabled,
// account-wide spend cap, imports it, and reads it through the data source.
func Test_AgentNetworkBudgetRule_CRUD(t *testing.T) {
	env := testE2E(t)
	rName := "anbud" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_budget_rule." + rName
	groups := []string{e2eGroupAllID(), e2eGroupNotAllID()}
	slices.Sort(groups)
	slices.Reverse(groups)
	var createdID string
	created := fmt.Sprintf(`
resource "netbird_agent_network_budget_rule" "%[1]s" {
  name          = "%[1]s"
  target_groups = [%[2]q, %[3]q]
  target_users  = [%[4]q]

  token_limit = {
    enabled        = true
    user_cap       = 1000000
    window_seconds = 86400
  }
}
`, rName, groups[0], groups[1], env.UserID)
	updated := fmt.Sprintf(`
resource "netbird_agent_network_budget_rule" "%[1]s" {
  name          = "%[1]s-renamed"
  enabled       = false
  target_groups = []
  target_users  = []

  # Left out, the cap would be kept; disabling it is explicit.
  token_limit = {
    enabled = false
  }

  budget_limit = {
    enabled        = true
    group_cap_usd  = 12.5
    window_seconds = 3600
  }
}
`, rName)
	server := func(check func(*api.AgentNetworkBudgetRule) error) resource.TestCheckFunc {
		return func(*terraform.State) error {
			rule, err := testAgentNetworkClient().GetBudgetRule(context.Background(), createdID)
			if err != nil {
				return err
			}
			return check(rule)
		}
	}
	dataSources := fmt.Sprintf(`
data "netbird_agent_network_budget_rule" "by_id" {
  id = netbird_agent_network_budget_rule.%[1]s.id
}

data "netbird_agent_network_budget_rule" "by_name" {
  name = netbird_agent_network_budget_rule.%[1]s.name
}
`, rName)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetBudgetRule, &createdID),
		Steps: []resource.TestStep{
			{
				Config: created,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &createdID),
					resource.TestCheckResourceAttr(address, "enabled", "true"),
					checkOrder(address, "target_groups", groups[0], groups[1]),
					resource.TestCheckResourceAttr(address, "target_users.#", "1"),
					resource.TestCheckResourceAttr(address, "target_users.0", env.UserID),
					resource.TestCheckResourceAttr(address, "token_limit.user_cap", "1000000"),
					// Not configured, so it takes the schema default.
					resource.TestCheckResourceAttr(address, "token_limit.group_cap", "0"),
					resource.TestCheckResourceAttr(address, "budget_limit.enabled", "false"),
					server(func(r *api.AgentNetworkBudgetRule) error {
						if r.Name != rName || !r.Enabled || !slices.Equal(r.TargetGroups, groups) ||
							!slices.Equal(r.TargetUsers, []string{env.UserID}) || !r.Limits.TokenLimit.Enabled ||
							r.Limits.TokenLimit.UserCap != 1000000 || r.Limits.TokenLimit.WindowSeconds != 86400 {
							return fmt.Errorf("the server holds %+v", r)
						}
						return nil
					}),
				),
			},
			// Imported right after the create, with the target groups in an
			// order that does not sort.
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{
				// Targets set to [] are sent empty, so the rule applies to
				// every caller (left out, they would be kept).
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &createdID),
					resource.TestCheckResourceAttr(address, "enabled", "false"),
					resource.TestCheckResourceAttr(address, "target_groups.#", "0"),
					resource.TestCheckResourceAttr(address, "target_users.#", "0"),
					resource.TestCheckResourceAttr(address, "budget_limit.group_cap_usd", "12.5"),
					resource.TestCheckResourceAttr(address, "token_limit.enabled", "false"),
					server(func(r *api.AgentNetworkBudgetRule) error {
						if r.Name != rName+"-renamed" || r.Enabled || len(r.TargetGroups) != 0 || len(r.TargetUsers) != 0 ||
							r.Limits.TokenLimit.Enabled || !r.Limits.BudgetLimit.Enabled || r.Limits.BudgetLimit.GroupCapUsd != 12.5 {
							return fmt.Errorf("the server holds %+v", r)
						}
						return nil
					}),
				),
			},
			// Import by identity (#209).
			{ResourceName: address, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{
				// budget_limit is left out again: the rule keeps the cap from
				// the state, which the apply writes back.
				Config: created,
				Check: server(func(r *api.AgentNetworkBudgetRule) error {
					if !r.Limits.BudgetLimit.Enabled || r.Limits.BudgetLimit.GroupCapUsd != 12.5 || !r.Limits.TokenLimit.Enabled {
						return fmt.Errorf("the server holds limits %+v, want the budget cap kept and the token cap back", r.Limits)
					}
					return nil
				}),
			},
			{
				// The data source returns the target groups sorted.
				Config: created + dataSources,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPair("data.netbird_agent_network_budget_rule.by_id", "id", address, "id"),
					resource.TestCheckResourceAttrPair("data.netbird_agent_network_budget_rule.by_name", "id", address, "id"),
					checkOrder("data.netbird_agent_network_budget_rule.by_name", "target_groups", groups[1], groups[0]),
					resource.TestCheckResourceAttr("data.netbird_agent_network_budget_rule.by_id", "target_users.0", env.UserID),
					resource.TestCheckResourceAttr("data.netbird_agent_network_budget_rule.by_id", "token_limit.user_cap", "1000000"),
					// enabled is left out of created again: the rule stays
					// disabled, as the update left it (#212).
					resource.TestCheckResourceAttr("data.netbird_agent_network_budget_rule.by_id", "enabled", "false"),
				),
			},
		},
	})
}

// The server's validation is caught while planning: an enabled limit needs
// a cap, a name and target IDs must not be blank.
func Test_AgentNetworkBudgetRule_Validation(t *testing.T) {
	testE2E(t)
	rName := "anbud" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	for name, tc := range map[string]struct {
		body    string
		wantErr string
	}{
		"enabled limit without a cap": {`name = "x"
  token_limit = { enabled = true }`, `group_cap or user_cap to be greater than 0`},
		"blank name": {`name = "  "`, `must not be blank`},
		"blank target group": {`name = "x"
  target_groups = [" "]`, `must not be blank`},
	} {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:      fmt.Sprintf("resource \"netbird_agent_network_budget_rule\" %q {\n  %s\n}\n", rName, tc.body),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(tc.wantErr),
				}},
			})
		})
	}
}
