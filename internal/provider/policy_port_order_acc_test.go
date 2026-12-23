//go:build e2e

package provider

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A rule's ports and port ranges are lists NetBird keeps in the order given
// (#243), read and checked as the policy's ID lists (#242). Port ranges go
// through reorderCase as "start-end" strings, which the configuration splits.

// testPolicyPortsConfig is a policy whose rule has the ports or, with
// ranges, the port ranges of list, given as "start-end"; with ignore,
// ignore_changes keeps index 0 of the list.
func testPolicyPortsConfig(rName, list string, ranges, ignore bool) string {
	ports := "ports         = " + list
	attr := "ports"
	if ranges {
		ports = "port_ranges   = [for r in " + list + " : { start = tonumber(split(\"-\", r)[0]), end = tonumber(split(\"-\", r)[1]) }]"
		attr = "port_ranges"
	}
	lc, desc := "", "before"
	if ignore {
		lc, desc = fmt.Sprintf("lifecycle { ignore_changes = [rule[0].%s[0]] }", attr), "planned"
	}
	return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[4]q
  enabled     = true
  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "tcp"
    sources       = [%[2]q]
    destinations  = [%[2]q]
    %[3]s
  }
  %[5]s
}
`, rName, e2eGroupAllID(), ports, desc, lc)
}

// policyPortsOnServer reads the rule's ports or port ranges, a range as
// start-end.
func policyPortsOnServer(id string, ranges bool) ([]string, error) {
	p, err := testClient().Policies.Get(context.Background(), id)
	if err != nil {
		return nil, err
	}
	r := p.Rules[0]
	if ranges {
		return apiPortRangeList(r.PortRanges), nil
	}
	if r.Ports == nil {
		return nil, nil
	}
	return *r.Ports, nil
}

// setPolicyPorts writes the rule's ports or port ranges as another client.
// NetBird skips a write that only reorders a policy's lists (Policy.Equal),
// so it also writes the description the plan sets, which the shared check
// lets through as the planned value.
func setPolicyPorts(id string, values []string, ranges bool) error {
	p, err := testClient().Policies.Get(context.Background(), id)
	if err != nil {
		return err
	}
	r := p.Rules[0]
	rule := api.PolicyRuleUpdate{
		Id: r.Id, Name: r.Name, Description: r.Description, Enabled: r.Enabled,
		Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
		Protocol: api.PolicyRuleUpdateProtocol(r.Protocol), Sources: groupIDs(r.Sources), Destinations: groupIDs(r.Destinations),
	}
	if ranges {
		var rs []api.RulePortRange
		for _, v := range values {
			start, end, _ := strings.Cut(v, "-")
			s, err := strconv.Atoi(start)
			if err != nil {
				return err
			}
			e, err := strconv.Atoi(end)
			if err != nil {
				return err
			}
			rs = append(rs, api.RulePortRange{Start: s, End: e})
		}
		rule.PortRanges = &rs
	} else {
		rule.Ports = &values
	}
	planned := "planned"
	_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
		Name: p.Name, Description: &planned, Enabled: p.Enabled, Rules: []api.PolicyRuleUpdate{rule},
	})
	return err
}

func policyPortsReorderCase(t *testing.T, ranges bool, values []string) {
	testE2E(t)
	rName := "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	attr := "rule[0].ports"
	var holds func(key, v string) resource.TestCheckFunc
	if ranges {
		attr = "rule[0].port_ranges"
		holds = func(key, v string) resource.TestCheckFunc {
			start, end, _ := strings.Cut(v, "-")
			return resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(address, key+".start", start),
				resource.TestCheckResourceAttr(address, key+".end", end),
			)
		}
	}
	reorderCase(t, values, reorderSpec{
		address: address, attr: attr, holds: holds,
		config: func(list string, ignore bool) string { return testPolicyPortsConfig(rName, list, ranges, ignore) },
		get:    func(id string) ([]string, error) { return policyPortsOnServer(id, ranges) },
		set:    func(id string, values []string) error { return setPolicyPorts(id, values, ranges) },
		destroy: func(id *string) resource.TestCheckFunc {
			return testCheckGone(testClient().Policies.Get, id)
		},
	})
}

func Test_IDListOrder_PolicyPortsReorderAfterPlan(t *testing.T) {
	policyPortsReorderCase(t, false, []string{"1100", "2200", "3300"})
}

func Test_IDListOrder_PolicyPortRangesReorderAfterPlan(t *testing.T) {
	policyPortsReorderCase(t, true, []string{"1100-1199", "2200-2299", "3300-3399"})
}

// policyImportKeepsPortOrder: an import reads the ports or port ranges in
// the order they were written, so a configuration in an order that does not
// sort plans nothing; the data source sorts them. An update that only
// reorders them is not stored by NetBird (Policy.Equal), which an import then
// shows; changing another attribute stores it.
func policyImportKeepsPortOrder(t *testing.T, ranges bool, unsorted []string) {
	testE2E(t)
	rName := "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_policy." + rName
	sorted := slices.Sorted(slices.Values(unsorted))
	config := func(values []string) string { return testPolicyPortsConfig(rName, hclList(values), ranges, false) }
	attr := "rule.0.ports"
	if ranges {
		attr = "rule.0.port_ranges"
	}
	var createdID string
	onServer := func(want []string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			got, err := policyPortsOnServer(createdID, ranges)
			if err != nil {
				return err
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("NetBird holds %s %v, want %v", attr, got, want)
			}
			return nil
		}
	}
	values := func(a map[string]string) []string {
		var out []string
		for i := 0; i < 2; i++ {
			at := fmt.Sprintf("%s.%d", attr, i)
			if ranges {
				out = append(out, a[at+".start"]+"-"+a[at+".end"])
			} else {
				out = append(out, a[at])
			}
		}
		return out
	}
	imported := func(want []string) resource.ImportStateCheckFunc {
		return func(states []*terraform.InstanceState) error {
			if len(states) != 1 {
				return fmt.Errorf("expected one imported policy, found %d", len(states))
			}
			if got := values(states[0].Attributes); !slices.Equal(got, want) {
				return fmt.Errorf("the import read %s %v, want NetBird's order %v", attr, got, want)
			}
			return nil
		}
	}
	inState := func(address string, want []string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			rs, ok := s.RootModule().Resources[address]
			if !ok {
				return fmt.Errorf("%s not in state", address)
			}
			if got := values(rs.Primary.Attributes); !slices.Equal(got, want) {
				return fmt.Errorf("%s holds %s %v, want %v", address, attr, got, want)
			}
			return nil
		}
	}
	ds := fmt.Sprintf(`
data "netbird_policy" "read" {
  id = netbird_policy.%s.id
}
`, rName)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: append(append([]resource.TestStep{{
			Config: config(unsorted),
			Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &createdID), onServer(unsorted)),
		}}, importThenPlan(config(unsorted), address, nil)...),
			resource.TestStep{
				Config: config(unsorted) + ds,
				Check:  inState("data.netbird_policy.read", sorted),
			},
			// A reorder alone plans and applies; NetBird keeps the old order,
			// which an import reads. The refresh after the apply reads NetBird's
			// order too, so the plan shows the reorder again.
			resource.TestStep{
				Config:             config(sorted),
				Check:              resource.ComposeAggregateTestCheckFunc(inState(address, sorted), onServer(unsorted)),
				ExpectNonEmptyPlan: true,
			},
			resource.TestStep{ResourceName: address, ImportState: true, ImportStateCheck: imported(unsorted)},
			// Changed with another attribute, the new order is stored.
			resource.TestStep{
				Config: strings.Replace(config(sorted), `description = "before"`, `description = "reordered"`, 1),
				Check:  onServer(sorted),
			},
			resource.TestStep{ResourceName: address, ImportState: true, ImportStateCheck: imported(sorted)}),
	})
}

func Test_Policy_ImportKeepsPortOrder(t *testing.T) {
	policyImportKeepsPortOrder(t, false, []string{"8080", "443"})
}

func Test_Policy_ImportKeepsPortRangeOrder(t *testing.T) {
	policyImportKeepsPortOrder(t, true, []string{"9000-9100", "8000-8080"})
}
