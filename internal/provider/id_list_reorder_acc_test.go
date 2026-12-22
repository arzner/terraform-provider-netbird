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

// The ID lists NetBird keeps in the order given are read in the state's
// order when they hold the same elements, so a reorder on the server after
// the plan does not show in the state. With ignore_changes on one index, the
// plan keeps the element the state holds there; writing it would overwrite
// the element another client put at that index. The update compares
// NetBird's order with the record of the refresh by position and stops
// (#242). A = ids[0] < B < C: NetBird holds [B, A], the configuration
// [B, C] ignores index 0, and between the plan and the apply another client
// writes [A, B], or [C, B]. Afterwards a refresh and an apply that changes
// the list still work, with the state keeping its order of the elements.

// reorderSpec describes one ID list for reorderCase.
type reorderSpec struct {
	address, attr string
	// config is the configuration with the list as given and, with ignore,
	// ignore_changes on its index 0.
	config func(list string, ignore bool) string
	// get reads the list on the server, set writes it there.
	get func(id string) ([]string, error)
	set func(id string, ids []string) error
	// destroy checks that the object is gone; nil for an object that stays.
	destroy func(id *string) resource.TestCheckFunc
	// noID is set for a singleton without an id.
	noID bool
}

func testGroupTriple(t *testing.T, prefix string) []string {
	t.Helper()
	ids := testGroupPair(t, prefix)
	g, err := testClient().Groups.Create(context.Background(), api.GroupRequest{Name: prefix + "c"})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), g.Id) })
	ids = append(ids, g.Id)
	slices.Sort(ids)
	return ids
}

func reorderCase(t *testing.T, ids []string, spec reorderSpec) {
	t.Helper()
	a, b, c := ids[0], ids[1], ids[2]
	var id string
	onServer := func(want ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			got, err := spec.get(id)
			if err != nil {
				return err
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("NetBird holds %s in another order or with other IDs than expected", spec.attr)
			}
			return nil
		}
	}
	stale := func(after []string) resource.TestStep {
		return resource.TestStep{
			Config: spec.config(hclList([]string{b, c}), true),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				testExpectUpdateInPlace(spec.address),
				afterPlan(func() error { return spec.set(id, after) }),
			}},
			ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
		}
	}
	reset := resource.TestStep{
		Config: spec.config(hclList([]string{b, a}), false),
		PreConfig: func() {
			if err := spec.set(id, []string{b, a}); err != nil {
				t.Fatal(err)
			}
		},
		Check: onServer(b, a),
	}
	record := testRecordID(spec.address, &id)
	if spec.noID {
		record = func(*terraform.State) error { return nil }
	}
	tc := resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: spec.config(hclList([]string{b, a}), false), Check: resource.ComposeAggregateTestCheckFunc(record, onServer(b, a))},
			stale([]string{a, b}),
			// Nothing was written: NetBird keeps what the other client wrote.
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: onServer(a, b)},
			reset,
			stale([]string{c, b}),
			// A refresh after the reorder, then a change of the list.
			{
				Config: spec.config(hclList([]string{b, c}), false),
				PreConfig: func() {
					if err := spec.set(id, []string{a, b}); err != nil {
						t.Fatal(err)
					}
				},
				Check: onServer(b, c),
			},
		},
	}
	if spec.destroy != nil {
		tc.CheckDestroy = spec.destroy(&id)
	}
	resource.Test(t, tc)
}

func Test_IDListOrder_SetupKeyReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	reorderCase(t, ids, reorderSpec{
		address: "netbird_setup_key." + rName, attr: "auto_groups",
		config: func(list string, ignore bool) string {
			lc := ""
			if ignore {
				lc = "lifecycle { ignore_changes = [auto_groups[0]] }"
			}
			return fmt.Sprintf(`resource "netbird_setup_key" %[1]q {
  name        = %[1]q
  type        = "reusable"
  auto_groups = %[2]s
  %[3]s
}
`, rName, list, lc)
		},
		get: func(id string) ([]string, error) {
			k, err := testClient().SetupKeys.Get(context.Background(), id)
			if err != nil {
				return nil, err
			}
			return k.AutoGroups, nil
		},
		set: func(id string, ids []string) error {
			k, err := testClient().SetupKeys.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = testClient().SetupKeys.Update(context.Background(), id, api.SetupKeyRequest{AutoGroups: ids, Revoked: k.Revoked})
			return err
		},
		destroy: func(id *string) resource.TestCheckFunc { return testCheckGone(testClient().SetupKeys.Get, id) },
	})
}

func Test_IDListOrder_NameserverGroupReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "ns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	update := func(id string, groups []string) error {
		ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
		if err != nil {
			return err
		}
		_, err = testClient().DNS.UpdateNameserverGroup(context.Background(), id, api.NameserverGroupRequest{
			Name: ns.Name, Description: ns.Description, Enabled: ns.Enabled, Groups: groups,
			Nameservers: ns.Nameservers, Primary: ns.Primary, Domains: ns.Domains,
			SearchDomainsEnabled: ns.SearchDomainsEnabled,
		})
		return err
	}
	reorderCase(t, ids, reorderSpec{
		address: "netbird_nameserver_group." + rName, attr: "groups",
		config: func(list string, ignore bool) string {
			lc := ""
			if ignore {
				lc = "lifecycle { ignore_changes = [groups[0]] }"
			}
			return fmt.Sprintf(`resource "netbird_nameserver_group" %[1]q {
  name        = %[1]q
  enabled     = true
  primary     = true
  nameservers = [{ ip = "1.1.1.1", ns_type = "udp", port = 53 }]
  groups      = %[2]s
  %[3]s
}
`, rName, list, lc)
		},
		get: func(id string) ([]string, error) {
			ns, err := testClient().DNS.GetNameserverGroup(context.Background(), id)
			if err != nil {
				return nil, err
			}
			return ns.Groups, nil
		},
		set: update,
	})
}

func Test_IDListOrder_PolicyReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	reorderCase(t, ids, reorderSpec{
		address: "netbird_policy." + rName, attr: "rule[0].sources",
		config: func(list string, ignore bool) string {
			lc, desc := "", "before"
			if ignore {
				lc, desc = "lifecycle { ignore_changes = [rule[0].sources[0]] }", "planned"
			}
			return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[5]q
  enabled     = true
  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "all"
    sources       = %[2]s
    destinations  = [%[3]q]
  }
  %[4]s
}
`, rName, list, e2eGroupAllID(), lc, desc)
		},
		get: func(id string) ([]string, error) {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil {
				return nil, err
			}
			return *groupIDs(p.Rules[0].Sources), nil
		},
		set: func(id string, sources []string) error {
			p, err := testClient().Policies.Get(context.Background(), id)
			if err != nil {
				return err
			}
			// NetBird skips a write that only reorders a policy's lists
			// (Policy.Equal), so the other client also writes the description
			// the plan sets, which the shared check lets through as the
			// planned value.
			r := p.Rules[0]
			planned := "planned"
			_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
				Name: p.Name, Description: &planned, Enabled: p.Enabled,
				Rules: []api.PolicyRuleUpdate{{
					Id: r.Id, Name: r.Name, Description: r.Description, Enabled: r.Enabled,
					Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
					Protocol: api.PolicyRuleUpdateProtocol(r.Protocol), Sources: &sources, Destinations: groupIDs(r.Destinations),
				}},
			})
			return err
		},
		destroy: func(id *string) resource.TestCheckFunc { return testCheckGone(testClient().Policies.Get, id) },
	})
}

func Test_IDListOrder_DNSSettingsReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "dns" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	set := func(_ string, groups []string) error {
		_, err := testClient().DNS.UpdateSettings(context.Background(), api.PutApiDnsSettingsJSONRequestBody{DisabledManagementGroups: groups})
		return err
	}
	t.Cleanup(func() { _ = set("", []string{}) })
	reorderCase(t, ids, reorderSpec{
		address: "netbird_dns_settings.test", attr: "disabled_management_groups",
		config: func(list string, ignore bool) string {
			lc := ""
			if ignore {
				lc = "lifecycle { ignore_changes = [disabled_management_groups[0]] }"
			}
			return fmt.Sprintf(`resource "netbird_dns_settings" "test" {
  disabled_management_groups = %s
  %s
}
`, list, lc)
		},
		get: func(string) ([]string, error) {
			s, err := testClient().DNS.GetSettings(context.Background())
			if err != nil {
				return nil, err
			}
			return s.DisabledManagementGroups, nil
		},
		set:  set,
		noID: true,
	})
}

func Test_IDListOrder_UserReorderAfterPlan(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	find := func(id string) (*api.User, error) {
		users, err := testClient().Users.List(context.Background())
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			if u.Id == id {
				return &u, nil
			}
		}
		return nil, fmt.Errorf("user not found")
	}
	reorderCase(t, ids, reorderSpec{
		address: "netbird_user." + rName, attr: "auto_groups",
		config: func(list string, ignore bool) string {
			lc := ""
			if ignore {
				lc = "lifecycle { ignore_changes = [auto_groups[0]] }"
			}
			return fmt.Sprintf(`resource "netbird_user" %[1]q {
  name            = %[1]q
  is_service_user = true
  auto_groups     = %[2]s
  is_blocked      = false
  role            = "user"
  %[3]s
}
`, rName, list, lc)
		},
		get: func(id string) ([]string, error) {
			u, err := find(id)
			if err != nil {
				return nil, err
			}
			return u.AutoGroups, nil
		},
		set: func(id string, groups []string) error {
			u, err := find(id)
			if err != nil {
				return err
			}
			_, err = testClient().Users.Update(context.Background(), id, api.UserRequest{AutoGroups: groups, IsBlocked: u.IsBlocked, Role: u.Role})
			return err
		},
		destroy: func(id *string) resource.TestCheckFunc {
			return testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, id)
		},
	})
}
