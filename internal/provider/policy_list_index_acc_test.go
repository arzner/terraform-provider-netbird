// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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

// policyListCase is a policy with one rule whose list at attr (sources,
// destinations or source_posture_checks) a test configures, with three IDs
// A < B < C of that list's kind.
type policyListCase struct {
	t    *testing.T
	attr string
	name string
	ids  []string
	id   string
	addr string
}

func newPolicyListCase(t *testing.T, attr string) *policyListCase {
	t.Helper()
	c := &policyListCase{t: t, attr: attr, name: "pol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha), addr: "netbird_policy.p"}
	if attr != "source_posture_checks" {
		c.ids = testGroupTriple(t, c.name)
		return c
	}
	for _, s := range []string{"a", "b", "c"} {
		check, err := testClient().PostureChecks.Create(context.Background(), api.PostureCheckUpdate{Name: c.name + s,
			Checks: &api.Checks{NbVersionCheck: &api.MinVersionCheck{MinVersion: "0.40.0"}}})
		if err != nil {
			t.Fatalf("create posture check: %v", err)
		}
		t.Cleanup(func() { _ = testClient().PostureChecks.Delete(context.Background(), check.Id) })
		c.ids = append(c.ids, check.Id)
	}
	slices.Sort(c.ids)
	return c
}

// config is the policy with list at attr, and ignore_changes on its index 0.
func (c *policyListCase) config(ignore bool, list ...string) string {
	l := `["` + strings.Join(list, `", "`) + `"]`
	all := fmt.Sprintf("[%q]", e2eGroupAllID())
	src, dst, checks, at := all, all, "[]", "rule[0]."+c.attr
	switch c.attr {
	case "sources":
		src = l
	case "destinations":
		dst = l
	default:
		checks, at = l, c.attr
	}
	// The other client (set) writes this description, as NetBird skips a
	// write that only reorders a list (Policy.Equal).
	lc, desc := "", "before"
	if ignore {
		lc, desc = fmt.Sprintf("lifecycle { ignore_changes = [%s[0]] }", at), "external"
	}
	return fmt.Sprintf(`resource "netbird_policy" "p" {
  name                  = %[1]q
  description           = %[6]q
  enabled               = true
  source_posture_checks = %[4]s
  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "all"
    sources       = %[2]s
    destinations  = %[3]s
  }
  %[5]s
}
`, c.name, src, dst, checks, lc, desc)
}

// live is the list NetBird holds at attr.
func (c *policyListCase) live() []string {
	c.t.Helper()
	p, err := testClient().Policies.Get(context.Background(), c.id)
	if err != nil {
		c.t.Fatal(err)
	}
	switch c.attr {
	case "sources":
		return *groupIDs(p.Rules[0].Sources)
	case "destinations":
		return *groupIDs(p.Rules[0].Destinations)
	}
	return p.SourcePostureChecks
}

// set writes list at attr through the API, as another client would.
func (c *policyListCase) set(list ...string) func() {
	return func() {
		c.t.Helper()
		p, err := testClient().Policies.Get(context.Background(), c.id)
		if err != nil {
			c.t.Fatal(err)
		}
		r := p.Rules[0]
		rule := api.PolicyRuleUpdate{Id: r.Id, Name: r.Name, Enabled: r.Enabled, Action: api.PolicyRuleUpdateAction(r.Action),
			Bidirectional: r.Bidirectional, Protocol: api.PolicyRuleUpdateProtocol(r.Protocol),
			Sources: groupIDs(r.Sources), Destinations: groupIDs(r.Destinations)}
		checks := p.SourcePostureChecks
		switch c.attr {
		case "sources":
			rule.Sources = &list
		case "destinations":
			rule.Destinations = &list
		default:
			checks = list
		}
		external := "external"
		if _, err := testClient().Policies.Update(context.Background(), c.id, api.PolicyCreate{Name: p.Name, Description: &external, Enabled: p.Enabled,
			Rules: []api.PolicyRuleUpdate{rule}, SourcePostureChecks: &checks}); err != nil {
			c.t.Fatal(err)
		}
		if got := c.live(); !slices.Equal(got, list) {
			c.t.Fatalf("NetBird holds %d IDs at %s after the change, want %d", len(got), c.attr, len(list))
		}
	}
}

// holds checks that NetBird and the state hold list at attr, in order.
func (c *policyListCase) holds(list ...string) resource.TestCheckFunc {
	at := "rule.0." + c.attr
	if c.attr == "source_posture_checks" {
		at = c.attr
	}
	checks := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(c.addr, at+".#", fmt.Sprint(len(list))),
		func(*terraform.State) error {
			if got := c.live(); !slices.Equal(got, list) {
				return fmt.Errorf("NetBird holds %s in another order or with other IDs than expected", c.attr)
			}
			return nil
		},
	}
	for i, id := range list {
		checks = append(checks, resource.TestCheckResourceAttr(c.addr, fmt.Sprintf("%s.%d", at, i), id))
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

func (c *policyListCase) run(steps ...resource.TestStep) {
	resource.Test(c.t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(c.t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &c.id),
		Steps:                    steps,
	})
}

// Test_Policy_ListIndexAfterServerChange (#243): with ignore_changes on
// index 0 of a rule's sources or destinations, or of source_posture_checks,
// a change of that index outside Terraform keeps the server's ID there: the
// refresh reads NetBird's order, which it keeps as given (#242), so the plan
// sends what NetBird holds, not a neighbour's ID twice.
func Test_Policy_ListIndexAfterServerChange(t *testing.T) {
	testE2E(t)
	for _, attr := range []string{"sources", "destinations", "source_posture_checks"} {
		t.Run(attr, func(t *testing.T) {
			c := newPolicyListCase(t, attr)
			a, b, cc := c.ids[0], c.ids[1], c.ids[2]
			c.run(
				resource.TestStep{Config: c.config(true, cc, a), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(cc, a))},
				resource.TestStep{PreConfig: c.set(b, a), RefreshState: true, Check: c.holds(b, a)},
				resource.TestStep{Config: c.config(true, cc, a), Check: c.holds(b, a)},
			)
		})
	}
}

// Test_Policy_SourcesListedTwice (#243): ignore_changes on index 0 of a
// rule's sources plans a group twice when the group NetBird holds there is
// configured at another index. NetBird reports a source group once, so the
// update is refused before the write, naming indexes only, and NetBird keeps
// what it held; configured once, it applies. Destinations may repeat a
// group: NetBird keeps them as given.
func Test_Policy_SourcesListedTwice(t *testing.T) {
	testE2E(t)
	t.Run("sources", func(t *testing.T) {
		c := newPolicyListCase(t, "sources")
		a, b, cc := c.ids[0], c.ids[1], c.ids[2]
		c.run(
			resource.TestStep{Config: c.config(true, cc, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(cc, b))},
			resource.TestStep{PreConfig: c.set(b, a), RefreshState: true, Check: c.holds(b, a), ExpectNonEmptyPlan: true},
			// The plan holds [B, B]: the ignored B and the configured one.
			resource.TestStep{Config: c.config(true, cc, b), ExpectError: regexp.MustCompile(`(?s)Source group listed twice.*rule\[0\]\.sources\[1\]\s+is\s+the\s+group\s+at\s+rule\[0\]\.sources\[0\]`)},
			resource.TestStep{
				PreConfig: func() {
					if got := c.live(); !slices.Equal(got, []string{b, a}) {
						t.Error("the refused update wrote the sources")
					}
				},
				Config: c.config(false, b, a), Check: c.holds(b, a),
			},
		)
	})
	// A replacement creates the policy from the configuration, where
	// ignore_changes repeats no group, so the create goes through.
	t.Run("sources, replaced", func(t *testing.T) {
		c := newPolicyListCase(t, "sources")
		a, b, cc := c.ids[0], c.ids[1], c.ids[2]
		var old string
		c.run(
			resource.TestStep{Config: c.config(true, cc, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(cc, b))},
			resource.TestStep{PreConfig: c.set(b, a), RefreshState: true, Check: c.holds(b, a), ExpectNonEmptyPlan: true},
			resource.TestStep{
				PreConfig: func() { old = c.id },
				Taint:     []string{c.addr},
				Config:    c.config(true, cc, b),
				Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(cc, b), func(*terraform.State) error {
					if c.id == old {
						return fmt.Errorf("the policy was not replaced")
					}
					return testCheckGone(testClient().Policies.Get, &old)(nil)
				}),
			},
		)
	})
	// Listed twice in the configuration: refused at the plan, by index.
	t.Run("sources, configured twice", func(t *testing.T) {
		c := newPolicyListCase(t, "sources")
		a, b := c.ids[0], c.ids[1]
		c.run(resource.TestStep{
			Config:      c.config(false, b, a, b),
			ExpectError: regexp.MustCompile(`(?s)Source group listed twice.*rule\[0\]\.sources\[2\]\s+is\s+the\s+group\s+at\s+rule\[0\]\.sources\[0\]:`),
		})
	})
	// A group whose ID is known only at the apply: the update is refused
	// before the write (Terraform validates the configuration again with
	// the values known); a replacement destroys the current policy before
	// its create is refused, unless create_before_destroy is set.
	t.Run("sources, known at the apply", func(t *testing.T) {
		c := newPolicyListCase(t, "sources")
		a, b := c.ids[0], c.ids[1]
		config := func(cbd bool, list ...string) string {
			cfg := strings.Replace(c.config(false, list...), `"later"`, "terraform_data.later.output", 1)
			if cbd {
				cfg = strings.Replace(cfg, "resource \"netbird_policy\" \"p\" {\n", "resource \"netbird_policy\" \"p\" {\n  lifecycle { create_before_destroy = true }\n", 1)
			}
			return fmt.Sprintf("resource \"terraform_data\" \"later\" {\n  input = %q\n}\n", a) + cfg
		}
		twice := regexp.MustCompile(`(?s)Source group listed twice.*rule\[0\]\.sources\[1\]\s+is\s+the\s+group\s+at\s+rule\[0\]\.sources\[0\]`)
		var first string
		holdsB := func() {
			if got := c.live(); !slices.Equal(got, []string{b}) {
				t.Errorf("NetBird holds %d sources, want the one it held", len(got))
			}
		}
		c.run(
			resource.TestStep{Config: config(false, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(b))},
			// An update: refused before the write.
			resource.TestStep{Taint: []string{"terraform_data.later"}, Config: config(false, a, "later"), ExpectError: twice},
			// A replacement: the current policy is gone when the create is
			// refused.
			resource.TestStep{
				PreConfig: func() { holdsB(); first = c.id },
				Taint:     []string{"terraform_data.later", c.addr}, Config: config(false, a, "later"), ExpectError: twice,
			},
			resource.TestStep{
				PreConfig: func() {
					if err := testCheckGone(testClient().Policies.Get, &first)(nil); err != nil {
						t.Error(err)
					}
				},
				Config: config(true, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(b)),
			},
			// With create_before_destroy, the current policy stays.
			resource.TestStep{Taint: []string{"terraform_data.later", c.addr}, Config: config(true, a, "later"), ExpectError: twice},
			resource.TestStep{PreConfig: holdsB, Config: config(true, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(b))},
		)
	})
	t.Run("destinations repeated", func(t *testing.T) {
		c := newPolicyListCase(t, "destinations")
		a := c.ids[0]
		c.run(resource.TestStep{Config: c.config(false, a, a), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(a, a))})
	})
}

// Test_Policy_ListReorderedOutside (#243): another client reorders a rule's
// sources or destinations, or source_posture_checks, between two applies:
// the state holds [A, B], NetBird then [B, A], and the configuration [A, C]
// ignores index 0. The refresh reads NetBird's order, which the record of the
// last apply no longer backs, so the apply writes [B, C]; keeping the state's
// order would write [A, C] and drop B.
func Test_Policy_ListReorderedOutside(t *testing.T) {
	testE2E(t)
	for _, attr := range []string{"sources", "destinations", "source_posture_checks"} {
		t.Run(attr, func(t *testing.T) {
			c := newPolicyListCase(t, attr)
			a, b, cc := c.ids[0], c.ids[1], c.ids[2]
			c.run(
				resource.TestStep{Config: c.config(false, a, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(a, b))},
				resource.TestStep{PreConfig: c.set(b, a), Config: c.config(true, a, cc), Check: c.holds(b, cc)},
			)
		})
	}
}

// Test_Policy_ListOrderOldState (#243): a state v0.2.0 wrote holds a rule's
// sources or destinations, or source_posture_checks, sorted, [A, B], while
// NetBird holds [B, A], and it has no record of NetBird's order. The refresh
// reads NetBird's order: a configuration in that order plans nothing, and
// [C, A] with ignore_changes on index 0 keeps B there. Keeping the state's
// order would plan [A, A], writing A twice and dropping B, or, for sources,
// refuse the repeated group.
//
// It needs v0.2.0 built locally: NB_E2E_V020_PROVIDER_DIR is the directory
// of its binary, which a dev_overrides block serves for arzner/netbird.
func Test_Policy_ListOrderOldState(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	testE2E(t)
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: "registry.terraform.io/arzner/netbird", VersionConstraint: "0.2.0"}}
	for _, attr := range []string{"sources", "destinations", "source_posture_checks"} {
		for _, scenario := range []string{"in NetBird's order", "ignored index"} {
			t.Run(attr+", "+scenario, func(t *testing.T) {
				c := newPolicyListCase(t, attr)
				a, b, cc := c.ids[0], c.ids[1], c.ids[2]
				at := "rule.0." + attr
				if attr == "source_posture_checks" {
					at = attr
				}
				upgraded := resource.TestStep{
					ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
					Config:                   c.config(true, b, a),
					ConfigPlanChecks:         resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
					Check:                    c.holds(b, a),
				}
				if scenario == "ignored index" {
					upgraded = resource.TestStep{
						ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
						Config:                   c.config(true, cc, a),
						Check:                    c.holds(b, a),
					}
				}
				resource.Test(t, resource.TestCase{
					PreCheck:     func() { testEnsureManagementRunning(t) },
					CheckDestroy: testCheckGone(testClient().Policies.Get, &c.id),
					Steps: []resource.TestStep{
						{
							// NetBird holds [B, A]; v0.2.0 imports it sorted.
							PreConfig:         func() { c.id = testPolicyWithList(t, c, b, a) },
							ExternalProviders: legacy,
							// An import as the first step gets no
							// required_providers block from the harness.
							Config:             "terraform {\n  required_providers {\n    netbird = { source = \"arzner/netbird\" }\n  }\n}\n" + c.config(true, cc, a),
							ResourceName:       c.addr,
							ImportState:        true,
							ImportStatePersist: true,
							ImportStateIdFunc:  func(*terraform.State) (string, error) { return c.id, nil },
							ImportStateCheck:   testImportedAttrs(&c.id, map[string]string{at + ".0": a, at + ".1": b}),
						},
						upgraded,
					},
				})
			})
		}
	}
}

// testPolicyWithList creates, through the API, the policy c.config
// describes with list at c.attr, and returns its ID.
func testPolicyWithList(t *testing.T, c *policyListCase, list ...string) string {
	t.Helper()
	all := []string{e2eGroupAllID()}
	rule := api.PolicyRuleUpdate{Name: c.name, Enabled: true, Action: api.PolicyRuleUpdateActionAccept, Bidirectional: true,
		Protocol: api.PolicyRuleUpdateProtocolAll, Sources: &all, Destinations: &all}
	checks := []string{}
	switch c.attr {
	case "sources":
		rule.Sources = &list
	case "destinations":
		rule.Destinations = &list
	default:
		checks = list
	}
	external := "external"
	p, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{Name: c.name, Description: &external, Enabled: true,
		Rules: []api.PolicyRuleUpdate{rule}, SourcePostureChecks: &checks})
	if err != nil {
		t.Fatal(err)
	}
	return *p.Id
}
