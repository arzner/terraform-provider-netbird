// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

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
	lc := ""
	if ignore {
		lc = fmt.Sprintf("lifecycle { ignore_changes = [%s[0]] }", at)
	}
	return fmt.Sprintf(`resource "netbird_policy" "p" {
  name                  = %[1]q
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
`, c.name, src, dst, checks, lc)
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
		if _, err := testClient().Policies.Update(context.Background(), c.id, api.PolicyCreate{Name: p.Name, Enabled: p.Enabled,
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
// configured at another index. NetBird keeps a source group once, so the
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
	// A replacement creates the policy from the configuration, where the
	// schema refuses a repeated group, so the create goes through.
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
	t.Run("destinations repeated", func(t *testing.T) {
		c := newPolicyListCase(t, "destinations")
		a := c.ids[0]
		c.run(resource.TestStep{Config: c.config(false, a, a), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(c.addr, &c.id), c.holds(a, a))})
	})
}
