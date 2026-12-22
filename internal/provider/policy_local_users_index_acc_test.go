// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"encoding/json"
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

// The local users of a rule's authorized_groups, which NetBird keeps in the
// order given, repeats included, and returns read after read; it skips an
// update that only reorders them (Policy.Equal). A refresh reads NetBird's
// order unless the record of the last refresh or verified write backs the
// state's (#243), so an index under ignore_changes names the user NetBird
// holds there.

// localUsersIndexCase is a policy with one netbird-ssh rule whose local
// users of the source group a test configures.
type localUsersIndexCase struct {
	t                     *testing.T
	name, address, source string
	id                    string
}

func newLocalUsersIndexCase(t *testing.T) *localUsersIndexCase {
	rName := "po" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	return &localUsersIndexCase{t: t, name: rName, address: "netbird_policy." + rName, source: e2eGroupNotAllID()}
}

// config is the policy with users, and ignore_changes on index ignore of
// them (-1 for none), or on the whole map (-2).
func (c *localUsersIndexCase) config(description string, ignore int, users ...string) string {
	lc := ""
	switch {
	case ignore == -2:
		lc = "lifecycle {\n    ignore_changes = [rule[0].authorized_groups]\n  }"
	case ignore >= 0:
		lc = fmt.Sprintf("lifecycle {\n    ignore_changes = [rule[0].authorized_groups[%q][%d]]\n  }", c.source, ignore)
	}
	return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[2]q
  enabled     = true

  rule {
    name              = %[1]q
    action            = "accept"
    bidirectional     = false
    enabled           = true
    protocol          = "netbird-ssh"
    sources           = [%[3]q]
    destinations      = [%[4]q]
    authorized_groups = { %[3]q = %[5]s }
  }

  %[6]s
}`, c.name, description, c.source, e2eGroupAllID(), hclList(users), lc)
}

// create makes the policy through the API with users, for an import.
func (c *localUsersIndexCase) create(users ...string) {
	c.t.Helper()
	groups := map[string][]string{c.source: users}
	p, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{Name: c.name, Description: ptr("d"), Enabled: true,
		Rules: []api.PolicyRuleUpdate{{Name: c.name, Enabled: true, Action: api.PolicyRuleUpdateActionAccept, Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh,
			Sources: &[]string{c.source}, Destinations: &[]string{e2eGroupAllID()}, AuthorizedGroups: &groups}}})
	if err != nil {
		c.t.Fatal(err)
	}
	c.id = *p.Id
}

// set writes users through the API, as another client would. NetBird does
// not store a reorder alone, so it writes them with a temporary description
// and then restores the description, which leaves only the users changed.
func (c *localUsersIndexCase) set(users ...string) error {
	p, err := testClient().Policies.Get(context.Background(), c.id)
	if err != nil {
		return err
	}
	groups := map[string][]string{c.source: users}
	for _, d := range []string{"temporary", stringOrEmpty(p.Description)} {
		var resp plancheck.CheckPlanResponse
		policyRuleChangedOutside{id: &c.id, change: func(r *api.PolicyRuleUpdate) { r.AuthorizedGroups = &groups }, description: d}.
			CheckPlan(context.Background(), plancheck.CheckPlanRequest{}, &resp)
		if resp.Error != nil {
			return resp.Error
		}
	}
	return c.onServer(users...)
}

func (c *localUsersIndexCase) setNow(users ...string) func() {
	return func() {
		c.t.Helper()
		if err := c.set(users...); err != nil {
			c.t.Fatal(err)
		}
	}
}

// onServer checks that NetBird holds users, in order and by their bytes.
func (c *localUsersIndexCase) onServer(users ...string) error {
	p, err := testClient().Policies.Get(context.Background(), c.id)
	if err != nil {
		return err
	}
	if got := (*p.Rules[0].AuthorizedGroups)[c.source]; !slices.Equal(got, users) {
		return fmt.Errorf("NetBird holds %d local users in another order or other ones than expected", len(got))
	}
	return nil
}

// holds checks that NetBird and the state hold users, in order.
func (c *localUsersIndexCase) holds(users ...string) resource.TestCheckFunc {
	checks := []resource.TestCheckFunc{func(*terraform.State) error { return c.onServer(users...) }}
	at := "rule.0.authorized_groups." + c.source
	checks = append(checks, resource.TestCheckResourceAttr(c.address, at+".#", fmt.Sprint(len(users))))
	for i, u := range users {
		checks = append(checks, resource.TestCheckResourceAttr(c.address, fmt.Sprintf("%s.%d", at, i), u))
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

func (c *localUsersIndexCase) created(users ...string) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(testRecordID(c.address, &c.id), c.holds(users...))
}

func (c *localUsersIndexCase) run(steps ...resource.TestStep) {
	resource.Test(c.t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(c.t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &c.id),
		Steps:                    steps,
	})
}

var emptyPlan = resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

// Test_Policy_LocalUsersIndexAfterServerChange (#243): a change of the
// names outside Terraform, with ignore_changes on one index.
func Test_Policy_LocalUsersIndexAfterServerChange(t *testing.T) {
	testE2E(t)
	// Another name: the refresh sorted the names, so ["charlie", "alice"]
	// with NetBird at ["bob", "alice"] planned ["alice", "alice"] and the
	// update dropped bob.
	t.Run("changed", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", 0, "charlie", "alice"), Check: c.created("charlie", "alice")},
			resource.TestStep{PreConfig: c.setNow("bob", "alice"), Config: c.config("d", 0, "charlie", "alice"), ConfigPlanChecks: emptyPlan, Check: c.holds("bob", "alice")},
			// An update of another attribute keeps bob.
			resource.TestStep{Config: c.config("renamed", 0, "charlie", "alice"), Check: c.holds("bob", "alice")},
		)
	})
	// A name moved to a neighbouring index: keeping a name at its prior
	// index read ["dave", "bob"] for NetBird's ["bob", "dave"], and
	// ["charlie", "dave"] ignoring index 0 wrote ["dave", "dave"].
	t.Run("moved, index 0", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", 0, "charlie", "bob"), Check: c.created("charlie", "bob")},
			resource.TestStep{PreConfig: c.setNow("bob", "dave"), Config: c.config("d", 0, "charlie", "dave"), ConfigPlanChecks: emptyPlan, Check: c.holds("bob", "dave")},
		)
	})
	t.Run("moved, index 1", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", 1, "bob", "charlie"), Check: c.created("bob", "charlie")},
			resource.TestStep{PreConfig: c.setNow("dave", "bob"), Config: c.config("d", 1, "dave", "charlie"), ConfigPlanChecks: emptyPlan, Check: c.holds("dave", "bob")},
		)
	})
	// Two names that NFC makes one: the state holds ["Kate", "Kate"] for
	// NetBird's KELVIN SIGN spelling and "Kate"; another client then puts
	// "Bob" at index 0, which the ignored index keeps.
	t.Run("kelvin, then bob", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", 0, "charlie", "Kate"), Check: c.created("charlie", "Kate")},
			resource.TestStep{PreConfig: c.setNow("\u212Aate", "Kate"), RefreshState: true},
			resource.TestStep{PreConfig: c.setNow("Bob", "Kate"), Config: c.config("d", 0, "charlie", "Kate"), ConfigPlanChecks: emptyPlan, Check: c.holds("Bob", "Kate")},
		)
	})
	// A reorder: the state kept its order of the same names, so
	// ["alice", "bob"] reordered to ["bob", "alice"] and ["alice", "carol"]
	// ignoring index 0 wrote ["alice", "carol"], dropping bob; the record
	// of the last apply no longer backs the state's order.
	t.Run("reordered before the plan", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{PreConfig: c.setNow("bob", "alice"), Config: c.config("d", 0, "alice", "carol"), Check: c.holds("bob", "carol")},
		)
	})
	t.Run("reordered before the plan, index 1", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{PreConfig: c.setNow("bob", "alice"), Config: c.config("d", 1, "carol", "bob"), Check: c.holds("carol", "alice")},
		)
	})
	t.Run("reordered before a refresh-only apply", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{PreConfig: c.setNow("bob", "alice"), RefreshState: true, ExpectNonEmptyPlan: true, Check: c.holds("bob", "alice")},
			resource.TestStep{Config: c.config("d", 0, "alice", "carol"), Check: c.holds("bob", "carol")},
		)
	})
	// The same reorder after the plan stops a saved plan, nothing written.
	t.Run("reordered after the plan", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{
				Config: c.config("d", 0, "alice", "carol"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(c.address),
					afterPlan(func() error { return c.set("bob", "alice") }),
				}},
				ExpectError: regexp.MustCompile(`(?s)Policy\s+changed\s+after\s+the\s+plan.*rule\[0\]\.authorized_groups`),
			},
			resource.TestStep{
				PreConfig: func() {
					if err := c.onServer("bob", "alice"); err != nil {
						t.Errorf("the stopped update wrote: %v", err)
					}
				},
				Config: c.config("d", 0, "alice", "carol"),
				Check:  c.holds("bob", "carol"),
			},
		)
	})
	// An update that only reorders the names, which NetBird does not store
	// (Policy.Equal): the state keeps the configured order, as the record of
	// that apply backs it, and the next plan is empty.
	t.Run("order not stored", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{
				Config: c.config("d", -1, "bob", "alice"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(c.address, "rule.0.authorized_groups."+c.source+".0", "bob"),
					func(*terraform.State) error { return c.onServer("alice", "bob") },
				),
			},
			resource.TestStep{Config: c.config("d", -1, "bob", "alice"), PlanOnly: true},
			// Changed with another attribute, the order is stored.
			resource.TestStep{Config: c.config("e", -1, "bob", "alice"), Check: c.holds("bob", "alice")},
		)
	})
	// An import reads NetBird's order: ["charlie", "alice"] ignoring index
	// 0 keeps bob, and ["bob", "charlie"] ignoring index 1 keeps alice;
	// sorted, they planned ["alice", "alice"] and ["charlie", "charlie"].
	for _, tc := range []struct {
		ignore int
		config []string
	}{{0, []string{"charlie", "alice"}}, {1, []string{"bob", "charlie"}}} {
		t.Run(fmt.Sprintf("imported, index %d", tc.ignore), func(t *testing.T) {
			c := newLocalUsersIndexCase(t)
			c.run(
				resource.TestStep{
					PreConfig:          func() { c.create("bob", "alice") },
					Config:             c.config("d", tc.ignore, tc.config...),
					ResourceName:       c.address,
					ImportState:        true,
					ImportStatePersist: true,
					ImportStateIdFunc:  func(*terraform.State) (string, error) { return c.id, nil },
				},
				resource.TestStep{Config: c.config("d", tc.ignore, tc.config...), ConfigPlanChecks: emptyPlan, Check: c.holds("bob", "alice")},
				resource.TestStep{Config: c.config("e", tc.ignore, tc.config...), Check: c.holds("bob", "alice")},
			)
		})
	}
	// Names Terraform may hold in another form than NetBird: refresh after
	// refresh reads the same, so the next plan is empty, and an update of
	// the description sends NetBird's bytes.
	t.Run("stable for names one in NFC", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		names := []string{"e\u0300", "e\u0301", "\u00e8"}
		var first []string
		read := func(s *terraform.State) []string {
			a := s.RootModule().Resources[c.address].Primary.Attributes
			at := "rule.0.authorized_groups." + c.source
			return []string{a[at+".0"], a[at+".1"], a[at+".2"]}
		}
		c.run(
			resource.TestStep{
				PreConfig:          func() { c.create(names...) },
				Config:             c.config("d", -2, "x"),
				ResourceName:       c.address,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return c.id, nil },
			},
			resource.TestStep{RefreshState: true, Check: func(s *terraform.State) error { first = read(s); return nil }},
			resource.TestStep{RefreshState: true, Check: func(s *terraform.State) error {
				if got := read(s); !slices.Equal(got, first) {
					return fmt.Errorf("a second refresh read another order")
				}
				return nil
			}},
			resource.TestStep{Config: c.config("d", -2, "x"), ConfigPlanChecks: emptyPlan},
			resource.TestStep{Config: c.config("e", -2, "x"), Check: func(*terraform.State) error { return c.onServer(names...) }},
			resource.TestStep{Config: c.config("e", -2, "x"), PlanOnly: true},
		)
	})
}

// Test_Policy_LocalUsersIndexRefreshFalse (#243): a reorder by another
// client is caught by the record also with -refresh=false: the update
// compares NetBird's order with the record by position and writes nothing.
func Test_Policy_LocalUsersIndexRefreshFalse(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	p, req := luPolicy(t, map[string][]string{src: {"alice", "bob"}})
	c := luNewCLI(t, env, luProvider(t))
	users := func(names string) string { return fmt.Sprintf("authorized_groups = { %q = %s }", src, names) }
	ignore := fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q][0]] }", src)
	c.write("main.tf", luPreamble+luConfig(p.Name, users(`["alice", "bob"]`), ""))
	c.run(0, "import", "netbird_policy.test", *p.Id)
	c.run(0, "apply", "-auto-approve")
	// Another client reorders the names, restoring the description.
	req.Rules[0].AuthorizedGroups = &map[string][]string{src: {"bob", "alice"}}
	for _, d := range []string{"temporary", "after"} {
		req.Description = ptr(d)
		if _, err := testClient().Policies.Update(context.Background(), *p.Id, api.PutApiPoliciesPolicyIdJSONRequestBody(req)); err != nil {
			t.Fatal(err)
		}
	}
	c.write("main.tf", luPreamble+luConfig(p.Name, users(`["alice", "carol"]`), ignore))
	before := c.writes.Load()
	code, out := r3Cmd(c, "apply", "-auto-approve", "-refresh=false")
	if code != 1 || c.writes.Load() != before || !strings.Contains(strings.Join(strings.Fields(out), " "), "Policy changed after the plan") {
		t.Fatalf("expected the update refused without a write (exit %d, %d writes): %s", code, c.writes.Load()-before, r4Reason(out))
	}
	if got := r4Live(t, p)[src]; !slices.Equal(got, []string{"bob", "alice"}) {
		t.Fatalf("NetBird holds %d local users in another order or other ones than expected", len(got))
	}
	// With a refresh, the ignored index keeps bob.
	c.run(0, "apply", "-auto-approve")
	if got := r4Live(t, p)[src]; !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("NetBird holds %d local users in another order or other ones than expected", len(got))
	}
}

// Test_Policy_LocalUsersIndexOldState (#243): v0.2.0 refreshed after the
// server changed the names, and wrote them sorted, without a record of
// NetBird's order; the upgraded refresh reads NetBird's order, so the
// ignored index keeps bob.
//
// It needs v0.2.0 built locally: NB_E2E_V020_PROVIDER_DIR is the directory
// of its binary, which a dev_overrides block serves for arzner/netbird.
func Test_Policy_LocalUsersIndexOldState(t *testing.T) {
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
	required := "terraform {\n  required_providers {\n    netbird = { source = \"arzner/netbird\" }\n  }\n}\n"
	c := newLocalUsersIndexCase(t)
	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testEnsureManagementRunning(t) },
		CheckDestroy: testCheckGone(testClient().Policies.Get, &c.id),
		Steps: []resource.TestStep{
			{
				PreConfig:          func() { c.create("charlie", "alice") },
				ExternalProviders:  legacy,
				Config:             required + c.config("d", 0, "charlie", "alice"),
				ResourceName:       c.address,
				ImportState:        true,
				ImportStatePersist: true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return c.id, nil },
			},
			{PreConfig: c.setNow("bob", "alice"), ExternalProviders: legacy, RefreshState: true, ExpectNonEmptyPlan: true},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   c.config("d", 0, "charlie", "alice"),
				ConfigPlanChecks:         emptyPlan,
				Check:                    c.holds("bob", "alice"),
			},
		},
	})
}

// Test_Policy_LocalUsersIndexDowngrade (#243): Terraform keeps the private
// state across a provider that does not know its keys, which may change the
// state: here v0.2.0 applies ["bob", "alice"], and another client then
// restores ["alice", "bob"], the order the record of the first apply holds.
// The record describes another state than the prior one, so it backs
// nothing: a refresh reads NetBird's order, and ignore_changes on index 0
// keeps alice, and an update from a saved plan without a refresh refuses
// ("Policy not recorded") instead of writing ["bob", "carol"]. "edited"
// changes the state as v0.2.0 would, also where it is not built (CI).
func Test_Policy_LocalUsersIndexDowngrade(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	head := luProvider(t)
	old := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	src := e2eGroupNotAllID()
	for _, how := range []string{"v020", "edited"} {
		for _, when := range []string{"before plan", "after plan"} {
			t.Run(how+"/"+when, func(t *testing.T) {
				if how == "v020" && old == "" {
					t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
				}
				p, req := luPolicy(t, map[string][]string{src: {"alice", "bob"}})
				c := luNewCLI(t, env, head)
				use := func(dir string) {
					c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", dir))
				}
				description := "after"
				config := func(names, lc string) {
					c.write("main.tf", luPreamble+strings.Replace(luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = %s }", src, names), lc), `"after"`, fmt.Sprintf("%q", description), 1))
				}
				config(`["alice", "bob"]`, "")
				c.run(0, "import", "netbird_policy.test", *p.Id)
				c.run(0, "apply", "-auto-approve")
				if how == "v020" {
					// With another description, so NetBird stores the order.
					use(old)
					description = "downgraded"
					config(`["bob", "alice"]`, "")
					c.run(0, "apply", "-auto-approve")
					use(head)
				} else {
					luSetStateUsers(c, src, "bob", "alice")
				}
				if got := r3Read(c); !slices.Equal(got, []string{"bob", "alice"}) {
					t.Fatalf("expected the state reordered, found %d names in another order", len(got))
				}
				restore := func() {
					req.Description = ptr("temporary")
					r3Edit(t, p, req, "alice", "bob")
					req.Description = ptr(description)
					r3Edit(t, p, req, "alice", "bob")
				}
				config(`["bob", "carol"]`, fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q][0]] }", src))
				if when == "before plan" {
					restore()
					c.run(0, "apply", "-auto-approve")
					if got := r3Live(t, p); !slices.Equal(got, []string{"alice", "carol"}) {
						t.Fatalf("expected the ignored index to keep alice, NetBird holds %d names in another order or other ones", len(got))
					}
					return
				}
				c.run(2, "plan", "-refresh=false", "-detailed-exitcode", "-out=saved")
				restore()
				before := c.writes.Load()
				code, out := r3Cmd(c, "apply", "saved")
				if code != 1 || c.writes.Load() != before || !strings.Contains(out, "Policy not recorded") {
					t.Fatalf("expected the update refused without a write (exit %d, %d writes): %s", code, c.writes.Load()-before, r4Reason(out))
				}
				if got := r3Live(t, p); !slices.Equal(got, []string{"alice", "bob"}) {
					t.Fatalf("NetBird holds %d names in another order or other ones than expected", len(got))
				}
				c.run(0, "apply", "-auto-approve")
				if got := r3Live(t, p); !slices.Equal(got, []string{"alice", "carol"}) {
					t.Fatalf("expected the ignored index to keep alice, NetBird holds %d names in another order or other ones", len(got))
				}
			})
		}
	}
}

// luSetStateUsers changes the local users of the source group of the
// policy in the state, keeping the private state, as a provider version
// that does not know the records would.
func luSetStateUsers(c *luCLI, src string, users ...string) {
	c.t.Helper()
	file := filepath.Join(c.dir, "terraform.tfstate")
	raw, err := os.ReadFile(file)
	if err != nil {
		c.t.Fatal(err)
	}
	// edit decodes raw into v, applies f and encodes it again.
	edit := func(raw json.RawMessage, v any, f func()) json.RawMessage {
		c.t.Helper()
		if err := json.Unmarshal(raw, v); err != nil {
			c.t.Fatal(err)
		}
		f()
		out, err := json.Marshal(v)
		if err != nil {
			c.t.Fatal(err)
		}
		return out
	}
	var state map[string]json.RawMessage
	raw = edit(raw, &state, func() {
		var serial int
		state["serial"] = edit(state["serial"], &serial, func() { serial++ })
		var resources []map[string]json.RawMessage
		state["resources"] = edit(state["resources"], &resources, func() {
			for _, r := range resources {
				if string(r["type"]) != `"netbird_policy"` {
					continue
				}
				var instances []map[string]json.RawMessage
				r["instances"] = edit(r["instances"], &instances, func() {
					var attrs map[string]json.RawMessage
					instances[0]["attributes"] = edit(instances[0]["attributes"], &attrs, func() {
						var rules []map[string]json.RawMessage
						attrs["rule"] = edit(attrs["rule"], &rules, func() {
							var groups map[string][]string
							rules[0]["authorized_groups"] = edit(rules[0]["authorized_groups"], &groups, func() { groups[src] = users })
						})
					})
				})
			}
		})
	})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		c.t.Fatal(err)
	}
}
