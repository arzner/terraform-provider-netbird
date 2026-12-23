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
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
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
	// (Policy.Equal): the state keeps the configured order, which the
	// framework requires, but no record backs it, so the refresh reads
	// NetBird's order and the plan shows the reorder again; ignore_changes
	// on index 0 then keeps alice, whom NetBird holds there.
	t.Run("order not stored", func(t *testing.T) {
		c := newLocalUsersIndexCase(t)
		c.run(
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.created("alice", "bob")},
			resource.TestStep{
				Config:             c.config("d", -1, "bob", "alice"),
				ExpectNonEmptyPlan: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(c.address, "rule.0.authorized_groups."+c.source+".0", "bob"),
					func(*terraform.State) error { return c.onServer("alice", "bob") },
				),
			},
			resource.TestStep{Config: c.config("d", -1, "bob", "alice"), PlanOnly: true, ExpectNonEmptyPlan: true},
			resource.TestStep{Config: c.config("d", 0, "bob", "carol"), Check: c.holds("alice", "carol")},
			resource.TestStep{Config: c.config("d", -1, "alice", "bob"), Check: c.holds("alice", "bob")},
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
// of its binary, which a filesystem mirror serves as arzner/netbird 0.2.0.
func Test_Policy_LocalUsersIndexOldState(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	// The CLI resolves the provider at the registry host the harness uses
	// (registry.opentofu.org under OpenTofu), so the mirror and the sources
	// name that host. A mirror, unlike dev_overrides, also answers the
	// package query OpenTofu's init makes for a version constraint.
	host := os.Getenv("TF_ACC_PROVIDER_HOST")
	if host == "" {
		host = "registry.terraform.io"
	}
	source := host + "/arzner/netbird"
	bin, err := os.ReadFile(filepath.Join(dir, "terraform-provider-netbird"))
	if err != nil {
		t.Fatalf("NB_E2E_V020_PROVIDER_DIR holds no provider binary: %v", err)
	}
	mirror := t.TempDir()
	pkg := filepath.Join(mirror, host, "arzner", "netbird", "0.2.0", runtime.GOOS+"_"+runtime.GOARCH)
	if err := os.MkdirAll(pkg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "terraform-provider-netbird_v0.2.0"), bin, 0o700); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	cfg := fmt.Sprintf("provider_installation {\n  filesystem_mirror {\n    path    = %q\n    include = [%q]\n  }\n  direct {\n    exclude = [%q]\n  }\n}\n", mirror, source, source)
	if err := os.WriteFile(rc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	testE2E(t)
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: source, VersionConstraint: "0.2.0"}}
	required := fmt.Sprintf("terraform {\n  required_providers {\n    netbird = { source = %q }\n  }\n}\n", source)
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
// state: here v0.2.0 applies the names reordered, and another client then
// restores the order the record of the last apply holds. The record
// describes another state than the prior one, so it backs nothing: a
// refresh reads NetBird's order, and ignore_changes on index 0 keeps the
// first user, and an update from a saved plan without a refresh refuses
// ("Policy not recorded") instead of writing the second user twice. The
// state is bound by its bytes, so names that only differ outside ASCII, and
// provider builds with other Unicode tables (Go 1.26 and the Go of go.mod,
// each way), change nothing. "edited" changes the state as v0.2.0 would,
// also where it is not built (CI).
func Test_Policy_LocalUsersIndexDowngrade(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	bins := r3Providers(t)
	old := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	pairs := [][2]string{{"head", "head"}}
	if bins["head126"] != "" {
		pairs = append(pairs, [2]string{"head126", "head"}, [2]string{"head", "head126"})
	}
	names := [][2]string{
		{"alice", "bob"},
		{"\u0438\u0432\u0430\u043d", "\u043f\u0435\u0442\u0440"},
		{"Jos\u00e9", "Jos\u00e8"},
		{"\u5c71\u7530", "\u4f50\u85e4"},
	}
	for _, how := range []string{"v020", "edited"} {
		for _, pair := range pairs {
			for i, n := range names {
				for _, when := range []string{"before plan", "after plan"} {
					t.Run(fmt.Sprintf("%s/%s-%s/names%d/%s", how, pair[0], pair[1], i, when), func(t *testing.T) {
						if how == "v020" && old == "" {
							t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
						}
						luDowngrade{t: t, env: env, writer: bins[pair[0]], reader: bins[pair[1]], old: map[bool]string{true: old}[how == "v020"], when: when,
							initial: []string{n[0], n[1]}, downgraded: []string{n[1], n[0]},
							config: []string{n[1], "carol"}, want: []string{n[0], "carol"}}.run()
					})
				}
			}
		}
	}
	// D and C are one string in NFC from Unicode 16 on, and a CLI that does
	// not compose D holds them apart: a state v0.2.0 wrote with D for the C
	// NetBird holds again is not the state recorded, though the provider's
	// NFC takes them for one.
	t.Run("D for C", func(t *testing.T) {
		if r3CLIComposes(t) {
			t.Skip("the CLI composes D into C")
		}
		if norm.Version < "16" {
			t.Skip("the provider's tables do not compose D into C")
		}
		for _, how := range []string{"v020", "edited"} {
			for _, when := range []string{"before plan", "after plan"} {
				t.Run(how+"/"+when, func(t *testing.T) {
					if how == "v020" && old == "" {
						t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
					}
					luDowngrade{t: t, env: env, writer: bins["head"], reader: bins["head"], old: map[bool]string{true: old}[how == "v020"], when: when,
						initial: []string{r3C, "bob"}, downgraded: []string{r3D, "bob"},
						config: []string{r3D, "carol"}, want: []string{r3C, "carol"}}.run()
				})
			}
		}
	})
	// Names the Go 1.26 build's tables do not assign: a refresh-only apply
	// with that build after the change pins NetBird's order, not the state's,
	// so the Go of go.mod then keeps the first user.
	t.Run("unassigned by Go 1.26, refresh-only", func(t *testing.T) {
		if bins["head126"] == "" || norm.Version < "16" {
			t.Skip("needs a Go 1.26 build and a head build with Unicode 16 or later tables")
		}
		for _, how := range []string{"v020", "edited"} {
			t.Run(how, func(t *testing.T) {
				if how == "v020" && old == "" {
					t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
				}
				a, b := "a\U000105C9", "b\U000105C9"
				luDowngrade{t: t, env: env, writer: bins["head126"], reader: bins["head"], old: map[bool]string{true: old}[how == "v020"], when: "before plan", pin: true,
					initial: []string{a, b}, downgraded: []string{b, a}, config: []string{b, "carol"}, want: []string{a, "carol"}}.run()
			})
		}
	})
}

// luDowngrade is a downgrade scenario of Test_Policy_LocalUsersIndexDowngrade.
type luDowngrade struct {
	t                   *testing.T
	env                 *e2eStack
	writer, reader, old string // provider directories; old empty edits the state
	when                string // "before plan" or "after plan": when NetBird gets initial back
	pin                 bool   // a refresh-only apply by the writer after that
	initial, downgraded []string
	config, want        []string // configured with index 0 ignored, and the result
}

func (d luDowngrade) run() {
	t := d.t
	src := e2eGroupNotAllID()
	p, req := luPolicy(t, map[string][]string{src: d.initial})
	c := luNewCLI(t, d.env, d.writer)
	use := func(dir string) {
		c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", dir))
	}
	description := "after"
	config := func(names []string, lc string) {
		c.write("main.tf", luPreamble+strings.Replace(luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = %s }", src, hclList(names)), lc), `"after"`, fmt.Sprintf("%q", description), 1))
	}
	config(d.initial, "")
	c.run(0, "import", "netbird_policy.test", *p.Id)
	c.run(0, "apply", "-auto-approve")
	if d.old != "" {
		// With another description, so NetBird stores the change.
		use(d.old)
		description = "downgraded"
		config(d.downgraded, "")
		c.run(0, "apply", "-auto-approve")
	} else {
		luSetStateUsers(c, src, d.downgraded...)
	}
	if got := r3Read(c); !slices.Equal(got, d.downgraded) {
		t.Fatalf("expected the state changed, found %d names in another order or other ones", len(got))
	}
	restore := func() {
		req.Description = ptr("temporary")
		r3Edit(t, p, req, d.initial...)
		req.Description = ptr(description)
		r3Edit(t, p, req, d.initial...)
	}
	config(d.config, fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q][0]] }", src))
	if d.when == "before plan" {
		restore()
		if d.pin {
			use(d.writer)
			c.run(0, "apply", "-refresh-only", "-auto-approve")
		}
		use(d.reader)
		c.run(0, "apply", "-auto-approve")
		if got := r3Live(t, p); !slices.Equal(got, d.want) {
			t.Fatalf("expected the ignored index to keep its user, NetBird holds %d names in another order or other ones", len(got))
		}
		return
	}
	use(d.reader)
	c.run(2, "plan", "-refresh=false", "-detailed-exitcode", "-out=saved")
	restore()
	before := c.writes.Load()
	code, out := r3Cmd(c, "apply", "saved")
	if code != 1 || c.writes.Load() != before || !strings.Contains(out, "Policy not recorded") {
		t.Fatalf("expected the update refused without a write (exit %d, %d writes): %s", code, c.writes.Load()-before, r4Reason(out))
	}
	if got := r3Live(t, p); !slices.Equal(got, d.initial) {
		t.Fatalf("NetBird holds %d names in another order or other ones than expected", len(got))
	}
	c.run(0, "apply", "-auto-approve")
	if got := r3Live(t, p); !slices.Equal(got, d.want) {
		t.Fatalf("expected the ignored index to keep its user, NetBird holds %d names in another order or other ones", len(got))
	}
}

// Test_Policy_LocalUsersOrderNotStoredWarning (#243): an update that only
// reorders a group's names, which NetBird does not store, warns about it,
// naming the rule's map without the group and telling how to clear the
// difference, and the next plan shows the reorder again; changing another
// attribute then stores the order.
func Test_Policy_LocalUsersOrderNotStoredWarning(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	p, _ := luPolicy(t, map[string][]string{src: {"alice", "bob"}})
	c := luNewCLI(t, env, luProvider(t))
	config := func(description, names string) {
		c.write("main.tf", luPreamble+strings.Replace(luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = %s }", src, names), ""), `"after"`, fmt.Sprintf("%q", description), 1))
	}
	config("before", `["alice", "bob"]`)
	c.run(0, "import", "netbird_policy.test", *p.Id)
	config("before", `["bob", "alice"]`)
	out := strings.Join(strings.Fields(c.run(0, "apply", "-auto-approve")), " ")
	_, warning, found := strings.Cut(out, "Warning: Order not stored: netbird_policy rule[0].authorized_groups")
	warning, _, _ = strings.Cut(warning, "Warning:")
	if !found || strings.Contains(warning, src) || !strings.Contains(warning, "NetBird ignores a change of only the order of a rule's authorized_groups local users") ||
		!strings.Contains(warning, "change the order together with another attribute") || !strings.Contains(warning, "use NetBird's order in the configuration") {
		t.Fatalf("expected the warning, naming no group: %s", out)
	}
	if got := r3Live(t, p); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("NetBird holds %d names in another order or other ones than expected", len(got))
	}
	c.run(2, "plan", "-detailed-exitcode")
	config("after", `["bob", "alice"]`)
	out = c.run(0, "apply", "-auto-approve")
	if strings.Contains(out, "Order not stored") {
		t.Fatalf("expected no warning: %s", out)
	}
	if got := r3Live(t, p); !slices.Equal(got, []string{"bob", "alice"}) {
		t.Fatalf("NetBird holds %d names in another order or other ones than expected", len(got))
	}
	c.run(0, "plan", "-detailed-exitcode")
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
