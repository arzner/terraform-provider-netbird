// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// The scenarios of the fifth review of #234: the order of local user names
// a refresh reads is NetBird's (#243) and stays stable when Terraform holds
// names the provider takes for one in another form, and a planned group key
// the result could not hold is refused before the write. Each test runs the
// provider built with the Go of go.mod and, where that toolchain can be
// fetched, with Go 1.26 (r3Providers), with the CLI of TF_ACC_TERRAFORM_PATH.

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/text/unicode/norm"
)

// r5D and r5C start with U+212A KELVIN SIGN, so neither is in NFC, and are
// one string in NFC from Unicode 16 on.
const (
	r5D = "\u212A" + r3D
	r5C = "\u212A" + r3C
)

// Test_Policy_LocalUsersOrderStable: an unchanged list keeps its order
// through a refresh, and an update that keeps the map writes it as NetBird
// holds it, also when the plan was made without a refresh and when the
// configuration is sensitive. A reorder by NetBird after the plan stops the
// update without a write, as the record holds NetBird's order (#243).
func Test_Policy_LocalUsersOrderStable(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	composes := r3CLIComposes(t)
	for bin, dir := range r3Providers(t) {
		for _, mode := range []string{"no_refresh", "reordered_after_plan", "normal", "refresh_only", "sensitive"} {
			t.Run(bin+"/"+mode, func(t *testing.T) {
				users := []string{r5D, r5C}
				if mode == "reordered_after_plan" {
					users = []string{r5C, r5D}
				}
				p, req := luPolicy(t, map[string][]string{src: users})
				created := slices.Clone(users)
				c := luNewCLI(t, env, dir)
				entry := ""
				if mode == "sensitive" {
					entry = fmt.Sprintf("authorized_groups = { %q = sensitive([%+q,%+q]) }", src, "K"+r3D, "K"+r3C)
				}
				c.write("main.tf", luPreamble+luConfig(p.Name, entry, ""))
				c.run(0, "import", "netbird_policy.test", *p.Id)
				before := r3Read(c)
				if mode == "refresh_only" {
					c.run(0, "apply", "-refresh-only", "-auto-approve")
					if after := r3Read(c); !slices.Equal(before, after) || c.writes.Load() != 0 {
						t.Errorf("a refresh moved an unchanged list: %d writes", c.writes.Load())
					}
					return
				}
				args := []string{"-out=saved"}
				if mode == "no_refresh" || mode == "sensitive" {
					args = append(args, "-refresh=false")
				}
				c.run(0, "plan", args...)
				if mode == "reordered_after_plan" {
					// NetBird skips a write that only reorders the names.
					req.Description = ptr("temp")
					r3Edit(t, p, req, r5D, r5C)
					req.Description = ptr("before")
					r3Edit(t, p, req, r5D, r5C)
					users = []string{r5D, r5C}
				}
				code, out := r3Cmd(c, "apply", "saved")
				live := r3Live(t, p)
				t.Logf("exit=%d writes=%d %s", code, c.writes.Load(), r4Reason(out))
				if luUnconfirmed(bin, composes, map[string][]string{src: created}, map[string][]string{src: before}) {
					if code != 1 || !slices.Equal(live, users) || c.writes.Load() != 0 || !strings.Contains(out, "Policy not recorded") {
						t.Errorf("expected the update stopped without a write (#243 known limitation)\n%s", out)
					}
					return
				}
				if mode == "reordered_after_plan" {
					if code != 1 || !slices.Equal(live, users) || c.writes.Load() != 0 || !strings.Contains(out, "Policy changed after the plan") {
						t.Errorf("expected the update stopped without a write\n%s", out)
					}
					return
				}
				if code != 0 || !slices.Equal(live, users) || c.writes.Load() != 1 {
					t.Errorf("expected the description written and the names kept\n%s", out)
				}
			})
		}
	}
}

// Test_Policy_LocalUsersOrderConfigured: a configuration with the names in
// the order they were imported, NetBird's (#243), plans no change of them, and the update
// keeps the names and their order, also with the map ignored or with an
// output that takes the first name.
func Test_Policy_LocalUsersOrderConfigured(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	composes := r3CLIComposes(t)
	for bin, dir := range r3Providers(t) {
		for _, mode := range []string{"configured", "keep_first", "ignored", "indexed"} {
			t.Run(bin+"/"+mode, func(t *testing.T) {
				users := []string{r5D, r5C}
				p, _ := luPolicy(t, map[string][]string{src: users})
				c := luNewCLI(t, env, dir)
				entry := fmt.Sprintf("authorized_groups = { %q = [%+q,%+q] }", src, "K"+r3D, "K"+r3C)
				lc := ""
				switch mode {
				case "ignored":
					lc = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
				case "indexed":
					entry = ""
				}
				cfg := luPreamble + luConfig(p.Name, entry, lc)
				if mode == "indexed" || mode == "keep_first" {
					cfg = strings.Replace(cfg, "\"after\"", "\"before\"", 1)
				}
				if mode == "indexed" {
					cfg += fmt.Sprintf("output \"first\" { value = netbird_policy.test.rule[0].authorized_groups[%q][0] }\n", src)
				}
				c.write("main.tf", cfg)
				c.run(0, "import", "netbird_policy.test", *p.Id)
				before := r3Read(c)
				planCode, plan := r3Cmd(c, "plan", "-detailed-exitcode", "-out=saved")
				if planCode == 1 {
					t.Fatal(plan)
				}
				code, out := r3Cmd(c, "apply", "saved")
				t.Logf("plan=%d exit=%d writes=%d %s", planCode, code, c.writes.Load(), r4Reason(out))
				if planCode == 2 && luUnconfirmed(bin, composes, map[string][]string{src: users}, map[string][]string{src: before}) {
					if code != 1 || c.writes.Load() != 0 || !slices.Equal(r3Live(t, p), users) || !strings.Contains(out, "Policy not recorded") {
						t.Errorf("expected the update stopped without a write (#243 known limitation)\n%s", out)
					}
					return
				}
				if code != 0 || !slices.Equal(r3Live(t, p), users) || !slices.Equal(before, r3Read(c)) || (mode == "keep_first" && planCode != 0) {
					t.Errorf("expected the imported order kept\n%s", out)
				}
			})
		}
	}
}

// Test_Policy_LocalUsersKeysAtWrite: a planned group key not in NFC by the
// provider's tables (here D, which the CLI may keep and a provider with
// Unicode 16 tables composes) is refused before the write, also one known
// only at apply, so NetBird keeps the map it had and a refresh still works.
// Removing a map, also on a disabled rule that is enabled again with the new
// map, and changing keys in NFC write as planned.
func Test_Policy_LocalUsersKeysAtWrite(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src, all := e2eGroupNotAllID(), e2eGroupAllID()
	composes := r3CLIComposes(t)
	for bin, dir := range r3Providers(t) {
		// The CLI sends D as written unless its tables compose it, and the
		// provider refuses it if its tables do: the head build uses the Go
		// of this test, head126 Unicode 15.
		refusesD := !composes && bin == "head" && norm.NFC.String(r3D) == r3C
		for _, mode := range []string{"new_key", "new_two_keys", "unknown_new_key", "drop_existing", "change_safe_name", "disabled_removal", "non_ssh", "disabled_restore", "ignore_key"} {
			t.Run(bin+"/"+mode, func(t *testing.T) {
				users := map[string][]string{src: {"initial"}}
				entry := fmt.Sprintf("authorized_groups = { %q = [\"next\"], %+q = [\"ops\"] }", src, r3D)
				lc, extra := "", ""
				switch mode {
				case "new_two_keys":
					entry = fmt.Sprintf("authorized_groups = { %q = [\"next\"], %+q = [\"ops\"], %+q = [\"other\"] }", src, r3D, r3C)
				case "unknown_new_key":
					extra = fmt.Sprintf("resource \"terraform_data\" \"dep\" { input = %+q }\n", r3D)
					entry = fmt.Sprintf("authorized_groups = { %q = [\"next\"], (terraform_data.dep.output) = [\"ops\"] }", src)
				case "drop_existing", "disabled_removal", "disabled_restore", "non_ssh":
					users[src] = []string{"\u212Aate"}
					entry = "authorized_groups = {}"
					if mode == "non_ssh" {
						entry = ""
					}
				case "ignore_key", "change_safe_name":
					users[all] = []string{"admin"}
					entry = fmt.Sprintf("authorized_groups = { %q = [\"next\"], %q = [\"new\"] }", src, all)
					if mode == "ignore_key" {
						lc = fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q]] }", src)
					}
				}
				p, _ := luPolicy(t, users)
				c := luNewCLI(t, env, dir)
				cfg := luPreamble + extra + luConfig(p.Name, entry, lc)
				if strings.HasPrefix(mode, "disabled") {
					cfg = strings.Replace(cfg, "    enabled = true", "    enabled = false", 1)
				}
				if mode == "non_ssh" {
					cfg = strings.ReplaceAll(cfg, "netbird-ssh", "tcp")
					cfg = strings.ReplaceAll(cfg, "bidirectional = false", "bidirectional = true")
				}
				c.write("main.tf", cfg)
				c.run(0, "import", "netbird_policy.test", *p.Id)
				c.run(0, "plan", "-out=saved")
				code, out := r3Cmd(c, "apply", "saved")
				now, err := testClient().Policies.Get(context.Background(), *p.Id)
				if err != nil {
					t.Fatal(err)
				}
				next, plan := r3Cmd(c, "plan", "-detailed-exitcode")
				t.Logf("exit=%d writes=%d next=%d %s %s", code, c.writes.Load(), next, r4Reason(out), r4Reason(plan))
				if refusesD && strings.Contains(mode, "new_") {
					if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "ID not in Unicode normal form C") || next == 1 || *now.Description != "before" {
						t.Errorf("expected a refusal before any write and a refresh that works\n%s", out)
					}
					if err := testPolicyServerHas(p.Id, p.Name, users)(nil); err != nil {
						t.Error(err)
					}
					return
				}
				if code != 0 || next != 0 {
					t.Fatalf("expected the update written and an empty plan\n%s\n%s", out, plan)
				}
				live := r4Live(t, p)
				switch mode {
				case "drop_existing", "disabled_removal", "disabled_restore", "non_ssh":
					if len(live) > 0 || (strings.HasPrefix(mode, "disabled") && now.Rules[0].Enabled) {
						t.Fatal("expected the map removed, and the rule disabled where configured")
					}
					if mode == "disabled_restore" {
						c.write("main.tf", luPreamble+luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = [\"new\"] }", src), ""))
						c.run(0, "apply", "-auto-approve")
						c.run(0, "plan", "-detailed-exitcode")
						updated, err := testClient().Policies.Get(context.Background(), *p.Id)
						if err != nil || !updated.Rules[0].Enabled || c.writes.Load() != 2 {
							t.Fatal("expected the rule enabled with the new map")
						}
						if err := testPolicyServerHas(p.Id, p.Name, map[string][]string{src: {"new"}})(nil); err != nil {
							t.Fatal(err)
						}
					}
				case "ignore_key", "change_safe_name":
					if mode != "ignore_key" {
						users[src] = []string{"next"}
					}
					users[all] = []string{"new"}
					if err := testPolicyServerHas(p.Id, p.Name, users)(nil); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

// Test_Policy_LocalUsersKeysAtCreate: a new policy with a planned group key
// not in NFC by the provider's tables is refused before it is created, so
// NetBird holds no policy the provider could not read back: the apply makes
// no POST (listing the policies would see other tests' too).
func Test_Policy_LocalUsersKeysAtCreate(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	if r3CLIComposes(t) || norm.NFC.String(r3D) != r3C {
		t.Skip("needs a CLI that keeps D and a provider whose tables compose it")
	}
	name := "policy" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	c := luNewCLI(t, env, luProvider(t))
	c.write("main.tf", luPreamble+luConfig(name, fmt.Sprintf("authorized_groups = { %q = [\"root\"], %+q = [\"ops\"] }", src, r3D), ""))
	code, out := r3Cmd(c, "apply", "-auto-approve")
	if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "ID not in Unicode normal form C") || !strings.Contains(strings.Join(strings.Fields(out), " "), "did not send this policy") {
		t.Errorf("expected a refusal before the policy is created\n%s", out)
	}
}
