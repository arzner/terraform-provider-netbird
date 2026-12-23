// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// The scenarios of the fourth review of #234: an update that keeps a rule's
// authorized_groups (left out, ignored, or configured as the state holds
// them) sends the map NetBird holds, keys and names byte for byte, so a
// description change leaves it alone whatever the CLI's Unicode tables make
// of it. An update that changes a map with a key or a name the provider
// cannot vouch for stops before writing. Each test runs the provider built
// with the Go of go.mod and, where that toolchain can be fetched, with Go
// 1.26 (r3Providers).

package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// r4State is the authorized_groups of the policy in the state, and whether
// its private state holds the record of the refresh.
func r4State(c *luCLI) (map[string][]string, bool) {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.dir, "terraform.tfstate"))
	if err != nil {
		c.t.Fatal(err)
	}
	var state struct {
		Resources []struct {
			Type      string
			Mode      string
			Instances []struct {
				Private    string
				Attributes struct {
					Rule []struct {
						Groups map[string][]string `json:"authorized_groups"`
					}
				}
			}
		}
	}
	if err = json.Unmarshal(b, &state); err != nil {
		c.t.Fatal(err)
	}
	for _, r := range state.Resources {
		if r.Type == "netbird_policy" && r.Mode == "managed" {
			i := r.Instances[0]
			raw, err := base64.StdEncoding.DecodeString(i.Private)
			if err != nil {
				c.t.Fatal(err)
			}
			return i.Attributes.Rule[0].Groups, strings.Contains(string(raw), policyLocalUsersRecordKey)
		}
	}
	c.t.Fatal("no state for policy")
	return nil, false
}

// r4Live is the authorized_groups NetBird holds for the policy's rule, which
// must keep its ID.
func r4Live(t *testing.T, p *api.Policy) map[string][]string {
	t.Helper()
	l, err := testClient().Policies.Get(context.Background(), *p.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Rules) != 1 || *l.Rules[0].Id != *p.Rules[0].Id {
		t.Fatal("rule ID changed")
	}
	if l.Rules[0].AuthorizedGroups == nil {
		return nil
	}
	return *l.Rules[0].AuthorizedGroups
}

// r4Reason is the first error line of a CLI's output.
func r4Reason(out string) string {
	_, s, _ := strings.Cut(out, "Error: ")
	s, _, _ = strings.Cut(s, "\n")
	return s
}

// Test_Policy_LocalUsersKeptKeys: NetBird accepts and returns extra
// authorized_groups keys. A key the CLI composes (D, which a CLI with Unicode
// 16 tables or later holds as C) is sent back as NetBird holds it by an
// update that keeps the map, also with C next to it; a provider whose own
// tables compose D refuses the import instead, as for any ID not in NFC.
func Test_Policy_LocalUsersKeptKeys(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	composes := r3CLIComposes(t)
	for bin, dir := range r3Providers(t) {
		for _, tc := range []string{"single", "raw_user", "two_keys", "ignored"} {
			t.Run(bin+"/"+tc, func(t *testing.T) {
				g := map[string][]string{src: {"a"}, r3D: {"ops"}}
				if tc == "two_keys" {
					g[r3C] = []string{"other"}
				}
				if tc == "raw_user" {
					g[r3D] = []string{"\u212Aate"}
				}
				p, _ := luPolicy(t, g)
				c := luNewCLI(t, env, dir)
				entry, lc := "", ""
				if tc == "ignored" {
					entry = fmt.Sprintf("authorized_groups = { %q = [\"root\"] }", src)
					lc = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
				}
				c.write("main.tf", luPreamble+luConfig(p.Name, entry, lc))
				code, out := r3Cmd(c, "import", "netbird_policy.test", *p.Id)
				if code != 0 {
					t.Logf("import refused: %s", r4Reason(out))
					if !strings.Contains(out, "Ambiguous authorized_groups keys") && !strings.Contains(out, "ID not in Unicode normal form C") {
						t.Fatal(out)
					}
					return
				}
				state, record := r4State(c)
				c.run(0, "plan", "-out=saved")
				code, out = r3Cmd(c, "apply", "saved")
				next := -1
				if code == 0 {
					next, _ = r3Cmd(c, "plan", "-detailed-exitcode")
				}
				t.Logf("record=%t state keys=%d exit=%d writes=%d next=%d %s", record, len(state), code, c.writes.Load(), next, r4Reason(out))
				if len(state) < len(g) {
					// The CLI took two keys for one: the state cannot stand
					// for the map NetBird keeps (#234 round 5).
					if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "Ambiguous authorized_groups keys in NetBird") {
						t.Errorf("expected a refusal before any write\n%s", out)
					}
					if err := testPolicyServerHas(p.Id, p.Name, g)(nil); err != nil {
						t.Error(err)
					}
					return
				}
				if luUnconfirmed(bin, composes, g, state) {
					if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "Policy not recorded") {
						t.Errorf("expected a refusal before any write (#243 known limitation)\n%s", out)
					}
					if err := testPolicyServerHas(p.Id, p.Name, g)(nil); err != nil {
						t.Error(err)
					}
					return
				}
				if code != 0 || c.writes.Load() != 1 || next != 0 {
					t.Errorf("expected the description written and an empty plan\n%s", out)
				}
				if err := testPolicyServerHas(p.Id, p.Name, g)(nil); err != nil {
					t.Errorf("a description update changed the map: %v", err)
				}
				if l, err := testClient().Policies.Get(context.Background(), *p.Id); err != nil || *l.Description != "after" {
					t.Errorf("expected the new description: %v", err)
				}
			})
		}
	}
}

// Test_Policy_LocalUsersKeptLongRun: x/text inserts U+034F after 30
// non-starters in a row, and U+0897 got a combining class in Unicode 16, so
// CLI and provider tables put it in different places. An update that keeps
// the map sends the name as NetBird holds it; one that changes the map stops
// before writing; removing the whole map, then setting the new one, works.
func Test_Policy_LocalUsersKeptLongRun(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	raw := "dev\u0897" + strings.Repeat("\u0301", 31)
	older := "dev\u0897" + strings.Repeat("\u0301", 30) + "\u034F\u0301"
	composes := r3CLIComposes(t)
	for bin, dir := range r3Providers(t) {
		for _, tc := range []string{"omitted", "ignored", "collision", "drop", "remove_then_set"} {
			t.Run(bin+"/"+tc, func(t *testing.T) {
				g := map[string][]string{src: {raw}}
				if tc == "collision" {
					g[src] = append(g[src], older)
				}
				c := luNewCLI(t, env, dir)
				entry, lc := "", ""
				if tc == "ignored" || tc == "drop" || tc == "remove_then_set" {
					entry = fmt.Sprintf("authorized_groups = { %q = [\"root\"] }", src)
				}
				if tc == "ignored" {
					lc = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
				}
				p, _ := luPolicy(t, g)
				c.write("main.tf", luPreamble+luConfig(p.Name, entry, lc))
				imported := c.run(0, "import", "netbird_policy.test", *p.Id)
				importedState, record := r4State(c)
				if !record {
					t.Fatal("the import recorded nothing")
				}
				plan := c.run(0, "plan", "-out=saved")
				warning := strings.Contains(imported+plan, "Local user name not in Unicode normal form C")
				if tc == "remove_then_set" {
					// The rule is disabled while it has no map, which would
					// let every user log in as any local user.
					c.write("main.tf", luPreamble+strings.Replace(luConfig(p.Name, "authorized_groups = {}", ""), "    enabled = true", "    enabled = false", 1))
					if luUnconfirmed(bin, composes, g, importedState) {
						luExpectUnconfirmed(c, p, g[src], "apply", "-auto-approve")
						return
					}
					c.run(0, "apply", "-auto-approve")
					if now, err := testClient().Policies.Get(context.Background(), *p.Id); err != nil || len(r4Live(t, p)) != 0 || now.Rules[0].Enabled {
						t.Fatal("expected the map removed and the rule disabled")
					}
					c.write("main.tf", luPreamble+luConfig(p.Name, entry, ""))
					c.run(0, "plan", "-out=saved")
				}
				code, out := r3Cmd(c, "apply", "saved")
				live := r4Live(t, p)
				next := -1
				if code == 0 {
					next, _ = r3Cmd(c, "plan", "-detailed-exitcode")
				}
				t.Logf("exit=%d writes=%d next=%d warning=%t %s", code, c.writes.Load(), next, warning, r4Reason(out))
				if !warning {
					t.Error("expected a warning about the name")
				}
				if luUnconfirmed(bin, composes, g, importedState) {
					if code != 1 || c.writes.Load() != 0 || !slices.Equal(live[src], g[src]) ||
						!strings.Contains(out, "Policy not recorded") && !strings.Contains(out, "Local user name not representable") {
						t.Errorf("expected a refusal before any write (#243 known limitation)\n%s", out)
					}
					return
				}
				switch tc {
				case "drop":
					if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "Local user name not representable") || !slices.Equal(live[src], g[src]) {
						t.Error("expected a refusal before any write")
					}
				case "remove_then_set":
					now, err := testClient().Policies.Get(context.Background(), *p.Id)
					if err != nil || code != 0 || c.writes.Load() != 2 || next != 0 || !slices.Equal(live[src], []string{"root"}) || !now.Rules[0].Enabled {
						t.Error("removing the map, then setting a new one, should work")
					}
				default:
					if code != 0 || c.writes.Load() != 1 || next != 0 {
						t.Errorf("expected the description written and an empty plan\n%s", out)
					}
					if err := testPolicyServerHas(p.Id, p.Name, g)(nil); err != nil {
						t.Errorf("a description update rewrote a local user: %v", err)
					}
				}
			})
		}
	}
}

// Test_Policy_LocalUsersKeptUnknownAfterPlan: maps or lists known only at
// apply, with NetBird's map changed after the plan, stop before writing,
// unless NetBird already holds what the update sends.
func Test_Policy_LocalUsersKeptUnknownAfterPlan(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	for bin, dir := range r3Providers(t) {
		for _, tc := range []string{"unknown_keep", "unknown_replace", "unknown_already_written", "change_protocol", "unknown_list_no_concurrent", "ignore_key"} {
			t.Run(bin+"/"+tc, func(t *testing.T) {
				c := luNewCLI(t, env, dir)
				p, req := luPolicy(t, map[string][]string{src: {"initial"}})
				extra := "resource \"terraform_data\" \"dep\" { input = [\"next\"] }\n"
				entry := fmt.Sprintf("authorized_groups = { %q = terraform_data.dep.output }", src)
				lc := ""
				during := "third"
				ok := false
				switch tc {
				case "unknown_keep":
					extra = strings.ReplaceAll(extra, "next", "initial")
				case "unknown_replace":
					entry = "authorized_groups = terraform_data.dep.output"
					extra = fmt.Sprintf("resource \"terraform_data\" \"dep\" { input = { %q = [\"next\"] } }\n", src)
				case "unknown_already_written":
					during = "next"
					ok = true
				case "change_protocol":
					entry = ""
					extra = ""
				case "unknown_list_no_concurrent":
					ok = true
				case "ignore_key":
					lc = fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q]] }", src)
				}
				cfg := luPreamble + extra + luConfig(p.Name, entry, lc)
				if tc == "change_protocol" {
					cfg = strings.ReplaceAll(cfg, "netbird-ssh", "tcp")
					cfg = strings.ReplaceAll(cfg, "bidirectional = false", "bidirectional = true")
				}
				c.write("main.tf", cfg)
				c.run(0, "import", "netbird_policy.test", *p.Id)
				c.run(0, "plan", "-out=saved")
				if tc != "unknown_list_no_concurrent" {
					r3Edit(t, p, req, during)
				}
				code, out := r3Cmd(c, "apply", "saved")
				live := r4Live(t, p)
				t.Logf("exit=%d writes=%d %s", code, c.writes.Load(), r4Reason(out))
				if ok {
					if code != 0 || c.writes.Load() != 1 || !slices.Equal(live[src], []string{"next"}) {
						t.Fatal(out)
					}
					c.run(0, "plan", "-detailed-exitcode")
				} else if code != 1 || c.writes.Load() != 0 || !slices.Equal(live[src], []string{during}) ||
					!strings.Contains(out, "Policy changed after the plan") || strings.Contains(out, during) {
					t.Fatal(out)
				}
			})
		}
	}
}
