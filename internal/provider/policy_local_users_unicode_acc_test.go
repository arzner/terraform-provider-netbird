// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// The scenarios of the third review of #234: the CLI and the provider may
// normalize with different Unicode tables, as x/text selects them by the Go
// version a binary is built with. D and C are one string from Unicode 16 on
// (Go 1.27 builds) and two before (Go 1.26 builds). Each test runs the
// provider built with the Go of go.mod and, where that toolchain can be
// fetched, with Go 1.26, and skips where the CLI is not the kind it needs.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// r3D and r3C are one string from Unicode 16 on.
const r3D = "dev\U000105D2\u0307"
const r3C = "dev\U000105C9"

// r3Providers are the providers to run: the one built with the Go of go.mod,
// and one built with Go 1.26 where that toolchain can be fetched.
func r3Providers(t *testing.T) map[string]string {
	t.Helper()
	bins := map[string]string{"head": luProvider(t)}
	dir := t.TempDir()
	build := exec.Command("go", "build", "-buildvcs=false", "-o", filepath.Join(dir, "terraform-provider-netbird"), "../..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=go1.26.10")
	if out, err := build.CombinedOutput(); err != nil {
		t.Logf("no Go 1.26 build of the provider: %v\n%s", err, out)
	} else {
		bins["head126"] = dir
	}
	return bins
}

// r3CLIComposes reports whether the CLI's tables compose D into C.
func r3CLIComposes(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(fmt.Sprintf("output \"d\" {\n  value = %+q\n}\n", r3D)), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(testCLI(), "apply", "-auto-approve", "-input=false", "-no-color")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe the CLI: %v\n%s", err, out)
	}
	cmd = exec.Command(testCLI(), "output", "-raw", "d")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe the CLI: %v", err)
	}
	return string(out) == r3C
}

// r3Cmd runs the CLI and returns its exit code and output.
func r3Cmd(c *luCLI, cmd string, args ...string) (int, string) {
	c.t.Helper()
	sub := exec.Command(testCLI(), append([]string{cmd, "-input=false", "-no-color"}, args...)...)
	sub.Dir = c.dir
	sub.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(c.dir, "override.tfrc"), "NB_MANAGEMENT_URL="+c.endpoint)
	out, err := sub.CombinedOutput()
	if sub.ProcessState == nil {
		c.t.Fatalf("run CLI: %v", err)
	}
	return sub.ProcessState.ExitCode(), string(out)
}

// r3Read is the users of the source group in the state.
func r3Read(c *luCLI) []string {
	c.t.Helper()
	raw, err := os.ReadFile(filepath.Join(c.dir, "terraform.tfstate"))
	if err != nil {
		c.t.Fatal(err)
	}
	var state struct {
		Resources []struct {
			Type      string
			Mode      string
			Instances []struct {
				Attributes struct {
					Rule []struct {
						Groups map[string][]string `json:"authorized_groups"`
					}
				}
			}
		}
	}
	if err = json.Unmarshal(raw, &state); err != nil {
		c.t.Fatal(err)
	}
	for _, r := range state.Resources {
		if r.Type == "netbird_policy" && r.Mode == "managed" {
			return r.Instances[0].Attributes.Rule[0].Groups[e2eGroupNotAllID()]
		}
	}
	c.t.Fatal("no state for policy")
	return nil
}

// r3Edit sets the users of the source group through the API.
func r3Edit(t *testing.T, p *api.Policy, req api.PolicyUpdate, users ...string) {
	t.Helper()
	g := map[string][]string{e2eGroupNotAllID(): users}
	req.Rules[0].AuthorizedGroups = &g
	if _, err := testClient().Policies.Update(context.Background(), *p.Id, api.PutApiPoliciesPolicyIdJSONRequestBody(req)); err != nil {
		t.Fatal(err)
	}
	if err := testPolicyServerHas(p.Id, p.Name, g)(nil); err != nil {
		t.Fatal(err)
	}
}

// r3Live is the users of the source group NetBird holds.
func r3Live(t *testing.T, p *api.Policy) []string {
	t.Helper()
	got, err := testClient().Policies.Get(context.Background(), *p.Id)
	if err != nil {
		t.Fatal(err)
	}
	if *got.Rules[0].Id != *p.Rules[0].Id {
		t.Fatal("rule ID changed")
	}
	return (*got.Rules[0].AuthorizedGroups)[e2eGroupNotAllID()]
}

// Test_Policy_LocalUsersUnicodeDrift: with a CLI that tells D and C apart,
// a name changed on the server from C to D shows in the plan, and a refresh
// takes NetBird's bytes.
func Test_Policy_LocalUsersUnicodeDrift(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	if r3CLIComposes(t) {
		t.Skip("the CLI composes D into C")
	}
	src := e2eGroupNotAllID()
	for name, bin := range r3Providers(t) {
		t.Run(name, func(t *testing.T) {
			c := luNewCLI(t, env, bin)
			p, req := luPolicy(t, map[string][]string{src: {r3C}})
			cfg := luPreamble + luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = [%+q] }", src, r3C), "")
			cfg = strings.Replace(cfg, "\"after\"", "\"before\"", 1)
			c.write("main.tf", cfg)
			c.run(0, "import", "netbird_policy.test", *p.Id)
			if !slices.Equal(r3Read(c), []string{r3C}) {
				t.Fatal("bad import")
			}
			c.run(0, "plan", "-detailed-exitcode")
			r3Edit(t, p, req, r3D)
			code, plan := r3Cmd(c, "plan", "-detailed-exitcode")
			c.run(0, "apply", "-refresh-only", "-auto-approve")
			state := r3Read(c)
			live := r3Live(t, p)
			t.Logf("plan=%d writes=%d state=%+q live=%+q warning=%v", code, c.writes.Load(), state, live, strings.Contains(plan, "Local user name not"))
			if code != 2 || !slices.Equal(state, live) || c.writes.Load() != 0 {
				t.Errorf("a refresh must show the new name Terraform distinguishes")
			}
		})
	}
}

// Test_Policy_LocalUsersUnicodeSaved: with a CLI that tells D and C apart, a
// saved plan that keeps D does not overwrite a change to C made after it,
// nor the other way round: the update compares the live bytes with the
// record of the refresh, and stops before writing.
func Test_Policy_LocalUsersUnicodeSaved(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	if r3CLIComposes(t) {
		t.Skip("the CLI composes D into C")
	}
	src := e2eGroupNotAllID()
	bins := r3Providers(t)
	for _, tc := range []struct {
		name             string
		entry, lifecycle string
		initial, during  []string
	}{
		{"omitted", "", "", []string{r3D}, []string{r3C}},
		{"ignored", fmt.Sprintf("authorized_groups = { %q = [\"root\"] }", src), "lifecycle { ignore_changes = [rule[0].authorized_groups] }", []string{r3D}, []string{r3C}},
		{"other_user_edited", fmt.Sprintf("authorized_groups = { %q = [%+q, \"new\"] }", src, r3D), "", []string{r3D, "old"}, []string{r3C, "old"}},
		{"other_direction", "", "", []string{r3C}, []string{r3D}},
	} {
		for bin, dir := range bins {
			t.Run(tc.name+"/"+bin, func(t *testing.T) {
				c := luNewCLI(t, env, dir)
				p, req := luPolicy(t, map[string][]string{src: tc.initial})
				c.write("main.tf", luPreamble+luConfig(p.Name, tc.entry, tc.lifecycle))
				c.run(0, "import", "netbird_policy.test", *p.Id)
				before := r3Read(c)
				if !slices.Equal(before, tc.initial) {
					t.Fatalf("expected a CLI that distinguishes these two names, got %+q", before)
				}
				c.run(0, "plan", "-out=saved")
				r3Edit(t, p, req, tc.during...)
				code, out := r3Cmd(c, "apply", "saved")
				after := r3Read(c)
				live := r3Live(t, p)
				next := -1
				if code == 0 {
					next, _ = r3Cmd(c, "plan", "-detailed-exitcode")
				}
				_, reason, _ := strings.Cut(out, "Error: ")
				reason, _, _ = strings.Cut(reason, "\n")
				t.Logf("writes=%d exit=%d next=%d prior=%+q concurrent=%+q live=%+q state=%+q %s", c.writes.Load(), code, next, before, tc.during, live, after, reason)
				if code != 1 || c.writes.Load() != 0 || !slices.Equal(live, tc.during) || !strings.Contains(out, "Policy changed after the plan") {
					t.Error("the plan must not overwrite a different local user")
				}
			})
		}
	}
}

// Test_Policy_LocalUsersUnicodeComposingCLI: with a CLI that composes D into
// C (OpenTofu 1.13 is built with Go 1.27), a provider with older tables
// still warns about D. An update that keeps the map sends D as NetBird holds
// it; one that changes the map stops before writing, and removing the whole
// map first, then setting the new one, works. D and C set under one group
// after the plan stay as they are.
func Test_Policy_LocalUsersUnicodeComposingCLI(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	if !r3CLIComposes(t) {
		t.Skip("the CLI does not compose D into C")
	}
	src := e2eGroupNotAllID()
	bins := r3Providers(t)
	for _, tc := range []string{"keep", "drop", "remove_then_set", "unknown_ignored_collision", "unknown_omitted_collision"} {
		for bin, dir := range bins {
			t.Run(tc+"/"+bin, func(t *testing.T) {
				c := luNewCLI(t, env, dir)
				var g map[string][]string
				if !strings.HasPrefix(tc, "unknown") {
					g = map[string][]string{src: {r3D}}
				}
				p, req := luPolicy(t, g)
				entry, lifecycle := "", ""
				if tc == "drop" || tc == "remove_then_set" || tc == "unknown_ignored_collision" {
					entry = fmt.Sprintf("authorized_groups = { %q = [\"root\"] }", src)
				}
				if tc == "unknown_ignored_collision" {
					lifecycle = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
				}
				c.write("main.tf", luPreamble+luConfig(p.Name, entry, lifecycle))
				imported := c.run(0, "import", "netbird_policy.test", *p.Id)
				before := r3Read(c)
				if g != nil && !slices.Equal(before, []string{r3C}) {
					t.Fatalf("expected a CLI that composes both characters, got %+q", before)
				}
				plan := c.run(0, "plan", "-out=saved")
				if g == nil {
					r3Edit(t, p, req, r3D, r3C)
				}
				if tc == "remove_then_set" {
					c.write("main.tf", luPreamble+luConfig(p.Name, "authorized_groups = {}", ""))
					if g != nil && luUnconfirmed(bin, true, map[string][]string{src: {r3D}}, map[string][]string{src: before}) {
						luExpectUnconfirmed(c, p, []string{r3D}, "apply", "-auto-approve")
						return
					}
					c.run(0, "apply", "-auto-approve")
					if len(r4Live(t, p)) != 0 {
						t.Fatal("expected the map removed")
					}
					c.write("main.tf", luPreamble+luConfig(p.Name, entry, ""))
					c.run(0, "plan", "-out=saved")
				}
				code, out := r3Cmd(c, "apply", "saved")
				after := r3Read(c)
				live := r3Live(t, p)
				_, reason, _ := strings.Cut(out, "Error: ")
				reason, _, _ = strings.Cut(reason, "\n")
				warning := strings.Contains(imported+plan, "Local user name not in Unicode normal form C")
				t.Logf("warning=%v writes=%d exit=%d prior=%+q live=%+q state=%+q %s", warning, c.writes.Load(), code, before, live, after, reason)
				if g != nil && luUnconfirmed(bin, true, map[string][]string{src: {r3D}}, map[string][]string{src: before}) {
					if code != 1 || c.writes.Load() != 0 || !slices.Equal(live, []string{r3D}) ||
						!strings.Contains(out, "Policy not recorded") && !strings.Contains(out, "Local user name not representable") {
						t.Errorf("expected a refusal before PUT (#243 known limitation)\n%s", out)
					}
					return
				}
				switch tc {
				case "keep":
					if !warning || code != 0 || c.writes.Load() != 1 || !slices.Equal(live, []string{r3D}) {
						t.Error("expected an import warning and D sent as NetBird holds it")
					} else {
						c.run(0, "plan", "-detailed-exitcode")
					}
				case "drop":
					if code != 1 || !strings.Contains(out, "Local user name not representable") || c.writes.Load() != 0 || !slices.Equal(live, []string{r3D}) {
						t.Error("expected a refusal before PUT")
					}
				case "remove_then_set":
					if code != 0 || c.writes.Load() != 2 || !slices.Equal(live, []string{"root"}) {
						t.Error("removing the map, then setting a new one, should work")
					} else {
						c.run(0, "plan", "-detailed-exitcode")
					}
				default:
					// Refused, or sent as NetBird holds it: either way D and C
					// stay.
					if !slices.Equal(live, []string{r3D, r3C}) || (code == 1) != (c.writes.Load() == 0) {
						t.Error("expected D and C kept")
					}
				}
			})
		}
	}
}

// luUnconfirmed reports whether the provider build bin cannot confirm
// state, the map the CLI (which composes D when composes) holds after a
// refresh of live, NetBird's map: the binding takes a key or name only as
// NetBird's bytes or as their NFC by the provider's tables, and a CLI with
// other tables may hold a third form. Every update of such a policy refuses
// with "Policy not recorded", also after a refresh, and writes nothing (#243,
// a known limitation). head is built with the Go of this test, whose
// tables norm.Version names, head126 with Go 1.26 (Unicode 15).
func luUnconfirmed(bin string, composes bool, live, state map[string][]string) bool {
	newTables := bin == "head" && norm.Version >= "16"
	confirmable := func(netbird, held string) bool {
		switch {
		case netbird == held, newTables == composes:
			return true // NetBird's bytes, or the CLI's tables are the provider's
		case newTables: // this test's tables, newer than the CLI's
			return held == norm.NFC.String(netbird)
		default: // Unicode 15 tables and a CLI with Unicode 16 or later
			return !strings.ContainsFunc(netbird, luNewInUnicode16)
		}
	}
	for key, names := range state {
		var netbird []string
		found := 0
		netbirdKey := key
		if v, ok := live[key]; ok {
			netbird, found = v, 1
		} else {
			for k, v := range live {
				if norm.NFC.String(k) == key {
					netbirdKey, netbird, found = k, v, found+1
				}
			}
		}
		if found != 1 || !confirmable(netbirdKey, key) || len(netbird) != len(names) {
			return true
		}
		for i := range names {
			if !confirmable(netbird[i], names[i]) {
				return true
			}
		}
	}
	return false
}

// luNewInUnicode16 reports whether r is one of the characters of these tests
// that Unicode 16 added or gave a combining class: U+0897 and the Todhri
// letters, such as U+105C9 and U+105D2.
func luNewInUnicode16(r rune) bool {
	return r == 0x0897 || r >= 0x105C0 && r <= 0x105FF
}

// luExpectUnconfirmed runs the CLI command and checks that it refuses as
// luUnconfirmed tells, with NetBird still holding users.
func luExpectUnconfirmed(c *luCLI, p *api.Policy, users []string, cmd string, args ...string) {
	c.t.Helper()
	before := c.writes.Load()
	code, out := r3Cmd(c, cmd, args...)
	if code != 1 || c.writes.Load() != before || !strings.Contains(out, "Policy not recorded") {
		c.t.Errorf("expected \"Policy not recorded\" before any write (#243 known limitation), exit %d, %d writes: %s", code, c.writes.Load()-before, r4Reason(out))
	}
	if got := r3Live(c.t, p); !slices.Equal(got, users) {
		c.t.Errorf("NetBird holds %+q", got)
	}
}
