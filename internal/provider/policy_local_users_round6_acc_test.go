// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// The scenarios of the sixth review of #234: a replacement whose new policy
// has a key Create refuses warns at plan time, and create_before_destroy
// keeps the current policy; a key sent as NetBird holds it is checked before
// the write as a planned one; and an update after a change of CLI, whose
// plan holds names in the new CLI's form, returns the planned map.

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

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// r6NeedsDRefused skips unless the CLI keeps D and the provider built with
// the Go of this test composes it, so that the provider refuses D as a key.
func r6NeedsDRefused(t *testing.T) {
	t.Helper()
	if r3CLIComposes(t) || norm.NFC.String(r3D) != r3C {
		t.Skip("needs a CLI that keeps D and a provider whose tables compose it")
	}
}

// r6StateID is the ID of the policy in the state, or "".
func r6StateID(c *luCLI) string {
	c.t.Helper()
	raw, err := os.ReadFile(filepath.Join(c.dir, "terraform.tfstate"))
	if err != nil {
		c.t.Fatal(err)
	}
	var state struct {
		Resources []struct {
			Type, Mode string
			Instances  []struct {
				Attributes struct{ ID string }
			}
		}
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		c.t.Fatal(err)
	}
	for _, r := range state.Resources {
		if r.Type == "netbird_policy" && r.Mode == "managed" && len(r.Instances) > 0 {
			return r.Instances[0].Attributes.ID
		}
	}
	return ""
}

// r6Exists reports whether NetBird holds the policy with ID id.
func r6Exists(t *testing.T, id string) bool {
	t.Helper()
	return testCheckGone(testClient().Policies.Get, &id)(nil) != nil
}

// Test_Policy_LocalUsersKeyReplace: a planned key D the provider refuses
// warns at plan time, without failing the plan, for an update and for a
// replacement (-replace, replace_triggered_by, also with ignore_changes on
// the map). The update and a replacement with create_before_destroy keep the
// current policy; a replacement without it deletes the current policy before
// the create is refused, as documented.
func Test_Policy_LocalUsersKeyReplace(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	r6NeedsDRefused(t)
	src := e2eGroupNotAllID()
	for _, tc := range []string{"update", "forced", "trigger", "trigger_ignored", "create_first"} {
		t.Run(tc, func(t *testing.T) {
			name := "policy" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			c := luNewCLI(t, env, luProvider(t))
			entry := fmt.Sprintf("authorized_groups = { %q = [\"initial\"] }", src)
			extra, lc := "", ""
			if strings.HasPrefix(tc, "trigger") {
				extra = "resource \"terraform_data\" \"dep\" { input = \"v1\" }\n"
				lc = "lifecycle {\n replace_triggered_by = [terraform_data.dep]\n"
				if tc == "trigger_ignored" {
					lc += " ignore_changes = [rule[0].authorized_groups]\n"
				}
				lc += "}\n"
			}
			if tc == "create_first" {
				lc = "lifecycle { create_before_destroy = true }"
			}
			c.write("main.tf", luPreamble+extra+luConfig(name, entry, lc))
			c.run(0, "apply", "-auto-approve")
			old := r6StateID(c)
			if old == "" {
				t.Fatal("no policy created")
			}
			t.Cleanup(func() {
				if r6Exists(t, old) {
					if err := testClient().Policies.Delete(context.Background(), old); err != nil {
						t.Error(err)
					}
				}
			})
			c.writes.Store(0)
			bad := fmt.Sprintf("authorized_groups = { %q = [\"initial\"], %+q = [\"ops\"] }", src, r3D)
			c.write("main.tf", luPreamble+strings.Replace(extra, "v1", "v2", 1)+luConfig(name, bad, lc))
			args := []string{"-out=saved"}
			if tc == "forced" || tc == "create_first" {
				args = append(args, "-replace=netbird_policy.test")
			}
			plan := c.run(0, "plan", args...)
			warned := strings.Contains(plan, "ID not in Unicode normal form C")
			code, out := r3Cmd(c, "apply", "saved")
			kept := r6Exists(t, old)
			t.Logf("warned=%t exit=%d writes=%d kept=%t %s", warned, code, c.writes.Load(), kept, r4Reason(out))
			// With ignore_changes on the map, Terraform plans the
			// replacement from the stored map and shows no warning.
			if warned != (tc != "trigger_ignored") || strings.Contains(plan, "Error:") {
				t.Errorf("expected a warning at plan time unless the map is ignored, and no error\n%s", plan)
			}
			// No POST or PUT: the new policy was never created.
			// The refusal does not claim that nothing changed: a replacement
			// deleted the current policy first.
			if code != 1 || c.writes.Load() != 0 || !strings.Contains(out, "ID not in Unicode normal form C") || !strings.Contains(strings.Join(strings.Fields(out), " "), "did not send this policy") {
				t.Errorf("expected the apply to stop before writing\n%s", out)
			}
			switch tc {
			case "update", "create_first":
				if !kept {
					t.Error("expected the current policy kept")
				}
				if err := testPolicyServerHas(&old, name, map[string][]string{src: {"initial"}})(nil); err != nil {
					t.Error(err)
				}
			default:
				if kept {
					t.Error("expected the current policy deleted before the create was refused")
				}
			}
		})
	}
}

// Test_Policy_LocalUsersKeyFromNetBird: a key not in NFC that the update
// would send as NetBird holds it stops the update before the write, with
// advice to correct it in NetBird: a map NetBird set after an import without
// one, which a plan without the map leaves unknown, and a key D another
// provider build imported, kept by a plan without a refresh. The same with a
// key in NFC writes.
func Test_Policy_LocalUsersKeyFromNetBird(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	bins := r3Providers(t)
	for _, tc := range []string{"new_map", "new_map_safe", "switch_provider", "switch_provider_safe"} {
		t.Run(tc, func(t *testing.T) {
			safe := strings.HasSuffix(tc, "_safe")
			oldBin, newBin := bins["head"], bins["head"]
			var groups map[string][]string
			if strings.HasPrefix(tc, "switch_provider") {
				if r3CLIComposes(t) || norm.NFC.String(r3D) != r3C || bins["head126"] == "" {
					t.Skip("needs a CLI that keeps D, a provider whose tables compose it and a Go 1.26 build")
				}
				oldBin = bins["head126"]
				key := r3D
				if safe {
					key = r3C
				}
				groups = map[string][]string{src: {"initial"}, key: {"ops"}}
			}
			p, req := luPolicy(t, groups)
			c := luNewCLI(t, env, oldBin)
			c.write("main.tf", luPreamble+luConfig(p.Name, "", ""))
			c.run(0, "import", "netbird_policy.test", *p.Id)
			c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", newBin))
			refresh := strings.HasPrefix(tc, "new_map")
			c.run(0, "plan", fmt.Sprintf("-refresh=%v", refresh), "-out=saved")
			if refresh {
				key := "\u212Aey"
				if safe {
					key = "Key"
				}
				groups = map[string][]string{src: {"initial"}, key: {"ops"}}
				req.Rules[0].AuthorizedGroups = &groups
				if _, err := testClient().Policies.Update(context.Background(), *p.Id, api.PutApiPoliciesPolicyIdJSONRequestBody(req)); err != nil {
					t.Fatal(err)
				}
			}
			code, out := r3Cmd(c, "apply", "saved")
			now, err := testClient().Policies.Get(context.Background(), *p.Id)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exit=%d writes=%d description=%s %s", code, c.writes.Load(), *now.Description, r4Reason(out))
			if err := testPolicyServerHas(p.Id, p.Name, groups)(nil); err != nil {
				t.Error(err)
			}
			if safe {
				if code != 0 || c.writes.Load() != 1 || *now.Description != "after" {
					t.Errorf("expected the description written\n%s", out)
				}
				return
			}
			if code != 1 || c.writes.Load() != 0 || *now.Description != "before" || !strings.Contains(out, "Correct the key in NetBird") {
				t.Errorf("expected a refusal before the write\n%s", out)
			}
		})
	}
}

// r6Saved is the authorized_groups of the source group before and after the
// policy update of the saved plan.
func r6Saved(c *luCLI) (before, after []string) {
	c.t.Helper()
	cmd := exec.Command(testCLI(), "show", "-json", "saved")
	cmd.Dir = c.dir
	cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(c.dir, "override.tfrc"), "NB_MANAGEMENT_URL="+c.endpoint)
	data, err := cmd.Output()
	if err != nil {
		c.t.Fatalf("show the saved plan: %v", err)
	}
	type policy struct {
		Rule []struct {
			Groups map[string][]string `json:"authorized_groups"`
		}
	}
	var plan struct {
		Changes []struct {
			Type   string
			Change struct {
				Actions       []string
				Before, After policy
			}
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(data, &plan); err != nil {
		c.t.Fatal(err)
	}
	src := e2eGroupNotAllID()
	for _, r := range plan.Changes {
		if r.Type == "netbird_policy" && slices.Equal(r.Change.Actions, []string{"update"}) {
			return r.Change.Before.Rule[0].Groups[src], r.Change.After.Rule[0].Groups[src]
		}
	}
	c.t.Fatal("no policy update in the saved plan")
	return nil, nil
}

// Test_Policy_LocalUsersCLISwitch: a list [D, "a"] written with a CLI that
// keeps D, then a description change planned without a refresh by a CLI
// that composes D into C, so the plan holds [C, "a"]. With a provider whose
// tables compose D, the update sends NetBird's bytes and returns the planned
// list, so the apply is consistent, also with a refresh or an omitted or
// ignored map. With one whose tables do not, it cannot confirm the state the
// second CLI holds, and those variants stop with "Policy not recorded"
// without a write (#243, a known limitation). With the same CLI throughout,
// the update is written with either. NB_E2E_COMPOSING_CLI names the second
// CLI (OpenTofu 1.13 or another one built with Go 1.27);
// TF_ACC_TERRAFORM_PATH the first.
func Test_Policy_LocalUsersCLISwitch(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	second := os.Getenv("NB_E2E_COMPOSING_CLI")
	if second == "" || r3CLIComposes(t) {
		t.Skip("needs TF_ACC_TERRAFORM_PATH keeping D and NB_E2E_COMPOSING_CLI composing it")
	}
	first := testCLI()
	src := e2eGroupNotAllID()
	for bin, dir := range r3Providers(t) {
		for _, tc := range []string{"same_config", "omitted", "ignored", "refresh", "same_cli", "sorted"} {
			t.Run(bin+"/"+tc, func(t *testing.T) {
				t.Setenv("TF_ACC_TERRAFORM_PATH", first)
				p, _ := luPolicy(t, map[string][]string{src: {"initial"}})
				c := luNewCLI(t, env, dir)
				users := []string{r3D, "a"}
				if tc == "sorted" {
					slices.Reverse(users)
				}
				entry := fmt.Sprintf("authorized_groups = { %q = [%+q, %+q] }", src, users[0], users[1])
				c.write("main.tf", luPreamble+luConfig(p.Name, entry, ""))
				c.run(0, "import", "netbird_policy.test", *p.Id)
				c.run(0, "apply", "-auto-approve")
				c.run(0, "plan", "-detailed-exitcode")
				if !slices.Equal(r3Read(c), users) || !slices.Equal(r3Live(t, p), users) {
					t.Fatal("the list was not written as configured")
				}
				c.writes.Store(0)
				lc := ""
				switch tc {
				case "omitted", "refresh":
					entry = ""
				case "ignored":
					lc = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
				}
				c.write("main.tf", strings.Replace(luPreamble+luConfig(p.Name, entry, lc), "\"after\"", "\"second\"", 1))
				if tc != "same_cli" {
					t.Setenv("TF_ACC_TERRAFORM_PATH", second)
				}
				c.run(0, "plan", fmt.Sprintf("-refresh=%v", tc == "refresh"), "-out=saved")
				before, after := r6Saved(c)
				if !slices.Equal(before, after) {
					t.Fatal("the saved plan changes the list")
				}
				code, out := r3Cmd(c, "apply", "saved")
				now, err := testClient().Policies.Get(context.Background(), *p.Id)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("exit=%d writes=%d %s", code, c.writes.Load(), r4Reason(out))
				if !slices.Equal(r3Live(t, p), users) {
					t.Error("NetBird's bytes changed")
				}
				// The second CLI holds C for the D NetBird holds, which a
				// provider whose tables do not compose D cannot confirm (#243
				// known limitation): the update refuses without a write.
				composed := make([]string, len(users))
				for i, u := range users {
					composed[i] = strings.ReplaceAll(u, r3D, r3C)
				}
				if tc != "same_cli" && luUnconfirmed(bin, true, map[string][]string{src: users}, map[string][]string{src: composed}) {
					if code != 1 || c.writes.Load() != 0 || *now.Description == "second" || !strings.Contains(out, "Policy not recorded") {
						t.Errorf("expected \"Policy not recorded\" before any write\n%s", out)
					}
					return
				}
				if code != 0 || c.writes.Load() != 1 || *now.Description != "second" || !slices.Equal(r3Read(c), after) {
					t.Errorf("expected the description written and the planned list in the state\n%s", out)
				}
			})
		}
	}
}
