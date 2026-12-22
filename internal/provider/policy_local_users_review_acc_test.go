// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// The scenarios of the second review of #234 (#232), run through the CLI: a
// policy is created through the API, imported, and planned and applied with
// the configuration. A proxy in front of NetBird counts the policy writes.

package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const luPreamble = `terraform {
  required_providers {
    netbird = { source = "arzner/netbird" }
  }
}
`

// luProviderDir holds the provider built once from this checkout; GOFLAGS
// reach the build, so an -overlay applies to it.
var (
	luProviderOnce sync.Once
	luProviderDir  string
	luProviderErr  error
)

func luProvider(t *testing.T) string {
	t.Helper()
	luProviderOnce.Do(func() {
		luProviderDir, luProviderErr = os.MkdirTemp("", "netbird-provider-")
		if luProviderErr != nil {
			return
		}
		out, err := exec.Command("go", "build", "-o", filepath.Join(luProviderDir, "terraform-provider-netbird"), "../..").CombinedOutput()
		if err != nil {
			luProviderErr = fmt.Errorf("build provider: %w\n%s", err, out)
		}
	})
	if luProviderErr != nil {
		t.Fatal(luProviderErr)
	}
	return luProviderDir
}

type luCLI struct {
	t        *testing.T
	dir      string
	endpoint string
	writes   atomic.Int32
}

func luNewCLI(t *testing.T, env *e2eStack) *luCLI {
	c := &luCLI{t: t, dir: t.TempDir()}
	target, err := url.Parse(env.ManagementURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	observer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/policies/")) || (r.Method == http.MethodPost && r.URL.Path == "/api/policies") {
			c.writes.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(observer.Close)
	c.endpoint = observer.URL
	c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", luProvider(t)))
	return c
}

func (c *luCLI) write(file, s string) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, file), []byte(s), 0600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *luCLI) run(code int, cmd string, args ...string) string {
	c.t.Helper()
	p := exec.Command(testCLI(), append([]string{cmd, "-input=false", "-no-color"}, args...)...)
	p.Dir = c.dir
	p.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(c.dir, "override.tfrc"), "NB_MANAGEMENT_URL="+c.endpoint)
	out, err := p.CombinedOutput()
	if p.ProcessState == nil || p.ProcessState.ExitCode() != code {
		c.t.Fatalf("%s %v expected %d got %v\n%s", cmd, args, code, err, out)
	}
	return string(out)
}

func luPolicy(t *testing.T, groups map[string][]string) (*api.Policy, api.PolicyUpdate) {
	t.Helper()
	name := "policy" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	rule := api.PolicyRuleUpdate{Name: name, Enabled: true, Action: api.PolicyRuleUpdateActionAccept,
		Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh, Sources: &[]string{e2eGroupNotAllID()}, Destinations: &[]string{e2eGroupAllID()}}
	if groups != nil {
		rule.AuthorizedGroups = &groups
	}
	req := api.PolicyUpdate{Name: name, Description: ptr("before"), Enabled: true, Rules: []api.PolicyRuleUpdate{rule}}
	client := testClient().Policies
	policy, err := client.Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	id := *policy.Id
	t.Cleanup(func() {
		if err := client.Delete(context.Background(), id); err != nil {
			t.Error(err)
		}
		if err := testCheckGone(client.Get, &id)(nil); err != nil {
			t.Error(err)
		}
	})
	if err := testPolicyServerHas(&id, name, groups)(nil); err != nil {
		t.Fatal(err)
	}
	req.Rules[0].Id = policy.Rules[0].Id
	return policy, req
}

const luRule = `  rule {
    name = %[1]q
    protocol = "netbird-ssh"
    action = "accept"
    enabled = true
    bidirectional = false
    sources = [%[2]q]
    destinations = [%[3]q]
    %[4]s
  }
`

func luConfig(name, groups, lifecycle string) string {
	return fmt.Sprintf(`resource "netbird_policy" "test" {
  name = %[1]q
  enabled = true
  description = "after"
`+luRule+`  %[5]s
}
`, name, e2eGroupNotAllID(), e2eGroupAllID(), groups, lifecycle)
}

// Test_Policy_LocalUsersReviewDataOrder: the data sources list the local
// users sorted by their bytes, as before #234, so a configuration that takes
// one by its index keeps naming the same user: root here, which sorts before
// the Kelvin sign that NFC turns into a K.
func Test_Policy_LocalUsersReviewDataOrder(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	original := map[string][]string{src: {"root", "\u212Aate"}}
	p, _ := luPolicy(t, original)
	for _, tc := range []struct{ ds, ref string }{{"netbird_policy", "data.netbird_policy.source"}, {"netbird_policies", "data.netbird_policies.source.policies[0]"}} {
		t.Run(tc.ds, func(t *testing.T) {
			target, _ := luPolicy(t, map[string][]string{src: {"admin"}})
			c := luNewCLI(t, env)
			cfg := luPreamble + fmt.Sprintf(`data %q "source" {
  name = %q
}
locals {
  users = %s.rule[0].authorized_groups[%q]
}
`, tc.ds, p.Name, tc.ref, src)
			cfg += luConfig(target.Name, fmt.Sprintf("authorized_groups = { %q = [local.users[0]] }", src), "")
			c.write("main.tf", cfg)
			c.run(0, "import", "netbird_policy.test", *target.Id)
			c.run(0, "apply", "-auto-approve")
			if err := testPolicyServerHas(target.Id, target.Name, map[string][]string{src: {"root"}})(nil); err != nil {
				t.Fatal(err)
			}
			if err := testPolicyServerHas(p.Id, p.Name, original)(nil); err != nil {
				t.Fatal(err)
			}
			c.run(0, "plan", "-detailed-exitcode")
		})
	}
}

func Test_Policy_LocalUsersReviewRound2(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	ctx := context.Background()
	src, dst := e2eGroupNotAllID(), e2eGroupAllID()
	const k = "\u212Aate"
	const refusal = "Local user name not in NFC"
	const collision = "Local user name not representable"
	const warning = "Local user name not in Unicode normal form C"
	const ignore = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
	ignoreKey := fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q]] }", src)
	type users = map[string][]string
	group := func(u ...string) users { return users{src: u} }
	entry := func(s string) string { return fmt.Sprintf("authorized_groups = { %q = %s }", src, s) }
	unknown := func(s string) string { return fmt.Sprintf("resource \"terraform_data\" \"dep\" { input = %s }\n", s) }
	for _, tc := range []struct {
		name                                    string
		before                                  users
		config, extra, lifecycle, deny          string
		during, want                            users
		declarative, noRefresh, sameDescription bool
		noWrite                                 bool
	}{
		// The import reads the names as NetBird holds them, sorted by their
		// bytes, which Terraform holds in NFC: the configuration matches,
		// and nothing is planned or written.
		{name: "reorder_raw", before: group("root", k), config: entry(`["root","Kate"]`), sameDescription: true, want: group("root", k), noWrite: true},
		{name: "replace_second_occurrence", before: group("root", k), config: entry(`["Kate","Kate"]`), deny: refusal},
		{name: "reorder_NFC_only", before: group("admin", "root"), config: entry(`["root","admin"]`), sameDescription: true, want: group("root", "admin")},
		{name: "duplicate_raw_to_one", before: group(k, k), config: entry(`["Kate"]`), deny: refusal},
		{name: "duplicate_NFC_to_one", before: group("Kate", "Kate"), config: entry(`["Kate"]`), want: group("Kate")},
		{name: "omitted", before: group(k), deny: refusal},
		{name: "omitted_no_refresh", before: group(k), deny: refusal, noRefresh: true},
		{name: "declarative_omitted", before: group(k), declarative: true, deny: refusal},
		{name: "declarative_change", before: group(k), config: entry(`["root"]`), declarative: true, want: group("root")},
		{name: "declarative_keep", before: group(k), config: entry(`["Kate"]`), declarative: true, deny: refusal},
		{name: "ignored_map", before: group(k), config: entry(`["root"]`), lifecycle: ignore, deny: refusal},
		{name: "ignored_key", before: group(k), config: fmt.Sprintf(`authorized_groups = {%q = ["ops"], %q = ["Kate"]}`, src, dst), lifecycle: ignoreKey, deny: refusal},
		{name: "ignored_other_key", before: users{src: {k}, dst: {"Kate"}}, config: fmt.Sprintf(`authorized_groups = {%q = ["root"], %q = ["root"]}`, src, dst), lifecycle: fmt.Sprintf("lifecycle { ignore_changes = [rule[0].authorized_groups[%q]] }", dst), want: users{src: {"root"}, dst: {"Kate"}}},
		{name: "unknown_ignored_map_live", config: entry(`["ops"]`), lifecycle: ignore, during: group(k), want: group(k)},
		{name: "unknown_map_omitted_live", during: group(k, "root"), want: group(k, "root")},
		{name: "unknown_map_replace", before: group(k), config: "authorized_groups = terraform_data.dep.output", extra: unknown(fmt.Sprintf(`{%q = ["admin"]}`, src)), want: group("admin")},
		{name: "unknown_map_keep", before: group(k), config: "authorized_groups = terraform_data.dep.output", extra: unknown(fmt.Sprintf(`{%q = ["Kate"]}`, src)), deny: refusal},
		{name: "unknown_list_replace", before: group(k), config: entry("terraform_data.dep.output"), extra: unknown(`["root"]`), want: group("root")},
		{name: "unknown_value_append", before: group(k), config: entry(`["Kate",terraform_data.dep.output]`), extra: unknown(`"root"`), deny: refusal},
		{name: "unknown_value_replace", before: group(k), config: entry(`[terraform_data.dep.output]`), extra: unknown(`"root"`), want: group("root")},
		{name: "another_key", before: group(k), config: fmt.Sprintf(`authorized_groups = {%q = ["ops"], %q = ["Kate"]}`, src, dst), want: users{src: {"ops"}, dst: {"Kate"}}},
		{name: "two_spellings_separate_keys", before: users{src: {"Kate"}, dst: {k}}, config: entry(`["Kate","ops"]`), want: group("Kate", "ops")},
		{name: "collision_dropped_key", before: users{src: {"Kate"}, dst: {k, "Kate"}}, config: entry(`["Kate","ops"]`), deny: collision},
		{name: "two_decomposed_forms", before: group("Ka\u0301te", "\u212Aa\u0301te"), config: entry(`["ops"]`), deny: collision},
		{name: "decomposed_replace", before: group("Jose\u0301"), config: entry(`["John"]`), want: group("John")},
		{name: "decomposed_keep", before: group("Jose\u0301"), config: entry(`["José"]`), deny: refusal},
		{name: "drop_map", before: group(k), config: "authorized_groups = {}"},
		{name: "drop_last_name", before: group(k), config: entry("[]"), want: group()},
		{name: "concurrent_raw", before: group("Kate"), config: entry(`["Kate"]`), during: group(k), deny: refusal},
		{name: "concurrent_rename", before: group(k), config: entry(`["root"]`), during: group("third"), deny: "Policy changed after the plan"},
		{name: "corrected_concurrently", before: group(k), config: entry(`["Kate"]`), during: group("Kate"), want: group("Kate")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := luNewCLI(t, env)
			p, req := luPolicy(t, tc.before)
			id := *p.Id
			cfg := luPreamble + tc.extra + luConfig(p.Name, tc.config, tc.lifecycle)
			if tc.sameDescription {
				cfg = strings.Replace(cfg, `description = "after"`, `description = "before"`, 1)
			}
			if tc.declarative {
				cfg += fmt.Sprintf("import {\n to = netbird_policy.test\n id = %q\n}\n", id)
			}
			c.write("main.tf", cfg)
			var imported string
			if !tc.declarative {
				imported = c.run(0, "import", "netbird_policy.test", id)
			}
			args := []string{"-out=saved"}
			if tc.noRefresh {
				args = append(args, "-refresh=false")
			}
			plan := c.run(0, "plan", args...)
			if strings.Contains(fmt.Sprint(tc.before), k) && !strings.Contains(imported+plan, warning) {
				t.Errorf("missing import/plan warning\n%s\n%s", imported, plan)
			}
			if tc.during != nil {
				req.Rules[0].AuthorizedGroups = &tc.during
				if _, err := testClient().Policies.Update(ctx, id, api.PutApiPoliciesPolicyIdJSONRequestBody(req)); err != nil {
					t.Fatal(err)
				}
				if err := testPolicyServerHas(&id, p.Name, tc.during)(nil); err != nil {
					t.Fatal(err)
				}
			}
			code := 0
			if tc.deny != "" {
				code = 1
			}
			out := c.run(code, "apply", "saved")
			got, err := testClient().Policies.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if *got.Rules[0].Id != *p.Rules[0].Id || *got.Id != id {
				t.Fatal("IDs changed")
			}
			t.Logf("exit %d writes %d, warning in apply=%t, rule ID stable", code, c.writes.Load(), strings.Contains(out, warning))
			if code == 1 {
				if !strings.Contains(out, tc.deny) || c.writes.Load() != 0 || *got.Description != "before" {
					t.Errorf("expected %q before PUT\n%s", tc.deny, out)
				}
				expected := tc.before
				if tc.during != nil {
					expected = tc.during
				}
				if err := testPolicyServerHas(&id, p.Name, expected)(nil); err != nil {
					t.Error(err)
				}
			} else {
				wantWrites := int32(1)
				if tc.noWrite {
					wantWrites = 0
				}
				if c.writes.Load() != wantWrites {
					t.Errorf("wrong write count\n%s\n%s", plan, out)
				}
				if err := testPolicyServerHas(&id, p.Name, tc.want)(nil); err != nil {
					t.Error(err)
				}
				c.run(0, "plan", "-detailed-exitcode")
			}
		})
	}
}

func Test_Policy_LocalUsersReviewRuleIDs(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src, dst := e2eGroupNotAllID(), e2eGroupAllID()
	p, req := luPolicy(t, map[string][]string{src: {"\u212Aate"}})
	c := luNewCLI(t, env)
	r1 := luConfig(p.Name, fmt.Sprintf("authorized_groups = { %q = [\"root\"] }", src), "")
	r2 := fmt.Sprintf(luRule, "newrule", src, dst, fmt.Sprintf("authorized_groups = { %q = [\"Kate\"] }", src))
	for _, cfg := range []string{strings.Replace(r1, "  rule {", r2+"  rule {", 1), strings.TrimSuffix(r1, "}\n") + r2 + "}\n"} {
		c.write("main.tf", luPreamble+cfg)
		out := c.run(1, "plan")
		if !strings.Contains(out, "at most 1 elements") || !strings.Contains(out, "rule") {
			t.Fatal(out)
		}
		t.Log(out)
	}
	req.Rules[0].Id = ptr("new-rule")
	_, err := testClient().Policies.Update(context.Background(), *p.Id, api.PutApiPoliciesPolicyIdJSONRequestBody(req))
	if err == nil || !strings.Contains(err.Error(), "invalid rule id") {
		t.Fatalf("expected invalid rule id, got %v", err)
	}
	t.Logf("new ID rejected: %v", err)
	req.Rules[0].Id = nil
	req.Rules[0].Name = "newrule"
	updated, err := testClient().Policies.Update(context.Background(), *p.Id, api.PutApiPoliciesPolicyIdJSONRequestBody(req))
	if err != nil || *updated.Rules[0].Id != *p.Rules[0].Id {
		t.Fatalf("new rule got a new ID: %v", err)
	}
	t.Log("omitting rule ID retained policy ID as rule ID")
}

// Test_Policy_LocalUsersReviewJSON: the refusals stop before writing also
// for a configuration in JSON. The diagnostics name the rule and never a user;
// Terraform prints the line that declares the resource with a resource-level
// diagnostic, which in a single-line .tf.json is the whole configuration with
// its literal values, sensitive() ones too. The test checks that a name shows
// only on that line.
func Test_Policy_LocalUsersReviewJSON(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src, dst := e2eGroupNotAllID(), e2eGroupAllID()
	for _, tc := range []struct {
		name  string
		users []string
		want  string
	}{
		{"nonNFC", []string{"\u212Aate"}, "Local user name not in NFC"},
		{"collision", []string{"\u212Aate", "Kate"}, "Local user name not representable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := luPolicy(t, map[string][]string{src: tc.users})
			c := luNewCLI(t, env)
			c.write("main.tf", luPreamble)
			c.write("policy.tf.json", fmt.Sprintf(`{"resource":{"netbird_policy":{"test":{"name":%[1]q,"enabled":true,"description":"after","rule":[{"name":%[1]q,"enabled":true,"action":"accept","protocol":"netbird-ssh","bidirectional":false,"sources":[%[2]q],"destinations":[%[3]q],"authorized_groups":{%[2]q:"${sensitive([\"Kate\"])}"}}]}}}}`, p.Name, src, dst))
			imported := c.run(0, "import", "netbird_policy.test", *p.Id)
			plan := c.run(0, "plan", "-out=saved")
			applied := c.run(1, "apply", "saved")
			if !strings.Contains(applied, tc.want) || c.writes.Load() != 0 {
				t.Fatalf("expected %q before any write\n%s", tc.want, applied)
			}
			if strings.Contains(imported, "Kate") || strings.Contains(imported, "\u212Aate") {
				t.Errorf("the import names a user\n%s", imported)
			}
			for _, out := range []string{plan, applied} {
				for _, line := range strings.Split(out, "\n") {
					if (strings.Contains(line, "Kate") || strings.Contains(line, "\u212Aate")) && !strings.Contains(line, `"authorized_groups"`) {
						t.Errorf("a name shows outside the source line: %q\n%s", line, out)
					}
				}
			}
		})
	}
}

// Test_Policy_LocalUsersReviewUnicodeVersions: Unicode 16 composes U+105D2
// U+0307 into U+105C9. A provider built with Go 1.27 (Unicode 17 in x/text)
// composes it, a Terraform built with Go 1.26 keeps the two characters; the
// state takes the configured bytes either way, so the apply is consistent
// and the next plan is empty, after a create and after an import.
func Test_Policy_LocalUsersReviewUnicodeVersions(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	src := e2eGroupNotAllID()
	const name = "dev\U000105D2\u0307"
	client := testClient().Policies
	ctx := context.Background()
	for _, create := range []bool{false, true} {
		t.Run(fmt.Sprintf("create=%v", create), func(t *testing.T) {
			c := luNewCLI(t, env)
			var id, policyName string
			if create {
				policyName = "policy" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
				t.Cleanup(func() {
					policies, err := client.List(ctx)
					if err != nil {
						t.Error(err)
						return
					}
					for _, p := range policies {
						if p.Name != policyName {
							continue
						}
						if err := client.Delete(ctx, *p.Id); err != nil {
							t.Error(err)
						}
						if err := testCheckGone(client.Get, p.Id)(nil); err != nil {
							t.Error(err)
						}
					}
				})
			} else {
				old, _ := luPolicy(t, map[string][]string{src: {"old"}})
				id, policyName = *old.Id, old.Name
			}
			c.write("main.tf", luPreamble+luConfig(policyName, fmt.Sprintf("authorized_groups = { %q = [%+q] }", src, name), ""))
			if !create {
				c.run(0, "import", "netbird_policy.test", id)
			}
			c.run(0, "plan", "-out=saved")
			c.run(0, "apply", "saved")
			if c.writes.Load() != 1 {
				t.Errorf("expected one write, found %d", c.writes.Load())
			}
			if create {
				policies, err := client.List(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range policies {
					if p.Name == policyName {
						id = *p.Id
					}
				}
				if id == "" {
					t.Fatal("missing policy after create")
				}
			}
			live, err := client.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			// What Terraform sent, in its own NFC.
			sent := (*live.Rules[0].AuthorizedGroups)[src]
			if len(sent) != 1 {
				t.Fatalf("expected one user, found %+q", sent)
			}
			state, err := os.ReadFile(filepath.Join(c.dir, "terraform.tfstate"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(state), sent[0]) {
				t.Errorf("expected the state to hold the name as sent, %+q", sent[0])
			}
			c.run(0, "plan", "-detailed-exitcode")
		})
	}
}
