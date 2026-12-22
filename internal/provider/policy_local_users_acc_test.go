// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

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
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Policy_AuthorizedGroupsLocalUserNotNFC (#232, the scenarios of the
// review of #234): NetBird matches the local user names of a netbird-ssh
// rule's authorized_groups against the peers' accounts by their bytes, and
// keeps them as given; Terraform keeps every string in NFC. A policy is
// created through the API, imported, and updated with another description
// and the configured map. An update whose plan keeps the map sends it as
// NetBird holds it, byte for byte (#234, round 4). One that changes a map
// holding a live name not in NFC, such as two live spellings of one name
// under a group, stops before writing anything (no PUT), as does one whose
// map NetBird changed after the plan; one that appends or reorders names in
// NFC writes them. After a write the next plan is empty. Diagnostics name
// the rule and never a name, also with sensitive() names. It runs the terraform
// CLI, so that the consistency of the result and the source context
// Terraform prints with a diagnostic are both seen.
func Test_Policy_AuthorizedGroupsLocalUserNotNFC(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	ctx := context.Background()
	src, dst := e2eGroupNotAllID(), e2eGroupAllID()
	const k = "\u212Aate"
	const notRepresentable = "Local user name not representable"
	const changed = "Policy changed after the plan"
	const warning = "Local user name not in Unicode normal form C"
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "terraform-provider-netbird"), "../..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build provider: %v\n%s", err, out)
	}
	target, err := url.Parse(env.ManagementURL)
	if err != nil {
		t.Fatal(err)
	}
	// Count only Terraform's writes. The fixture client goes straight to NetBird.
	client := testClient().Policies
	for _, tc := range []struct {
		name             string
		initial          []string
		planned          string
		concurrent       []string
		want             []string
		refusal          string
		ignored, private bool
	}{
		{name: "append", initial: []string{k}, planned: `["Kate","root"]`, refusal: notRepresentable},
		{name: "replace_with_same_NFC", initial: []string{k, "root"}, planned: `["Kate","Kate"]`, refusal: notRepresentable},
		{name: "collision_after_plan", initial: []string{"alice"}, planned: `["Kate","Kate"]`, concurrent: []string{k, "Kate"}, refusal: changed},
		{name: "replace_colliding_names", initial: []string{k, "Kate"}, planned: `["root"]`, refusal: notRepresentable},
		// The plan leaves the map unknown: the update sends it as NetBird
		// holds it at apply, byte for byte.
		{name: "unknown_ignored_map", planned: `["admin"]`, concurrent: []string{k, "Kate"}, ignored: true, want: []string{k, "Kate"}},
		{name: "diagnostic_source", initial: []string{k, "Kate"}, planned: `sensitive(["Kate","root"])`, refusal: notRepresentable, private: true},
		{name: "kept_sensitive", initial: []string{k, "Kate"}, planned: `sensitive(["Kate","Kate"])`, want: []string{k, "Kate"}, private: true},
		{name: "kept_sensitive_not_NFC", initial: []string{k}, planned: `sensitive(["Kate"])`, want: []string{k}, private: true},
		{name: "keep", initial: []string{k}, planned: `["Kate"]`, want: []string{k}},
		{name: "keep_ignored", initial: []string{k, "Kate"}, planned: `["root"]`, ignored: true, want: []string{k, "Kate"}},
		{name: "replace", initial: []string{k}, planned: `["root"]`, refusal: notRepresentable},
		{name: "append_NFC", initial: []string{"admin", "root"}, planned: `["root","Kate","admin"]`, want: []string{"root", "Kate", "admin"}},
		{name: "reorder_NFC", initial: []string{"admin", "root"}, planned: `["root","admin"]`, want: []string{"admin", "root"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", bin))
			var puts atomic.Int32
			proxy := httputil.NewSingleHostReverseProxy(target)
			observer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/policies/") {
					puts.Add(1)
				}
				proxy.ServeHTTP(w, r)
			}))
			defer observer.Close()
			run := func(command string, args ...string) (string, int) {
				t.Helper()
				cmd := exec.Command(testCLI(), append([]string{command, "-input=false", "-no-color"}, args...)...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(dir, "override.tfrc"), "NB_MANAGEMENT_URL="+observer.URL)
				out, err := cmd.CombinedOutput()
				if err != nil && cmd.ProcessState == nil {
					t.Fatal(err)
				}
				return string(out), cmd.ProcessState.ExitCode()
			}
			name := "policy" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			rule := api.PolicyRuleUpdate{Name: name, Enabled: true, Action: api.PolicyRuleUpdateActionAccept,
				Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh, Sources: &[]string{src}, Destinations: &[]string{dst}}
			if tc.initial != nil {
				rule.AuthorizedGroups = &map[string][]string{src: tc.initial}
			}
			req := api.PolicyUpdate{Name: name, Description: ptr("before"), Enabled: true, Rules: []api.PolicyRuleUpdate{rule}}
			policy, err := client.Create(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			id := *policy.Id
			t.Cleanup(func() {
				if err := client.Delete(ctx, id); err != nil {
					t.Error(err)
				}
				if err := testCheckGone(client.Get, &id)(nil); err != nil {
					t.Error(err)
				}
			})
			lifecycle := ""
			if tc.ignored {
				lifecycle = "lifecycle { ignore_changes = [rule[0].authorized_groups] }"
			}
			write("main.tf", fmt.Sprintf(`terraform {
  required_providers {
    netbird = { source = "arzner/netbird" }
  }
}
resource "netbird_policy" "test" {
  name = %[1]q
  enabled = true
  description = "after"
  rule {
    name = %[1]q
    protocol = "netbird-ssh"
    action = "accept"
    enabled = true
    bidirectional = false
    sources = [%[2]q]
    destinations = [%[3]q]
    authorized_groups = { %[2]q = %[4]s }
  }
  %[5]s
}
`, name, src, dst, tc.planned, lifecycle))
			imported, code := run("import", "netbird_policy.test", id)
			if code != 0 {
				t.Fatal(imported)
			}
			if tc.private && (!strings.Contains(imported, warning) || strings.Contains(imported, "Kate")) {
				t.Errorf("unexpected import warning\n%s", imported)
			}
			plan, code := run("plan", "-out=saved")
			if code != 0 {
				t.Fatal(plan)
			}
			if tc.private {
				_, context, ok := strings.Cut(plan, warning)
				if !ok || strings.Contains(context, "Kate") {
					t.Errorf("check the rendered warning\n%s", context)
				}
			}
			if tc.concurrent != nil {
				req.Rules[0].Id = policy.Rules[0].Id
				req.Rules[0].AuthorizedGroups = &map[string][]string{src: tc.concurrent}
				if _, err := client.Update(ctx, id, api.PutApiPoliciesPolicyIdJSONRequestBody(req)); err != nil {
					t.Fatal(err)
				}
				if err := testPolicyServerHas(&id, name, map[string][]string{src: tc.concurrent})(nil); err != nil {
					t.Fatal(err)
				}
			}
			out, code := run("apply", "saved")
			got, err := client.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exit %d, policy PUTs %d, live users %+q", code, puts.Load(), *got.Rules[0].AuthorizedGroups)
			if tc.refusal != "" {
				if code != 1 || !strings.Contains(out, tc.refusal) || puts.Load() != 0 || *got.Description != "before" {
					t.Errorf("expected a refusal before PUT\n%s", out)
				}
				if tc.private && (strings.Contains(out, "Kate") || strings.Contains(out, k)) {
					t.Errorf("check the rendered error\n%s", out)
				}
			} else {
				if code != 0 || puts.Load() != 1 || *got.Description != "after" {
					t.Errorf("expected a successful update\n%s", out)
				}
				if tc.private && (strings.Contains(out, "Kate") || strings.Contains(out, k)) {
					t.Errorf("check the rendered output\n%s", out)
				}
				if err := testPolicyServerHas(&id, name, map[string][]string{src: tc.want})(nil); err != nil {
					t.Error(err)
				}
				if next, code := run("plan", "-detailed-exitcode"); code != 0 {
					t.Errorf("expected no changes, got exit %d\n%s", code, next)
				}
			}
		})
	}
}

// testCLI is the CLI the acceptance tests run, as terraform-plugin-testing
// picks it: TF_ACC_TERRAFORM_PATH (set to tofu for the OpenTofu runs), or
// terraform on the PATH.
func testCLI() string {
	if p := os.Getenv("TF_ACC_TERRAFORM_PATH"); p != "" {
		return p
	}
	return "terraform"
}
