// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/hash/argon2id"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const writtenAddress = "netbird_reverse_proxy_service.test"

// Test_ReverseProxyService_LegacyDisabledHeaderValues: v0.2.0 pairs the
// stored values of disabled header auths with the other names after a
// reorder on the server. With auth.header_auths ignored, this version does
// not take them for confirmed while the header auths are disabled either: a
// rename is refused, so no later update trusts them, also after the header
// auths are enabled outside Terraform. One apply without ignore_changes sends
// the configured values. Needs v0.2.0 built locally (NB_E2E_V020_PROVIDER_DIR).
func Test_ReverseProxyService_LegacyDisabledHeaderValues(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: "registry.terraform.io/arzner/netbird", VersionConstraint: "0.2.0"}}
	env := testE2E(t)
	domain := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + testRequireProxyCluster(t).Address
	peer := testPeerID(t, "peer1")
	var id string
	a, b := "a-"+acctest.RandString(20), "b-"+acctest.RandString(20)
	auth := fmt.Sprintf(`{ header_auths = [
    { enabled = true, header = "X-A", value = %q },
    { enabled = true, header = "X-B", value = %q },
  ] }`, a, b)
	const ignored = "lifecycle { ignore_changes = [auth.header_auths] }"
	configured := testStoredSecrets(t, env, &id, map[string]string{"X-A": a, "X-B": b}, nil, map[string]string{})
	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testEnsureManagementRunning(t) },
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{ExternalProviders: legacy, Config: writtenConfig("", domain, peer, "first", auth, ignored), Check: resource.ComposeTestCheckFunc(testRecordID(writtenAddress, &id), configured)},
			{
				// Reordered and disabled on the server; v0.2.0's refresh pairs
				// the values by position.
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(r *api.ServiceRequest) {
						r.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Header: "X-B"}, {Header: "X-A"}}
					}); err != nil {
						t.Fatal(err)
					}
				},
				ExternalProviders: legacy,
				Config:            writtenConfig("", domain, peer, "first", auth, ignored),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(writtenAddress, "auth.header_auths.0.header", "X-B"),
					resource.TestCheckResourceAttr(writtenAddress, "auth.header_auths.0.enabled", "false"),
					resource.TestCheckResourceAttr(writtenAddress, "auth.header_auths.0.value", a),
				),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   writtenConfig("", domain, peer, "second", auth, ignored),
				ExpectError:              regexp.MustCompile(`Header auth value not confirmed`),
			},
			{
				// Enabled outside with the right values: still not confirmed.
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(r *api.ServiceRequest) {
						r.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Header: "X-B", Enabled: true, Value: b}, {Header: "X-A", Enabled: true, Value: a}}
					}); err != nil {
						t.Fatal(err)
					}
				},
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   writtenConfig("", domain, peer, "third", auth, ignored),
				ExpectError:              regexp.MustCompile(`Header auth value not confirmed`),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   writtenConfig("", domain, peer, "third", auth, ""),
				Check: func(s *terraform.State) error {
					got, err := testStoredServiceAuth(t, env, id)
					if err != nil {
						return err
					}
					if argon2id.Verify(b, got.hash("X-A")) == nil || argon2id.Verify(a, got.hash("X-B")) == nil {
						return fmt.Errorf("a header credential is the other header's")
					}
					return configured(s)
				},
			},
		},
	})
}

// Test_ReverseProxyService_RawHeaderNameConfigured: NetBird holds a disabled
// header auth named with U+212A KELVIN SIGN (added through the API before the
// plan); the configuration has X-Key, its NFC form. Disabled in the
// configuration, the update sends the name as NetBird answered it, and the
// state keeps the planned X-Key with its version. Enabled, the update sends
// the planned ASCII X-Key (NetBird refuses an enabled header auth that is
// not an HTTP token) with the configured value. Either way the next plan is
// empty.
func Test_ReverseProxyService_RawHeaderNameConfigured(t *testing.T) {
	env := testE2E(t)
	cluster := testRequireProxyCluster(t)
	peer := testPeerID(t, "peer1")
	const kelvin = "X-\u212Aey"
	for _, enable := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled %t", enable), func(t *testing.T) {
			domain := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + cluster.Address
			var id string
			key := "k-" + acctest.RandString(24)
			auth := fmt.Sprintf(`{header_auths=[{enabled=%t,header="X-Key",value_wo=var.secret,value_wo_version=1}]}`, enable)
			config := testSecretVariable + writtenConfig("", domain, peer, "next", auth, "")
			want := kelvin
			if enable {
				want = "X-Key"
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{Config: writtenConfig("", domain, peer, "first", "{}", ""), Check: testRecordID(writtenAddress, &id)},
					{
						PreConfig: func() {
							if err := changeServiceOutside(context.Background(), id, func(r *api.ServiceRequest) {
								r.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Header: kelvin}}
							}); err != nil {
								t.Fatal(err)
							}
						},
						Config:          config,
						ConfigVariables: testSecret(key),
						Check: resource.ComposeTestCheckFunc(
							resource.TestCheckResourceAttr(writtenAddress, "auth.header_auths.0.header", "X-Key"),
							resource.TestCheckResourceAttr(writtenAddress, "auth.header_auths.0.value_wo_version", "1"),
							func(s *terraform.State) error {
								svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
								if err != nil {
									return err
								}
								if svc.Auth.HeaderAuths == nil || len(*svc.Auth.HeaderAuths) != 1 || (*svc.Auth.HeaderAuths)[0].Header != want {
									return fmt.Errorf("expected the header auth %q on the server, found %+v", want, svc.Auth.HeaderAuths)
								}
								if enable {
									return testStoredSecrets(t, env, &id, map[string]string{"X-Key": key}, nil, map[string]string{})(s)
								}
								return nil
							},
						),
					},
					{
						Config:           config,
						ConfigVariables:  testSecret(key),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
					},
				},
			})
		})
	}
}

// Test_ReverseProxyService_EnabledOutsideAsPlanned: a header auth enabled
// through the API between plan and apply, with another value, so that every
// field the guard compares is already what the update writes: the guard
// takes the update as already applied and lets it go ahead, and the update
// replaces the outside value with the configured one.
func Test_ReverseProxyService_EnabledOutsideAsPlanned(t *testing.T) {
	env := testE2E(t)
	domain := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + testRequireProxyCluster(t).Address
	peer := testPeerID(t, "peer1")
	var id string
	key, other := "configured-"+acctest.RandString(16), "outside-"+acctest.RandString(16)
	config := func(enabled bool) string {
		return testSecretVariable + writtenConfig("", domain, peer, "first", fmt.Sprintf(`{header_auths=[{enabled=%t,header="X-Key",value_wo=var.secret,value_wo_version=1}]}`, enabled), "")
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{Config: config(false), ConfigVariables: testSecret(key), Check: testRecordID(writtenAddress, &id)},
			{
				Config:          config(true),
				ConfigVariables: testSecret(key),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(writtenAddress), serviceChangedOutside{id: &id, change: func(r *api.ServiceRequest) {
						r.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Header: "X-Key", Enabled: true, Value: other}}
					}},
				}},
				Check: func(s *terraform.State) error {
					got, err := testStoredServiceAuth(t, env, id)
					if err != nil {
						return err
					}
					if argon2id.Verify(other, got.hash("X-Key")) == nil {
						return fmt.Errorf("the outside value is still stored")
					}
					return testStoredSecrets(t, env, &id, map[string]string{"X-Key": key}, nil, map[string]string{})(s)
				},
			},
		},
	})
}

// Test_ReverseProxyService_LegacyReentry (Codex's repro): this version
// writes the header values, then v0.2.0 refreshes after a reorder on the
// server, pairing the stored values with the other names by position while
// it keeps the private state with this version's record. Back on this
// version, a rename with auth.header_auths ignored would send the swapped
// values: the record names the value sent under each name, so it is
// refused. One apply without ignore_changes sends the configured values
// (new ones); after it, its record confirms the state's values, and a rename with the
// list ignored and other values configured sends the state's ones. The
// test framework cannot switch between its provider and an installed one
// within a test, so it runs terraform with dev_overrides for both builds.
// Needs v0.2.0 built locally (NB_E2E_V020_PROVIDER_DIR).
func Test_ReverseProxyService_LegacyReentry(t *testing.T) {
	old := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if old == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	env := testE2E(t)
	domain := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha) + "." + testRequireProxyCluster(t).Address
	peer := testPeerID(t, "peer1")
	dir := t.TempDir()
	current := filepath.Join(dir, "current")
	build := exec.Command("go", "build", "-o", filepath.Join(current, "terraform-provider-netbird"), "../..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build provider: %s", out)
	}
	write := func(file, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TF_CLI_CONFIG_FILE", filepath.Join(dir, "override.tfrc"))
	use := func(bin string) {
		write("override.tfrc", fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", bin))
	}
	terraformRun := func(args ...string) (string, error) {
		cmd := exec.Command("terraform", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := terraformRun(args...); err != nil {
			t.Fatalf("terraform %v: %v\n%s", args, err, out)
		}
	}
	a, b := "a-"+acctest.RandString(20), "b-"+acctest.RandString(20)
	cfg := func(name, a, b, lifecycle string) {
		auth := fmt.Sprintf(`{ header_auths = [
    { enabled = true, header = "X-A", value = %q },
    { enabled = true, header = "X-B", value = %q },
  ] }`, a, b)
		write("main.tf", writtenConfig(`terraform {
  required_providers {
    netbird = { source = "arzner/netbird" }
  }
}
`, domain, peer, name, auth, lifecycle))
	}
	const ignored = "lifecycle { ignore_changes = [auth.header_auths] }"
	read := func() map[string]any {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Resources []struct {
				Instances []struct{ Attributes map[string]any }
			}
		}
		if err = json.Unmarshal(data, &state); err != nil {
			t.Fatal(err)
		}
		return state.Resources[0].Instances[0].Attributes
	}
	use(current)
	cfg("before", a, b, ignored)
	run("apply", "-input=false", "-auto-approve")
	id, ok := read()["id"].(string)
	if !ok {
		t.Fatal("no id in the state")
	}
	t.Cleanup(func() {
		use(current)
		run("destroy", "-input=false", "-auto-approve")
		if err := testCheckGone(testClient().ReverseProxyServices.Get, &id)(nil); err != nil {
			t.Error(err)
		}
	})
	correct := testStoredSecrets(t, env, &id, map[string]string{"X-A": a, "X-B": b}, nil, map[string]string{})
	if err := correct(nil); err != nil {
		t.Fatal(err)
	}
	if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
		h := *req.Auth.HeaderAuths
		h[0], h[1] = h[1], h[0]
	}); err != nil {
		t.Fatal(err)
	}
	use(old)
	run("apply", "-refresh-only", "-input=false", "-auto-approve")
	var state struct {
		Auth struct {
			HeaderAuths []struct{ Header, Value string } `json:"header_auths"`
		} `json:"auth"`
	}
	raw, err := json.Marshal(read())
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	if err != nil || len(state.Auth.HeaderAuths) == 0 {
		t.Fatalf("read the header auths from the state: %v", err)
	}
	if first := state.Auth.HeaderAuths[0]; first.Header != "X-B" || first.Value != a {
		t.Fatal("legacy refresh did not misassociate the first value")
	}
	// Back on this version: the rename would send the swapped values.
	use(current)
	cfg("after", a, b, ignored)
	run("plan", "-input=false", "-out=saved")
	if out, err := terraformRun("apply", "-input=false", "saved"); err == nil || !regexp.MustCompile(`Header auth value not confirmed`).MatchString(out) {
		t.Fatalf("expected the rename refused with \"Header auth value not confirmed\", found err %v:\n%s", err, out)
	}
	if err := correct(nil); err != nil {
		t.Fatal(err)
	}
	// One apply without ignore_changes sends the configured values, new
	// ones here, so that only this update's record confirms them.
	a, b = "e-"+a, "f-"+b
	correct = testStoredSecrets(t, env, &id, map[string]string{"X-A": a, "X-B": b}, nil, map[string]string{})
	cfg("after", a, b, "")
	run("apply", "-input=false", "-auto-approve")
	if err := correct(nil); err != nil {
		t.Fatal(err)
	}
	// Recorded now: a rename with the list ignored and other values
	// configured sends the state's values, and the next plan is empty.
	cfg("renamed", "c-"+a, "d-"+b, ignored)
	run("apply", "-input=false", "-auto-approve")
	run("plan", "-input=false", "-detailed-exitcode")
	svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
	if err != nil || svc.Name != "renamed" {
		t.Fatal("rename was not applied in place")
	}
	got, err := testStoredServiceAuth(t, env, id)
	if err != nil {
		t.Fatal(err)
	}
	if argon2id.Verify(b, got.hash("X-A")) == nil || argon2id.Verify(a, got.hash("X-B")) == nil {
		t.Fatal("the two header credentials were swapped")
	}
	if err := correct(nil); err != nil {
		t.Fatal(err)
	}
}
