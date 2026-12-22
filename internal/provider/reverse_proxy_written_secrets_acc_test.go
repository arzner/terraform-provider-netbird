// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// rpWrittenService is a service whose password, pin and (with header) header
// auth X-Key are write-only (version 1), enabled or not; absent leaves auth
// empty. ignored lists attributes for ignore_changes.
func rpWrittenService(rName, name, domain, peerID string, enabled, absent, header bool, ignored string) string {
	auth := ""
	if !absent {
		auth = fmt.Sprintf(`
    password_auth = { enabled = %[1]t, password_wo = var.password, password_wo_version = 1 }
    pin_auth      = { enabled = %[1]t, pin_wo = var.pin, pin_wo_version = 1 }`, enabled)
		if header {
			auth += fmt.Sprintf(`
    header_auths  = [{ enabled = %t, header = "X-Key", value_wo = var.key, value_wo_version = 1 }]`, enabled)
		}
	}
	lifecycle := ""
	if ignored != "" {
		lifecycle = "\n  lifecycle {\n    ignore_changes = [" + ignored + "]\n  }"
	}
	return fmt.Sprintf(`
variable "password" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "pin" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "key" {
  type      = string
  sensitive = true
  ephemeral = true
}
resource "netbird_reverse_proxy_service" %q {
  name    = %q
  domain  = %q
  enabled = true

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {%s
  }%s
}
`, rName, name, domain, peerID, auth, lifecycle)
}

// Test_ReverseProxyService_EnabledOutsideRefreshed: the password, pin and
// header auth of a service are disabled or absent, then enabled through the
// API with other secrets before the next plan. Nothing records that this
// provider sent those secrets, so enabling them in the configuration (with
// version 1, as the state already has for the disabled ones) sends the
// configured secrets: also without any other change, and also while
// ignore_changes keeps the method versions, which would otherwise plan
// nothing (the plan shows meta known after apply). The next plan is empty.
// ignore_changes on the header auth's version is partial ignore_changes
// inside header_auths: with no record of X-Key, the apply stops before
// writing anything.
func Test_ReverseProxyService_EnabledOutsideRefreshed(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	const versions = "auth.password_auth.password_wo_version, auth.pin_auth.pin_wo_version"
	for _, tc := range []struct {
		name     string
		absent   bool   // no auth before
		rename   bool   // the enable renames the service too
		ignored  string // ignore_changes of the enable
		noHeader bool   // no header auth
		refused  string
	}{
		{name: "disabled, renamed", rename: true},
		{name: "disabled, nothing else changes"},
		{name: "disabled, versions ignored", ignored: versions, noHeader: true},
		{name: "disabled, header version ignored", ignored: "auth.header_auths[0].value_wo_version", refused: "New secret required"},
		{name: "absent, renamed", absent: true, rename: true},
		{name: "absent", absent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			address := "netbird_reverse_proxy_service." + rName
			domain := rName + "." + cluster.Address
			desired, other := newRPSecrets("desired"), newRPSecrets("outside")
			other.pin = "584219"
			if desired.pin == other.pin {
				desired.pin = "413572"
			}
			vars := config.Variables{
				"password": config.StringVariable(desired.password), "pin": config.StringVariable(desired.pin), "key": config.StringVariable(desired.key),
			}
			name := rName
			if tc.rename {
				name = rName + "-renamed"
			}
			enabled := rpWrittenService(rName, name, domain, peerID, true, false, !tc.noHeader, tc.ignored)
			var id string
			hashes := map[string]string{}
			want := map[string]string{"password": desired.password, "pin": desired.pin}
			if !tc.noHeader {
				want["X-Key"] = desired.key
			}
			enable := resource.TestStep{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						req.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: true, Password: other.password}
						req.Auth.PinAuth = &api.PINAuthConfig{Enabled: true, Pin: other.pin}
						if !tc.noHeader {
							req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Key", Value: other.key}}
						}
					}); err != nil {
						t.Fatalf("enable the methods on the server: %v", err)
					}
				},
				Config:          enabled,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(desired.password, desired.pin, desired.key),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testStoredSecrets(t, env, &id, want, nil, hashes),
					testStateLacks(desired.password, desired.pin, desired.key, other.password, other.pin, other.key),
				),
			}
			steps := []resource.TestStep{
				{
					Config:          rpWrittenService(rName, rName, domain, peerID, false, tc.absent, !tc.noHeader, ""),
					ConfigVariables: vars,
					Check:           testRecordID(address, &id),
				},
				enable,
				{
					Config:          enabled,
					ConfigVariables: vars,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					}},
				},
			}
			if tc.refused != "" {
				enable.Check = nil
				enable.ExpectError = regexp.MustCompile(tc.refused)
				steps = []resource.TestStep{steps[0], enable}
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps:                    steps,
			})
		})
	}
}

// Test_ReverseProxyService_StoredRoundTrip: a password and pin move from
// write-only (version 1, secret A) to stored ones (secret B), while
// ignore_changes keeps the write-only versions in the state, then back to
// write-only with version 1 and secret A. The stored secrets were the last
// ones sent, so A is sent again, whatever the versions say; the next plan is
// empty. Without ignore_changes the same holds.
func Test_ReverseProxyService_StoredRoundTrip(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	for _, ignore := range []bool{true, false} {
		t.Run(fmt.Sprintf("versions ignored %t", ignore), func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			address := "netbird_reverse_proxy_service." + rName
			original := newRPSecrets("original")
			storedPassword, storedPin := "stored-"+acctest.RandString(12), "739851"
			if original.pin == storedPin {
				original.pin = "645198"
			}
			service := func(stored bool, ignored string) string {
				auth := `password_auth = { enabled = true, password_wo = var.password, password_wo_version = 1 }
    pin_auth      = { enabled = true, pin_wo = var.pin, pin_wo_version = 1 }`
				if stored {
					auth = fmt.Sprintf(`password_auth = { enabled = true, password = %q }
    pin_auth      = { enabled = true, pin = %q }`, storedPassword, storedPin)
				}
				lifecycle := ""
				if ignored != "" {
					lifecycle = "\n  lifecycle {\n    ignore_changes = [" + ignored + "]\n  }"
				}
				return fmt.Sprintf(`
variable "password" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "pin" {
  type      = string
  sensitive = true
  ephemeral = true
}
resource "netbird_reverse_proxy_service" %q {
  name    = %q
  domain  = %q
  enabled = true

  targets = [{
    target_id   = %q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    %s
  }%s
}
`, rName, rName, rName+"."+cluster.Address, peerID, auth, lifecycle)
			}
			ignored := ""
			if ignore {
				ignored = "auth.password_auth.password_wo_version, auth.pin_auth.pin_wo_version"
			}
			vars := config.Variables{"password": config.StringVariable(original.password), "pin": config.StringVariable(original.pin)}
			originals := map[string]string{"password": original.password, "pin": original.pin}
			var id string
			hashes := map[string]string{}
			storedVersion := func(want string) resource.TestCheckFunc {
				if want == "" {
					return resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckNoResourceAttr(address, "auth.password_auth.password_wo_version"),
						resource.TestCheckNoResourceAttr(address, "auth.pin_auth.pin_wo_version"),
					)
				}
				return resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "auth.password_auth.password_wo_version", want),
					resource.TestCheckResourceAttr(address, "auth.pin_auth.pin_wo_version", want),
				)
			}
			kept := ""
			if ignore {
				kept = "1"
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{
						Config:          service(false, ""),
						ConfigVariables: vars,
						Check: resource.ComposeAggregateTestCheckFunc(
							testRecordID(address, &id),
							testStoredSecrets(t, env, &id, originals, nil, hashes),
						),
					},
					{
						Config:          service(true, ignored),
						ConfigVariables: vars,
						Check: resource.ComposeAggregateTestCheckFunc(
							storedVersion(kept),
							testStoredSecrets(t, env, &id, map[string]string{"password": storedPassword, "pin": storedPin}, nil, hashes),
						),
					},
					{
						Config:          service(false, ""),
						ConfigVariables: vars,
						Check: resource.ComposeAggregateTestCheckFunc(
							resource.TestCheckResourceAttrPtr(address, "id", &id),
							storedVersion("1"),
							testStoredSecrets(t, env, &id, originals, nil, hashes),
							testStateLacks(original.password, original.pin),
						),
					},
					{
						Config:          service(false, ""),
						ConfigVariables: vars,
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectEmptyPlan(),
						}},
					},
				},
			})
		})
	}
}

// Test_ReverseProxyService_UnnormalizedHeaderName: NetBird keeps any name of
// a disabled header auth as it is set (here through the API, not in NFC);
// Terraform stores strings normalized (NFC). Removing that header auth in
// the configuration is not taken for a change on the server after the plan:
// the update compares it with the name as the last read answered it. An
// ASCII name is the control.
func Test_ReverseProxyService_UnnormalizedHeaderName(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for name, header := range map[string]string{"not NFC": "X-cafe\u0301", "ASCII": "X-Key"} {
		t.Run(name, func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			address := "netbird_reverse_proxy_service." + rName
			domain := rName + "." + cluster.Address
			vars := config.Variables{"password": config.StringVariable("unused"), "pin": config.StringVariable("123456"), "key": config.StringVariable("unused")}
			var id string
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
				Steps: []resource.TestStep{
					{
						Config:          rpWrittenService(rName, rName, domain, peerID, false, true, true, ""),
						ConfigVariables: vars,
						Check:           testRecordID(address, &id),
					},
					{
						PreConfig: func() {
							if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
								req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: false, Header: header}}
							}); err != nil {
								t.Fatalf("add the header auth on the server: %v", err)
							}
						},
						Config:          rpWrittenService(rName, rName+"-renamed", domain, peerID, false, true, true, ""),
						ConfigVariables: vars,
						Check: func(*terraform.State) error {
							svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
							if err != nil {
								return err
							}
							if svc.Auth.HeaderAuths != nil && len(*svc.Auth.HeaderAuths) > 0 {
								return fmt.Errorf("expected the header auth removed, found %d", len(*svc.Auth.HeaderAuths))
							}
							return nil
						},
					},
				},
			})
		})
	}
}
