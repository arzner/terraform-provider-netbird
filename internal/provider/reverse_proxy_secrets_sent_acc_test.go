// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
// API with other secrets before the next plan. NetBird returns no secret, so
// the refresh cannot tell them from the configured ones: where the state
// already matches the configuration (disabled with version 1, now enabled),
// nothing is planned and the server keeps the outside secrets until the next
// update, here a rename, which sends the configured ones. Absent before, the
// versions plan an update at once. The last plan is empty.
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
	}{
		{name: "disabled, renamed", rename: true},
		{name: "disabled, nothing else changes"},
		{name: "disabled, versions ignored", ignored: versions, noHeader: true},
		{name: "disabled, header version ignored", ignored: "auth.header_auths[0].value_wo_version"},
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
			outside := map[string]string{"password": other.password, "pin": other.pin}
			if !tc.noHeader {
				want["X-Key"] = desired.key
				outside["X-Key"] = other.key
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
			steps := []resource.TestStep{{
				Config:          rpWrittenService(rName, rName, domain, peerID, false, tc.absent, !tc.noHeader, ""),
				ConfigVariables: vars,
				Check:           testRecordID(address, &id),
			}}
			if !tc.absent && !tc.rename {
				// Nothing to plan: the outside secrets stay, until a rename.
				enable.ConfigPlanChecks = resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
				enable.Check = testStoredSecrets(t, env, &id, outside, nil, hashes)
				enabled = rpWrittenService(rName, rName+"-renamed", domain, peerID, true, false, !tc.noHeader, tc.ignored)
				steps = append(steps, enable, resource.TestStep{
					Config:          enabled,
					ConfigVariables: vars,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						testExpectUpdateInPlace(address), testPlanLacks(desired.password, desired.pin, desired.key),
					}},
					Check: testStoredSecrets(t, env, &id, want, nil, hashes),
				})
			} else {
				steps = append(steps, enable)
			}
			steps = append(steps, resource.TestStep{
				Config:          enabled,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			})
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
// write-only with version 1 and secret A. Every update sends the configured
// secrets, so A is sent again, whatever the versions say; the next plan is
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
// the update compares it byte for byte with the name as NetBird last
// answered it. An ASCII name is the control.
func Test_ReverseProxyService_UnnormalizedHeaderName(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for name, header := range map[string]string{"not NFC": "X-cafe\u0301", "Kelvin sign": "X-\u212Aey", "ASCII": "X-Key"} {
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

// Test_ReverseProxyService_RawHeaderNameChangedAfterPlan: a disabled header
// auth named with a Kelvin sign (U+212A, NFC-normalized to ASCII K) is set
// through the API and refreshed; the plan removes it. A change on the server
// after the plan stops the update: an enabled ASCII X-Key added next to it,
// which normalized collides with the state's name and is refused as a
// repeated name, or the name replaced with its NFC form, which the comparison
// sees because it takes the names byte for byte as NetBird answered them.
func Test_ReverseProxyService_RawHeaderNameChangedAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	const kelvin = "X-\u212Aey"
	for name, tc := range map[string]struct {
		change  func(*api.ServiceRequest)
		refused string
	}{
		"ASCII name added": {func(req *api.ServiceRequest) {
			*req.Auth.HeaderAuths = append(*req.Auth.HeaderAuths, api.HeaderAuthConfig{Enabled: true, Header: "X-Key", Value: "outside-" + acctest.RandString(12)})
		}, `Header auth names repeat`},
		"renamed to its NFC form": {func(req *api.ServiceRequest) {
			(*req.Auth.HeaderAuths)[0].Header = "X-Key"
		}, `changed after the plan`},
	} {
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
								req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: false, Header: kelvin}}
							}); err != nil {
								t.Fatalf("add the header auth on the server: %v", err)
							}
						},
						Config:          rpWrittenService(rName, rName+"-renamed", domain, peerID, false, true, true, ""),
						ConfigVariables: vars,
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							testExpectUpdateInPlace(address), serviceChangedOutside{id: &id, change: tc.change},
						}},
						ExpectError: regexp.MustCompile(tc.refused),
					},
				},
			})
		})
	}
}

// Test_ReverseProxyService_SecretsRotatedOutside: every secret of a service
// is rotated through the API, the header values swapped between the names
// (as a state from v0.2.0 may pair them, by position). The provider cannot
// see secrets, so the next plan is empty; the next update, a rename, sends
// every configured secret. Then the secrets rotate to version 2, and a
// rollback to version 1 with the first secrets (as after a write whose
// answer was lost) sends the first secrets again.
func Test_ReverseProxyService_SecretsRotatedOutside(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	base := rpWriteOnly{
		rName: rName, name: rName, domain: rName + "." + cluster.Address, peerID: testPeerID(t, "peer1"),
		passwordVersion: 1, keyVersion: 1, pinVersion: 1, pinEnabled: true,
	}
	renamed := base
	renamed.name = rName + "-renamed"
	bumped := renamed
	bumped.passwordVersion, bumped.keyVersion, bumped.pinVersion = 2, 2, 2
	first, second, outside := newRPSecrets("one"), newRPSecrets("two"), newRPSecrets("outside")
	outside.pin = "584219"
	for _, s := range []*rpSecrets{&first, &second} {
		if s.pin == outside.pin {
			s.pin = "413572"
		}
	}
	every := append(append(first.all(), second.all()...), outside.all()...)
	stored := func(s rpSecrets) map[string]string {
		return map[string]string{"password": s.password, "pin": s.pin, "X-Key": s.key, "X-Other": s.other}
	}
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          base.String(),
				ConfigVariables: first.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, stored(first), nil, hashes),
				),
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						req.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: true, Password: outside.password}
						req.Auth.PinAuth = &api.PINAuthConfig{Enabled: true, Pin: outside.pin}
						// X-Key gets X-Other's first value, X-Other X-Key's.
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{
							{Enabled: true, Header: "X-Key", Value: first.other}, {Enabled: true, Header: "x-other", Value: first.key},
						}
					}); err != nil {
						t.Fatalf("rotate the secrets on the server: %v", err)
					}
				},
				Config:          base.String(),
				ConfigVariables: first.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: testStoredSecrets(t, env, &id, map[string]string{
					"password": outside.password, "pin": outside.pin, "X-Key": first.other, "X-Other": first.key,
				}, nil, hashes),
			},
			{
				Config:          renamed.String(),
				ConfigVariables: first.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(every...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testStoredSecrets(t, env, &id, stored(first), nil, hashes),
					testStateLacks(every...),
				),
			},
			{
				Config:          bumped.String(),
				ConfigVariables: second.variables(),
				Check:           testStoredSecrets(t, env, &id, stored(second), nil, hashes),
			},
			{
				Config:          base.String(),
				ConfigVariables: first.variables(),
				Check:           testStoredSecrets(t, env, &id, stored(first), nil, hashes),
			},
			{
				Config:          base.String(),
				ConfigVariables: first.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			},
		},
	})
}

// Test_ReverseProxyService_MixedDuplicateHeaderNames: X-Key is disabled on
// the server and an enabled x-key with another value added next to it, then
// refreshed; the disabled one is removed there. Applying the original
// configuration sends X-Key's configured value, and the next plan is empty.
func Test_ReverseProxyService_MixedDuplicateHeaderNames(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	desired, other := newRPSecrets("desired"), newRPSecrets("outside")
	vars := config.Variables{
		"password": config.StringVariable(desired.password), "pin": config.StringVariable(desired.pin), "key": config.StringVariable(desired.key),
	}
	service := rpWrittenService(rName, rName, domain, peerID, true, false, true, "")
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          service,
				ConfigVariables: vars,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, map[string]string{"X-Key": desired.key}, nil, hashes),
				),
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{
							{Enabled: false, Header: "X-Key"}, {Enabled: true, Header: "x-key", Value: other.key},
						}
					}); err != nil {
						t.Fatalf("add x-key on the server: %v", err)
					}
				},
				RefreshState: true,
				// The refreshed state has both rows, the configuration one.
				ExpectNonEmptyPlan: true,
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						*req.Auth.HeaderAuths = (*req.Auth.HeaderAuths)[1:]
					}); err != nil {
						t.Fatalf("remove the disabled X-Key on the server: %v", err)
					}
				},
				Config:          service,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-Key"),
					testStoredSecrets(t, env, &id, map[string]string{"X-Key": desired.key}, nil, hashes),
				),
			},
			{
				Config:          service,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			},
		},
	})
}

// Test_ReverseProxyService_ImportedSecrets: a service made through the API
// with a password, pin and header auth is imported, which reads no secret
// and no version. The configuration then sets a write-only password whose
// version ignore_changes keeps (none in the state), a stored pin and header
// value, and a name known only at apply that resolves to the current one.
// The update sends every configured secret, and the next plan is empty.
func Test_ReverseProxyService_ImportedSecrets(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	desired, other := newRPSecrets("desired"), newRPSecrets("outside")
	other.pin = "584219"
	if desired.pin == other.pin {
		desired.pin = "413572"
	}
	service := fmt.Sprintf(`
variable "password" {
  type      = string
  sensitive = true
  ephemeral = true
}
resource "terraform_data" "name" {
  input = %[1]q
}
resource "netbird_reverse_proxy_service" %[1]q {
  name    = terraform_data.name.output
  domain  = %[2]q
  enabled = true

  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    password_auth = { enabled = true, password_wo = var.password, password_wo_version = 1 }
    pin_auth      = { enabled = true, pin = %[4]q }
    header_auths  = [{ enabled = true, header = "X-Key", value = %[5]q }]
  }
  lifecycle {
    ignore_changes = [auth.password_auth.password_wo_version]
  }
}
`, rName, domain, peerID, desired.pin, desired.key)
	vars := config.Variables{"password": config.StringVariable(desired.password)}
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					mode := api.ServiceRequestModeHttp
					svc, err := testClient().ReverseProxyServices.Create(context.Background(), api.ServiceRequest{
						Name: rName, Domain: domain, Enabled: true, Mode: &mode,
						Targets: &[]api.ServiceTarget{{
							TargetId: peerID, TargetType: api.ServiceTargetTargetTypePeer,
							Port: 8080, Protocol: api.ServiceTargetProtocolHttp, Enabled: true,
						}},
						Auth: &api.ServiceAuthConfig{
							PasswordAuth: &api.PasswordAuthConfig{Enabled: true, Password: other.password},
							PinAuth:      &api.PINAuthConfig{Enabled: true, Pin: other.pin},
							HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Key", Value: other.key}},
						},
					})
					if err != nil {
						t.Fatalf("create the service: %v", err)
					}
					id = svc.Id
				},
				Config:             service,
				ConfigVariables:    vars,
				ResourceName:       address,
				ImportState:        true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return id, nil },
				ImportStatePersist: true,
			},
			{
				Config:          service,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(desired.password),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "name", rName),
					testStoredSecrets(t, env, &id, map[string]string{"password": desired.password, "pin": desired.pin, "X-Key": desired.key}, nil, hashes),
					testStateLacks(desired.password, other.password, other.pin, other.key),
				),
			},
			{
				Config:          service,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			},
		},
	})
}

// Test_ReverseProxyService_LegacyHeaderValues: v0.2.0 restored the stored
// header values on refresh by position, so after the header auths were
// reordered on the server its state holds each value under the other name.
// With auth.header_auths ignored, this version cannot trust those values: a
// rename is refused before writing anything, and NetBird keeps the right
// ones. Without ignore_changes the update sends the configured values; from
// then on the state's values are the ones sent, and an ignored rename sends
// them even where the configuration has moved on.
//
// It needs v0.2.0 built locally: NB_E2E_V020_PROVIDER_DIR is the directory
// of its binary, which a dev_overrides block serves for arzner/netbird (the
// registry has no such provider).
func Test_ReverseProxyService_LegacyHeaderValues(t *testing.T) {
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"arzner/netbird\" = %q\n  }\n  direct {}\n}\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	a, b := "a-"+acctest.RandString(24), "b-"+acctest.RandString(24)
	service := func(name, lifecycle, a string) string {
		return fmt.Sprintf(`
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
    header_auths = [
      { enabled = true, header = "X-A", value = %q },
      { enabled = true, header = "X-B", value = %q },
    ]
  }
%s}
`, rName, name, domain, peerID, a, b, lifecycle)
	}
	const ignored = "  lifecycle {\n    ignore_changes = [auth.header_auths]\n  }\n"
	legacy := map[string]resource.ExternalProvider{"netbird": {Source: "registry.terraform.io/arzner/netbird", VersionConstraint: "0.2.0"}}
	configured := map[string]string{"X-A": a, "X-B": b}
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testEnsureManagementRunning(t) },
		CheckDestroy: testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				ExternalProviders: legacy,
				Config:            service(rName, ignored, a),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, configured, nil, hashes),
				),
			},
			{
				// Reordered on the server, values unchanged: v0.2.0's refresh
				// pairs them by position.
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						h := *req.Auth.HeaderAuths
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{h[1], h[0]}
					}); err != nil {
						t.Fatalf("reorder the header auths on the server: %v", err)
					}
				},
				ExternalProviders: legacy,
				Config:            service(rName, ignored, a),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-B"),
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.value", a),
					testStoredSecrets(t, env, &id, configured, nil, hashes),
				),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   service(rName+"-renamed", ignored, a),
				ExpectError:              regexp.MustCompile(`Header auth value not confirmed`),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   service(rName+"-renamed", "", a),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-A"),
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.value", a),
					testStoredSecrets(t, env, &id, configured, nil, hashes),
				),
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				// X-A changed in the configuration, kept by ignore_changes:
				// the state's value is sent.
				Config: service(rName, ignored, "a2-"+acctest.RandString(24)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "name", rName),
					testStoredSecrets(t, env, &id, configured, nil, hashes),
				),
			},
		},
	})
}

// Test_ReverseProxyService_IgnoredHeaderValueSent: a service this provider
// created has its header values marked as sent, so with auth.header_auths
// ignored a rename sends the state's stored value even though the
// configuration has a new one.
func Test_ReverseProxyService_IgnoredHeaderValueSent(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	a, a2 := "a-"+acctest.RandString(24), "a2-"+acctest.RandString(24)
	service := func(name, value, lifecycle string) string {
		return fmt.Sprintf(`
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
    header_auths = [{ enabled = true, header = "X-A", value = %q }]
  }
%s}
`, rName, name, domain, peerID, value, lifecycle)
	}
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config: service(rName, a, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, map[string]string{"X-A": a}, nil, hashes),
				),
			},
			{
				Config: service(rName+"-renamed", a2, "  lifecycle {\n    ignore_changes = [auth.header_auths]\n  }\n"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.value", a),
					testStoredSecrets(t, env, &id, map[string]string{"X-A": a}, nil, hashes),
				),
			},
		},
	})
}

// Test_ReverseProxyService_IgnoredRawHeaderName: a header auth set through
// the API with U+212A KELVIN SIGN in its name is refreshed (the state holds
// it in NFC, with an ASCII K). A rename that keeps it through ignore_changes
// sends the name as NetBird answered it, so NetBird keeps it byte for byte.
func Test_ReverseProxyService_IgnoredRawHeaderName(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	const kelvin = "X-\u212Aey"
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
				Config:          rpWrittenService(rName, rName, domain, peerID, false, true, true, "auth.header_auths"),
				ConfigVariables: vars,
				Check:           testRecordID(address, &id),
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: false, Header: kelvin}}
					}); err != nil {
						t.Fatalf("add the header auth on the server: %v", err)
					}
				},
				RefreshState: true,
			},
			{
				Config:          rpWrittenService(rName, rName+"-renamed", domain, peerID, false, true, true, "auth.header_auths"),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
				}},
				Check: func(*terraform.State) error {
					svc, err := testClient().ReverseProxyServices.Get(context.Background(), id)
					if err != nil {
						return err
					}
					if svc.Name != rName+"-renamed" {
						return fmt.Errorf("expected the service renamed, found %q", svc.Name)
					}
					if svc.Auth.HeaderAuths == nil || len(*svc.Auth.HeaderAuths) != 1 || (*svc.Auth.HeaderAuths)[0].Header != kelvin {
						return fmt.Errorf("expected the header auth name kept byte for byte, found %+v", svc.Auth.HeaderAuths)
					}
					return nil
				},
			},
		},
	})
}
