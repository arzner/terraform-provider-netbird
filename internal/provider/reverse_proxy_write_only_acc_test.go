// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/hash/argon2id"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// rpSecrets are the secrets of a reverse proxy service, passed in ephemeral
// variables.
type rpSecrets struct {
	password, pin, key, other string
}

func newRPSecrets(round string) rpSecrets {
	return rpSecrets{
		password: "pw-" + round + "-" + acctest.RandString(12),
		pin:      acctest.RandStringFromCharSet(6, "0123456789"),
		key:      "key-" + round + "-" + acctest.RandString(12),
		other:    "other-" + round + "-" + acctest.RandString(12),
	}
}

func (s rpSecrets) variables() config.Variables {
	return config.Variables{
		"password": config.StringVariable(s.password),
		"pin":      config.StringVariable(s.pin),
		"key":      config.StringVariable(s.key),
		"other":    config.StringVariable(s.other),
	}
}

func (s rpSecrets) all() []string {
	return []string{s.password, s.pin, s.key, s.other}
}

// rpWriteOnly is a configuration of a service whose password, pin and two
// header auth values are write-only.
type rpWriteOnly struct {
	rName, name, domain, peerID string
	passwordVersion, keyVersion int
	pinVersion                  int
	pinEnabled                  bool
	reversed                    bool // X-Other before X-Key
}

func (c rpWriteOnly) String() string {
	var vars strings.Builder
	for _, name := range []string{"password", "pin", "key", "other"} {
		fmt.Fprintf(&vars, "variable %q {\n  type      = string\n  sensitive = true\n  ephemeral = true\n}\n", name)
	}
	key := fmt.Sprintf(`{
        enabled          = true
        header           = "X-Key"
        value_wo         = var.key
        value_wo_version = %d
      }`, c.keyVersion)
	other := `{
        enabled          = true
        header           = "x-other"
        value_wo         = var.other
        value_wo_version = 1
      }`
	headers := key + ", " + other
	if c.reversed {
		headers = other + ", " + key
	}
	return fmt.Sprintf(`%s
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
    password_auth = {
      enabled             = true
      password_wo         = var.password
      password_wo_version = %d
    }
    pin_auth = {
      enabled        = %t
      pin_wo         = var.pin
      pin_wo_version = %d
    }
    header_auths = [%s]
  }
}
`, vars.String(), c.rName, c.name, c.domain, c.peerID, c.passwordVersion, c.pinEnabled, c.pinVersion, headers)
}

// testStoredServiceAuth reads a reverse proxy service's stored auth from a
// copy of the management store; the API returns none of its secrets.
func testStoredServiceAuth(t *testing.T, env *e2eStack, id string) (storedAuth, error) {
	var auth storedAuth
	raw, err := testStoredServiceAuthJSON(t, env, id)
	if err != nil {
		return auth, err
	}
	if err := json.Unmarshal([]byte(raw), &auth); err != nil {
		return auth, fmt.Errorf("decode the stored auth of %s: %w", id, err)
	}
	return auth, nil
}

// testStoredServiceAuthJSON reads a reverse proxy service's stored auth
// column from a copy of the management store. Without cgo the go-sqlite3
// driver is a stub, so it reads the copy with the sqlite3 command line tool
// (read-only) when that is installed: the store checks then run locally too.
func testStoredServiceAuthJSON(t *testing.T, env *e2eStack, id string) (string, error) {
	path, err := env.srv.SnapshotStoreDB(t.TempDir())
	if err != nil {
		return "", err
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()
	var raw string
	err = db.QueryRowContext(context.Background(), `SELECT auth FROM services WHERE id = ?`, id).Scan(&raw)
	if err == nil {
		return raw, nil
	}
	if !strings.Contains(err.Error(), "CGO_ENABLED=0") {
		return "", fmt.Errorf("read the stored auth of %s: %w", id, err)
	}
	cli, lookErr := exec.LookPath("sqlite3")
	if lookErr != nil {
		return "", fmt.Errorf("read the stored auth of %s: %w (and no sqlite3 command to fall back to)", id, err)
	}
	// NetBird IDs are alphanumeric; anything else is not put in SQL.
	if id == "" || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		return "", fmt.Errorf("unexpected service ID %q", id)
	}
	out, cliErr := exec.CommandContext(context.Background(), cli, "-readonly", path, "SELECT auth FROM services WHERE id = '"+id+"'").Output()
	if cliErr != nil {
		return "", fmt.Errorf("read the stored auth of %s with sqlite3: %w", id, cliErr)
	}
	if raw = strings.TrimSpace(string(out)); raw == "" {
		return "", fmt.Errorf("read the stored auth of %s: no such service", id)
	}
	return raw, nil
}

type storedAuth struct {
	PasswordAuth *struct {
		Password string `json:"password"`
	} `json:"password_auth"`
	PinAuth *struct {
		Pin string `json:"pin"`
	} `json:"pin_auth"`
	HeaderAuths []struct {
		Header string `json:"header"`
		Value  string `json:"value"`
	} `json:"header_auths"`
}

// hash returns the stored hash of the secret named by what: "password",
// "pin" or a header name.
func (a storedAuth) hash(what string) string {
	switch what {
	case "password":
		if a.PasswordAuth != nil {
			return a.PasswordAuth.Password
		}
	case "pin":
		if a.PinAuth != nil {
			return a.PinAuth.Pin
		}
	default:
		for _, h := range a.HeaderAuths {
			if http.CanonicalHeaderKey(h.Header) == http.CanonicalHeaderKey(what) {
				return h.Value
			}
		}
	}
	return ""
}

// testStoredSecrets checks the stored secrets of a service: each one in want
// (by "password", "pin" or a header name) must verify against its plain
// value, the way the proxy checks it, and each one in kept must still have
// the hash recorded in hashes. Every hash checked is recorded in hashes.
func testStoredSecrets(t *testing.T, env *e2eStack, id *string, want map[string]string, kept []string, hashes map[string]string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		auth, err := testStoredServiceAuth(t, env, *id)
		if err != nil {
			return err
		}
		for what, plain := range want {
			got := auth.hash(what)
			if got == "" {
				return fmt.Errorf("no stored %s for %s", what, *id)
			}
			// The values stay out of the message: they are secrets, even here.
			if err := argon2id.Verify(plain, got); err != nil {
				return fmt.Errorf("the stored %s of %s is not the expected one", what, *id)
			}
			hashes[what] = got
		}
		for _, what := range kept {
			if got := auth.hash(what); got == "" || got != hashes[what] {
				return fmt.Errorf("the stored %s of %s changed", what, *id)
			}
		}
		return nil
	})
}

// Test_ReverseProxyService_WriteOnlySecrets creates a service whose password,
// pin and header auth values are write-only, from ephemeral variables, and
// checks what NetBird stores and that neither the saved plan nor the state
// holds a secret. Changed secrets alone plan nothing; every update, for
// another attribute or a version bump, also with the header list reordered,
// sends every configured secret; a method enabled again sends its secret
// whatever its version; a replacement sends every secret from the
// configuration.
func Test_ReverseProxyService_WriteOnlySecrets(t *testing.T) {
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
	bumped.passwordVersion, bumped.keyVersion, bumped.reversed = 2, 2, true
	pinOff := bumped
	pinOff.pinEnabled = false
	pinOn := bumped
	pinOn.pinVersion = 2
	first, second, third, fourth := newRPSecrets("one"), newRPSecrets("two"), newRPSecrets("three"), newRPSecrets("four")
	every := append(append(append(first.all(), second.all()...), third.all()...), fourth.all()...)
	hashes := map[string]string{}
	var id, firstID, replacedID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// By ID: the service is renamed, and the replacement has another ID.
		CheckDestroy: func(s *terraform.State) error {
			for _, gone := range []*string{&firstID, &replacedID} {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, gone)(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:           base.String(),
				ConfigVariables:  first.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testPlanLacks(first.all()...)}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testRecordID(address, &firstID),
					resource.TestCheckNoResourceAttr(address, "auth.password_auth.password"),
					resource.TestCheckNoResourceAttr(address, "auth.password_auth.password_wo"),
					resource.TestCheckResourceAttr(address, "auth.password_auth.password_wo_version", "1"),
					resource.TestCheckNoResourceAttr(address, "auth.pin_auth.pin"),
					resource.TestCheckNoResourceAttr(address, "auth.header_auths.0.value"),
					resource.TestCheckNoResourceAttr(address, "auth.header_auths.0.value_wo"),
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.value_wo_version", "1"),
					testStateLacks(first.all()...),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": first.password, "pin": first.pin, "X-Key": first.key, "X-Other": first.other,
					}, nil, hashes),
				),
			},
			{
				// The provider cannot see new values: no change.
				Config:          base.String(),
				ConfigVariables: second.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(), testPlanLacks(every...),
				}},
				Check: testStoredSecrets(t, env, &id, nil, []string{"password", "pin", "X-Key", "X-Other"}, hashes),
			},
			{
				// A rename is a real update: with the versions unchanged it
				// sends every configured secret.
				Config:          renamed.String(),
				ConfigVariables: second.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(every...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": second.password, "pin": second.pin, "X-Key": second.key, "X-Other": second.other,
					}, nil, hashes),
				),
			},
			{
				// The password's and X-Key's versions change, and the headers
				// swap places: each value goes with its header name.
				Config:          bumped.String(),
				ConfigVariables: third.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(every...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "x-other"),
					testStateLacks(every...),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": third.password, "pin": third.pin, "X-Key": third.key, "X-Other": third.other,
					}, nil, hashes),
				),
			},
			{
				Config:          pinOff.String(),
				ConfigVariables: third.variables(),
				Check:           resource.TestCheckResourceAttr(address, "auth.pin_auth.enabled", "false"),
			},
			{
				// Enabled again with the version unchanged: the configured pin
				// is sent.
				Config:          bumped.String(),
				ConfigVariables: third.variables(),
				Check:           testStoredSecrets(t, env, &id, map[string]string{"pin": third.pin}, nil, hashes),
			},
			{
				// Enabled with a new version: the configured pin is sent again.
				Config:          pinOn.String(),
				ConfigVariables: third.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(every...),
				}},
				Check: testStoredSecrets(t, env, &id, map[string]string{
					"password": third.password, "pin": third.pin, "X-Key": third.key, "X-Other": third.other,
				}, nil, hashes),
			},
			{
				// A replacement creates the service anew from the
				// configuration, with every secret.
				Config:          pinOn.String(),
				ConfigVariables: fourth.variables(),
				Taint:           []string{address},
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace), testPlanLacks(every...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &replacedID),
					func(*terraform.State) error {
						if replacedID == id {
							return fmt.Errorf("expected a new service, found the same ID %s", id)
						}
						id = replacedID
						return nil
					},
					testStateLacks(every...),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": fourth.password, "pin": fourth.pin, "X-Key": fourth.key, "X-Other": fourth.other,
					}, nil, hashes),
				),
			},
			{
				// An import has no secret and no version.
				ConfigVariables:   fourth.variables(),
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"auth.password_auth.password_wo_version", "auth.pin_auth.pin_wo_version",
					"auth.header_auths.0.value", "auth.header_auths.0.value_wo_version",
					"auth.header_auths.1.value", "auth.header_auths.1.value_wo_version",
				},
				ImportStateCheck: func(is []*terraform.InstanceState) error {
					for _, key := range []string{
						"auth.password_auth.password", "auth.password_auth.password_wo", "auth.password_auth.password_wo_version",
						"auth.pin_auth.pin", "auth.pin_auth.pin_wo_version", "auth.header_auths.0.value_wo_version",
					} {
						if err := testImportedAttrAbsent(key)(is); err != nil {
							return err
						}
					}
					return nil
				},
			},
		},
	})
}

// Test_ReverseProxyService_WriteOnlyMigration moves a service's password and
// header value to their write-only variants: ignore_changes on the stored
// password, which would keep it in the state, is refused before the write;
// without it the
// update sends the new secrets and the stored ones leave the state.
func Test_ReverseProxyService_WriteOnlyMigration(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	storedPassword, storedKey := "stored-pw-"+acctest.RandString(12), "stored-key-"+acctest.RandString(12)
	wo := newRPSecrets("wo")
	stored := fmt.Sprintf(`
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
    password_auth = {
      enabled  = true
      password = %q
    }
    header_auths = [{
      enabled = true
      header  = "X-Key"
      value   = %q
    }]
  }
}
`, rName, rName, domain, peerID, storedPassword, storedKey)
	migrated := func(lifecycle string) string {
		return fmt.Sprintf(`
variable "password" {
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

  auth = {
    password_auth = {
      enabled             = true
      password_wo         = var.password
      password_wo_version = 1
    }
    header_auths = [{
      enabled          = true
      header           = "X-Key"
      value_wo         = var.key
      value_wo_version = 1
    }]
  }
%s
}
`, rName, rName, domain, peerID, lifecycle)
	}
	vars := config.Variables{"password": config.StringVariable(wo.password), "key": config.StringVariable(wo.key)}
	hashes := map[string]string{}
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config: stored,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, map[string]string{"password": storedPassword, "X-Key": storedKey}, nil, hashes),
				),
			},
			{
				// ignore_changes on the stored password keeps it in the plan;
				// the update stops before the write.
				Config:          migrated("  lifecycle {\n    ignore_changes = [auth.password_auth.password]\n  }"),
				ConfigVariables: vars,
				ExpectError:     regexp.MustCompile(`Stored secret kept`),
			},
			{
				// ignore_changes on an ancestor of value: the plan keeps the
				// stored value, which only the apply's configuration shows;
				// the update stops before the write.
				Config:          migrated("  lifecycle {\n    ignore_changes = [auth.header_auths]\n  }"),
				ConfigVariables: vars,
				ExpectError:     regexp.MustCompile(`Stored secret kept`),
			},
			{
				Config:          migrated(""),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(wo.password, wo.key),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckNoResourceAttr(address, "auth.password_auth.password"),
					resource.TestCheckNoResourceAttr(address, "auth.header_auths.0.value"),
					testStateLacks(storedPassword, storedKey, wo.password, wo.key),
					testStoredSecrets(t, env, &id, map[string]string{"password": wo.password, "X-Key": wo.key}, nil, hashes),
				),
			},
		},
	})
}

// Test_ReverseProxyService_WriteOnlyIgnoredReplace: a -replace (here a
// taint) first plans an update of the current service with ignore_changes
// applied, which the replacement never applies, so the checks that depend on
// the state wait for a real update: a replacement whose ignored password
// leaves the plan without a secret for a method the state has disabled, and
// one whose ignored header name repeats a name only in that merged plan,
// both go through. An in-place enable with an ignored password_wo and a new
// version sends the write-only password from the configuration as written.
func Test_ReverseProxyService_WriteOnlyIgnoredReplace(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	fresh := "fresh-pw-" + acctest.RandString(12)
	secrets := newRPSecrets("ignored")
	service := func(password, headers, ignored string) string {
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
variable "key" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "other" {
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
    password_auth = %s
    header_auths  = %s
  }%s
}
`, rName, rName, domain, peerID, password, headers, lifecycle)
	}
	key := `{ enabled = true, header = "X-Key", value_wo = var.key, value_wo_version = 1 }`
	other := `{ enabled = true, header = "X-Other", value_wo = var.other, value_wo_version = 1 }`
	inOrder, reversed := "["+key+", "+other+"]", "["+other+", "+key+"]"
	stored := fmt.Sprintf(`{ enabled = true, password = %q }`, fresh)
	vars := config.Variables{
		"password": config.StringVariable(secrets.password),
		"key":      config.StringVariable(secrets.key),
		"other":    config.StringVariable(secrets.other),
	}
	hashes := map[string]string{}
	var id, firstID, secondID, thirdID string
	replaced := func(prev *string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			if id == *prev {
				return fmt.Errorf("expected a new service, found the same ID %s", id)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, gone := range []*string{&firstID, &secondID, &thirdID} {
				if err := testCheckGone(testClient().ReverseProxyServices.Get, gone)(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:          service(`{ enabled = false }`, inOrder, ""),
				ConfigVariables: vars,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testRecordID(address, &firstID),
					resource.TestCheckResourceAttr(address, "auth.password_auth.enabled", "false"),
				),
			},
			{
				// The first plan has the method enabled with the stored
				// password ignored: no secret, against a disabled method.
				Config:          service(stored, inOrder, "auth.password_auth.password"),
				ConfigVariables: vars,
				Taint:           []string{address},
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testRecordID(address, &secondID),
					replaced(&firstID),
					testStoredSecrets(t, env, &id, map[string]string{"password": fresh, "X-Key": secrets.key, "X-Other": secrets.other}, nil, hashes),
				),
			},
			{
				// The first plan keeps the stored name at index 0, which
				// the configuration has at index 1: X-Key twice.
				Config:          service(stored, reversed, "auth.header_auths[0].header"),
				ConfigVariables: vars,
				Taint:           []string{address},
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testRecordID(address, &thirdID),
					replaced(&secondID),
					resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-Other"),
					testStoredSecrets(t, env, &id, map[string]string{"password": fresh, "X-Key": secrets.key, "X-Other": secrets.other}, nil, hashes),
				),
			},
			{
				Config:          service(`{ enabled = false, password_wo = var.password, password_wo_version = 1 }`, reversed, ""),
				ConfigVariables: vars,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &thirdID),
					resource.TestCheckResourceAttr(address, "auth.password_auth.enabled", "false"),
				),
			},
			{
				// Enabled in place with a new version while password_wo is
				// ignored: the plan holds no write-only password, the
				// configuration as written does.
				Config:          service(`{ enabled = true, password_wo = var.password, password_wo_version = 2 }`, reversed, "auth.password_auth.password_wo"),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(secrets.all()...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &thirdID),
					resource.TestCheckResourceAttr(address, "auth.password_auth.enabled", "true"),
					testStateLacks(secrets.all()...),
					testStoredSecrets(t, env, &id, map[string]string{"password": secrets.password, "X-Key": secrets.key, "X-Other": secrets.other}, nil, hashes),
				),
			},
		},
	})
}

// Test_ReverseProxyService_WriteOnlyVersions: a version only plans an
// update; every update sends the configured secrets, and the state records
// the versions, through follow-up applies. Partial ignore_changes inside
// header_auths is refused before any write: a reorder under ignored header
// names, stored values swapped under ignored names, a reorder under ignored
// versions. Ignoring the list as a whole keeps it, and its values are the
// configuration's by name. A rename, a bump, a version that ignore_changes
// keeps and a header enabled again all send the configured secrets; a
// write-only value without a version is refused at plan.
func Test_ReverseProxyService_WriteOnlyVersions(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	type versions struct{ password, pin string } // "" leaves one out
	version := func(attr, v string) string {
		if v == "" {
			return ""
		}
		return fmt.Sprintf(", %s = %s", attr, v)
	}
	// wo is a header auth with a write-only value from variable; off
	// disables it.
	wo := func(header, variable, v string, off bool) string {
		return fmt.Sprintf(`{ enabled = %t, header = %q, value_wo = var.%s%s }`, !off, header, variable, version("value_wo_version", v))
	}
	list := func(headers ...string) string { return strings.Join(headers, ", ") }
	service := func(name string, v versions, headers, ignored string) string {
		lifecycle := ""
		if ignored != "" {
			lifecycle = "\n  lifecycle {\n    ignore_changes = [" + ignored + "]\n  }"
		}
		var vars strings.Builder
		for _, n := range []string{"password", "pin", "key", "other"} {
			fmt.Fprintf(&vars, "variable %q {\n  type      = string\n  sensitive = true\n  ephemeral = true\n}\n", n)
		}
		return fmt.Sprintf(`%s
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
    password_auth = { enabled = true, password_wo = var.password%s }
    pin_auth      = { enabled = true, pin_wo = var.pin%s }
    header_auths  = [%s]
  }%s
}
`, vars.String(), rName, name, domain, peerID, version("password_wo_version", v.password), version("pin_wo_version", v.pin), headers, lifecycle)
	}
	first, second, third, fourth := newRPSecrets("one"), newRPSecrets("two"), newRPSecrets("three"), newRPSecrets("four")
	every := append(append(append(first.all(), second.all()...), third.all()...), fourth.all()...)
	// bumpA has X-A's new value; the rest stay the first.
	bumpA := first
	bumpA.key = second.key
	enableA := first
	enableA.key = fourth.key
	ones := versions{"1", "1"}
	names := "auth.header_auths[0].header, auth.header_auths[1].header"
	// Stored values, in the other order; their own secrets.
	aCred, bCred := "a-cred-"+acctest.RandString(12), "b-cred-"+acctest.RandString(12)
	swapped := fmt.Sprintf(`{ enabled = true, header = "X-B", value = %q }, { enabled = true, header = "X-A", value = %q }`, bCred, aCred)
	hashes := map[string]string{}
	var id string
	versionsAre := func(a, b string) resource.TestCheckFunc {
		check := func(i int, want string) resource.TestCheckFunc {
			key := fmt.Sprintf("auth.header_auths.%d.value_wo_version", i)
			if want == "" {
				return resource.TestCheckNoResourceAttr(address, key)
			}
			return resource.TestCheckResourceAttr(address, key, want)
		}
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-A"),
			check(0, a), check(1, b),
		)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          service(rName, ones, list(wo("X-A", "key", "1", false), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: first.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					versionsAre("1", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": first.password, "pin": first.pin, "X-A": first.key, "X-B": first.other,
					}, nil, hashes),
				),
			},
			{
				// X-B bumped and moved first while the names are ignored: the
				// plan has X-A at index 0 with X-B's version.
				Config:          service(rName, ones, list(wo("X-B", "other", "2", false), wo("X-A", "key", "1", false)), names),
				ConfigVariables: second.variables(),
				ExpectError:     regexp.MustCompile(`Header auths partly ignored`),
			},
			{
				// Stored values in the other order while the names are
				// ignored: the plan pairs X-A with X-B's value.
				Config:          service(rName, ones, swapped, names),
				ConfigVariables: second.variables(),
				ExpectError:     regexp.MustCompile(`Header auths partly ignored`),
			},
			{
				// The same with auth.header_auths ignored as a whole: the
				// state's list is kept, with the configuration's values by
				// name.
				Config:          service(rName+"-renamed", ones, swapped, "auth.header_auths"),
				ConfigVariables: second.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("1", "1"),
					testStateLacks(append(every, aCred, bCred)...),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": second.password, "pin": second.pin, "X-A": aCred, "X-B": bCred,
					}, nil, hashes),
				),
			},
			{
				Config:          service(rName, ones, list(wo("X-A", "key", "1", false), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: first.variables(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(every...),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					versionsAre("1", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": first.password, "pin": first.pin, "X-A": first.key, "X-B": first.other,
					}, nil, hashes),
				),
			},
			{
				Config:          service(rName+"-renamed", ones, list(wo("X-A", "key", "2", false), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: bumpA.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("2", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": bumpA.password, "pin": bumpA.pin, "X-A": bumpA.key, "X-B": bumpA.other,
					}, nil, hashes),
				),
			},
			{
				// The version ignore_changes keeps: the state keeps it, and
				// the update sends the configured secrets all the same, also
				// on the next update.
				Config:          service(rName, ones, list(wo("X-A", "key", "3", false), wo("X-B", "other", "1", false)), "auth.header_auths[0].value_wo_version"),
				ConfigVariables: third.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("2", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": third.password, "pin": third.pin, "X-A": third.key, "X-B": third.other,
					}, nil, hashes),
				),
			},
			{
				Config:          service(rName+"-renamed", ones, list(wo("X-A", "key", "3", false), wo("X-B", "other", "1", false)), "auth.header_auths[0].value_wo_version"),
				ConfigVariables: fourth.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("2", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": fourth.password, "pin": fourth.pin, "X-A": fourth.key, "X-B": fourth.other,
					}, nil, hashes),
				),
			},
			{
				// Reordered while the versions are ignored: the names line
				// up, the versions are the state's by position.
				Config: service(rName, ones, list(wo("X-B", "other", "1", false), wo("X-A", "key", "2", false)),
					"auth.header_auths[0].value_wo_version, auth.header_auths[1].value_wo_version"),
				ConfigVariables: third.variables(),
				ExpectError:     regexp.MustCompile(`Header auths partly ignored`),
			},
			{
				// A write-only value without its version is refused at plan,
				// from the configuration alone.
				Config:          service(rName, versions{}, list(wo("X-A", "key", "2", false), wo("X-B", "other", "", false)), ""),
				ConfigVariables: third.variables(),
				PlanOnly:        true,
				ExpectError:     regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				Config:          service(rName, ones, list(wo("X-A", "key", "2", true), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: third.variables(),
				Check:           resource.TestCheckResourceAttr(address, "auth.header_auths.0.enabled", "false"),
			},
			{
				// Enabled again with the same version: the configured value is
				// sent.
				Config:          service(rName, ones, list(wo("X-A", "key", "2", false), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: enableA.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("2", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": enableA.password, "pin": enableA.pin, "X-A": enableA.key, "X-B": enableA.other,
					}, nil, hashes),
				),
			},
			{
				Config:          service(rName, ones, list(wo("X-A", "key", "3", false), wo("X-B", "other", "1", false)), ""),
				ConfigVariables: bumpA.variables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					versionsAre("3", "1"),
					testStoredSecrets(t, env, &id, map[string]string{
						"password": bumpA.password, "pin": bumpA.pin, "X-A": bumpA.key, "X-B": bumpA.other,
					}, nil, hashes),
				),
			},
		},
	})
}

// Test_ReverseProxyService_HeaderAuthSecrets: every update sends each
// enabled header auth's configured value, so a value rotated on the server is
// reverted by the next update, also one that keeps the header auths
// (unchanged, or ignored as a whole). With the list ignored as a whole, the
// configuration's header auths are matched to the kept ones by name. A header
// auth renamed (in letter case only) or added on the server after the plan
// stops an update that keeps the list, and header_auths = [] stays [].
func Test_ReverseProxyService_HeaderAuthSecrets(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	aCred, aCred2 := "a-cred-"+acctest.RandString(12), "a-cred2-"+acctest.RandString(12)
	aServer, aServer2 := "a-server-"+acctest.RandString(12), "a-server2-"+acctest.RandString(12)
	bStored := "b-stored-" + acctest.RandString(12)
	otherRotated := "other-rotated-" + acctest.RandString(12)
	aSwapped, cServer := "a-swapped-"+acctest.RandString(12), "c-server-"+acctest.RandString(12)
	wo := newRPSecrets("wo")
	service := func(name, headers, ignored string) string {
		lifecycle := ""
		if ignored != "" {
			lifecycle = "\n  lifecycle {\n    ignore_changes = [" + ignored + "]\n  }"
		}
		return fmt.Sprintf(`
variable "key" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "other" {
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
    header_auths = [%s]
  }%s
}
`, rName, name, domain, peerID, headers, lifecycle)
	}
	storedA := func(v string) string { return fmt.Sprintf(`{ enabled = true, header = "X-A", value = %q }`, v) }
	woBv := func(version int) string {
		return fmt.Sprintf(`{ enabled = true, header = "X-B", value_wo = var.other, value_wo_version = %d }`, version)
	}
	woB := woBv(1)
	woC := func(version string) string {
		if version == "" {
			return `{ enabled = true, header = "X-C", value_wo = var.key }`
		}
		return fmt.Sprintf(`{ enabled = true, header = "X-C", value_wo = var.key, value_wo_version = %s }`, version)
	}
	offA := fmt.Sprintf(`{ enabled = false, header = "X-A", value = %q }`, aCred2)
	vars := config.Variables{"key": config.StringVariable(wo.key), "other": config.StringVariable(wo.other)}
	rotated := config.Variables{"key": config.StringVariable(wo.key), "other": config.StringVariable(otherRotated)}
	var id string
	hashes := map[string]string{}
	rotateA := func(value string) func(*api.ServiceRequest) {
		return func(req *api.ServiceRequest) {
			for i := range *req.Auth.HeaderAuths {
				if h := &(*req.Auth.HeaderAuths)[i]; h.Header == "X-A" {
					h.Value = value
				}
			}
		}
	}
	rotate := func(value string) func() {
		return func() {
			if err := changeServiceOutside(context.Background(), id, rotateA(value)); err != nil {
				t.Fatalf("rotate X-A on the server: %v", err)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          service(rName, storedA(aCred)+", "+woB, ""),
				ConfigVariables: vars,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred, "X-B": wo.other}, nil, hashes),
				),
			},
			{
				// X-A rotated on the server, then a rename: the configured
				// value is sent again, the rotation reverted.
				PreConfig:       rotate(aServer),
				Config:          service(rName+"-renamed", storedA(aCred)+", "+woB, ""),
				ConfigVariables: vars,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred, "X-B": wo.other}, nil, hashes),
			},
			{
				// The same with the list ignored as a whole.
				PreConfig:       rotate(aServer2),
				Config:          service(rName, storedA(aCred)+", "+woB, "auth.header_auths"),
				ConfigVariables: vars,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred, "X-B": wo.other}, nil, hashes),
			},
			{
				// Ignored as a whole and reordered: the values are matched
				// by name.
				Config:          service(rName+"-renamed", woB+", "+storedA(aCred), "auth.header_auths"),
				ConfigVariables: vars,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred, "X-B": wo.other}, nil, hashes),
			},
			{
				// X-A moved to value_wo while the list is ignored: its stored
				// value would stay in the state.
				Config:          service(rName, fmt.Sprintf(`{ enabled = true, header = "X-B", value = %q }, { enabled = true, header = "X-A", value_wo = var.key, value_wo_version = 1 }`, bStored), "auth.header_auths"),
				ConfigVariables: vars,
				ExpectError:     regexp.MustCompile(`Stored secret kept`),
			},
			{
				// A stored value changed in the configuration is sent.
				Config:          service(rName, storedA(aCred2)+", "+woB, ""),
				ConfigVariables: vars,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred2, "X-B": wo.other}, nil, hashes),
			},
			{
				// X-A renamed in letter case only on the server after the
				// plan: the update would restore the old spelling.
				Config:          service(rName+"-renamed", storedA(aCred2)+", "+woB, ""),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						(*req.Auth.HeaderAuths)[0].Header = "x-a"
					}},
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{
				Config:          service(rName, storedA(aCred2)+", "+woB, ""),
				ConfigVariables: vars,
				Check:           resource.TestCheckResourceAttr(address, "auth.header_auths.0.header", "X-A"),
			},
			{
				// X-A disabled: NetBird stores a disabled header's value in
				// plaintext, so none is sent, also on the next rename.
				Config:          service(rName+"-renamed", offA+", "+woB, ""),
				ConfigVariables: vars,
				Check:           testStoredHeaderNot(t, env, &id, "X-A", aCred2),
			},
			{
				Config:          service(rName, offA+", "+woB, ""),
				ConfigVariables: vars,
				Check:           testStoredHeaderNot(t, env, &id, "X-A", aCred2),
			},
			{
				// Enabled again while someone enabled it on the server with
				// another value after the plan: the guard stops the update.
				Config:          service(rName, storedA(aCred2)+", "+woB, ""),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						(*req.Auth.HeaderAuths)[0].Enabled = true
						(*req.Auth.HeaderAuths)[0].Value = aSwapped
					}},
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{
				// X-B rotates while X-A is disabled on the server after the
				// plan: the update would enable it again.
				Config:          service(rName, storedA(aCred2)+", "+woBv(2), ""),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						(*req.Auth.HeaderAuths)[0].Enabled = false
					}},
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{
				// X-B rotates while a second enabled x-a appears on the
				// server after the plan: the two cannot be told apart.
				Config:          service(rName, storedA(aCred2)+", "+woBv(2), ""),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						*req.Auth.HeaderAuths = append(*req.Auth.HeaderAuths, api.HeaderAuthConfig{Enabled: true, Header: "x-a", Value: wo.key})
					}},
				}},
				ExpectError: regexp.MustCompile(`Header auth names repeat`),
			},
			{
				// The second x-a removed on the server, X-A's value rotated
				// there: X-B rotates, and X-A's configured value is sent.
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						*req.Auth.HeaderAuths = slices.DeleteFunc(*req.Auth.HeaderAuths, func(h api.HeaderAuthConfig) bool { return h.Header == "x-a" })
						rotateA(aServer)(req)
					}); err != nil {
						t.Fatalf("remove x-a on the server: %v", err)
					}
				},
				Config:          service(rName, storedA(aCred2)+", "+woBv(2), ""),
				ConfigVariables: rotated,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred2, "X-B": otherRotated}, nil, hashes),
			},
			{
				// X-C added with value_wo but no version: refused at plan.
				Config:          service(rName, storedA(aCred2)+", "+woBv(2)+", "+woC(""), ""),
				ConfigVariables: rotated,
				PlanOnly:        true,
				ExpectError:     regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// With a version, while one appears on the server after the
				// plan: the guard stops the update.
				Config:          service(rName, storedA(aCred2)+", "+woBv(2)+", "+woC("1"), ""),
				ConfigVariables: rotated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						*req.Auth.HeaderAuths = append(*req.Auth.HeaderAuths, api.HeaderAuthConfig{Enabled: true, Header: "X-C", Value: cServer})
					}},
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{
				// The next update, a rename, sends X-C's own value over the
				// server's, and each other one again.
				Config:          service(rName+"-renamed", storedA(aCred2)+", "+woBv(2)+", "+woC("1"), ""),
				ConfigVariables: rotated,
				Check:           testStoredSecrets(t, env, &id, map[string]string{"X-A": aCred2, "X-B": otherRotated, "X-C": wo.key}, nil, hashes),
			},
			{
				Config:          service(rName, "", ""),
				ConfigVariables: vars,
				Check:           resource.TestCheckResourceAttr(address, "auth.header_auths.#", "0"),
			},
			{
				// The list ignored with none in the state, and a header auth
				// added on the server after the plan: the update would remove
				// it.
				Config:          service(rName+"-renamed", woB, "auth.header_auths"),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-C", Value: wo.key}}
					}},
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
		},
	})
}

// Test_ReverseProxyService_DisabledMethodSecrets: NetBird stores the
// secret of a disabled password or pin method in plaintext, so none is
// sent for one: on create, on a rename, and when the password moves from
// password_wo to a stored one while disabled.
func Test_ReverseProxyService_DisabledMethodSecrets(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	domain := rName + "." + cluster.Address
	peerID := testPeerID(t, "peer1")
	pin, password := acctest.RandStringFromCharSet(6, "0123456789"), "pw-plain-"+acctest.RandString(12)
	secrets := newRPSecrets("disabled")
	service := func(name, passwordAuth string) string {
		return fmt.Sprintf(`
variable "password" {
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
    password_auth = %s
    pin_auth      = { enabled = false, pin = %q }
  }
}
`, rName, name, domain, peerID, passwordAuth, pin)
	}
	vars := config.Variables{"password": config.StringVariable(secrets.password)}
	var id string
	notPlain := func() resource.TestCheckFunc {
		return testStoredRetry(func() error {
			auth, err := testStoredServiceAuth(t, env, id)
			if err != nil {
				return err
			}
			for what, value := range map[string]string{"password": password, "pin": pin} {
				if auth.hash(what) == value {
					return fmt.Errorf("the server stores the disabled %s in plaintext", what)
				}
			}
			if auth.hash("password") == secrets.password {
				return fmt.Errorf("the server stores the disabled write-only password in plaintext")
			}
			return nil
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          service(rName, `{ enabled = false, password_wo = var.password, password_wo_version = 1 }`),
				ConfigVariables: vars,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID("netbird_reverse_proxy_service."+rName, &id),
					notPlain(),
				),
			},
			{
				Config:          service(rName+"-renamed", `{ enabled = false, password_wo = var.password, password_wo_version = 1 }`),
				ConfigVariables: vars,
				Check:           notPlain(),
			},
			{
				Config:          service(rName+"-renamed", fmt.Sprintf(`{ enabled = false, password = %q }`, password)),
				ConfigVariables: vars,
				Check:           notPlain(),
			},
			{
				Config:          service(rName, fmt.Sprintf(`{ enabled = false, password = %q }`, password)),
				ConfigVariables: vars,
				Check:           notPlain(),
			},
		},
	})
}

// Test_ReverseProxyService_MethodsEnabledAfterPlan: a password or pin
// method enabled through the API between plan and apply, with other
// secrets, stops the update that enables it (the service changed after the
// plan). The next update that enables it, here with a new version, sends
// the configured secrets. Added without a version, the configuration is
// refused at plan.
func Test_ReverseProxyService_MethodsEnabledAfterPlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	peerID := testPeerID(t, "peer1")
	for _, tc := range []struct {
		name string
		// before is the methods before the enable: "disabled" (version 1)
		// or "" (none).
		before string
		// version is the enable's version ("" for none), refused whether
		// it is refused; then fixed is the version that sends.
		version string
		refused bool
		fixed   string
	}{
		{name: "enabled again, same version", before: "disabled", version: "1"},
		{name: "added without a version", version: "", refused: true, fixed: "1"},
		{name: "added with a version", version: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			address := "netbird_reverse_proxy_service." + rName
			desired, other := newRPSecrets("desired"), newRPSecrets("outside")
			other.pin = "584219"
			if desired.pin == other.pin {
				desired.pin = "413572"
			}
			service := func(on bool, version string) string {
				auth := ""
				if on || tc.before == "disabled" {
					v := func(attr string) string {
						if version == "" {
							return ""
						}
						return ", " + attr + " = " + version
					}
					auth = fmt.Sprintf("password_auth = { enabled = %t, password_wo = var.password%s }\n    pin_auth = { enabled = %t, pin_wo = var.pin%s }",
						on, v("password_wo_version"), on, v("pin_wo_version"))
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
  }
}
`, rName, rName, rName+"."+cluster.Address, peerID, auth)
			}
			vars := config.Variables{"password": config.StringVariable(desired.password), "pin": config.StringVariable(desired.pin)}
			var id string
			hashes := map[string]string{}
			outside := serviceChangedOutside{id: &id, change: func(req *api.ServiceRequest) {
				req.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: true, Password: other.password}
				req.Auth.PinAuth = &api.PINAuthConfig{Enabled: true, Pin: other.pin}
			}}
			enable := resource.TestStep{
				Config:          service(true, tc.version),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(desired.password, desired.pin), outside,
				}},
			}
			configured := testStoredSecrets(t, env, &id, map[string]string{"password": desired.password, "pin": desired.pin}, nil, hashes)
			steps := []resource.TestStep{{Config: service(false, "1"), ConfigVariables: vars, Check: testRecordID(address, &id)}}
			if tc.refused {
				enable.ExpectError = regexp.MustCompile(`Invalid Attribute Combination`)
				enable.PlanOnly = true
				enable.ConfigPlanChecks = resource.ConfigPlanChecks{}
				steps = append(steps, enable, resource.TestStep{
					Config:          service(true, tc.fixed),
					ConfigVariables: vars,
					Check:           resource.ComposeAggregateTestCheckFunc(configured, testStateLacks(desired.password, desired.pin)),
				})
			} else {
				enable.ExpectError = regexp.MustCompile(`changed after the plan`)
				steps = append(steps, enable, resource.TestStep{
					Config:          service(true, "2"),
					ConfigVariables: vars,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						testExpectUpdateInPlace(address), testPlanLacks(desired.password, desired.pin),
					}},
					Check: resource.ComposeAggregateTestCheckFunc(configured, testStateLacks(desired.password, desired.pin)),
				})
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

// Test_ReverseProxyService_EnabledOutsideBeforePlan: the methods and header
// auths of a service are disabled (NetBird holds no secret for them), then
// enabled through the API with other secrets before the next plan. Enabling
// them in the configuration with the same versions and value sends the
// configured secrets, as every update does, and the next plan is empty.
func Test_ReverseProxyService_EnabledOutsideBeforePlan(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	env := testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	address := "netbird_reverse_proxy_service." + rName
	desired, other := newRPSecrets("desired"), newRPSecrets("outside")
	other.pin = "584219"
	if desired.pin == other.pin {
		desired.pin = "413572"
	}
	service := func(on bool) string {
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
resource "netbird_reverse_proxy_service" %[1]q {
  name    = "%[1]s-%[4]t"
  domain  = %[2]q
  enabled = true

  targets = [{
    target_id   = %[3]q
    target_type = "peer"
    port        = 8080
    protocol    = "http"
  }]

  auth = {
    password_auth = { enabled = %[4]t, password_wo = var.password, password_wo_version = 1 }
    pin_auth      = { enabled = %[4]t, pin_wo = var.pin, pin_wo_version = 1 }
    header_auths = [
      { enabled = %[4]t, header = "X-Wo", value_wo = var.key, value_wo_version = 1 },
      { enabled = %[4]t, header = "X-Stored", value = %[5]q },
    ]
  }
}
`, rName, rName+"."+cluster.Address, testPeerID(t, "peer1"), on, desired.other)
	}
	vars := config.Variables{
		"password": config.StringVariable(desired.password), "pin": config.StringVariable(desired.pin), "key": config.StringVariable(desired.key),
	}
	var id string
	hashes := map[string]string{}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().ReverseProxyServices.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:          service(false),
				ConfigVariables: vars,
				Check:           testRecordID(address, &id),
			},
			{
				PreConfig: func() {
					if err := changeServiceOutside(context.Background(), id, func(req *api.ServiceRequest) {
						req.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: true, Password: other.password}
						req.Auth.PinAuth = &api.PINAuthConfig{Enabled: true, Pin: other.pin}
						req.Auth.HeaderAuths = &[]api.HeaderAuthConfig{
							{Enabled: true, Header: "X-Wo", Value: other.key}, {Enabled: true, Header: "X-Stored", Value: other.other},
						}
					}); err != nil {
						t.Fatalf("enable the methods on the server: %v", err)
					}
				},
				Config:          service(true),
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(desired.password, desired.pin, desired.key),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testStoredSecrets(t, env, &id, map[string]string{
						"password": desired.password, "pin": desired.pin, "X-Wo": desired.key, "X-Stored": desired.other,
					}, nil, hashes),
					testStateLacks(desired.password, desired.pin, desired.key, other.password, other.pin, other.key, other.other),
				),
			},
		},
	})
}

// testStoredHeaderNot checks that the stored value of a header auth is not
// the plaintext value.
func testStoredHeaderNot(t *testing.T, env *e2eStack, id *string, header, value string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		auth, err := testStoredServiceAuth(t, env, *id)
		if err != nil {
			return err
		}
		if auth.hash(header) == value {
			return fmt.Errorf("the server stores %s's value in plaintext", header)
		}
		return nil
	})
}

// Test_ReverseProxyService_WriteOnlyValidation: a blank write-only secret,
// an empty stored one, a stored and a write-only secret together, and a
// method or header auth enabled with no secret are refused before anything
// is created.
func Test_ReverseProxyService_WriteOnlyValidation(t *testing.T) {
	cluster := testRequireProxyCluster(t)
	rName := "s" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
	service := func(auth string) string {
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
%s
  }
}
`, rName, rName, rName+"."+cluster.Address, testPeerID(t, "peer1"), auth)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      service(`    password_auth = { enabled = true, password_wo = "   " }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)password_wo.*blank`),
			},
			{
				Config:      service(`    pin_auth = { enabled = true, pin = "123456", pin_wo = "654321" }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				Config:      service(`    header_auths = [{ enabled = true, header = "X-Key", value = "a-value", value_wo = "b-value" }]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				Config:      service(`    header_auths = [{ enabled = true, header = "X-Key" }]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				Config:      service(`    header_auths = [{ enabled = true, header = "X-Key", value_wo = "a-value" }, { enabled = true, header = "x-key", value = "b-value" }]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Header auth names repeat`),
			},
			{
				// Repeated with stored values too: NetBird keeps only the
				// last nonempty value of a name.
				Config:      service(`    header_auths = [{ enabled = true, header = "X-Key", value = "a-value" }, { enabled = false, header = "x-key", value = "b-value" }]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Header auth names repeat`),
			},
			{
				// A method enabled without any secret: every write sends the
				// configured one.
				Config:      service(`    password_auth = { enabled = true }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Secret required`),
			},
			{
				Config:      service(`    pin_auth = { enabled = true }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Secret required`),
			},
			{
				// An empty stored secret would be sent as "keep the one
				// NetBird holds", and planned again on every run.
				Config:      service(`    password_auth = { enabled = true, password = "" }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)password.*at least 1`),
			},
			{
				Config:      service(`    pin_auth = { enabled = false, pin = "" }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)pin.*at least 1`),
			},
			{
				Config:      service(`    header_auths = [{ enabled = true, header = "X-Key", value = "" }]`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)value.*at least 1`),
			},
			{
				Config:      service(`    password_auth = { enabled = true, password_wo_version = 1 }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
		},
	})
}
