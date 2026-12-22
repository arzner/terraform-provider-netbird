// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/util/crypt"
)

// testSnapshotDataDB copies a SQLite database of the deployment's data
// directory (store.db or idp.db) with its WAL sidecars and opens the copy.
// The harness only exports a copy of store.db, so the directory is read from
// its unexported work directory.
func testSnapshotDataDB(t *testing.T, env *e2eStack, name string) (*sql.DB, error) {
	t.Helper()
	field := reflect.ValueOf(env.srv).Elem().FieldByName("workDir")
	if !field.IsValid() || field.Kind() != reflect.String || field.String() == "" {
		return nil, errors.New("the harness has no workDir any more; update testSnapshotDataDB")
	}
	src := filepath.Join(field.String(), "data", name)
	dst := filepath.Join(t.TempDir(), name)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(src + suffix)
		if err != nil {
			if os.IsNotExist(err) && suffix != "" {
				continue
			}
			return nil, err
		}
		if err := os.WriteFile(dst+suffix, data, 0o600); err != nil {
			return nil, err
		}
	}
	return sql.Open("sqlite3", dst)
}

// testStoredClientSecret checks the client secret NetBird's embedded IdP
// holds for an identity provider; the API never returns it.
func testStoredClientSecret(t *testing.T, env *e2eStack, id *string, want string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		db, err := testSnapshotDataDB(t, env, "idp.db")
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		var raw []byte
		if err := db.QueryRowContext(context.Background(), `SELECT config FROM connector WHERE id = ?`, *id).Scan(&raw); err != nil {
			return fmt.Errorf("read the stored connector %s: %w", *id, err)
		}
		var config struct {
			ClientSecret string `json:"clientSecret"`
		}
		if err := json.Unmarshal(raw, &config); err != nil {
			return fmt.Errorf("decode the stored connector %s: %w", *id, err)
		}
		if config.ClientSecret != want {
			// The values stay out of the message: they are secrets, even here.
			return fmt.Errorf("the client secret stored for %s is not the expected one", *id)
		}
		return nil
	})
}

// testStoredAPIKey checks the upstream API key NetBird holds for an Agent
// Network provider, decrypted with the deployment's store key; the API never
// returns it.
func testStoredAPIKey(t *testing.T, env *e2eStack, id *string, want string) resource.TestCheckFunc {
	return testStoredRetry(func() error {
		db, err := testSnapshotDataDB(t, env, "store.db")
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		var sealed string
		if err := db.QueryRowContext(context.Background(), `SELECT api_key FROM agent_network_providers WHERE id = ?`, *id).Scan(&sealed); err != nil {
			return fmt.Errorf("read the stored API key of %s: %w", *id, err)
		}
		enc, err := crypt.NewFieldEncrypt(e2eStoreEncryptionKey)
		if err != nil {
			return err
		}
		plain, err := enc.Decrypt(sealed)
		if err != nil {
			return fmt.Errorf("decrypt the stored API key of %s: %w", *id, err)
		}
		if plain != want {
			return fmt.Errorf("the API key stored for %s is not the expected one", *id)
		}
		return nil
	})
}

// testStateLacks checks that no attribute of any resource in the state holds
// one of the secrets.
func testStateLacks(secrets ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		for addr, rs := range s.RootModule().Resources {
			for k, v := range rs.Primary.Attributes {
				for _, secret := range secrets {
					if strings.Contains(v, secret) {
						return fmt.Errorf("%s.%s holds a secret in the state", addr, k)
					}
				}
			}
		}
		return nil
	}
}

// testPlanLacks checks that the whole saved plan, as `show -json` renders
// it, holds none of the secrets: variables, prior state, planned values,
// changes and the configuration. The configurations pass the secret in an
// ephemeral variable, as the examples do: a sensitive variable that is not
// ephemeral is stored in the plan's variables.
func testPlanLacks(secrets ...string) plancheck.PlanCheck {
	return planLacks{secrets: secrets}
}

type planLacks struct {
	secrets []string
}

func (c planLacks) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	raw, err := json.Marshal(req.Plan)
	if err != nil {
		resp.Error = err
		return
	}
	for _, secret := range c.secrets {
		if strings.Contains(string(raw), secret) {
			resp.Error = errors.New("the saved plan holds a secret")
			return
		}
	}
}

// testSecretVariable is the ephemeral, sensitive variable the
// configurations take the secret from.
const testSecretVariable = `variable "secret" {
  type      = string
  sensitive = true
  ephemeral = true
}
`

func testSecret(secret string) config.Variables {
	return config.Variables{"secret": config.StringVariable(secret)}
}

// testIdentityProviderWriteOnly is a provider whose client_secret_wo comes
// from var.secret; extra goes into the resource block.
func testIdentityProviderWriteOnly(rName, name string, version int, extra string) string {
	return fmt.Sprintf(`%s
resource "netbird_identity_provider" "%s" {
  name                     = "%s"
  type                     = "oidc"
  client_id                = "client-id"
  client_secret_wo         = var.secret
  %s
  issuer                   = "https://oauth.id.jumpcloud.com/"
%s
}
`, testSecretVariable, rName, name, testWoVersion("client_secret_wo_version", version), extra)
}

// testWoVersion sets a *_wo_version attribute, or leaves it out for a
// negative version.
func testWoVersion(name string, version int) string {
	if version < 0 {
		return ""
	}
	return fmt.Sprintf("%s = %d", name, version)
}

// Test_IdentityProvider_WriteOnlySecret creates a provider with
// client_secret_wo from an ephemeral variable and checks the secret NetBird
// stores, and that neither the saved plan nor the state holds it. A changed
// secret alone plans nothing, and an update for another attribute keeps the
// stored secret; a version bump sends the new one.
func Test_IdentityProvider_WriteOnlySecret(t *testing.T) {
	env := testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_identity_provider." + rName
	first := "wo-first-" + acctest.RandString(16)
	second := "wo-second-" + acctest.RandString(16)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().IdentityProviders.Get, &id),
		Steps: []resource.TestStep{
			{
				Config:           testIdentityProviderWriteOnly(rName, rName, 1, ""),
				ConfigVariables:  testSecret(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testPlanLacks(first)}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckNoResourceAttr(address, "client_secret"),
					resource.TestCheckNoResourceAttr(address, "client_secret_wo"),
					resource.TestCheckResourceAttr(address, "client_secret_wo_version", "1"),
					testStateLacks(first),
					testStoredClientSecret(t, env, &id, first),
				),
			},
			{
				// The provider cannot see the new value: no change, and
				// NetBird keeps the first secret.
				Config:          testIdentityProviderWriteOnly(rName, rName, 1, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(), testPlanLacks(first, second),
				}},
				Check: testStoredClientSecret(t, env, &id, first),
			},
			{
				// A rename is a real update; with the version unchanged it
				// leaves the secret out, and NetBird keeps the first one.
				Config:          testIdentityProviderWriteOnly(rName, rName+"-renamed", 1, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "name", rName+"-renamed"),
					testStoredClientSecret(t, env, &id, first),
				),
			},
			{
				Config:          testIdentityProviderWriteOnly(rName, rName+"-renamed", 2, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "client_secret_wo_version", "2"),
					testStateLacks(first, second),
					testStoredClientSecret(t, env, &id, second),
				),
			},
			{
				// Removing the version is not a change to send: with a rename
				// it updates in place and NetBird keeps the second secret.
				Config:          testIdentityProviderWriteOnly(rName, rName+"-again", -1, ""),
				ConfigVariables: testSecret(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(address, "client_secret_wo_version"),
					testStoredClientSecret(t, env, &id, second),
				),
			},
			{
				// An import has neither the secret nor its version.
				ConfigVariables:         testSecret(second),
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret_wo_version"},
				ImportStateCheck: func(is []*terraform.InstanceState) error {
					for _, key := range []string{"client_secret", "client_secret_wo", "client_secret_wo_version"} {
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

// Test_IdentityProvider_WriteOnlyMigration moves a provider from
// client_secret to client_secret_wo: ignore_changes on client_secret, which
// would keep the old secret in the state, is refused; without it the update
// sends the new secret and the old one leaves the state.
func Test_IdentityProvider_WriteOnlyMigration(t *testing.T) {
	env := testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_identity_provider." + rName
	stored := "stored-" + acctest.RandString(16)
	wo := "wo-" + acctest.RandString(16)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().IdentityProviders.Get, &id),
		Steps: []resource.TestStep{
			{
				Config: testIdentityProviderResource(rName, rName, "oidc", "client-id", stored, "https://oauth.id.jumpcloud.com/"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredClientSecret(t, env, &id, stored),
				),
			},
			{
				Config:          testIdentityProviderWriteOnly(rName, rName, 1, "  lifecycle {\n    ignore_changes = [client_secret]\n  }"),
				ConfigVariables: testSecret(wo),
				PlanOnly:        true,
				ExpectError:     regexp.MustCompile(`Stored secret kept`),
			},
			{
				Config:          testIdentityProviderWriteOnly(rName, rName, 1, ""),
				ConfigVariables: testSecret(wo),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(wo),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckNoResourceAttr(address, "client_secret"),
					testStateLacks(stored, wo),
					testStoredClientSecret(t, env, &id, wo),
				),
			},
		},
	})
}

// Test_IdentityProvider_WriteOnlyValidation: one of client_secret and
// client_secret_wo is required, not both, the version needs the write-only
// secret, and an empty or blank secret is refused.
func Test_IdentityProvider_WriteOnlyValidation(t *testing.T) {
	testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	config := func(attrs string) string {
		return fmt.Sprintf(`resource "netbird_identity_provider" "%s" {
  name      = "%s"
  type      = "oidc"
  client_id = "client-id"
  issuer    = "https://oauth.id.jumpcloud.com/"
%s
}
`, rName, rName, attrs)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(""), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid Attribute Combination`)},
			{Config: config(`client_secret = "a"` + "\n" + `client_secret_wo = "b"`), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid Attribute Combination`)},
			{Config: config(`client_secret = "a"` + "\n" + `client_secret_wo_version = 1`), PlanOnly: true, ExpectError: regexp.MustCompile(`Invalid Attribute Combination`)},
			// An empty secret would keep the stored one on a version bump.
			{Config: config(`client_secret_wo = ""` + "\n" + `client_secret_wo_version = 2`), PlanOnly: true, ExpectError: regexp.MustCompile(`Blank value`)},
			{Config: config(`client_secret = " "`), PlanOnly: true, ExpectError: regexp.MustCompile(`Blank value`)},
		},
	})
}

// testAgentNetworkProviderWriteOnly is a provider whose api_key_wo comes
// from var.secret; extra goes into the resource block.
func testAgentNetworkProviderWriteOnly(rName, name string, version int, extra string) string {
	return fmt.Sprintf(`%s
resource "netbird_agent_network_provider" "%s" {
  provider_id        = "openai_api"
  name               = "%s"
  upstream_url       = "%s"
  api_key_wo         = var.secret
  %s
%s
}
`, testSecretVariable, rName, name, e2eUpstreamURL(), testWoVersion("api_key_wo_version", version), extra)
}

// Test_AgentNetworkProvider_WriteOnlyAPIKey creates a provider with
// api_key_wo from an ephemeral variable and checks the key NetBird seals,
// and that neither the saved plan nor the state holds it. A changed key alone
// plans nothing, and an update for another attribute keeps the stored key;
// a version bump sends the new one. An import has neither the key nor the
// version.
func Test_AgentNetworkProvider_WriteOnlyAPIKey(t *testing.T) {
	env := testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	first := "sk-wo-first-" + acctest.RandString(16)
	second := "sk-wo-second-" + acctest.RandString(16)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{
				Config:           testAgentNetworkProviderWriteOnly(rName, rName, 1, ""),
				ConfigVariables:  testSecret(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testPlanLacks(first)}},
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckNoResourceAttr(address, "api_key"),
					resource.TestCheckNoResourceAttr(address, "api_key_wo"),
					resource.TestCheckResourceAttr(address, "api_key_wo_version", "1"),
					testStateLacks(first),
					testStoredAPIKey(t, env, &id, first),
				),
			},
			{
				Config:          testAgentNetworkProviderWriteOnly(rName, rName, 1, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(), testPlanLacks(first, second),
				}},
				Check: testStoredAPIKey(t, env, &id, first),
			},
			{
				Config:          testAgentNetworkProviderWriteOnly(rName, rName+"-renamed", 1, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "name", rName+"-renamed"),
					testStoredAPIKey(t, env, &id, first),
				),
			},
			{
				Config:          testAgentNetworkProviderWriteOnly(rName, rName+"-renamed", 2, ""),
				ConfigVariables: testSecret(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckResourceAttr(address, "api_key_wo_version", "2"),
					testStateLacks(first, second),
					testStoredAPIKey(t, env, &id, second),
				),
			},
			{
				// Removing the version is not a change to send: with a rename
				// it updates in place and NetBird keeps the second key.
				Config:          testAgentNetworkProviderWriteOnly(rName, rName+"-again", -1, ""),
				ConfigVariables: testSecret(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(first, second),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(address, "api_key_wo_version"),
					testStoredAPIKey(t, env, &id, second),
				),
			},
			{
				ConfigVariables:         testSecret(second),
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"api_key_wo_version"},
				ImportStateCheck: func(is []*terraform.InstanceState) error {
					for _, key := range []string{"api_key", "api_key_wo", "api_key_wo_version"} {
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

// Test_AgentNetworkProvider_WriteOnlyValidation: a blank key, stored or
// write-only, is refused at plan, before a replacement could delete the old
// provider; NetBird refuses it only at create.
func Test_AgentNetworkProvider_WriteOnlyValidation(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: testAgentNetworkProviderWriteOnly(rName, rName, 1, ""), ConfigVariables: testSecret(" "), PlanOnly: true, ExpectError: regexp.MustCompile(`Blank value`)},
			{Config: strings.Replace(testAgentNetworkProviderResource(rName, rName, "null", "false"), `"sk-acc-test"`, `""`, 1), PlanOnly: true, ExpectError: regexp.MustCompile(`Blank value`)},
		},
	})
}

// Test_AgentNetworkProvider_WriteOnlyMigration moves a provider from api_key
// to api_key_wo: ignore_changes on api_key, which would keep the old key in
// the state, is refused; without it the update sends the new key and the old
// one leaves the state.
func Test_AgentNetworkProvider_WriteOnlyMigration(t *testing.T) {
	env := testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	wo := "sk-wo-" + acctest.RandString(16)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{
				// testAgentNetworkProviderResource sets api_key = "sk-acc-test".
				Config: testAgentNetworkProviderResource(rName, rName, "null", "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					testStoredAPIKey(t, env, &id, "sk-acc-test"),
				),
			},
			{
				Config:          testAgentNetworkProviderWriteOnly(rName, rName, 1, "  lifecycle {\n    ignore_changes = [api_key]\n  }"),
				ConfigVariables: testSecret(wo),
				PlanOnly:        true,
				ExpectError:     regexp.MustCompile(`Stored secret kept`),
			},
			{
				// The first step's provider keeps its other attributes.
				Config:          testAgentNetworkProviderWriteOnly(rName, rName, 1, "  metadata_disabled = false"),
				ConfigVariables: testSecret(wo),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), testPlanLacks(wo),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(address, "id", &id),
					resource.TestCheckNoResourceAttr(address, "api_key"),
					testStateLacks("sk-acc-test", wo),
					testStoredAPIKey(t, env, &id, wo),
				),
			},
		},
	})
}

// Test_IdentityProvider_WriteOnlyConditional creates a provider whose
// configuration picks client_secret or client_secret_wo by a condition
// known only at apply: the plan has both unknown, which must not be taken
// for a stored secret kept beside the write-only one.
func Test_IdentityProvider_WriteOnlyConditional(t *testing.T) {
	env := testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_identity_provider." + rName
	wo := "wo-cond-" + acctest.RandString(16)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().IdentityProviders.Get, &id),
		Steps: []resource.TestStep{
			{
				Config: testSecretVariable + fmt.Sprintf(`
resource "terraform_data" "use_wo" {
  input = true
}

resource "netbird_identity_provider" "%[1]s" {
  name                     = "%[1]s"
  type                     = "oidc"
  client_id                = "client-id"
  client_secret            = terraform_data.use_wo.output ? null : "stored-secret"
  client_secret_wo         = terraform_data.use_wo.output ? var.secret : null
  client_secret_wo_version = 1
  issuer                   = "https://oauth.id.jumpcloud.com/"
}
`, rName),
				ConfigVariables: testSecret(wo),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckNoResourceAttr(address, "client_secret"),
					testStateLacks(wo),
					testStoredClientSecret(t, env, &id, wo),
				),
			},
		},
	})
}
