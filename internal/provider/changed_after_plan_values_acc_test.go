//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The changed-after-plan guard on the values of an Agent Network provider:
// its extra_values map and its list of models, compared in canonical form.

// testProviderConfig is a provider with the given extra_values and models.
func testProviderConfig(rName, extra, models string) string {
	return fmt.Sprintf(`resource "netbird_agent_network_provider" %q {
  provider_id  = "openai_api"
  name         = %q
  upstream_url = %q
  api_key      = "sk-acc-test"
  extra_values = %s
  models       = %s
}`, rName, rName, e2eUpstreamURL(), extra, models)
}

// testUpdateProvider changes the provider through the API, keeping the rest.
func testUpdateProvider(id string, change func(*api.AgentNetworkProviderRequest)) error {
	p, err := testAgentNetworkClient().GetProvider(context.Background(), id)
	if err != nil {
		return err
	}
	req := api.AgentNetworkProviderRequest{
		ProviderId: p.ProviderId, Name: p.Name, UpstreamUrl: p.UpstreamUrl, Enabled: &p.Enabled,
		ExtraValues: p.ExtraValues, IdentityHeaderGroups: &p.IdentityHeaderGroups,
		IdentityHeaderUserId: &p.IdentityHeaderUserId, MetadataDisabled: &p.MetadataDisabled,
		Models: &p.Models, SkipTlsVerification: &p.SkipTlsVerification,
	}
	change(&req)
	_, err = testAgentNetworkClient().UpdateProvider(context.Background(), id, req)
	return err
}

func testExtraValues(id string) (map[string]string, error) {
	p, err := testAgentNetworkClient().GetProvider(context.Background(), id)
	if err != nil || p.ExtraValues == nil {
		return nil, err
	}
	return *p.ExtraValues, nil
}

// Test_ChangedAfterPlan_MapPerKey: the plan changes x and y. A key at a third
// value by the apply stops the update; the server holding the planned x and
// the prior y (as the plan after that refusal saw them) applies.
func Test_ChangedAfterPlan_MapPerKey(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	set := func(x, y string) func() error {
		return func() error {
			return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
				r.ExtraValues = &map[string]string{"x": x, "y": y}
			})
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{Config: testProviderConfig(rName, `{ x = "1", y = "1" }`, "null"), Check: testRecordID(address, &id)},
			{
				Config: testProviderConfig(rName, `{ x = "2", y = "2" }`, "null"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(set("3", "1"))}},
				ExpectError: regexp.MustCompile(`(?s)changed\s+after\s+the\s+plan.*- extra_values`),
			},
			{
				Config: testProviderConfig(rName, `{ x = "2", y = "2" }`, "null"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(set("2", "1"))}},
				Check: func(*terraform.State) error {
					got, err := testExtraValues(id)
					if err != nil || got["x"] != "2" || got["y"] != "2" {
						return fmt.Errorf("expected x and y 2 on the server, found %v (%v)", got, err)
					}
					return nil
				},
			},
		},
	})
}

// Test_ChangedAfterPlan_MapKeysInTwoForms: two extra_values keys that differ
// only in Unicode form cannot be compared one to one; the update stops
// instead of merging them, and the server keeps both.
func Test_ChangedAfterPlan_MapKeysInTwoForms(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{Config: testProviderConfig(rName, `{ "caf\u00e9" = "1" }`, "null"), Check: testRecordID(address, &id)},
			{
				// Added after the plan: a refresh would already refuse the
				// two keys, so only the read before the write sees them.
				Config: testProviderConfig(rName, `{ "caf\u00e9" = "1", other = "x" }`, "null"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					afterPlan(func() error {
						return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
							r.ExtraValues = &map[string]string{"caf\u00e9": "1", "cafe\u0301": "2"}
						})
					}),
				}},
				ExpectError: regexp.MustCompile(`(?s)Ambiguous\s+extra_values\s+keys|differ\s+only\s+in\s+Unicode\s+form`),
			},
			// The update stopped before writing: the server keeps both keys.
			// They are repaired in NetBird, after which the state reads again.
			{
				PreConfig: func() {
					got, err := testExtraValues(id)
					if err != nil || len(got) != 2 {
						t.Fatalf("expected both keys kept on the server, found %v (%v)", got, err)
					}
					if err := testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
						r.ExtraValues = &map[string]string{"caf\u00e9": "1"}
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: testProviderConfig(rName, `{ "caf\u00e9" = "1" }`, "null"),
			},
		},
	})
}

// Test_ChangedAfterPlan_DuplicateModelIDs: two models with one ID, seeded
// outside Terraform (the configuration cannot repeat an id). NetBird keeps
// the order and uses the first, so models compare by index: the server
// swapping them after the plan stops the update; with the server unchanged,
// it applies.
func Test_ChangedAfterPlan_DuplicateModelIDs(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	setModels := func(rates ...float64) func() error {
		return func() error {
			return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
				models := []api.AgentNetworkProviderModel{}
				for _, rate := range rates {
					models = append(models, api.AgentNetworkProviderModel{Id: "gpt-4o-mini", InputPer1k: rate, OutputPer1k: 0.0006})
				}
				r.Models = &models
			})
		}
	}
	single := `[{ id = "gpt-4o-mini", input_per_1k = 0.003, output_per_1k = 0.0006 }]`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{Config: testProviderConfig(rName, "null", `[{ id = "gpt-4o-mini", input_per_1k = 0.002, output_per_1k = 0.0006 }]`), Check: testRecordID(address, &id)},
			{
				PreConfig: func() {
					if err := setModels(0.002, 0.001)(); err != nil {
						t.Fatal(err)
					}
				},
				Config: testProviderConfig(rName, "null", single),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(setModels(0.001, 0.002)),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
			{
				Config: testProviderConfig(rName, "null", single),
				Check: func(*terraform.State) error {
					p, err := testAgentNetworkClient().GetProvider(context.Background(), id)
					if err != nil {
						return err
					}
					if len(p.Models) != 1 || p.Models[0].InputPer1k != 0.003 {
						return fmt.Errorf("expected the planned model only, found %+v", p.Models)
					}
					return nil
				},
			},
		},
	})
}

// Test_ChangedAfterPlan_DecomposedModelID: a value stored in decomposed form
// is the same value as the composed one in the configuration, so renaming the
// provider is no reason to stop; the value of an extra_values entry is free
// text, compared in NFC by the changed-after-plan guard (#189). A model ID is
// another matter: it is sent upstream as given, and Terraform cannot hold it
// in another form, so a decomposed model ID on the server is refused (#117)
// rather than taken for its composed spelling.
func Test_ChangedAfterPlan_DecomposedModelID(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_provider" %q {
  provider_id  = "openai_api"
  name         = %q
  upstream_url = %q
  api_key      = "sk-acc-test"
  extra_values = { region = "caf\u00e9" }
  models       = [{ id = "caf\u00e9", input_per_1k = 0.002, output_per_1k = 0.0006 }]
}`, rName, name, e2eUpstreamURL())
	}
	models := func(modelID string) func() {
		return func() {
			if err := testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
				r.Models = &[]api.AgentNetworkProviderModel{{Id: modelID, InputPer1k: 0.002, OutputPer1k: 0.0006}}
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(address, &id)},
			{
				// The value in decomposed form: the same value.
				PreConfig: func() {
					if err := testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
						r.ExtraValues = &map[string]string{"region": "cafe\u0301"}
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-b"),
			},
			{
				// The model ID in decomposed form: refused on the refresh.
				PreConfig:   models("cafe\u0301"),
				Config:      config(rName),
				ExpectError: regexp.MustCompile(`(?s)ID not in Unicode normal form C.*models\[0\]\.id`),
			},
			{
				// Composed again on the server, so the test can clean up.
				PreConfig: models("caf\u00e9"),
				Config:    config(rName),
			},
		},
	})
}

// Test_ChangedAfterPlan_ModelOrder: NetBird prices a model by the first entry
// whose id matches after normalization (a Vertex @version is stripped), so
// two models listed the other way round after the plan are a change.
func Test_ChangedAfterPlan_ModelOrder(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_provider" %q {
  provider_id  = "openai_api"
  name         = %q
  upstream_url = %q
  api_key      = "sk-acc-test"
  models = [
    { id = "gemini-2.5-pro@001", input_per_1k = 0.002, output_per_1k = 0.0006 },
    { id = "gemini-2.5-pro@002", input_per_1k = 0.001, output_per_1k = 0.0006 },
  ]
}`, rName, name, e2eUpstreamURL())
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{
				Config: config(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckResourceAttr(address, "models.0.id", "gemini-2.5-pro@001"),
				),
			},
			{
				Config: config(rName + "-b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					afterPlan(func() error {
						return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
							m := *r.Models
							r.Models = &[]api.AgentNetworkProviderModel{m[1], m[0]}
						})
					}),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
		},
	})
}

// Test_ChangedAfterPlan_IgnoredModels: models kept by ignore_changes are
// planned from the state and written back; a change to any of them after the
// plan, here the second of two sharing an id, stops the update.
func Test_ChangedAfterPlan_IgnoredModels(t *testing.T) {
	testE2E(t)
	rName := "s" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	config := func(name string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_provider" %q {
  provider_id  = "openai_api"
  name         = %q
  upstream_url = %q
  api_key      = "sk-acc-test"
  models       = [{ id = "gpt-4o-mini", input_per_1k = 0.002, output_per_1k = 0.0006 }]
  lifecycle {
    ignore_changes = [models]
  }
}`, rName, name, e2eUpstreamURL())
	}
	setModels := func(rates ...float64) func() error {
		return func() error {
			return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
				models := []api.AgentNetworkProviderModel{}
				for _, rate := range rates {
					models = append(models, api.AgentNetworkProviderModel{Id: "gpt-4o-mini", InputPer1k: rate, OutputPer1k: 0.0006})
				}
				r.Models = &models
			})
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{Config: config(rName), Check: testRecordID(address, &id)},
			{
				PreConfig: func() {
					if err := setModels(0.002, 0.001)(); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName + "-b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address),
					afterPlan(setModels(0.002, 0.005)),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
		},
	})
}
