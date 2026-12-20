//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The acceptance tests below run against the dockerized management server
// started by testEnsureManagementRunning. Bootstrapping the account's gateway
// needs a proxy cluster address, but the server stores that string verbatim
// without validating that a proxy answers there, so a placeholder is enough.
const testProxyAddress = "acc.test.invalid"

// movedProxyAddress is where a replacement test moves the gateway to, so the
// endpoint it allocates is visibly beneath a different address.
const movedProxyAddress = "moved.acc.test.invalid"

// routeMissing reports whether an error is the management server answering that
// it does not serve an endpoint at all.
//
// A 404 arrives in two shapes. A handler's 404 carries a JSON body and reaches
// the caller as a typed error; the router's carries plain text, which the REST
// client cannot unmarshal, so it surfaces as a parse failure naming the status
// instead. Only the second shape means the route is absent, but matching both is
// harmless here: no endpoint this file calls answers a typed 404.
func routeMissing(err error) bool {
	if err == nil {
		return false
	}
	return netbird.IsNotFound(err) || strings.Contains(err.Error(), "error code 404")
}

// testRequireGatewayBootstrap skips when the server does not serve the gateway
// bootstrap endpoint, which a server predating it does not.
//
// The probe is a create with neither address: a server serving the route rejects
// it with a typed 422 for the missing address, one that does not answers the
// router's 404. Nothing is created either way, so this leaves the account alone.
func testRequireGatewayBootstrap(t *testing.T) {
	t.Helper()
	_, err := testAgentNetworkClient().CreateSettings(context.Background(), api.AgentNetworkSettingsCreateRequest{})
	if routeMissing(err) {
		t.Skip("management server predates the Agent Network gateway bootstrap API")
	}
}

// testBootstrapGateway makes sure the account has a gateway, which providers no
// longer create as a side effect: bootstrapping is a settings create of its own.
// Idempotent, so every test that needs an endpoint can call it.
func testBootstrapGateway(t *testing.T) {
	t.Helper()
	c := testAgentNetworkClient()
	if s, err := c.GetSettings(context.Background()); err == nil && s.Endpoint != "" {
		return
	}
	_, err := c.CreateSettings(context.Background(), api.AgentNetworkSettingsCreateRequest{
		ProxyAddress: valPtr(testProxyAddress),
	})
	if routeMissing(err) {
		t.Skip("management server predates the Agent Network gateway bootstrap API")
	}
	if err != nil {
		t.Fatalf("bootstrap the agent network gateway: %v", err)
	}
}

// testReleaseGateway takes the account back to having no gateway, so a bootstrap
// test exercises the create path whatever ran before it. Releasing is refused
// while providers still route through the gateway; a test that finds the account
// in that state has nothing it can do, so it skips.
func testReleaseGateway(t *testing.T) {
	t.Helper()
	c := testAgentNetworkClient()
	s, err := c.GetSettings(context.Background())
	if err != nil {
		if netbird.IsNotFound(err) {
			t.Skip("management server predates the agent-network settings defaults contract")
		}
		t.Fatalf("read agent network settings: %v", err)
	}
	if s.Endpoint == "" {
		return
	}
	if err := c.DeleteSettings(context.Background()); err != nil {
		if routeMissing(err) {
			t.Skip("management server predates the Agent Network gateway bootstrap API")
		}
		t.Skipf("the account's gateway cannot be released: %v", err)
	}
}

func testAgentNetworkClient() *netbird.AgentNetworkAPI {
	return testClient().AgentNetwork
}

func testGetProvider(id string) (*api.AgentNetworkProvider, error) {
	return testAgentNetworkClient().GetProvider(context.Background(), id)
}

func testAgentNetworkProviderResource(rName, name, extraValues, metadataDisabled string) string {
	return fmt.Sprintf(`resource "netbird_agent_network_provider" "%s" {
	provider_id       = "openai_api"
	name              = "%s"
	upstream_url      = "%s"
	api_key           = "sk-acc-test"
	extra_values      = %s
	metadata_disabled = %s
}`, rName, name, e2eUpstreamURL(), extraValues, metadataDisabled)
}

// testAgentNetworkGuardrailResource and testAgentNetworkPolicyResource are the
// minimum a guardrail and a policy need to exist, for tests whose subject is
// something else — a data source read, for instance.
func testAgentNetworkGuardrailResource(rName string) string {
	return fmt.Sprintf(`resource "netbird_agent_network_guardrail" "%[1]s" {
	name        = "%[1]s"
	description = "acceptance test"
	model_allowlist = {
		enabled = true
		models  = ["gpt-4.1"]
	}
	prompt_capture = {
		enabled    = true
		redact_pii = true
	}
}
`, rName)
}

func testAgentNetworkPolicyResource(rName string) string {
	return testAgentNetworkProviderResource(rName, rName+"-provider", `null`, "false") + "\n" +
		testAgentNetworkGuardrailResource(rName) + fmt.Sprintf(`
resource "netbird_agent_network_policy" "%[1]s" {
	name                     = "%[1]s"
	description              = "acceptance test"
	source_groups            = [%[2]q]
	destination_provider_ids = [netbird_agent_network_provider.%[1]s.id]
	guardrail_ids            = [netbird_agent_network_guardrail.%[1]s.id]

	token_limit = {
		enabled        = true
		group_cap      = 1000000
		window_seconds = 86400
	}
}
`, rName, e2eGroupNotAllID())
}

func Test_AgentNetworkProvider_Create(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_provider." + rName
	var createdID string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "true"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "provider_id", "openai_api"),
					resource.TestCheckResourceAttr(rNameFull, "metadata_disabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "extra_values.x-portkey-config", "pc-acc"),
					func(s *terraform.State) error {
						p, err := testGetProvider(s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
						if err != nil {
							return err
						}
						if !p.MetadataDisabled {
							return fmt.Errorf("metadata_disabled not persisted on the management server")
						}
						if p.ExtraValues == nil || (*p.ExtraValues)["x-portkey-config"] != "pc-acc" {
							return fmt.Errorf("extra_values not persisted, found %v", p.ExtraValues)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"api_key"},
			},
			// Import by identity (#209): api_key is never read back, so the import plans to set it, as the import by ID
			// leaves it out of the comparison.
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
		},
	})
}

// Per-model cache rates are optional: the OpenAI-shape cached_input_per_1k and
// the Anthropic-shape cache_read_per_1k/cache_creation_per_1k. They must reach
// the server as the configured value, not silently dropped or coerced to zero.
func Test_AgentNetworkProvider_ModelsCacheRates(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_provider." + rName
	var createdID string

	config := fmt.Sprintf(`resource "netbird_agent_network_provider" "%[1]s" {
	provider_id  = "openai_api"
	name         = "%[1]s"
	upstream_url = %[2]q
	api_key      = "sk-acc-test"

	models = [
		{
			id                    = "gpt-4o-mini"
			input_per_1k          = 0.00015
			output_per_1k         = 0.0006
			cached_input_per_1k   = 0.000075
			cache_read_per_1k     = 0.0003
			cache_creation_per_1k = 0.00375
		},
	]
}`, rName, e2eUpstreamURL())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "models.0.cached_input_per_1k", "0.000075"),
					resource.TestCheckResourceAttr(rNameFull, "models.0.cache_read_per_1k", "0.0003"),
					resource.TestCheckResourceAttr(rNameFull, "models.0.cache_creation_per_1k", "0.00375"),
					func(s *terraform.State) error {
						p, err := testGetProvider(s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
						if err != nil {
							return err
						}
						if len(p.Models) != 1 {
							return fmt.Errorf("expected 1 model, found %d", len(p.Models))
						}
						m := p.Models[0]
						if m.CachedInputPer1k == nil || *m.CachedInputPer1k != 0.000075 {
							return fmt.Errorf("cached_input_per_1k not persisted, found %v", m.CachedInputPer1k)
						}
						if m.CacheReadPer1k == nil || *m.CacheReadPer1k != 0.0003 {
							return fmt.Errorf("cache_read_per_1k not persisted, found %v", m.CacheReadPer1k)
						}
						if m.CacheCreationPer1k == nil || *m.CacheCreationPer1k != 0.00375 {
							return fmt.Errorf("cache_creation_per_1k not persisted, found %v", m.CacheCreationPer1k)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"api_key"},
			},
		},
	})
}

// When a models block omits the cache rates, they are plain Optional, so they
// reach the API as null (absent) and the server stores them as absent. The
// stored nil is what tells the server to inherit NetBird's default rate
// instead of billing that bucket at the input rate.
func Test_AgentNetworkProvider_ModelsOmittedCacheRatesStayAbsent(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_provider." + rName
	var createdID string

	// Only the required per-1k input/output prices are set; none of the three
	// cache rates appear in the config.
	config := fmt.Sprintf(`resource "netbird_agent_network_provider" "%[1]s" {
	provider_id  = "openai_api"
	name         = "%[1]s"
	upstream_url = %[2]q
	api_key      = "sk-acc-test"

	models = [
		{
			id            = "gpt-4o-mini"
			input_per_1k  = 0.00015
			output_per_1k = 0.0006
		},
	]
}`, rName, e2eUpstreamURL())

	checkOmittedRatesAbsent := func(s *terraform.State) error {
		p, err := testGetProvider(s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
		if err != nil {
			return err
		}
		if len(p.Models) != 1 {
			return fmt.Errorf("expected 1 model, found %d", len(p.Models))
		}
		m := p.Models[0]
		if m.CachedInputPer1k != nil {
			return fmt.Errorf("cached_input_per_1k must stay absent on the server, found %v", *m.CachedInputPer1k)
		}
		if m.CacheReadPer1k != nil {
			return fmt.Errorf("cache_read_per_1k must stay absent on the server, found %v", *m.CacheReadPer1k)
		}
		if m.CacheCreationPer1k != nil {
			return fmt.Errorf("cache_creation_per_1k must stay absent on the server, found %v", *m.CacheCreationPer1k)
		}
		return nil
	}

	// A second step re-adds one cache rate to prove the attributes are writable
	// once set (they are Optional, not read-only) and round-trip.
	configWithRate := fmt.Sprintf(`resource "netbird_agent_network_provider" "%[1]s" {
	provider_id  = "openai_api"
	name         = "%[1]s"
	upstream_url = %[2]q
	api_key      = "sk-acc-test"

	models = [
		{
			id                    = "gpt-4o-mini"
			input_per_1k          = 0.00015
			output_per_1k         = 0.0006
			cached_input_per_1k   = 0.000075
		},
	]
}`, rName, e2eUpstreamURL())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					checkOmittedRatesAbsent,
				),
			},
			{
				ResourceName: rName,
				Config:       configWithRate,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "models.0.cached_input_per_1k", "0.000075"),
					func(s *terraform.State) error {
						p, err := testGetProvider(s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
						if err != nil {
							return err
						}
						if len(p.Models) != 1 {
							return fmt.Errorf("expected 1 model, found %d", len(p.Models))
						}
						m := p.Models[0]
						if m.CachedInputPer1k == nil || *m.CachedInputPer1k != 0.000075 {
							return fmt.Errorf("cached_input_per_1k not persisted, found %v", m.CachedInputPer1k)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"api_key"},
			},
		},
	})
}

// The API rebuilds the provider row from the request on update, so any field the
// provider omits is dropped. Changing only the name must not wipe extra_values
// or reset metadata_disabled.
func Test_AgentNetworkProvider_UpdatePreservesExtraValues(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_provider." + rName
	var createdID string

	checkPersisted := func(s *terraform.State) error {
		p, err := testGetProvider(s.RootModule().Resources[rNameFull].Primary.Attributes["id"])
		if err != nil {
			return err
		}
		if p.ExtraValues == nil || (*p.ExtraValues)["x-portkey-config"] != "pc-acc" {
			return fmt.Errorf("extra_values lost on update, found %v", p.ExtraValues)
		}
		if !p.MetadataDisabled {
			return fmt.Errorf("metadata_disabled reset on update")
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "true"),
				Check:        resource.ComposeAggregateTestCheckFunc(checkPersisted),
			},
			{
				// Only the name changes; the other two are left in state.
				ResourceName: rName,
				Config:       testAgentNetworkProviderResource(rName, rName+"-renamed", `{ "x-portkey-config" = "pc-acc" }`, "true"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "name", rName+"-renamed"),
					checkPersisted,
				),
			},
		},
	})
}

// provider_id is mutable server-side, so changing it must update in place. A
// forced replacement would have to delete the provider first, which the server
// refuses while a policy still references it.
func Test_AgentNetworkProvider_ProviderIdUpdatesInPlace(t *testing.T) {
	testE2E(t)
	rName := "anp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_provider." + rName
	var createdID string

	config := func(providerID string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_provider" "%s" {
	provider_id       = "%s"
	name              = "%s"
	upstream_url      = "%s"
	api_key           = "sk-acc-test"
}`, rName, providerID, rName, e2eUpstreamURL())
	}

	var firstID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config("openai_api"),
				Check: resource.ComposeAggregateTestCheckFunc(func(s *terraform.State) error {
					firstID = s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
					return nil
				}),
			},
			{
				ResourceName: rName,
				Config:       config("anthropic_api"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "provider_id", "anthropic_api"),
					func(s *terraform.State) error {
						if got := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]; got != firstID {
							return fmt.Errorf("provider was replaced (id %s -> %s); provider_id should update in place", firstID, got)
						}
						return nil
					},
					func(s *terraform.State) error {
						// The record step 1 created must now carry the new catalog
						// entry, which is what updating in place means on the server.
						p, err := testGetProvider(firstID)
						if err != nil {
							return err
						}
						if p.ProviderId != "anthropic_api" {
							return fmt.Errorf("provider_id not persisted on the management server, found %q", p.ProviderId)
						}
						return nil
					},
				),
			},
		},
	})
}

func Test_AgentNetworkGuardrail_Create(t *testing.T) {
	testE2E(t)
	rName := "ang" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_guardrail." + rName
	var createdID string

	config := func(models string, redactPii string) string {
		return fmt.Sprintf(`resource "netbird_agent_network_guardrail" "%s" {
	name        = "%s"
	description = "acceptance test"
	model_allowlist = {
		enabled = true
		models  = %s
	}
	prompt_capture = {
		enabled    = true
		redact_pii = %s
	}
}`, rName, rName, models, redactPii)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetGuardrail, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config(`["gpt-4.1"]`, "true"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "model_allowlist.models.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "prompt_capture.redact_pii", "true"),
				),
			},
			{
				ResourceName: rName,
				Config:       config(`["gpt-4.1", "o4-mini"]`, "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "model_allowlist.models.#", "2"),
					resource.TestCheckResourceAttr(rNameFull, "prompt_capture.redact_pii", "false"),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
		},
	})
}

func Test_AgentNetworkPolicy_Create(t *testing.T) {
	testE2E(t)
	rName := "anpol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_policy." + rName
	var createdID string

	config := fmt.Sprintf(`
resource "netbird_group" "%[1]s" {
	name = "%[1]s-group"
}

resource "netbird_agent_network_provider" "%[1]s" {
	provider_id       = "openai_api"
	name              = "%[1]s-provider"
	upstream_url      = %[2]q
	api_key           = "sk-acc-test"
}

resource "netbird_agent_network_guardrail" "%[1]s" {
	name = "%[1]s-guardrail"
	model_allowlist = {
		enabled = true
		models  = ["gpt-4.1"]
	}
	prompt_capture = {
		enabled = false
	}
}

resource "netbird_agent_network_policy" "%[1]s" {
	name                     = "%[1]s"
	source_groups            = [netbird_group.%[1]s.id]
	destination_provider_ids = [netbird_agent_network_provider.%[1]s.id]
	guardrail_ids            = [netbird_agent_network_guardrail.%[1]s.id]

	token_limit = {
		enabled        = true
		group_cap      = 1000000
		window_seconds = 86400
	}
}`, rName, e2eUpstreamURL())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetPolicy, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "source_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "destination_provider_ids.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "guardrail_ids.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "token_limit.enabled", "true"),
					resource.TestCheckResourceAttr(rNameFull, "token_limit.group_cap", "1000000"),
					// Not set in config, so it takes the schema default.
					resource.TestCheckResourceAttr(rNameFull, "token_limit.user_cap", "0"),
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
		},
	})
}

// The server rejects an enabled limit whose caps are all zero. That must be
// caught during plan rather than failing partway through an apply.
func Test_AgentNetworkPolicy_EnabledLimitNeedsACap(t *testing.T) {
	testE2E(t)
	rName := "anpol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	config := fmt.Sprintf(`
resource "netbird_group" "%[1]s" {
	name = "%[1]s-group"
}

resource "netbird_agent_network_policy" "%[1]s" {
	name                     = "%[1]s"
	source_groups            = [netbird_group.%[1]s.id]
	destination_provider_ids = ["does-not-matter"]

	token_limit = {
		enabled = true
	}
}`, rName)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				ExpectError:  regexp.MustCompile(`group_cap or user_cap to be greater than 0`),
			},
		},
	})
}

// Required lists must be rejected at plan time when empty.
func Test_AgentNetworkPolicy_EmptySourceGroupsRejected(t *testing.T) {
	testE2E(t)
	rName := "anpol" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	config := fmt.Sprintf(`resource "netbird_agent_network_policy" "%[1]s" {
	name                     = "%[1]s"
	source_groups            = []
	destination_provider_ids = ["does-not-matter"]
}`, rName)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				ExpectError:  regexp.MustCompile(`at least 1 element`),
			},
		},
	})
}

// The settings row is a server-managed singleton and the API replaces every
// mutable field on PUT. Managing only one field must leave the others at their
// existing account values instead of resetting them to the schema defaults.
func Test_AgentNetworkSettings_AdoptsExistingValues(t *testing.T) {
	testE2E(t)
	rName := "ans" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_settings." + rName

	// The account's gateway is bootstrapped with log collection enabled. This
	// resource manages only the retention, so log collection must survive.
	//
	// The provider depends on the settings, not the other way round: the server
	// refuses to release a gateway while providers still route through it, so the
	// gateway has to be created first and destroyed last.
	configDays := func(days int) string {
		return fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	access_log_retention_days = %[3]d
}

resource "netbird_agent_network_provider" "%[1]s" {
	provider_id       = "openai_api"
	name              = "%[1]s-provider"
	upstream_url      = %[2]q
	api_key           = "sk-acc-test"
	depends_on        = [netbird_agent_network_settings.%[1]s]
}`, rName, e2eUpstreamURL(), days)
	}
	config := configDays(45)
	// changeSettings changes the settings through the API, keeping the rest.
	changeSettings := func(change func(*api.AgentNetworkSettingsRequest)) error {
		c := testAgentNetworkClient()
		cur, err := c.GetSettings(context.Background())
		if err != nil {
			return err
		}
		req := api.AgentNetworkSettingsRequest{
			Endpoint: cur.Endpoint, ProxyAddress: cur.ProxyAddress, EnableLogCollection: cur.EnableLogCollection,
			EnablePromptCollection: cur.EnablePromptCollection, RedactPii: cur.RedactPii,
			AccessLogRetentionDays: valOr(cur.AccessLogRetentionDays, 0),
		}
		change(&req)
		_, err = c.UpdateSettings(context.Background(), req)
		return err
	}
	retention := func(want int) error {
		got, err := testAgentNetworkClient().GetSettings(context.Background())
		if err != nil {
			return err
		}
		if got.AccessLogRetentionDays == nil || *got.AccessLogRetentionDays != want {
			return fmt.Errorf("access_log_retention_days on the server: expected %d, found %v", want, got.AccessLogRetentionDays)
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			// The settings resource adopts an existing gateway rather than
			// creating one, so the account needs to have been bootstrapped.
			testBootstrapGateway(t)
			// Normalize the singleton so the assertion does not depend on
			// whatever a previous run left behind. The addresses are echoed
			// because the update requires them unchanged.
			c := testAgentNetworkClient()
			if cur, err := c.GetSettings(context.Background()); err == nil && !cur.EnableLogCollection {
				if _, err := c.UpdateSettings(context.Background(), api.AgentNetworkSettingsRequest{
					Endpoint:               cur.Endpoint,
					ProxyAddress:           cur.ProxyAddress,
					EnableLogCollection:    true,
					AccessLogRetentionDays: 30,
				}); err != nil {
					t.Fatalf("failed to normalize agent-network settings: %v", err)
				}
			}
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "access_log_retention_days", "45"),
					resource.TestCheckResourceAttrSet(rNameFull, "endpoint"),
					// Unmanaged in config, so it must reflect the account value.
					resource.TestCheckResourceAttr(rNameFull, "enable_log_collection", "true"),
					func(s *terraform.State) error {
						got, err := testAgentNetworkClient().GetSettings(context.Background())
						if err != nil {
							return err
						}
						if !got.EnableLogCollection {
							return fmt.Errorf("enable_log_collection was clobbered to false by an unrelated settings apply")
						}
						if got.AccessLogRetentionDays == nil || *got.AccessLogRetentionDays != 45 {
							return fmt.Errorf("access_log_retention_days not applied, found %v", got.AccessLogRetentionDays)
						}
						return nil
					},
				),
			},
			// A setting the configuration leaves out changes on the server
			// between plan and apply: the apply stops and writes nothing.
			{
				Config: configDays(60),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					afterPlan(func() error {
						return changeSettings(func(r *api.AgentNetworkSettingsRequest) { r.EnablePromptCollection = !r.EnablePromptCollection })
					}),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
			// The retention the plan changes, changed to a third value on the
			// server: writing the planned one would discard it.
			{
				PreConfig: func() {
					if err := retention(45); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: configDays(60),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					afterPlan(func() error {
						return changeSettings(func(r *api.AgentNetworkSettingsRequest) { r.AccessLogRetentionDays = 70 })
					}),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
			// The server already holds the planned retention: it applies.
			{
				PreConfig: func() {
					if err := retention(70); err != nil {
						t.Fatalf("the stopped update wrote: %v", err)
					}
				},
				Config: configDays(60),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					afterPlan(func() error {
						return changeSettings(func(r *api.AgentNetworkSettingsRequest) { r.AccessLogRetentionDays = 60 })
					}),
				}},
				Check: func(*terraform.State) error { return retention(60) },
			},
		},
	})
}

// Test_AgentNetworkSettings_BootstrapViaProxyAddress covers the bootstrap path:
// a settings resource carrying `proxy_address` creates the account's gateway,
// allocating an endpoint one label beneath that cluster. Nothing else bootstraps
// an account, so the gateway is released first and the create path is what runs,
// whatever ran before this test.
func Test_AgentNetworkSettings_BootstrapViaProxyAddress(t *testing.T) {
	testE2E(t)
	rName := "ansboot" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_settings." + rName

	config := fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	proxy_address         = "%[2]s"
	enable_log_collection = true
	redact_pii            = true
}`, rName, testProxyAddress)

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			testRequireGatewayBootstrap(t)
			testReleaseGateway(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "proxy_address", testProxyAddress),
					// An endpoint beneath a shared cluster, so not dedicated.
					resource.TestCheckResourceAttr(rNameFull, "dedicated", "false"),
					resource.TestMatchResourceAttr(rNameFull, "endpoint",
						regexp.MustCompile(`^[^.]+\.`+regexp.QuoteMeta(testProxyAddress)+`$`)),
					resource.TestCheckResourceAttr(rNameFull, "enable_log_collection", "true"),
					resource.TestCheckResourceAttr(rNameFull, "redact_pii", "true"),
					func(s *terraform.State) error {
						got, err := testAgentNetworkClient().GetSettings(context.Background())
						if err != nil {
							return err
						}
						if got.ProxyAddress != testProxyAddress {
							return fmt.Errorf("proxy address not pinned by the bootstrap, found %q", got.ProxyAddress)
						}
						if got.Endpoint == "" {
							return fmt.Errorf("account still reads as unbootstrapped after the settings apply")
						}
						attrs := s.RootModule().Resources[rNameFull].Primary.Attributes
						if attrs["endpoint"] != got.Endpoint {
							return fmt.Errorf("endpoint mismatch: state %q, API %q", attrs["endpoint"], got.Endpoint)
						}
						return nil
					},
				),
			},
			{
				// The addresses are assigned once, so a configured change is a
				// replacement: the gateway is released and a new endpoint
				// allocated beneath the address that was asked for. Applied
				// rather than planned only, because the release is the half that
				// can fail.
				ResourceName: rName,
				Config: fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	proxy_address         = "%[2]s"
	enable_log_collection = true
	redact_pii            = true
}`, rName, movedProxyAddress),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "proxy_address", movedProxyAddress),
					resource.TestMatchResourceAttr(rNameFull, "endpoint",
						regexp.MustCompile(`^[^.]+\.`+regexp.QuoteMeta(movedProxyAddress)+`$`)),
					func(s *terraform.State) error {
						got, err := testAgentNetworkClient().GetSettings(context.Background())
						if err != nil {
							return err
						}
						if got.ProxyAddress != movedProxyAddress {
							return fmt.Errorf("management still serves from %q after the replacement", got.ProxyAddress)
						}
						return nil
					},
				),
			},
		},
	})
}

// An address interpolated from a resource that is itself being replaced is
// unknown at plan time even when it resolves to the same string. That must not
// replace the gateway: releasing it allocates a new endpoint beneath the cluster,
// silently moving the hostname agents call while the address never changed.
//
// terraform_data stands in for any such resource: triggers_replace forces it to
// be replaced while its output stays the value it was given.
func Test_AgentNetworkSettings_UnknownAddressDoesNotReplace(t *testing.T) {
	testE2E(t)
	rName := "ansunk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_settings." + rName

	config := func(trigger string) string {
		return fmt.Sprintf(`
resource "terraform_data" "%[1]s" {
	input            = %[2]q
	triggers_replace = %[3]q
}

resource "netbird_agent_network_settings" "%[1]s" {
	proxy_address = terraform_data.%[1]s.output
}`, rName, testProxyAddress, trigger)
	}

	var bootstrapped string
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			testRequireGatewayBootstrap(t)
			testReleaseGateway(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       config("first"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "proxy_address", testProxyAddress),
					func(s *terraform.State) error {
						bootstrapped = s.RootModule().Resources[rNameFull].Primary.Attributes["endpoint"]
						if bootstrapped == "" {
							return fmt.Errorf("no endpoint recorded after the bootstrap")
						}
						return nil
					},
				),
			},
			{
				// The trigger changes, so terraform_data is replaced and its
				// output is unknown while planning. The address it resolves to is
				// the same, so the gateway has to survive.
				ResourceName: rName,
				Config:       config("second"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						got := s.RootModule().Resources[rNameFull].Primary.Attributes["endpoint"]
						if got != bootstrapped {
							return fmt.Errorf("the gateway was reallocated: endpoint was %q, now %q", bootstrapped, got)
						}
						current, err := testAgentNetworkClient().GetSettings(context.Background())
						if err != nil {
							return err
						}
						if current.Endpoint != bootstrapped {
							return fmt.Errorf("management holds endpoint %q, expected the original %q", current.Endpoint, bootstrapped)
						}
						return nil
					},
				),
			},
		},
	})
}

// The two addresses are mutually exclusive, and saying so at plan time names the
// real problem instead of letting the apply report a missing bootstrap address.
func Test_AgentNetworkSettings_BothAddressesRejected(t *testing.T) {
	testE2E(t)
	rName := "ansboth" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config: fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	endpoint      = "gw.acc.test.invalid"
	proxy_address = "acc.test.invalid"
}`, rName),
				ExpectError: regexp.MustCompile(`(?s)Invalid Attribute Combination|cannot be specified when`),
			},
		},
	})
}

// The server stores an address lowercased and trimmed, so a configured value that
// is not already in that shape has to be refused rather than applied and then
// reported back differently.
func Test_AgentNetworkSettings_AddressMustBeNormalized(t *testing.T) {
	testE2E(t)
	rName := "ansnorm" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config: fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	proxy_address = "Acc.Test.INVALID"
}`, rName),
				ExpectError: regexp.MustCompile(`must be a lowercase hostname`),
			},
		},
	})
}

// A gateway can also be claimed by hostname, which makes it dedicated: the proxy
// at that address is the account's gateway, so endpoint and proxy_address are the
// same. Only reachable on an account with no gateway yet.
func Test_AgentNetworkSettings_BootstrapDedicatedEndpoint(t *testing.T) {
	testE2E(t)
	rName := "ansded" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_agent_network_settings." + rName
	endpoint := rName + ".acc.test.invalid"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			testRequireGatewayBootstrap(t)
			testReleaseGateway(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config: fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	endpoint = "%[2]s"
}`, rName, endpoint),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "endpoint", endpoint),
					// A claimed hostname is served by a proxy declaring exactly
					// that address, so the two addresses coincide.
					resource.TestCheckResourceAttr(rNameFull, "proxy_address", endpoint),
					resource.TestCheckResourceAttr(rNameFull, "dedicated", "true"),
					func(s *terraform.State) error {
						got, err := testAgentNetworkClient().GetSettings(context.Background())
						if err != nil {
							return err
						}
						if got.Endpoint != endpoint || got.ProxyAddress != endpoint {
							return fmt.Errorf("management holds endpoint %q / proxy address %q, expected both to be %q",
								got.Endpoint, got.ProxyAddress, endpoint)
						}
						if !got.Dedicated {
							return fmt.Errorf("a self-addressed gateway should report dedicated")
						}
						return nil
					},
				),
			},
		},
	})
}

// Bootstrapping needs one of the two addresses. Without either, the apply has to
// say so rather than reach an API that would refuse it.
func Test_AgentNetworkSettings_BootstrapRequiresAnAddress(t *testing.T) {
	testE2E(t)
	rName := "ansreq" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testEnsureManagementRunning(t)
			testRequireGatewayBootstrap(t)
			testReleaseGateway(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config: fmt.Sprintf(`
resource "netbird_agent_network_settings" "%[1]s" {
	enable_log_collection = true
}`, rName),
				ExpectError: regexp.MustCompile(`Agent Network not bootstrapped`),
			},
		},
	})
}

// NetBird keeps only the first model with an id, so a repeated id is refused at
// plan time rather than applied and then read back in another order.
func Test_AgentNetworkProvider_DuplicateModelIDsRejected(t *testing.T) {
	testE2E(t)
	rName := "anpdup" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`resource "netbird_agent_network_provider" "%[1]s" {
	provider_id  = "openai_api"
	name         = "%[1]s"
	upstream_url = %[2]q
	api_key      = "sk-acc-test"

	models = [
		{ id = "gpt-4o-mini", input_per_1k = 0.002, output_per_1k = 0.002 },
		{ id = "gpt-4o-mini", input_per_1k = 0.001, output_per_1k = 0.001 },
	]
}`, rName, e2eUpstreamURL()),
				ExpectError: regexp.MustCompile(`Duplicate model id`),
			},
		},
	})
}

// NetBird stores extra_values keys as written, so two keys that differ only in
// Unicode normalization can coexist there while Terraform folds them into one.
// Importing such a provider fails and names the attribute instead of keeping
// either value.
func Test_AgentNetworkProvider_ExtraValuesNFCCollisionRefusedOnRead(t *testing.T) {
	testE2E(t)
	testEnsureManagementRunning(t)
	rName := "anpnfc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	c := testAgentNetworkClient()
	p, err := c.CreateProvider(context.Background(), api.AgentNetworkProviderRequest{
		ProviderId:  "openai_api",
		Name:        rName,
		UpstreamUrl: e2eUpstreamURL(),
		ApiKey:      valPtr("sk-acc-test"),
		ExtraValues: &map[string]string{"caf\u00e9": "a", "cafe\u0301": "b"},
	})
	if err != nil {
		t.Fatalf("create provider: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteProvider(context.Background(), p.Id) })
	if p.ExtraValues == nil || len(*p.ExtraValues) != 2 {
		t.Fatalf("expected the server to keep both keys as written, found %v", p.ExtraValues)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`data "netbird_agent_network_provider" "%s" {
	id = %q
}`, rName, p.Id),
				ExpectError: regexp.MustCompile(`(?s)Ambiguous extra_values keys`),
			},
			{
				Config:        testAgentNetworkProviderResource(rName, rName, "{}", "false"),
				ResourceName:  "netbird_agent_network_provider." + rName,
				ImportState:   true,
				ImportStateId: p.Id,
				ExpectError:   regexp.MustCompile(`(?s)Ambiguous extra_values keys`),
			},
		},
	})
}

// models left out of the configuration keep what the server has on an
// unrelated update: NetBird reads an omitted list as empty, so the update has
// to send the live list. Duplicates seeded outside Terraform stay as they
// are, in their order (the first is the one NetBird uses).
func Test_AgentNetworkProvider_OmittedModelsKeptOnUpdate(t *testing.T) {
	testE2E(t)
	rName := "anpkeep" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string
	seeded := []api.AgentNetworkProviderModel{
		{Id: "gpt-4o-mini", InputPer1k: 0.002, OutputPer1k: 0.002},
		{Id: "gpt-4o-mini", InputPer1k: 0.001, OutputPer1k: 0.001},
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{
				Config: testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "false"),
				Check:  testRecordID(address, &id),
			},
			{
				PreConfig: func() {
					if err := testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) { r.Models = &seeded }); err != nil {
						t.Fatal(err)
					}
				},
				Config: testAgentNetworkProviderResource(rName, rName+"-renamed", `{ "x-portkey-config" = "pc-acc" }`, "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "name", rName+"-renamed"),
					resource.TestCheckResourceAttr(address, "models.#", "2"),
					resource.TestCheckResourceAttr(address, "models.0.input_per_1k", "0.002"),
					resource.TestCheckResourceAttr(address, "models.1.input_per_1k", "0.001"),
					func(*terraform.State) error {
						p, err := testGetProvider(id)
						if err != nil {
							return err
						}
						if len(p.Models) != 2 || p.Models[0].InputPer1k != 0.002 || p.Models[1].InputPer1k != 0.001 {
							return fmt.Errorf("expected the seeded models kept in their order, found %+v", p.Models)
						}
						return nil
					},
				),
			},
			{
				// The guard compares the first model per id, the one NetBird
				// uses; a change after the plan to the second, which the
				// update would send back as read, still stops it, as the
				// result would differ from the plan.
				Config: testAgentNetworkProviderResource(rName, rName+"-again", `{ "x-portkey-config" = "pc-acc" }`, "false"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					afterPlan(func() error {
						return testUpdateProvider(id, func(r *api.AgentNetworkProviderRequest) {
							r.Models = &[]api.AgentNetworkProviderModel{seeded[0], {Id: "gpt-4o-mini", InputPer1k: 0.005, OutputPer1k: 0.005}}
						})
					}),
				}},
				ExpectError: regexp.MustCompile(`(?i)changed\s+after\s+the\s+plan`),
			},
		},
	})
}

// NetBird stores an empty extra_values map as absent, and drops values that
// are empty after trimming. A configured {} reads back as {}, on create and
// on update, and a value NetBird would drop or trim is refused at plan time.
func Test_AgentNetworkProvider_EmptyExtraValues(t *testing.T) {
	testE2E(t)
	rName := "anpempty" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_agent_network_provider." + rName
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testAgentNetworkClient().GetProvider, &id),
		Steps: []resource.TestStep{
			{
				Config:      testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = " " }`, "false"),
				ExpectError: regexp.MustCompile(`(?s)extra_values.*(empty|whitespace)`),
			},
			{
				Config:      testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = " pc-acc" }`, "false"),
				ExpectError: regexp.MustCompile(`(?s)extra_values.*(empty|whitespace)`),
			},
			{
				Config: testAgentNetworkProviderResource(rName, rName, "{}", "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckResourceAttr(address, "extra_values.%", "0"),
				),
			},
			{
				Config: testAgentNetworkProviderResource(rName, rName, `{ "x-portkey-config" = "pc-acc" }`, "false"),
				Check:  resource.TestCheckResourceAttr(address, "extra_values.x-portkey-config", "pc-acc"),
			},
			{
				Config: testAgentNetworkProviderResource(rName, rName, "{}", "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "extra_values.%", "0"),
					func(*terraform.State) error {
						p, err := testGetProvider(id)
						if err != nil {
							return err
						}
						if p.ExtraValues != nil && len(*p.ExtraValues) != 0 {
							return fmt.Errorf("expected no extra values on the server, found %v", *p.ExtraValues)
						}
						return nil
					},
				),
			},
			{
				// With no prior value, the absent map reads as null, not {}.
				Config:       testAgentNetworkProviderResource(rName, rName, "{}", "false"),
				ResourceName: address,
				ImportState:  true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected 1 imported instance, found %d", len(states))
					}
					if n, ok := states[0].Attributes["extra_values.%"]; ok {
						return fmt.Errorf("expected extra_values null after import, found a map with %s entries", n)
					}
					return nil
				},
			},
		},
	})
}
