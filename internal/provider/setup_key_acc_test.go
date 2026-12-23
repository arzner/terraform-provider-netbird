//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_SetupKey_Create(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_setup_key." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testSetupKeyResource(rName, `1800`, `reusable`, `false`, `[]`, `false`, `false`, `0`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttrSet(rNameFull, "expires"),
					resource.TestCheckResourceAttrSet(rNameFull, "key"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "expiry_seconds", "1800"),
					resource.TestCheckResourceAttr(rNameFull, "type", "reusable"),
					resource.TestCheckResourceAttr(rNameFull, "allow_extra_dns_labels", "false"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "ephemeral", "false"),
					resource.TestCheckResourceAttr(rNameFull, "revoked", "false"),
					resource.TestCheckResourceAttr(rNameFull, "usage_limit", "0"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						sk, err := testClient().SetupKeys.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name":                   {rName, sk.Name},
							"type":                   {"reusable", sk.Type},
							"allow_extra_dns_labels": {false, sk.AllowExtraDnsLabels},
							"auto_groups.#":          {int(0), len(sk.AutoGroups)},
							"ephemeral":              {false, sk.Ephemeral},
							"revoked":                {false, sk.Revoked},
							"usage_limit":            {int(0), sk.UsageLimit},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				// Neither of these can be read back. The plaintext key is
				// returned once, at creation. expiry_seconds is never returned
				// at all: the API reports an absolute expiry date and no
				// creation date, so the lifetime the key was created with
				// cannot be recovered from it.
				ImportStateVerifyIgnore: []string{"key", "expiry_seconds"},
			},
			// Import by identity (#209): expiry_seconds is never read back: an imported key adopts it with one no-op update, as the import by ID
			// leaves it out of the comparison.
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
		},
	})
}

func Test_SetupKey_Update_Groups(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_setup_key." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testSetupKeyResource(rName, `1800`, `one-off`, `true`, `[]`, `true`, `false`, `1`),
				Check:        resource.TestCheckResourceAttrSet(rNameFull, "id"),
			},
			{
				ResourceName: rName,
				Config:       testSetupKeyResource(rName, `1800`, `one-off`, `true`, fmt.Sprintf("[%q]", e2eGroupNotAllID()), `true`, `false`, `1`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttrSet(rNameFull, "expires"),
					resource.TestCheckResourceAttrSet(rNameFull, "key"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "expiry_seconds", "1800"),
					resource.TestCheckResourceAttr(rNameFull, "type", "one-off"),
					resource.TestCheckResourceAttr(rNameFull, "allow_extra_dns_labels", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.0", e2eGroupNotAllID()),
					resource.TestCheckResourceAttr(rNameFull, "ephemeral", "true"),
					resource.TestCheckResourceAttr(rNameFull, "revoked", "false"),
					resource.TestCheckResourceAttr(rNameFull, "usage_limit", "1"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						sk, err := testClient().SetupKeys.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name":                   {rName, sk.Name},
							"type":                   {"one-off", sk.Type},
							"allow_extra_dns_labels": {true, sk.AllowExtraDnsLabels},
							"auto_groups.#":          {int(1), len(sk.AutoGroups)},
							"auto_groups.0":          {e2eGroupNotAllID(), sk.AutoGroups[0]},
							"ephemeral":              {true, sk.Ephemeral},
							"revoked":                {false, sk.Revoked},
							"usage_limit":            {int(1), sk.UsageLimit},
						})
					},
				),
			},
		},
	})
}

// Test_SetupKey_Update_Groups_AddRemove covers what a user actually does to a
// setup key after creating it: attach groups, attach more, take some away, take
// them all away. The pre-existing group test only ever went from no groups to
// one group, so nothing asserted that removal reaches the server, that more than
// one group is handled, or — the part that was reported broken — that any of it
// is an update rather than a replacement.
//
// Each step requires Terraform to have planned an in-place update, which is the
// assertion that reports the reported bug: a replaced setup key is a different
// secret, so every peer still holding the old one stops being able to register.
// The ID is checked as well, since a plan can be right and the apply still wrong.
//
// The key deliberately leaves usage_limit unset, which is the only way to write
// a one-off key: the server fixes the limit of a one-off key at 1 and ignores
// what the request asked for.
func Test_SetupKey_Update_Groups_AddRemove(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_setup_key." + rName
	groupA, groupB := "netbird_group."+rName+"a", "netbird_group."+rName+"b"
	var createdID string
	// Same ID, asserted at every step after the first.
	sameKey := func() resource.TestCheckFunc {
		return resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID)
	}
	// groupsAre reads the wanted IDs out of state rather than taking them as
	// literals, because the groups are created by the same configuration and
	// their IDs are not known until it has been applied.
	groupsAre := func(addresses ...string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			want := make([]string, 0, len(addresses))
			for _, a := range addresses {
				rs, ok := s.RootModule().Resources[a]
				if !ok {
					return fmt.Errorf("%s is not in state", a)
				}
				want = append(want, rs.Primary.Attributes["id"])
			}
			sk, err := testClient().SetupKeys.Get(context.Background(), createdID)
			if err != nil {
				return err
			}
			if len(sk.AutoGroups) != len(want) {
				return fmt.Errorf("management has %d auto groups %v, expected %d", len(sk.AutoGroups), sk.AutoGroups, len(want))
			}
			for _, id := range want {
				if !slices.Contains(sk.AutoGroups, id) {
					return fmt.Errorf("group %s missing from auto groups %v", id, sk.AutoGroups)
				}
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &createdID),
		Steps: []resource.TestStep{
			{
				Config: testSetupKeyWithGroups(rName, `[]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "0"),
					// The server pins a one-off key to a single use whatever
					// the request said, so this is the server's value rather
					// than a configured one.
					resource.TestCheckResourceAttr(rNameFull, "usage_limit", "1"),
				),
			},
			{
				Config:           testSetupKeyWithGroups(rName, fmt.Sprintf("[%s.id]", groupA)),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					sameKey(),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					resource.TestCheckResourceAttrPair(rNameFull, "auto_groups.0", groupA, "id"),
					groupsAre(groupA),
				),
			},
			{
				Config:           testSetupKeyWithGroups(rName, fmt.Sprintf("[%s.id, %s.id]", groupA, groupB)),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					sameKey(),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "2"),
					groupsAre(groupA, groupB),
				),
			},
			{
				Config:           testSetupKeyWithGroups(rName, fmt.Sprintf("[%s.id]", groupB)),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					sameKey(),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					resource.TestCheckResourceAttrPair(rNameFull, "auto_groups.0", groupB, "id"),
					groupsAre(groupB),
				),
			},
			{
				Config:           testSetupKeyWithGroups(rName, `[]`),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					sameKey(),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "0"),
					groupsAre(),
				),
			},
		},
	})
}

// testSetupKeyWithGroups builds a one-off key alongside the two groups it
// attaches. They are created here rather than taken from the fixtures because
// the account's "All" group cannot be attached to a setup key at all — the
// server refuses it — which leaves only one fixture group to work with.
func testSetupKeyWithGroups(rName, groups string) string {
	return fmt.Sprintf(`resource "netbird_group" "%[1]sa" {
  name  = "%[1]sa"
  peers = []
}

resource "netbird_group" "%[1]sb" {
  name  = "%[1]sb"
  peers = []
}

resource "netbird_setup_key" "%[1]s" {
  name           = "%[1]s"
  expiry_seconds = 1800
  type           = "one-off"
  auto_groups    = %[2]s
}
`, rName, groups)
}

func Test_SetupKey_Update_Revoke(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_setup_key." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testSetupKeyResource(rName, `3600`, `reusable`, `false`, `[]`, `false`, `false`, `10`),
				Check:        resource.TestCheckResourceAttrSet(rNameFull, "id"),
			},
			{
				ResourceName: rName,
				Config:       testSetupKeyResource(rName, `3600`, `reusable`, `false`, `[]`, `false`, `true`, `10`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttrSet(rNameFull, "expires"),
					resource.TestCheckResourceAttrSet(rNameFull, "key"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "expiry_seconds", "3600"),
					resource.TestCheckResourceAttr(rNameFull, "type", "reusable"),
					resource.TestCheckResourceAttr(rNameFull, "allow_extra_dns_labels", "false"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "0"),
					resource.TestCheckResourceAttr(rNameFull, "ephemeral", "false"),
					resource.TestCheckResourceAttr(rNameFull, "revoked", "true"),
					resource.TestCheckResourceAttr(rNameFull, "usage_limit", "10"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						sk, err := testClient().SetupKeys.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name":                   {rName, sk.Name},
							"type":                   {"reusable", sk.Type},
							"allow_extra_dns_labels": {false, sk.AllowExtraDnsLabels},
							"auto_groups.#":          {int(0), len(sk.AutoGroups)},
							"ephemeral":              {false, sk.Ephemeral},
							"revoked":                {true, sk.Revoked},
							"usage_limit":            {int(10), sk.UsageLimit},
						})
					},
				),
			},
		},
	})
}

// testSetupKeyResourceNoLimit omits usage_limit, and with it the optional flags
// and groups the test using it does not involve. A one-off key has to be
// written this way: the server decides its usage limit, so naming one in the
// configuration either contradicts the server or repeats it.
func testSetupKeyResourceNoLimit(rName, skType string) string {
	return fmt.Sprintf(`resource "netbird_setup_key" "%[1]s" {
  name           = "%[1]s"
  expiry_seconds = 1800
  type           = "%[2]s"
  auto_groups    = []
}
`, rName, skType)
}

func testSetupKeyResource(rName, expiry, skType, allowExtraDNS, groups, ephemeral, revoked, usageLimit string) string {
	return fmt.Sprintf(`resource "netbird_setup_key" "%s" {
  name                   = "%s"
  expiry_seconds         = %s
  type                   = "%s"
  allow_extra_dns_labels = %s
  auto_groups            = %s
  ephemeral              = %s
  revoked                = %s
  usage_limit            = %s
}
`, rName, rName, expiry, skType, allowExtraDNS, groups, ephemeral, revoked, usageLimit)
}

// Test_SetupKey_CreateRevoked: NetBird ignores revoked on create, so a key
// configured as revoked is revoked by an update in the same apply (#192). It
// used to be created usable while the apply failed with an inconsistent
// result.
func Test_SetupKey_CreateRevoked(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	var keyID string
	config := fmt.Sprintf(`resource "netbird_setup_key" %[1]q {
  name           = %[1]q
  type           = "reusable"
  expiry_seconds = 86400
  revoked        = true
  auto_groups    = [%[2]q]
}
`, rName, e2eGroupNotAllID())
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &keyID),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &keyID),
					resource.TestCheckResourceAttr(address, "revoked", "true"),
					resource.TestCheckResourceAttrSet(address, "key"),
					func(*terraform.State) error {
						key, err := testClient().SetupKeys.Get(context.Background(), keyID)
						if err != nil {
							return err
						}
						if !key.Revoked || key.Valid || len(key.AutoGroups) != 1 || key.AutoGroups[0] != e2eGroupNotAllID() {
							return fmt.Errorf("the server holds revoked %t, valid %t, auto groups %v", key.Revoked, key.Valid, key.AutoGroups)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"key", "expiry_seconds"},
			},
		},
	})
}

// setupKeyFaultProxy stands between the provider and NetBird. It records the
// key value of the last create, and per step it can assign groups to the key
// right after the create (assign, or the group not named All), refuse the
// next update, or apply the next update and lose its answer. A fault can
// name several of group, refuse and lose.
type setupKeyFaultProxy struct {
	*httptest.Server
	mu       sync.Mutex
	fault    string
	assign   []string
	createID string
	secret   string
}

func newSetupKeyFaultProxy(t *testing.T, target string) *setupKeyFaultProxy {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	p := &setupKeyFaultProxy{}
	forward := httputil.NewSingleHostReverseProxy(u)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		fault := p.fault
		p.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/setup-keys":
			rec := httptest.NewRecorder()
			forward.ServeHTTP(rec, r)
			var created struct{ Id, Key string }
			if rec.Code == http.StatusOK && json.Unmarshal(rec.Body.Bytes(), &created) == nil {
				p.mu.Lock()
				p.createID, p.secret = created.Id, created.Key
				p.mu.Unlock()
				if strings.Contains(fault, "group") {
					groups := []string{e2eGroupNotAllID()}
					p.mu.Lock()
					if p.assign != nil {
						groups = p.assign
					}
					p.mu.Unlock()
					if _, err := testClient().SetupKeys.Update(r.Context(), created.Id, api.SetupKeyRequest{AutoGroups: groups}); err != nil {
						t.Errorf("assigning a group after the create: %v", err)
					}
				}
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/setup-keys/") && (strings.Contains(fault, "refuse") || strings.Contains(fault, "lose")):
			p.mu.Lock()
			p.fault = ""
			p.mu.Unlock()
			if strings.Contains(fault, "lose") {
				forward.ServeHTTP(httptest.NewRecorder(), r)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"message":"injected-fault","code":502}`)
			return
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *setupKeyFaultProxy) inject(fault string) func() {
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.fault = fault
	}
}

// checkKey compares the state's key with the value the create returned,
// without printing either.
func (p *setupKeyFaultProxy) checkKey(address string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.secret == "" || s.RootModule().Resources[address].Primary.Attributes["key"] != p.secret {
			return fmt.Errorf("%s: the key in the state differs from the one the create returned", address)
		}
		return nil
	}
}

// checkSetupKeyRevokedOnServer checks that NetBird holds the key the create
// made revoked, with groups in this order.
func checkSetupKeyRevokedOnServer(id *string, groups ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		key, err := testClient().SetupKeys.Get(context.Background(), *id)
		if err != nil {
			return err
		}
		if !key.Revoked || !slices.Equal(key.AutoGroups, groups) && len(key.AutoGroups)+len(groups) > 0 {
			return fmt.Errorf("the server holds key %s revoked %t with auto groups %v, want it revoked with %v", *id, key.Revoked, key.AutoGroups, groups)
		}
		return nil
	}
}

// Test_SetupKey_CreateRevokedFaults: revoking a key created with
// revoked = true keeps a group assigned between the create and the revoke,
// takes a lost update answer for the revocation it was, and when NetBird
// refuses the revocation records the usable key, fails, and replaces the key
// in the next apply (#192).
func Test_SetupKey_CreateRevokedFaults(t *testing.T) {
	env := testE2E(t)
	proxy := newSetupKeyFaultProxy(t, env.ManagementURL)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	config := fmt.Sprintf(`provider "netbird" {
  management_url = %[1]q
}

resource "netbird_setup_key" %[2]q {
  name           = %[2]q
  type           = "reusable"
  expiry_seconds = 86400
  revoked        = true
}
`, proxy.URL, rName)
	run := func(t *testing.T, steps ...resource.TestStep) {
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy: func(s *terraform.State) error {
				return testCheckGone(testClient().SetupKeys.Get, &proxy.createID)(s)
			},
			Steps: steps,
		})
	}
	t.Run("group assigned between create and revoke", func(t *testing.T) {
		run(t, resource.TestStep{
			PreConfig: proxy.inject("group"),
			Config:    config,
			Check: resource.ComposeAggregateTestCheckFunc(
				proxy.checkKey(address),
				resource.TestCheckResourceAttr(address, "revoked", "true"),
				resource.TestCheckResourceAttr(address, "auto_groups.#", "1"),
				resource.TestCheckResourceAttr(address, "auto_groups.0", e2eGroupNotAllID()),
				checkSetupKeyRevokedOnServer(&proxy.createID, e2eGroupNotAllID()),
			),
		})
	})
	t.Run("update answer lost", func(t *testing.T) {
		run(t, resource.TestStep{
			PreConfig: proxy.inject("lose"),
			Config:    config,
			Check: resource.ComposeAggregateTestCheckFunc(
				proxy.checkKey(address),
				resource.TestCheckResourceAttr(address, "revoked", "true"),
				checkSetupKeyRevokedOnServer(&proxy.createID),
			),
		})
	})
	t.Run("update refused", func(t *testing.T) {
		var refusedID, refusedKey string
		run(t,
			resource.TestStep{
				PreConfig:   proxy.inject("refuse"),
				Config:      config,
				ExpectError: regexp.MustCompile(`(?s)Setup key created but not revoked.*is\s+not\s+revoked`),
			},
			resource.TestStep{
				PreConfig: func() {
					proxy.mu.Lock()
					defer proxy.mu.Unlock()
					refusedID, refusedKey = proxy.createID, proxy.secret
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					setupKeyRecordedUnrevoked{address: address, id: &refusedID, key: &refusedKey},
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					proxy.checkKey(address),
					resource.TestCheckResourceAttr(address, "revoked", "true"),
					checkSetupKeyRevokedOnServer(&proxy.createID),
					func(*terraform.State) error {
						if proxy.createID == refusedID {
							return fmt.Errorf("the refused key %s was not replaced", refusedID)
						}
						return testCheckGone(testClient().SetupKeys.Get, &refusedID)(nil)
					},
				),
			},
		)
	})
}

// Test_SetupKey_CreateRevokedOrderRecord (#76): a key created with revoked =
// true is revoked by an update right after the create, and the order record
// follows the key that update answered, or the read back after a lost
// answer, not the create's answer. So a later update planned without a
// refresh goes through after a group assigned between the create and the
// revoke. Groups NetBird reordered there leave the state in another order
// than NetBird, which no record backs (#254), so such an update asks for a
// refresh and changes nothing, also after a lost answer of the revoke.
func Test_SetupKey_CreateRevokedOrderRecord(t *testing.T) {
	env := testE2E(t)
	proxy := newSetupKeyFaultProxy(t, env.ManagementURL)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	a, b := ids[0], ids[1]
	address := "netbird_setup_key." + rName
	config := func(groups ...string) string {
		list := "" // left out: the groups NetBird holds
		if groups != nil {
			list = `auto_groups    = ["` + strings.Join(groups, `", "`) + `"]`
		}
		return fmt.Sprintf(`provider "netbird" {
  management_url = %[1]q
}

resource "netbird_setup_key" %[2]q {
  name           = %[2]q
  type           = "reusable"
  expiry_seconds = 86400
  revoked        = true
  %[3]s
}
`, proxy.URL, rName, list)
	}
	for name, tc := range map[string]struct {
		fault          string
		assign, create []string // assigned after the create; configured
		held, then     []string // held after the apply; configured next
		refused        bool     // the next update asks for a refresh
	}{
		"group assigned between create and revoke": {fault: "group", assign: []string{a}, held: []string{a}, then: []string{b}},
		"reordered between create and revoke":      {fault: "group", create: []string{b, a}, assign: []string{a, b}, held: []string{a, b}, then: []string{b}, refused: true},
		"revoke answer lost, reordered":            {fault: "group lose", create: []string{b, a}, assign: []string{a, b}, held: []string{a, b}, then: []string{b}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			next := resource.TestStep{
				Config: config(tc.then...),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "revoked", "true"),
					checkSetupKeyRevokedOnServer(&proxy.createID, tc.then...),
				),
			}
			if tc.refused {
				next = resource.TestStep{Config: config(tc.then...), ExpectError: regexp.MustCompile(`Setup key not recorded`)}
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy: func(s *terraform.State) error {
					return testCheckGone(testClient().SetupKeys.Get, &proxy.createID)(s)
				},
				AdditionalCLIOptions: &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps: []resource.TestStep{
					{
						PreConfig: func() {
							proxy.inject(tc.fault)()
							proxy.mu.Lock()
							proxy.assign = tc.assign
							proxy.mu.Unlock()
						},
						Config: config(tc.create...),
						Check: resource.ComposeAggregateTestCheckFunc(
							resource.TestCheckResourceAttr(address, "revoked", "true"),
							checkSetupKeyRevokedOnServer(&proxy.createID, tc.held...),
						),
					},
					next,
				},
			})
		})
	}
}

// setupKeyRecordedUnrevoked checks that the state holds the key whose
// revocation NetBird refused, with its ID, its key value and revoked = false,
// and that Terraform plans to replace it.
type setupKeyRecordedUnrevoked struct {
	address string
	id, key *string
}

func (c setupKeyRecordedUnrevoked) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	for _, rc := range req.Plan.ResourceChanges {
		if rc.Address != c.address {
			continue
		}
		before, ok := rc.Change.Before.(map[string]any)
		switch {
		case !ok:
			resp.Error = fmt.Errorf("%s is not in the state, planned %v", c.address, rc.Change.Actions)
		case before["id"] != *c.id || before["revoked"] != false:
			resp.Error = fmt.Errorf("%s: the state holds ID %v revoked %v, want %s unrevoked", c.address, before["id"], before["revoked"], *c.id)
		case *c.key == "" || before["key"] != *c.key:
			resp.Error = fmt.Errorf("%s: the key in the state differs from the one the create returned", c.address)
		case !rc.Change.Actions.Replace():
			resp.Error = fmt.Errorf("%s: planned %v rather than a replacement", c.address, rc.Change.Actions)
		}
		return
	}
	resp.Error = fmt.Errorf("%s is not in the plan", c.address)
}
