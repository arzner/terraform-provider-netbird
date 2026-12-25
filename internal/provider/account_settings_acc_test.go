//go:build e2e

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_Account_Create(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testAccountResource(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "id", env.AccountID),
					resource.TestCheckResourceAttr(rNameFull, "jwt_groups_enabled", "false"),
					func(s *terraform.State) error {
						accounts, err := testClient().Accounts.List(context.Background())
						if err != nil {
							return err
						}
						if len(accounts) == 0 {
							return fmt.Errorf("no accounts on the management server")
						}
						// By ID rather than by position: the assertion above is
						// about env.AccountID, so comparing settings from
						// whichever account happened to be listed first would
						// check a different account than the resource manages.
						idx := slices.IndexFunc(accounts, func(a api.Account) bool { return a.Id == env.AccountID })
						if idx < 0 {
							return fmt.Errorf("account %s is not among the %d accounts on the management server", env.AccountID, len(accounts))
						}
						settings := accounts[idx].Settings
						attrs := s.RootModule().Resources[rNameFull].Primary.Attributes
						return matchPairs(map[string][]any{
							"peer_login_expiration":              {attrs["peer_login_expiration"], fmt.Sprint(settings.PeerLoginExpiration)},
							"peer_inactivity_expiration":         {attrs["peer_inactivity_expiration"], fmt.Sprint(settings.PeerInactivityExpiration)},
							"peer_login_expiration_enabled":      {attrs["peer_login_expiration_enabled"], fmt.Sprint(settings.PeerLoginExpirationEnabled)},
							"peer_inactivity_expiration_enabled": {attrs["peer_inactivity_expiration_enabled"], fmt.Sprint(settings.PeerInactivityExpirationEnabled)},
							"regular_users_view_blocked":         {attrs["regular_users_view_blocked"], fmt.Sprint(settings.RegularUsersViewBlocked)},
							"groups_propagation_enabled":         {attrs["groups_propagation_enabled"], fmt.Sprint(valOr(settings.GroupsPropagationEnabled, false))},
							"jwt_groups_enabled":                 {attrs["jwt_groups_enabled"], fmt.Sprint(valOr(settings.JwtGroupsEnabled, false))},
							"routing_peer_dns_resolution_enabled": {attrs["routing_peer_dns_resolution_enabled"],
								fmt.Sprint(valOr(settings.RoutingPeerDnsResolutionEnabled, false))},
						})
					},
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

func Test_Account_Update(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testAccountResourceWithJWT(rName, true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "id", env.AccountID),
					resource.TestCheckResourceAttr(rNameFull, "jwt_groups_enabled", "true"),
				),
				Destroy: false,
			},
			{
				ResourceName: rName,
				Config:       testAccountResourceWithJWT(rName, false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "id", env.AccountID),
					resource.TestCheckResourceAttr(rNameFull, "jwt_groups_enabled", "false"),
				),
			},
		},
	})
}

// Test_Account_Update_KeepsUnmodeledSettings applies a change to one setting
// after others were set outside Terraform. The server rebuilds the settings
// from the update request, so the apply keeps them only if the provider carries
// them into the request.
//
// metrics_push_enabled and auto_update_always are modeled and left out of the
// configuration. The resource models every setting the supported servers have,
// so the unmodeled one is a setting of the server under another name
// (accountSettingRenamed): the provider sees one it does not know, and the
// server holds what the provider sent back.
func Test_Account_Update_KeepsUnmodeledSettings(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	const renamed = "peer_hostname_collision_rejected"
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	if _, reported := snapshot[renamed]; !reported {
		t.Fatalf("the server does not report %s, so the provider would see no unmodeled setting", renamed)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, []string{"jwt_groups_enabled", "metrics_push_enabled", "auto_update_always", renamed}); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	provider := fmt.Sprintf("provider \"netbird\" {\n  management_url = %q\n}\n\n",
		accountSettingRenamed(t, env.ManagementURL, renamed, "tfacc_unmodeled_setting"))
	enabled := true
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: provider + testAccountResourceWithJWT(rName, true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "jwt_groups_enabled", "true"),
					// The provider does not see the setting by its own name.
					resource.TestCheckNoResourceAttr(rNameFull, renamed),
				),
			},
			{
				PreConfig: func() {
					if err := setAccountSettingsRaw(env.AccountID, api.AccountSettings{
						MetricsPushEnabled: &enabled, AutoUpdateAlways: &enabled, PeerHostnameCollisionRejected: &enabled,
					}); err != nil {
						t.Fatalf("could not set the settings through the API: %v", err)
					}
				},
				Config:           provider + testAccountResourceWithJWT(rName, false),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "jwt_groups_enabled", "false"),
					resource.TestCheckNoResourceAttr(rNameFull, renamed),
					func(s *terraform.State) error {
						settings, err := testAccountSettings(env.AccountID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"jwt_groups_enabled":   {false, valOr(settings.JwtGroupsEnabled, true)},
							"metrics_push_enabled": {true, valOr(settings.MetricsPushEnabled, false)},
							"auto_update_always":   {true, valOr(settings.AutoUpdateAlways, false)},
							renamed:                {true, valOr(settings.PeerHostnameCollisionRejected, false)},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// accountSettingRenamed serves the management API at target with one setting
// under another name: name reads as alias in responses, and alias as name in
// requests. It returns the URL to give the provider.
func accountSettingRenamed(t *testing.T, target, name, alias string) string {
	t.Helper()
	base, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	rename := func(body io.ReadCloser, from, to string) (io.ReadCloser, int, error) {
		raw, err := io.ReadAll(body)
		_ = body.Close()
		raw = bytes.ReplaceAll(raw, []byte(strconv.Quote(from)), []byte(strconv.Quote(to)))
		return io.NopCloser(bytes.NewReader(raw)), len(raw), err
	}
	proxy := httputil.NewSingleHostReverseProxy(base)
	proxy.ModifyResponse = func(resp *http.Response) error {
		body, n, err := rename(resp.Body, name, alias)
		resp.Body, resp.ContentLength = body, int64(n)
		resp.Header.Set("Content-Length", strconv.Itoa(n))
		return err
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, n, err := rename(r.Body, alias, name)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body, r.ContentLength = body, int64(n)
		// The proxy's own transport then decompresses the response.
		r.Header.Del("Accept-Encoding")
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// testAccountSettings reads the account's settings from the server, by ID.
func testAccountSettings(accountID string) (api.AccountSettings, error) {
	accounts, err := testClient().Accounts.List(context.Background())
	if err != nil {
		return api.AccountSettings{}, err
	}
	idx := slices.IndexFunc(accounts, func(a api.Account) bool { return a.Id == accountID })
	if idx < 0 {
		return api.AccountSettings{}, fmt.Errorf("account %s is not among the %d accounts on the management server", accountID, len(accounts))
	}
	return accounts[idx].Settings, nil
}

// setAccountSettingsRaw sets the fields of change that are not nil, through the
// same raw-JSON path the provider uses, so settings this client library does
// not know keep their values on the server.
func setAccountSettingsRaw(accountID string, change api.AccountSettings) error {
	client := testClient()
	accounts, err := listAccountsRaw(context.Background(), client)
	if err != nil {
		return err
	}
	current, err := selectAccount(accounts, accountID)
	if err != nil {
		return err
	}
	typed, err := json.Marshal(change)
	if err != nil {
		return err
	}
	var overlay map[string]json.RawMessage
	if err := json.Unmarshal(typed, &overlay); err != nil {
		return err
	}
	settings := maps.Clone(current.settings)
	for _, k := range readOnlySettings {
		delete(settings, k)
	}
	// Only the pointer fields set in change: the typed zero values of the
	// non-pointer fields must not overwrite the account's.
	for k, v := range overlay {
		if _, isPointer := pointerSettings[k]; isPointer {
			settings[k] = v
		}
	}
	body, err := json.Marshal(map[string]any{"settings": settings})
	if err != nil {
		return err
	}
	resp, err := client.NewRequest(context.Background(), http.MethodPut, "/api/accounts/"+accountID, bytes.NewReader(body), nil)
	if err != nil {
		return err
	}
	_, err = readBody(resp)
	return err
}

// pointerSettings are the optional settings setAccountSettingsRaw may change.
var pointerSettings = map[string]struct{}{
	"network_range_v6":                  {},
	"ipv6_enabled_groups":               {},
	"metrics_push_enabled":              {},
	"auto_update_always":                {},
	"peer_hostname_collision_rejected":  {},
	"peer_login_select_account_enabled": {},
	"pq_mlkem_mode":                     {},
	"agent_network_only":                {},
	"dashboard_features":                {},
}

func testAccountResource(rName string) string {
	return fmt.Sprintf(`resource "netbird_account_settings" "%s" {}`, rName)
}

func Test_Account_LocalMFA(t *testing.T) {
	env := testE2E(t)
	ctx := context.Background()
	accounts, err := testClient().Accounts.List(ctx)
	if err != nil {
		t.Fatalf("list account settings: %v", err)
	}
	idx := slices.IndexFunc(accounts, func(a api.Account) bool { return a.Id == env.AccountID })
	if idx < 0 {
		t.Fatal("test account is missing")
	}
	initial := accounts[idx].Settings.LocalMfaEnabled
	if !valOr(accounts[idx].Settings.EmbeddedIdpEnabled, false) {
		t.Fatal("local MFA test requires the embedded identity provider")
	}
	t.Cleanup(func() {
		accounts, err := testClient().Accounts.List(ctx)
		if err != nil {
			t.Errorf("list account settings for cleanup: %v", err)
			return
		}
		idx := slices.IndexFunc(accounts, func(a api.Account) bool { return a.Id == env.AccountID })
		if idx < 0 {
			t.Error("test account is missing during cleanup")
			return
		}
		settings := accounts[idx].Settings
		settings.LocalMfaEnabled = initial
		if _, err := testClient().Accounts.Update(ctx, env.AccountID, api.AccountRequest{Settings: settings}); err != nil {
			t.Errorf("restore local MFA setting: %v", err)
		}
	})
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	checkAPI := func(enabled bool) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			accounts, err := testClient().Accounts.List(ctx)
			if err != nil {
				return fmt.Errorf("list account settings: %w", err)
			}
			idx := slices.IndexFunc(accounts, func(a api.Account) bool { return a.Id == env.AccountID })
			if idx < 0 {
				return fmt.Errorf("test account is missing")
			}
			mfa := accounts[idx].Settings.LocalMfaEnabled
			if mfa == nil || *mfa != enabled {
				return fmt.Errorf("local MFA setting does not match %t", enabled)
			}
			return nil
		}
	}
	config := func(enabled bool) string {
		return fmt.Sprintf(`resource "netbird_account_settings" %q {
  local_mfa_enabled = %t
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName, enabled, rName)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// Account settings are a singleton; destroying the resource must not delete the account
		// or reset its settings. The cleanup above restores the shared fixture afterward.
		CheckDestroy: checkAPI(false),
		Steps: []resource.TestStep{
			{
				Config: config(true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "local_mfa_enabled", "true"),
					resource.TestCheckResourceAttr("data.netbird_account_settings.test", "local_mfa_enabled", "true"),
					checkAPI(true),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: testAccountResource(rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "local_mfa_enabled", "true"),
					checkAPI(true),
				),
			},
			{
				Config: config(false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "local_mfa_enabled", "false"),
					resource.TestCheckResourceAttr("data.netbird_account_settings.test", "local_mfa_enabled", "false"),
					checkAPI(false),
				),
			},
		},
	})
}

func testAccountResourceWithJWT(rName string, enabled bool) string {
	return fmt.Sprintf(`resource "netbird_account_settings" "%s" {
jwt_groups_enabled = %v
}`, rName, enabled)
}

func Test_Account_IPv6(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	original, err := testAccountSettings(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() {
		restore := api.AccountSettings{NetworkRangeV6: original.NetworkRangeV6, Ipv6EnabledGroups: original.Ipv6EnabledGroups}
		if err := setAccountSettingsRaw(env.AccountID, restore); err != nil {
			t.Errorf("could not restore the IPv6 settings: %v", err)
		}
	})
	const v6Range = "fd00:1234:5678::/64"
	config := func(groups string) string {
		return fmt.Sprintf(`resource "netbird_group" "v6" {
  name = %q
}
resource "netbird_account_settings" %q {
  network_range_v6    = %q
  ipv6_enabled_groups = %s
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName+"-v6", rName, v6Range, groups, rName)
	}
	checkAPI := func(wantGroups int) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			settings, err := testAccountSettings(env.AccountID)
			if err != nil {
				return err
			}
			if settings.NetworkRangeV6 == nil || *settings.NetworkRangeV6 != v6Range {
				return fmt.Errorf("network_range_v6 on the server: expected %s, found %v", v6Range, settings.NetworkRangeV6)
			}
			if got := len(valOr(settings.Ipv6EnabledGroups, nil)); got != wantGroups {
				return fmt.Errorf("ipv6_enabled_groups on the server: expected %d groups, found %d", wantGroups, got)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config("[netbird_group.v6.id]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "network_range_v6", v6Range),
					resource.TestCheckResourceAttr(rNameFull, "ipv6_enabled_groups.#", "1"),
					resource.TestCheckResourceAttrPair(rNameFull, "ipv6_enabled_groups.0", "netbird_group.v6", "id"),
					resource.TestCheckResourceAttr("data.netbird_account_settings.test", "ipv6_enabled_groups.#", "1"),
					checkAPI(1),
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				Config: config("[]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "ipv6_enabled_groups.#", "0"),
					checkAPI(0),
				),
			},
		},
	})
}

func Test_Account_RemainingSettings(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	// Restore these keys exactly as the server had them, absent ones included.
	keys := []string{"metrics_push_enabled", "auto_update_always", "peer_hostname_collision_rejected", "agent_network_only", "dashboard_features"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	config := func(on, only, menu bool) string {
		return fmt.Sprintf(`resource "netbird_account_settings" %q {
  metrics_push_enabled             = %t
  auto_update_always               = %t
  peer_hostname_collision_rejected = %t
  agent_network_only               = %t
  dashboard_features = {
    agent_network = %t
  }
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName, on, on, on, only, menu, rName)
	}
	checkAPI := func(on, only, menu bool) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			settings, err := testAccountSettings(env.AccountID)
			if err != nil {
				return err
			}
			var gotMenu any
			if settings.DashboardFeatures != nil {
				gotMenu = valOr(settings.DashboardFeatures.AgentNetwork, !menu)
			}
			return matchPairs(map[string][]any{
				"metrics_push_enabled":             {on, valOr(settings.MetricsPushEnabled, !on)},
				"auto_update_always":               {on, valOr(settings.AutoUpdateAlways, !on)},
				"peer_hostname_collision_rejected": {on, valOr(settings.PeerHostnameCollisionRejected, !on)},
				"agent_network_only":               {only, valOr(settings.AgentNetworkOnly, !only)},
				"dashboard_features.agent_network": {menu, gotMenu},
			})
		}
	}
	checkState := func(on, only, menu bool) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(rNameFull, "metrics_push_enabled", fmt.Sprint(on)),
			resource.TestCheckResourceAttr(rNameFull, "auto_update_always", fmt.Sprint(on)),
			resource.TestCheckResourceAttr(rNameFull, "peer_hostname_collision_rejected", fmt.Sprint(on)),
			resource.TestCheckResourceAttr(rNameFull, "agent_network_only", fmt.Sprint(only)),
			resource.TestCheckResourceAttr(rNameFull, "dashboard_features.agent_network", fmt.Sprint(menu)),
			resource.TestCheckResourceAttr("data.netbird_account_settings.test", "metrics_push_enabled", fmt.Sprint(on)),
			resource.TestCheckResourceAttr("data.netbird_account_settings.test", "dashboard_features.agent_network", fmt.Sprint(menu)),
			checkAPI(on, only, menu),
		)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(true, false, true), Check: checkState(true, false, true)},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{Config: config(false, false, false), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkState(false, false, false)},
			{Config: config(false, true, true), Check: checkState(false, true, true)},
			{Config: config(false, true, false), ExpectError: regexp.MustCompile(`Agent Network menu required`)},
			{Config: config(false, false, true), Check: checkState(false, false, true)},
		},
	})
}

// Test_Account_UserEmailMapping covers user_email_mapping_enabled as far as a
// self-hosted server can show it. The setting belongs to a cloud integration:
// a v0.84 or newer self-hosted server reports false whatever it is sent, and an
// older one does not report it at all. So the test proves that the attribute
// reads what the server reports, that false applies and plans clean, and that
// against an older server the attribute stays null. Enabling it needs NetBird
// Cloud.
func Test_Account_UserEmailMapping(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	dsName := "data.netbird_account_settings.test"
	settings, err := testAccountSettings(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	if settings.Extra == nil {
		t.Fatal("the account's settings have no extra settings")
	}
	reported := settings.Extra.UserEmailMappingEnabled != nil
	config := func(attr string) string {
		return fmt.Sprintf(`resource "netbird_account_settings" %q {
  %s
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName, attr, rName)
	}
	checkAPI := func(want *bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			settings, err := testAccountSettings(env.AccountID)
			if err != nil {
				return err
			}
			if settings.Extra == nil {
				return fmt.Errorf("the account's settings have no extra settings")
			}
			// matchPairs takes the expected value plain, or untyped nil for absent.
			var expected any
			if want != nil {
				expected = *want
			}
			return matchPairs(map[string][]any{"user_email_mapping_enabled": {expected, settings.Extra.UserEmailMappingEnabled}})
		}
	}

	if !reported {
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Steps: []resource.TestStep{
				{
					Config: config(""),
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckNoResourceAttr(rNameFull, "user_email_mapping_enabled"),
						resource.TestCheckNoResourceAttr(dsName, "user_email_mapping_enabled"),
						checkAPI(nil),
					),
				},
				{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			},
		})
		return
	}

	off := valPtr(false)
	checkOff := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(rNameFull, "user_email_mapping_enabled", "false"),
		resource.TestCheckResourceAttr(dsName, "user_email_mapping_enabled", "false"),
		checkAPI(off),
	)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(""), Check: checkOff},
			{Config: config("user_email_mapping_enabled = false"), Check: checkOff},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{Config: config(""), Check: checkOff},
		},
	})
}

// Test_Account_PeerLoginSelectAccount covers peer_login_select_account_enabled
// on both supported server lines. A v0.86 server stores the setting and reports
// it for every account; an older one drops it from a request without an error
// and never reports it.
func Test_Account_PeerLoginSelectAccount(t *testing.T) {
	known := testNetBirdHas(t, "0.86")
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	dsName := "data.netbird_account_settings.test"
	const attrName = "peer_login_select_account_enabled"

	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	if _, reported := snapshot[attrName]; reported != known {
		t.Fatalf("%s: known to the release under test: %t, reported by the server: %t", attrName, known, reported)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, []string{attrName, "peer_login_expiration"}); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})
	before, err := testAccountSettings(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	// A second setting, so that an update which leaves this one out has a
	// change to send.
	oldExpiration, newExpiration := before.PeerLoginExpiration, before.PeerLoginExpiration+3600

	// config sets the setting to value, or leaves it out for "".
	config := func(value string, expiration int) string {
		if value != "" {
			value = attrName + " = " + value
		}
		return fmt.Sprintf(`resource "netbird_account_settings" %q {
  %s
  peer_login_expiration = %d
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName, value, expiration, rName)
	}
	// holds compares what the server holds; want is nil for a server that does
	// not report the setting.
	holds := func(want *bool, expiration int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			settings, err := testAccountSettings(env.AccountID)
			if err != nil {
				return err
			}
			got := settings.PeerLoginSelectAccountEnabled
			if (got == nil) != (want == nil) || got != nil && *got != *want {
				return fmt.Errorf("%s on the server: expected %v, found %v", attrName, valOr(want, false), valOr(got, false))
			}
			if settings.PeerLoginExpiration != expiration {
				return fmt.Errorf("peer_login_expiration on the server: expected %d, found %d", expiration, settings.PeerLoginExpiration)
			}
			return nil
		}
	}

	if !known {
		unreported := func(expiration int) resource.TestCheckFunc {
			return resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(rNameFull, attrName),
				resource.TestCheckNoResourceAttr(dsName, attrName),
				holds(nil, expiration),
			)
		}
		// nothingWritten runs before the next step's own apply, which would
		// put back what a refused one wrote.
		nothingWritten := func() {
			if err := holds(nil, oldExpiration)(nil); err != nil {
				t.Errorf("after the refused apply: %v", err)
			}
		}
		refused := regexp.MustCompile(attrName + `\s+needs\s+NetBird\s+0\.86\s+or\s+newer`)
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			// Destroying the resource only drops it from the state.
			CheckDestroy: holds(nil, newExpiration),
			Steps: []resource.TestStep{
				// Refused on create and on update, and nothing is written, the
				// other setting of the same plan included.
				{Config: config("true", newExpiration), ExpectError: refused},
				{PreConfig: nothingWritten, Config: config("", oldExpiration), Check: unreported(oldExpiration)},
				{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
				{Config: config("true", newExpiration), ExpectError: refused},
				{PreConfig: nothingWritten, Config: config("false", newExpiration), ExpectError: refused},
				{
					PreConfig: nothingWritten,
					// Left out, the other setting applies.
					Config:           config("", newExpiration),
					ConfigPlanChecks: updatesInPlace(rNameFull),
					Check:            unreported(newExpiration),
				},
			},
		})
		return
	}

	setOutside := func(value bool) error {
		return setAccountSettingsRaw(env.AccountID, api.AccountSettings{PeerLoginSelectAccountEnabled: &value})
	}
	preConfig := func(value bool) func() {
		return func() {
			if err := setOutside(value); err != nil {
				t.Fatalf("could not change the setting through the API: %v", err)
			}
		}
	}
	check := func(want bool, expiration int) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(rNameFull, attrName, fmt.Sprint(want)),
			resource.TestCheckResourceAttr(dsName, attrName, fmt.Sprint(want)),
			holds(&want, expiration),
		)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// Destroying the resource only drops it from the state: the account
		// keeps the value it had, not NetBird's default.
		CheckDestroy: holds(valPtr(true), newExpiration),
		Steps: []resource.TestStep{
			{Config: config("true", oldExpiration), Check: check(true, oldExpiration)},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			// Left out: NetBird would reset it to false if the update did not
			// send it back.
			{Config: config("", newExpiration), ConfigPlanChecks: updatesInPlace(rNameFull), Check: check(true, newExpiration)},
			{Config: config("false", newExpiration), ConfigPlanChecks: updatesInPlace(rNameFull), Check: check(false, newExpiration)},
			// Left out and enabled outside Terraform: the value is adopted.
			{
				PreConfig:        preConfig(true),
				Config:           config("", oldExpiration),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            check(true, oldExpiration),
			},
			// Configured and changed outside Terraform: put back.
			{
				PreConfig:        preConfig(false),
				Config:           config("true", oldExpiration),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            check(true, oldExpiration),
			},
			// Left out and changed between plan and apply: the plan promised
			// the value in the state, so the apply stops before it writes.
			{
				Config: config("", newExpiration),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull), afterPlan(func() error { return setOutside(false) })}},
				ExpectError: regexp.MustCompile(`Account settings changed after the plan`),
			},
			{
				PreConfig: func() {
					if err := holds(valPtr(false), oldExpiration)(nil); err != nil {
						t.Errorf("after the refused update: %v", err)
					}
				},
				Config:           config("true", newExpiration),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            check(true, newExpiration),
			},
		},
	})
}

// Test_Account_PqMlkemMode covers pq_mlkem_mode on both supported server lines.
// A v0.85 server stores the mode and reports it for every account; an older
// one ignores it in a request and never reports it. Which of the two the
// server under test is comes from its API spec rather than from its answer, so
// a server that should report the mode and does not fails here instead of
// passing as an older one.
func Test_Account_PqMlkemMode(t *testing.T) {
	env := testE2E(t)
	rName := "acc" + acctest.RandStringFromCharSet(10, acctest.CharSetAlphaNum)
	rNameFull := "netbird_account_settings." + rName
	dsName := "data.netbird_account_settings.test"

	known, err := loadSpec(t).specHasMember("AccountSettings", "pq_mlkem_mode")
	if err != nil {
		t.Fatalf("the AccountSettings schema in the spec of the server under test: %v", err)
	}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	if _, reported := snapshot["pq_mlkem_mode"]; reported != known {
		t.Fatalf("pq_mlkem_mode: in the spec of the server under test: %t, reported by the server: %t "+
			"(NB_SPEC_VERSION names the spec when the images are not built from the pinned module)", known, reported)
	}
	keys := []string{"pq_mlkem_mode", "peer_login_expiration"}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
			t.Errorf("could not restore the account settings: %v", err)
		}
	})

	config := func(attrs string) string {
		return fmt.Sprintf(`resource "netbird_account_settings" %q {
  %s
}
data "netbird_account_settings" "test" {
  depends_on = [netbird_account_settings.%s]
}`, rName, attrs, rName)
	}
	before, err := testAccountSettings(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	// A second setting to change next to the mode: an update that does not
	// configure the mode has to send something.
	expiration := before.PeerLoginExpiration + 3600
	withExpiration := fmt.Sprintf("peer_login_expiration = %d", expiration)
	// checkAPI compares what the server holds: the mode, "" for none reported,
	// and peer_login_expiration.
	checkAPI := func(mode string, loginExpiration int) resource.TestCheckFunc {
		return func(*terraform.State) error {
			settings, err := testAccountSettings(env.AccountID)
			if err != nil {
				return err
			}
			if got := string(valOr(settings.PqMlkemMode, "")); got != mode {
				return fmt.Errorf("pq_mlkem_mode on the server: expected %q, found %q", mode, got)
			}
			if settings.PeerLoginExpiration != loginExpiration {
				return fmt.Errorf("peer_login_expiration on the server: expected %d, found %d", loginExpiration, settings.PeerLoginExpiration)
			}
			return nil
		}
	}

	if !known {
		unreported := func(loginExpiration int) resource.TestCheckFunc {
			return resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(rNameFull, "pq_mlkem_mode"),
				resource.TestCheckNoResourceAttr(dsName, "pq_mlkem_mode"),
				resource.TestCheckResourceAttr(rNameFull, "peer_login_expiration", fmt.Sprint(loginExpiration)),
				checkAPI("", loginExpiration),
			)
		}
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			// Destroying the resource only drops it from the state: the account
			// keeps what was applied last. The cleanup above restores the
			// shared fixture afterwards.
			CheckDestroy: checkAPI("", expiration),
			Steps: []resource.TestStep{
				{Config: config(""), Check: unreported(before.PeerLoginExpiration)},
				{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
				// The server would drop the mode and answer without it, so the
				// apply stops before it writes anything, the other setting of
				// the same plan included.
				{
					Config:      config("pq_mlkem_mode = \"permissive\"\n  " + withExpiration),
					ExpectError: regexp.MustCompile(`pq_mlkem_mode\s+needs\s+NetBird\s+0\.85\s+or\s+newer`),
				},
				{Config: config(""), Check: unreported(before.PeerLoginExpiration)},
				// Without the mode the same setting applies.
				{Config: config(withExpiration), ConfigPlanChecks: updatesInPlace(rNameFull), Check: unreported(expiration)},
			},
		})
		return
	}

	checkMode := func(mode string, loginExpiration int) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(rNameFull, "pq_mlkem_mode", mode),
			resource.TestCheckResourceAttr(dsName, "pq_mlkem_mode", mode),
			resource.TestCheckResourceAttr(rNameFull, "peer_login_expiration", fmt.Sprint(loginExpiration)),
			checkAPI(mode, loginExpiration),
		)
	}
	set := func(mode string) string { return config(fmt.Sprintf("pq_mlkem_mode = %q", mode)) }
	// The plans below change peer_login_expiration back while the mode
	// changes on the server; a refused apply leaves both as they were.
	withBefore := fmt.Sprintf("peer_login_expiration = %d", before.PeerLoginExpiration)
	changedOutside := func(mode api.AccountSettingsPqMlkemMode) resource.ConfigPlanChecks {
		return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
			testExpectUpdateInPlace(rNameFull), accountModeChangedOutside{accountID: env.AccountID, mode: mode}}}
	}
	changedAfterPlan := regexp.MustCompile(`Account settings changed after the plan`)
	emptyPlan := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	// The mode the account starts with: "off" on a new one.
	initial := compactJSONString(t, snapshot["pq_mlkem_mode"])
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// Destroying the resource only drops it from the state: the account
		// keeps what it held last, a mode other than the default "off"
		// included. The cleanup above restores the shared fixture afterwards.
		CheckDestroy: checkAPI("permissive", expiration),
		Steps: []resource.TestStep{
			// Left out, the account's mode is adopted.
			{Config: config(""), Check: checkMode(initial, before.PeerLoginExpiration)},
			{Config: set("permissive"), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("permissive", before.PeerLoginExpiration)},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{Config: set("strict"), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("strict", before.PeerLoginExpiration)},
			// An update that does not configure the mode leaves it out of the
			// request, and the server keeps it.
			{Config: config(withExpiration), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("strict", expiration)},
			{Config: set("off"), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("off", expiration)},
			{Config: set("hybrid"), ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`)},
			{Config: set("permissive"), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("permissive", expiration)},
			// Changed outside Terraform: the next apply puts the configured
			// mode back.
			{
				PreConfig: func() {
					if err := setAccountSettingsRaw(env.AccountID, api.AccountSettings{PqMlkemMode: valPtr(api.AccountSettingsPqMlkemModeStrict)}); err != nil {
						t.Fatalf("could not change the mode through the API: %v", err)
					}
				},
				Config:           set("permissive"),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check:            checkMode("permissive", expiration),
			},
			// Raised to strict on the server between plan and apply, while
			// the configuration leaves the mode out and the plan, which
			// changes another setting, promises the prior permissive. The
			// server would keep strict and the result contradict the plan, so
			// the apply stops before it writes anything.
			{
				Config:           config(withBefore),
				ConfigPlanChecks: changedOutside("strict"),
				ExpectError:      changedAfterPlan,
			},
			{Config: config("pq_mlkem_mode = \"strict\"\n  " + withExpiration), ConfigPlanChecks: emptyPlan, Check: checkMode("strict", expiration)},
			{Config: set("permissive"), ConfigPlanChecks: updatesInPlace(rNameFull), Check: checkMode("permissive", expiration)},
			// The same with ignore_changes keeping permissive in the plan,
			// against a configuration that says off: the update would send
			// permissive and weaken the account without the plan ever
			// having shown a change of the mode. Without the lifecycle block
			// the plan would change the mode to off, and a planned change is
			// written.
			{
				Config:           config("pq_mlkem_mode = \"off\"\n  " + withBefore + "\n  lifecycle {\n    ignore_changes = [pq_mlkem_mode]\n  }"),
				ConfigPlanChecks: changedOutside("strict"),
				ExpectError:      changedAfterPlan,
			},
			{Config: config("pq_mlkem_mode = \"strict\"\n  " + withExpiration), ConfigPlanChecks: emptyPlan, Check: checkMode("strict", expiration)},
			// A mode the plan itself changes, changed to a third mode on the
			// server meanwhile: writing the planned one would discard it.
			{
				Config:           config("pq_mlkem_mode = \"permissive\"\n  " + withExpiration),
				ConfigPlanChecks: changedOutside("off"),
				ExpectError:      changedAfterPlan,
			},
			// The server already holds the planned mode: it applies.
			{
				Config:           config("pq_mlkem_mode = \"permissive\"\n  " + withExpiration),
				ConfigPlanChecks: changedOutside("permissive"),
				Check:            checkMode("permissive", expiration),
			},
			// Any other setting the plan keeps is guarded the same way: the
			// configuration leaves auto_update_always out, and it changes on
			// the server between plan and apply. The apply stops, and
			// peer_login_expiration stays as it was.
			{
				Config: config("pq_mlkem_mode = \"permissive\"\n  " + withBefore),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					afterPlan(func() error {
						current, err := testAccountSettings(env.AccountID)
						if err != nil {
							return err
						}
						flip := current.AutoUpdateAlways == nil || !*current.AutoUpdateAlways
						if err := setAccountSettingsRaw(env.AccountID, api.AccountSettings{AutoUpdateAlways: &flip}); err != nil {
							return err
						}
						after, err := testAccountSettings(env.AccountID)
						if err != nil {
							return err
						}
						if after.AutoUpdateAlways == nil || *after.AutoUpdateAlways != flip {
							return fmt.Errorf("auto_update_always did not change on the server: %v", after.AutoUpdateAlways)
						}
						return nil
					}),
				}},
				ExpectError: changedAfterPlan,
			},
			{Config: config("pq_mlkem_mode = \"permissive\"\n  " + withExpiration), ConfigPlanChecks: emptyPlan, Check: checkMode("permissive", expiration)},
		},
	})
}

// accountModeChangedOutside is a plan check that sets the account's ML-KEM
// mode through the API after the plan and before the apply, the way someone
// working outside Terraform would.
type accountModeChangedOutside struct {
	accountID string
	mode      api.AccountSettingsPqMlkemMode
}

func (c accountModeChangedOutside) CheckPlan(_ context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = setAccountSettingsRaw(c.accountID, api.AccountSettings{PqMlkemMode: &c.mode})
}

// compactJSONString decodes a raw JSON string.
func compactJSONString(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("not a JSON string: %s: %v", raw, err)
	}
	return s
}

// snapshotAccountSettingsRaw returns the account's settings as the server sent them.
func snapshotAccountSettingsRaw(accountID string) (map[string]json.RawMessage, error) {
	accounts, err := listAccountsRaw(context.Background(), testClient())
	if err != nil {
		return nil, err
	}
	current, err := selectAccount(accounts, accountID)
	if err != nil {
		return nil, err
	}
	return maps.Clone(current.settings), nil
}

// restoreAccountSettingsRaw puts keys back as they are in snapshot: present
// keys with their raw value, absent keys removed from the request, which the
// server reads as unset.
func restoreAccountSettingsRaw(accountID string, snapshot map[string]json.RawMessage, keys []string) error {
	client := testClient()
	current, err := snapshotAccountSettingsRaw(accountID)
	if err != nil {
		return err
	}
	for _, k := range readOnlySettings {
		delete(current, k)
	}
	for _, k := range keys {
		if v, ok := snapshot[k]; ok {
			current[k] = v
		} else {
			delete(current, k)
		}
	}
	body, err := json.Marshal(map[string]any{"settings": current})
	if err != nil {
		return err
	}
	resp, err := client.NewRequest(context.Background(), http.MethodPut, "/api/accounts/"+accountID, bytes.NewReader(body), nil)
	if err != nil {
		return err
	}
	_, err = readBody(resp)
	return err
}
