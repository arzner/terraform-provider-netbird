// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The account as a newer management server returns it: local MFA and other
// settings on, plus settings the compiled API types do not know at all.
const stubAccounts = `[{
  "id": "acc1",
  "domain": "example.test",
  "domain_category": "private",
  "created_at": "2026-01-01T00:00:00Z",
  "created_by": "owner",
  "settings": {
    "peer_login_expiration_enabled": true,
    "peer_login_expiration": 86400,
    "peer_inactivity_expiration_enabled": false,
    "peer_inactivity_expiration": 600,
    "regular_users_view_blocked": true,
    "peer_expose_enabled": false,
    "peer_expose_groups": [],
    "local_mfa_enabled": true,
    "metrics_push_enabled": true,
    "auto_update_always": true,
    "ipv6_enabled_groups": ["g-all"],
    "peer_hostname_collision_rejected": true,
    "peer_login_select_account_enabled": true,
    "future_setting": {"nested": [1, 2]},
    "dashboard_features": {"agent_network": true, "future_feature": true},
    "embedded_idp_enabled": true,
    "local_auth_disabled": false,
    "extra": {
      "peer_approval_enabled": false,
      "user_approval_required": true,
      "network_traffic_logs_enabled": false,
      "network_traffic_logs_groups": [],
      "network_traffic_packet_counter_enabled": false,
      "future_extra": "kept"
    }
  }
}]`

func Test_updateAccountSettings_keepsSettingsUnknownToTheClient(t *testing.T) {
	var put map[string]map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/accounts":
			_, _ = io.WriteString(w, stubAccounts)
		case r.Method == http.MethodPut && r.URL.Path == "/api/accounts/acc1":
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &put); err != nil {
				t.Errorf("request body is not a JSON object: %v", err)
			}
			var accounts []map[string]json.RawMessage
			_ = json.Unmarshal([]byte(stubAccounts), &accounts)
			accounts[0]["settings"], _ = json.Marshal(put["settings"])
			out, _ := json.Marshal(accounts[0])
			_, _ = w.Write(out)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	data := AccountSettingsModel{
		Id:                         types.StringValue("acc1"),
		PeerLoginExpiration:        types.Int32Value(3600),
		PeerApprovalEnabled:        types.BoolValue(true),
		NetworkTrafficLogsGroups:   types.ListNull(types.StringType),
		PeerExposeGroups:           types.ListNull(types.StringType),
		JwtAllowGroups:             types.ListNull(types.StringType),
		PeerLoginExpirationEnabled: types.BoolNull(),
	}
	updated, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", data, nil)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Settings.LocalMfaEnabled == nil || !*updated.Settings.LocalMfaEnabled || updated.Settings.PeerLoginExpiration != 3600 {
		t.Errorf("returned account: expected local MFA on and peer_login_expiration 3600, found %v and %d",
			updated.Settings.LocalMfaEnabled, updated.Settings.PeerLoginExpiration)
	}
	settings := put["settings"]
	if settings == nil {
		t.Fatalf("no settings in the request: %v", put)
	}

	want := map[string]string{
		// Managed and changed by the plan.
		"peer_login_expiration": `3600`,
		// Not in the plan: the account's values, whether the client knows them or not.
		"peer_login_expiration_enabled":     `true`,
		"local_mfa_enabled":                 `true`,
		"metrics_push_enabled":              `true`,
		"auto_update_always":                `true`,
		"ipv6_enabled_groups":               `["g-all"]`,
		"peer_hostname_collision_rejected":  `true`,
		"peer_login_select_account_enabled": `true`,
		// Not known to the client at all.
		"future_setting":     `{"nested":[1,2]}`,
		"dashboard_features": `{"agent_network":true,"future_feature":true}`,
	}
	for k, v := range want {
		if got := compact(t, settings[k]); got != v {
			t.Errorf("%s: expected %s, found %s", k, v, got)
		}
	}
	for _, k := range readOnlySettings {
		if _, ok := settings[k]; ok {
			t.Errorf("%s is read-only and must not be sent", k)
		}
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal(settings["extra"], &extra); err != nil {
		t.Fatalf("extra: %v", err)
	}
	for k, v := range map[string]string{
		"peer_approval_enabled":  `true`,
		"user_approval_required": `true`,
		"future_extra":           `"kept"`,
	} {
		if got := compact(t, extra[k]); got != v {
			t.Errorf("extra.%s: expected %s, found %s", k, v, got)
		}
	}
}

// An account without extra settings keeps them absent on an update that sets
// none: the request carries no extra object, which NetBird would store as an
// update of every extra setting.
func Test_updateAccountSettings_withoutExtra(t *testing.T) {
	const account = `[{"id":"acc1","settings":{"peer_login_expiration_enabled":true,"peer_login_expiration":86400,` +
		`"peer_inactivity_expiration_enabled":false,"peer_inactivity_expiration":600,"regular_users_view_blocked":true,` +
		`"peer_expose_enabled":false,"peer_expose_groups":[]}}]`
	cases := map[string]struct {
		data      AccountSettingsModel
		wantExtra bool
	}{
		"unrelated change": {
			data: AccountSettingsModel{
				Id:                       types.StringValue("acc1"),
				PeerLoginExpiration:      types.Int32Value(3600),
				NetworkTrafficLogsGroups: types.ListNull(types.StringType),
				PeerExposeGroups:         types.ListNull(types.StringType),
				JwtAllowGroups:           types.ListNull(types.StringType),
			},
		},
		"extra setting configured": {
			data: AccountSettingsModel{
				Id:                       types.StringValue("acc1"),
				UserApprovalRequired:     types.BoolValue(true),
				NetworkTrafficLogsGroups: types.ListNull(types.StringType),
				PeerExposeGroups:         types.ListNull(types.StringType),
				JwtAllowGroups:           types.ListNull(types.StringType),
			},
			wantExtra: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var put map[string]map[string]json.RawMessage
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/accounts":
					_, _ = io.WriteString(w, account)
				case r.Method == http.MethodPut && r.URL.Path == "/api/accounts/acc1":
					body, _ := io.ReadAll(r.Body)
					if err := json.Unmarshal(body, &put); err != nil {
						t.Errorf("request body is not a JSON object: %v", err)
					}
					_, _ = io.WriteString(w, `{"id":"acc1","settings":{}}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			if _, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", tc.data, nil); err != nil {
				t.Fatalf("update: %v", err)
			}
			extra, sent := put["settings"]["extra"]
			if sent != tc.wantExtra {
				t.Fatalf("extra: expected sent %v, found %v (%s)", tc.wantExtra, sent, extra)
			}
			if tc.wantExtra && !strings.Contains(compact(t, extra), `"user_approval_required":true`) {
				t.Errorf("extra: expected user_approval_required true, found %s", extra)
			}
		})
	}
}

func Test_updateAccountSettings_refusesAMissingAccount(t *testing.T) {
	for name, tc := range map[string]struct{ list, id string }{
		"empty list on create":    {`[]`, ""},
		"other account on update": {stubAccounts, "acc2"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("no update may be sent, got %s %s", r.Method, r.URL.Path)
				}
				_, _ = io.WriteString(w, tc.list)
			}))
			defer srv.Close()
			if _, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), tc.id, AccountSettingsModel{}, nil); err == nil {
				t.Fatalf("expected an error")
			}
		})
	}
}

func Test_mergeSettings_withoutCurrentSettings(t *testing.T) {
	out, err := mergeSettings(nil, api.AccountRequest{Settings: api.AccountSettings{PeerLoginExpiration: 60}})
	if err != nil {
		t.Fatal(err)
	}
	if got := compact(t, out["peer_login_expiration"]); got != `60` {
		t.Fatalf("peer_login_expiration: expected 60, found %s", got)
	}
}

func Test_mergeSettings_nestedObjects(t *testing.T) {
	current := map[string]json.RawMessage{
		"dashboard_features": json.RawMessage(`{"agent_network":false,"future_feature":true}`),
		"extra":              json.RawMessage(`{"peer_approval_enabled":false,"future_extra":1}`),
		"jwt_allow_groups":   json.RawMessage(`["a","b"]`),
	}
	on := true
	request := api.AccountRequest{Settings: api.AccountSettings{
		DashboardFeatures: &api.AccountDashboardFeatures{AgentNetwork: &on},
		Extra:             &api.AccountExtraSettings{PeerApprovalEnabled: true},
		JwtAllowGroups:    &[]string{},
	}}
	out, err := mergeSettings(current, request)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"dashboard_features": `{"agent_network":true,"future_feature":true}`,
		"jwt_allow_groups":   `[]`,
	} {
		if got := compact(t, out[k]); got != v {
			t.Errorf("%s: expected %s, found %s", k, v, got)
		}
	}
	var extra map[string]any
	_ = json.Unmarshal(out["extra"], &extra)
	if extra["peer_approval_enabled"] != true || extra["future_extra"] != float64(1) {
		t.Errorf("extra: expected the managed value set and the unknown kept, found %v", extra)
	}
}

func Test_stateAccount(t *testing.T) {
	accounts := []api.Account{{Id: "first"}, {Id: "managed"}}
	if got := stateAccount(accounts, "managed"); got == nil || got.Id != "managed" {
		t.Errorf("expected account managed, found %v", got)
	}
	if got := stateAccount(accounts, ""); got == nil || got.Id != "first" {
		t.Errorf("without an ID: expected the first account, found %v", got)
	}
	if got := stateAccount(accounts, "gone"); got != nil {
		t.Errorf("expected no account for an ID the list does not hold, found %v", got)
	}
	if got := stateAccount(nil, ""); got != nil {
		t.Errorf("expected no account for an empty list, found %v", got)
	}
}

func Test_selectAccount_byID(t *testing.T) {
	accounts := []rawAccount{{account: api.Account{Id: "first"}}, {account: api.Account{Id: "managed"}}}
	if got, err := selectAccount(accounts, "managed"); err != nil || got.account.Id != "managed" {
		t.Errorf("expected account managed, found %v (err %v)", got, err)
	}
}

func compact(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	if raw == nil {
		return "<absent>"
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("invalid JSON %s: %v", raw, err)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// stubAccountsWithMode is stubAccounts as a server that knows pq_mlkem_mode
// reports it; a server before v0.85 neither stores nor reports the mode, and
// stubAccounts itself stands for that.
func stubAccountsWithMode(t *testing.T, mode string) string {
	t.Helper()
	const anchor = `"local_mfa_enabled": true,`
	out := strings.Replace(stubAccounts, anchor, anchor+` "pq_mlkem_mode": "`+mode+`",`, 1)
	if out == stubAccounts {
		t.Fatal("the stub account was not given a mode")
	}
	return out
}

// settingsServer serves accounts and answers an update of acc1 with the
// settings it was sent, and with the account's mode when the request has
// none. put returns the settings sent, nil while no update came.
func settingsServer(t *testing.T, accounts string) (srv *httptest.Server, put func() map[string]json.RawMessage) {
	t.Helper()
	var sent map[string]map[string]json.RawMessage
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/accounts":
			_, _ = io.WriteString(w, accounts)
		case r.Method == http.MethodPut && r.URL.Path == "/api/accounts/acc1":
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Errorf("request body is not a JSON object: %v", err)
			}
			var list []map[string]json.RawMessage
			_ = json.Unmarshal([]byte(accounts), &list)
			var current map[string]json.RawMessage
			_ = json.Unmarshal(list[0]["settings"], &current)
			stored := maps.Clone(sent["settings"])
			// NetBird keeps the mode when a request leaves it out.
			if mode, ok := current["pq_mlkem_mode"]; ok && stored["pq_mlkem_mode"] == nil {
				stored["pq_mlkem_mode"] = mode
			}
			list[0]["settings"], _ = json.Marshal(stored)
			out, _ := json.Marshal(list[0])
			_, _ = w.Write(out)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]json.RawMessage {
		if sent == nil {
			return nil
		}
		return sent["settings"]
	}
}

// pqMlkemPlan is a plan that changes peer_login_expiration and carries the
// given mode.
func pqMlkemPlan(mode types.String) AccountSettingsModel {
	return AccountSettingsModel{
		Id:                       types.StringValue("acc1"),
		PeerLoginExpiration:      types.Int32Value(3600),
		PqMlkemMode:              mode,
		NetworkTrafficLogsGroups: types.ListNull(types.StringType),
		PeerExposeGroups:         types.ListNull(types.StringType),
		JwtAllowGroups:           types.ListNull(types.StringType),
		Ipv6EnabledGroups:        types.ListNull(types.StringType),
		DashboardFeatures:        types.ObjectNull(dashboardFeaturesTypes),
	}
}

func Test_updateAccountSettings_pqMlkemMode(t *testing.T) {
	withMode := stubAccountsWithMode(t, "permissive")
	for name, tc := range map[string]struct {
		accounts string
		planned  types.String
		wantErr  bool
		// sent is the mode in the update request; "<absent>" when the key is
		// left out.
		sent string
	}{
		"set, server does not know the mode":      {accounts: stubAccounts, planned: types.StringValue("strict"), wantErr: true},
		"left out, server does not know the mode": {accounts: stubAccounts, planned: types.StringNull(), sent: "<absent>"},
		"unknown, server does not know the mode":  {accounts: stubAccounts, planned: types.StringUnknown(), sent: "<absent>"},
		"set, server knows the mode":              {accounts: withMode, planned: types.StringValue("strict"), sent: `"strict"`},
		// The server keeps an omitted mode, so the one read before the update
		// is not sent back: it could only undo a change made in between.
		"left out, server knows the mode": {accounts: withMode, planned: types.StringNull(), sent: "<absent>"},
		"unknown, server knows the mode":  {accounts: withMode, planned: types.StringUnknown(), sent: "<absent>"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, put := settingsServer(t, tc.accounts)
			_, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", pqMlkemPlan(tc.planned), nil)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "pq_mlkem_mode needs NetBird 0.85 or newer") {
					t.Fatalf("expected the version error, found %v", err)
				}
				// The other settings of the plan must not be written either.
				if put() != nil {
					t.Errorf("no update may be sent, found %v", put())
				}
				return
			}
			if err != nil {
				t.Fatalf("update: %v", err)
			}
			if got := compact(t, put()["pq_mlkem_mode"]); got != tc.sent {
				t.Errorf("pq_mlkem_mode in the request: expected %s, found %s", tc.sent, got)
			}
			if got := compact(t, put()["peer_login_expiration"]); got != "3600" {
				t.Errorf("peer_login_expiration in the request: expected 3600, found %s", got)
			}
		})
	}
}

// stubAccountsWithSelectAccount is stubAccounts with the given value of
// peer_login_select_account_enabled; "" is a server before v0.86, which neither
// stores nor reports the setting.
func stubAccountsWithSelectAccount(t *testing.T, value string) string {
	t.Helper()
	const line = `    "peer_login_select_account_enabled": true,` + "\n"
	if !strings.Contains(stubAccounts, line) {
		t.Fatal("the stub account has no peer_login_select_account_enabled")
	}
	if value == "" {
		return strings.Replace(stubAccounts, line, "", 1)
	}
	return strings.Replace(stubAccounts, line, strings.Replace(line, "true", value, 1), 1)
}

// NetBird resets peer_login_select_account_enabled when a request leaves it
// out, so an update that does not configure it sends back the account's value.
// A server before v0.86 drops the setting: a plan that sets it, to false too,
// is refused before anything is written.
func Test_updateAccountSettings_peerLoginSelectAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		live    string
		planned types.Bool
		wantErr bool
		// sent is the value in the update request; "<absent>" when the key is
		// left out.
		sent string
	}{
		"enabled, server does not know it":  {live: "", planned: types.BoolValue(true), wantErr: true},
		"disabled, server does not know it": {live: "", planned: types.BoolValue(false), wantErr: true},
		"left out, server does not know it": {live: "", planned: types.BoolNull(), sent: "<absent>"},
		"unknown, server does not know it":  {live: "", planned: types.BoolUnknown(), sent: "<absent>"},
		"enabled":                           {live: "false", planned: types.BoolValue(true), sent: "true"},
		"disabled":                          {live: "true", planned: types.BoolValue(false), sent: "false"},
		"left out, enabled on the server":   {live: "true", planned: types.BoolNull(), sent: "true"},
		"left out, disabled on the server":  {live: "false", planned: types.BoolNull(), sent: "false"},
		"unknown, enabled on the server":    {live: "true", planned: types.BoolUnknown(), sent: "true"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, put := settingsServer(t, stubAccountsWithSelectAccount(t, tc.live))
			plan := pqMlkemPlan(types.StringNull())
			plan.PeerLoginSelectAccountEnabled = tc.planned
			_, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", plan, nil)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "peer_login_select_account_enabled needs NetBird 0.86 or newer") {
					t.Fatalf("expected the version error, found %v", err)
				}
				if put() != nil {
					t.Errorf("no update may be sent, found %v", put())
				}
				return
			}
			if err != nil {
				t.Fatalf("update: %v", err)
			}
			if got := compact(t, put()["peer_login_select_account_enabled"]); got != tc.sent {
				t.Errorf("peer_login_select_account_enabled in the request: expected %s, found %s", tc.sent, got)
			}
			if got := compact(t, put()["peer_login_expiration"]); got != "3600" {
				t.Errorf("peer_login_expiration in the request: expected 3600, found %s", got)
			}
		})
	}
}

// A plan that sets settings of two releases to a server older than both names
// the newer release, which has both.
func Test_checkSettingsKnown_namesTheNewestRelease(t *testing.T) {
	plan := pqMlkemPlan(types.StringValue("strict"))
	plan.PeerLoginSelectAccountEnabled = types.BoolValue(true)
	err := checkSettingsKnown(map[string]json.RawMessage{}, plan)
	if err == nil || !strings.Contains(err.Error(), "needs NetBird 0.86 or newer") {
		t.Errorf("expected NetBird 0.86 named, found %v", err)
	}
}

// Test_updateAccountSettings_selectAccountChangedAfterThePlan: like its
// neighbours, peer_login_select_account_enabled is compared with what the
// update was planned from. live is what the server holds when the update reads
// the settings, "" for a server that does not report the setting.
func Test_updateAccountSettings_selectAccountChangedAfterThePlan(t *testing.T) {
	on, off, none := types.BoolValue(true), types.BoolValue(false), types.BoolNull()
	for name, tc := range map[string]struct {
		prior, planned, configured types.Bool
		live                       string
		stops                      bool
		sent                       string
	}{
		"left out, changed on the server":               {prior: off, planned: off, configured: none, live: "true", stops: true},
		"configured as in state, changed on the server": {prior: on, planned: on, configured: on, live: "false", stops: true},
		"left out, the server stopped reporting it":     {prior: on, planned: on, configured: none, live: "", stops: true},
		"left out, unchanged on the server":             {prior: on, planned: on, configured: none, live: "true", sent: "true"},
		"changed by the plan, unchanged on the server":  {prior: off, planned: on, configured: on, live: "false", sent: "true"},
		"changed by the plan, already so on the server": {prior: off, planned: on, configured: on, live: "true", sent: "true"},
		"not in the state, left out":                    {prior: none, planned: types.BoolUnknown(), configured: none, live: "true", sent: "true"},
		"not in the state nor on the server, left out":  {prior: none, planned: types.BoolUnknown(), configured: none, live: "", sent: "<absent>"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, put := settingsServer(t, stubAccountsWithSelectAccount(t, tc.live))
			var stub []api.Account
			if err := json.Unmarshal([]byte(stubAccounts), &stub); err != nil {
				t.Fatal(err)
			}
			prior := pqMlkemPlan(types.StringNull())
			if d := accountAPIToTerraform(context.Background(), &stub[0], &prior); d.HasError() {
				t.Fatal(d)
			}
			prior.PeerLoginSelectAccountEnabled = tc.prior
			plan, config := prior, pqMlkemPlan(types.StringNull())
			plan.PeerLoginExpiration = types.Int32Value(3600)
			plan.PeerLoginSelectAccountEnabled = tc.planned
			config.PeerLoginSelectAccountEnabled = tc.configured
			base := &settingsBaseline{prior: prior, planned: plan, config: config}
			_, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", nullUnconfigured(plan, config), base)
			if tc.stops {
				var changed *settingsChangedError
				if !errors.As(err, &changed) || !slices.Equal(changed.names, []string{"peer_login_select_account_enabled"}) {
					t.Fatalf("expected peer_login_select_account_enabled reported as changed after the plan, found %v", err)
				}
				if put() != nil {
					t.Errorf("no update may be sent, found %v", put())
				}
				return
			}
			if err != nil {
				t.Fatalf("update: %v", err)
			}
			if got := compact(t, put()["peer_login_select_account_enabled"]); got != tc.sent {
				t.Errorf("peer_login_select_account_enabled in the request: expected %s, found %s", tc.sent, got)
			}
		})
	}
}

// An update is checked against what it was planned from. prior is the mode in
// the state, planned the mode in the plan as Terraform sent it, configured the
// mode in the configuration (null when it leaves the mode out), and live the
// mode the server holds when the update reads the settings, "" for a server
// that does not report one.
func Test_updateAccountSettings_modeChangedAfterThePlan(t *testing.T) {
	mode, none := types.StringValue, types.StringNull()
	for name, tc := range map[string]struct {
		prior, planned, configured types.String
		live                       string
		stops                      bool
		// wantErr is another error that ends the update before the write.
		wantErr string
		// sent is the mode in the update request when it proceeds.
		sent string
	}{
		// ignore_changes keeps permissive in the plan; someone raised the
		// account to strict meanwhile. Writing the plan would weaken it.
		"kept by ignore_changes, changed on the server": {
			prior: mode("permissive"), planned: mode("permissive"), configured: mode("off"), live: "strict", stops: true},
		"configured to the mode in state, changed on the server": {
			prior: mode("permissive"), planned: mode("permissive"), configured: mode("permissive"), live: "strict", stops: true},
		// Left out of the configuration, the plan promises the prior mode;
		// the server would keep strict and the result contradict the plan.
		"left out, changed on the server": {
			prior: mode("permissive"), planned: mode("permissive"), configured: none, live: "strict", stops: true},
		// A saved plan applied after a downgrade to a server without the mode.
		"the server stopped reporting the mode": {
			prior: mode("strict"), planned: mode("strict"), configured: mode("strict"), live: "", stops: true},
		"left out, the server stopped reporting the mode": {
			prior: mode("strict"), planned: mode("strict"), configured: none, live: "", stops: true},

		// A mode the plan changes is written as the plan shows, unless the
		// server holds a third mode by then: writing would discard it.
		"changed by the plan, changed on the server too": {
			prior: mode("permissive"), planned: mode("off"), configured: mode("off"), live: "strict", stops: true},
		"changed by the plan, unchanged on the server": {
			prior: mode("permissive"), planned: mode("strict"), configured: mode("strict"), live: "permissive", sent: `"strict"`},
		"changed by the plan, the server holds the planned mode": {
			prior: mode("permissive"), planned: mode("strict"), configured: mode("strict"), live: "strict", sent: `"strict"`},
		// The server stopped reporting the mode it had when the plan was made.
		"changed by the plan, the server stopped reporting the mode": {
			prior: mode("permissive"), planned: mode("strict"), configured: mode("strict"), live: "", stops: true},
		"unchanged on the server, mode left out": {
			prior: mode("permissive"), planned: mode("permissive"), configured: none, live: "permissive", sent: "<absent>"},
		// A state from before the attribute existed, or read from a server
		// that did not report the mode, is no baseline.
		"no mode in the prior state, mode set": {
			prior: none, planned: mode("strict"), configured: mode("strict"), live: "permissive", stops: true},
		"no mode in the prior state, mode left out": {
			prior: none, planned: none, configured: none, live: "strict", sent: "<absent>"},
	} {
		t.Run(name, func(t *testing.T) {
			accounts := stubAccounts
			if tc.live != "" {
				accounts = stubAccountsWithMode(t, tc.live)
			}
			srv, put := settingsServer(t, accounts)
			// The plan was made from the stub's account, as a refresh maps it,
			// with the prior mode; it keeps every setting the configuration
			// leaves out, and changes peer_login_expiration from 86400 to 3600,
			// so the update has a change to send whatever the mode does.
			var stub []api.Account
			if err := json.Unmarshal([]byte(stubAccountsWithMode(t, "off")), &stub); err != nil {
				t.Fatal(err)
			}
			prior := pqMlkemPlan(tc.prior)
			if d := accountAPIToTerraform(context.Background(), &stub[0], &prior); d.HasError() {
				t.Fatal(d)
			}
			prior.PqMlkemMode = tc.prior
			plan, config := prior, pqMlkemPlan(tc.configured)
			plan.PeerLoginExpiration = types.Int32Value(3600)
			plan.PqMlkemMode = tc.planned
			if tc.prior.IsNull() && tc.configured.IsNull() {
				// UseNonNullStateForUnknown leaves a mode with no prior value
				// unknown.
				plan.PqMlkemMode = types.StringUnknown()
			}
			base := &settingsBaseline{prior: prior, planned: plan, config: config}
			_, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "acc1", nullUnconfigured(plan, config), base)
			if tc.stops || tc.wantErr != "" {
				var changed *settingsChangedError
				switch {
				case tc.stops && (!errors.As(err, &changed) || !slices.Equal(changed.names, []string{"pq_mlkem_mode"})):
					t.Fatalf("expected pq_mlkem_mode reported as changed after the plan, found %v", err)
				case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
					t.Fatalf("expected an error with %q, found %v", tc.wantErr, err)
				}
				if put() != nil {
					t.Errorf("no update may be sent, found %v", put())
				}
				return
			}
			if err != nil {
				t.Fatalf("update: %v", err)
			}
			if got := compact(t, put()["pq_mlkem_mode"]); got != tc.sent {
				t.Errorf("pq_mlkem_mode in the request: expected %s, found %s", tc.sent, got)
			}
			if got := compact(t, put()["peer_login_expiration"]); got != "3600" {
				t.Errorf("peer_login_expiration in the request: expected 3600, found %s", got)
			}
		})
	}

	// Without a baseline (the resource is being created) nothing is compared.
	t.Run("create", func(t *testing.T) {
		srv, put := settingsServer(t, stubAccountsWithMode(t, "strict"))
		if _, err := updateAccountSettings(context.Background(), netbird.New(srv.URL, "token"), "", pqMlkemPlan(mode("permissive")), nil); err != nil {
			t.Fatalf("update: %v", err)
		}
		if got := compact(t, put()["pq_mlkem_mode"]); got != `"permissive"` {
			t.Errorf("pq_mlkem_mode in the request: expected \"permissive\", found %s", got)
		}
	})
}

// Test_settingsChangedSincePlan_idsByBytes: a group ID in peer_expose_groups
// is compared on its bytes, as NetBird keeps IDs as they come: changed to
// another Unicode form on the server before a login expiration update, it
// names another group, and the update stops.
func Test_settingsChangedSincePlan_idsByBytes(t *testing.T) {
	ctx := context.Background()
	var stub []api.Account
	if err := json.Unmarshal([]byte(stubAccountsWithMode(t, "off")), &stub); err != nil {
		t.Fatal(err)
	}
	stub[0].Settings.PeerExposeGroups = []string{"caf\u00e9"}
	prior := pqMlkemPlan(types.StringValue("off"))
	if d := accountAPIToTerraform(ctx, &stub[0], &prior); d.HasError() {
		t.Fatal(d)
	}
	plan := prior
	plan.PeerLoginExpiration = types.Int32Value(7200)
	for name, tc := range map[string]struct {
		live string
		want []string
	}{
		"same bytes":             {live: "caf\u00e9"},
		"another Unicode form":   {live: "cafe\u0301", want: []string{"peer_expose_groups"}},
		"another group entirely": {live: "tea", want: []string{"peer_expose_groups"}},
	} {
		t.Run(name, func(t *testing.T) {
			live := stub[0]
			live.Settings.PeerExposeGroups = []string{tc.live}
			got, err := settingsChangedSincePlan(ctx, settingsBaseline{prior: prior, planned: plan, config: plan}, &live)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}
