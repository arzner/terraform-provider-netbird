//go:build e2e

package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// Test_Account_WithoutExtraSettings runs the account settings lifecycle on an
// account whose response has no extra settings. NetBird v0.85 creates every
// account with them and keeps them when an update leaves them out, so only an
// account stored without them answers that way, and a stand-in plays the
// server: it keeps the stored extra settings when a request has none, and
// otherwise stores the request's, reporting user_email_mapping_enabled false
// and no traffic log groups as a self-hosted server does.
//
// The data source and an import read the account; a change to another setting
// must not send extra settings; configuring one creates them, and the plans
// after both applies are empty.
func Test_Account_WithoutExtraSettings(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	t.Setenv("NB_ACCOUNT_ID", "")

	var mu sync.Mutex
	settings := map[string]json.RawMessage{
		"peer_login_expiration_enabled":      json.RawMessage(`true`),
		"peer_login_expiration":              json.RawMessage(`86400`),
		"peer_inactivity_expiration_enabled": json.RawMessage(`false`),
		"peer_inactivity_expiration":         json.RawMessage(`600`),
		"regular_users_view_blocked":         json.RawMessage(`true`),
		"peer_expose_enabled":                json.RawMessage(`false`),
		"peer_expose_groups":                 json.RawMessage(`[]`),
	}
	var lastPut map[string]json.RawMessage
	account := func() []byte {
		out, _ := json.Marshal(map[string]any{"id": "acc1", "domain": "example.test", "settings": settings})
		return out
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/accounts":
			_, _ = fmt.Fprintf(w, "[%s]", account())
		case r.Method == http.MethodPut && r.URL.Path == "/api/accounts/acc1":
			var req struct {
				Settings map[string]json.RawMessage `json:"settings"`
			}
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &req); err != nil || req.Settings == nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"message":"invalid body","code":400}`)
				return
			}
			lastPut = req.Settings
			stored := maps.Clone(req.Settings)
			if raw, ok := req.Settings["extra"]; ok {
				var in struct {
					PeerApproval  bool `json:"peer_approval_enabled"`
					UserApproval  bool `json:"user_approval_required"`
					Logs          bool `json:"network_traffic_logs_enabled"`
					PacketCounter bool `json:"network_traffic_packet_counter_enabled"`
				}
				_ = json.Unmarshal(raw, &in)
				stored["extra"], _ = json.Marshal(map[string]any{
					"peer_approval_enabled":                  in.PeerApproval,
					"user_approval_required":                 in.UserApproval,
					"network_traffic_logs_enabled":           in.Logs,
					"network_traffic_packet_counter_enabled": in.PacketCounter,
					"network_traffic_logs_groups":            nil,
					"user_email_mapping_enabled":             false,
				})
			} else if old, ok := settings["extra"]; ok {
				stored["extra"] = old
			}
			settings = stored
			_, _ = w.Write(account())
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"message":"unexpected %s %s","code":400}`, r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	provider := fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}
`, srv.URL)
	const address = "netbird_account_settings.acc"
	resourceConfig := func(body string) string {
		return provider + "\nresource \"netbird_account_settings\" \"acc\" {\n" + body + "\n}\n"
	}
	extraSent := func(want bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if extra, sent := lastPut["extra"]; sent != want {
				return fmt.Errorf("extra in the update request: expected sent %v, found %v (%s)", want, sent, extra)
			}
			return nil
		}
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: provider + "\ndata \"netbird_account_settings\" \"acc\" {}\n",
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.netbird_account_settings.acc", "id", "acc1"),
					resource.TestCheckResourceAttr("data.netbird_account_settings.acc", "peer_approval_enabled", "false"),
					resource.TestCheckResourceAttr("data.netbird_account_settings.acc", "user_approval_required", "false"),
					resource.TestCheckNoResourceAttr("data.netbird_account_settings.acc", "user_email_mapping_enabled"),
					resource.TestCheckNoResourceAttr("data.netbird_account_settings.acc", "network_traffic_logs_groups.#"),
				),
			},
			{
				Config:             resourceConfig(`peer_login_expiration = 86400`),
				ResourceName:       address,
				ImportState:        true,
				ImportStateId:      "acc1",
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected one imported account, found %d", len(states))
					}
					attrs := states[0].Attributes
					if attrs["peer_approval_enabled"] != "false" {
						return fmt.Errorf("peer_approval_enabled: expected false after the import, found %q", attrs["peer_approval_enabled"])
					}
					if v, ok := attrs["user_email_mapping_enabled"]; ok && v != "" {
						return fmt.Errorf("user_email_mapping_enabled: expected null after the import, found %q", v)
					}
					return nil
				},
			},
			{
				Config:           resourceConfig(`peer_login_expiration = 3600`),
				ConfigPlanChecks: updatesInPlace(address),
				Check: resource.ComposeAggregateTestCheckFunc(
					extraSent(false),
					resource.TestCheckResourceAttr(address, "peer_login_expiration", "3600"),
					resource.TestCheckResourceAttr(address, "user_approval_required", "false"),
					resource.TestCheckNoResourceAttr(address, "user_email_mapping_enabled"),
				),
			},
			{
				Config: resourceConfig(`
  peer_login_expiration  = 3600
  user_approval_required = true
`),
				ConfigPlanChecks: updatesInPlace(address),
				Check: resource.ComposeAggregateTestCheckFunc(
					extraSent(true),
					resource.TestCheckResourceAttr(address, "user_approval_required", "true"),
					resource.TestCheckResourceAttr(address, "user_email_mapping_enabled", "false"),
					resource.TestCheckResourceAttr(address, "peer_approval_enabled", "false"),
				),
			},
		},
	})
}
