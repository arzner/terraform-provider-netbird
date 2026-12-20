//go:build e2e

package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"golang.org/x/text/unicode/norm"
)

// Test_User_CreateNonNFCIDKeepsNoState runs Terraform against a stub whose
// identity provider gives a new user an ID that is not in NFC, while another
// user holds the NFC spelling of it. The create is refused and leaves no
// state: the next plan creates the user again. Were the refused state kept,
// Terraform would hold it under the NFC spelling, tainted, and plan to
// replace it, deleting the other user (#117).
func Test_User_CreateNonNFCIDKeepsNoState(t *testing.T) {
	var mu sync.Mutex
	deletes := 0
	user := func(id, email string) map[string]any {
		return map[string]any{
			"id": id, "email": email, "name": "Jose", "role": "user", "status": "invited",
			"auto_groups": []string{}, "is_service_user": false, "is_blocked": false, "issued": "api",
			"idp_id": "idp", "last_login": "0001-01-01T00:00:00Z",
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		answer := func(v any) {
			out, _ := json.Marshal(v)
			_, _ = w.Write(out)
		}
		switch {
		case r.URL.Path == "/api/accounts":
			_, _ = io.WriteString(w, `[{"id":"a1"}]`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/users":
			answer(user(decomposed, "jose@example.com"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			answer([]any{user(decomposed, "jose@example.com"), user(norm.NFC.String(decomposed), "other@example.com")})
		case r.Method == http.MethodDelete:
			mu.Lock()
			deletes++
			mu.Unlock()
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
	}))
	defer srv.Close()
	clearConnectionEnv(t, map[string]string{"NB_MANAGEMENT_URL": srv.URL, "NB_PAT": "t"})
	const config = `
resource "netbird_user" "jose" {
  email = "jose@example.com"
  name  = "Jose"
  role  = "user"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile(`(?s)ID not in Unicode normal form C.*created\s+in\s+NetBird`),
			},
			{
				// Nothing in the state: the user is to be created, not replaced,
				// and the create is refused again. A failed plan check fails the
				// step with its own error, which ExpectError does not match.
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("netbird_user.jose", plancheck.ResourceActionCreate),
				}},
				ExpectError: regexp.MustCompile(`(?s)ID not in Unicode normal form C.*created\s+in\s+NetBird`),
			},
		},
	})
	mu.Lock()
	defer mu.Unlock()
	if deletes != 0 {
		t.Errorf("expected no delete, found %d", deletes)
	}
}
