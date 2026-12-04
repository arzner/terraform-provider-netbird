//go:build e2e

package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// A revoked token must stop the provider before anything runs.
//
// The server answers every request of a deleted PAT with 404. Without the
// startup check a refresh read every object as deleted outside Terraform and
// dropped it from state, and a destroy counted every 404 as done, while the
// objects stayed on the server. The steps apply with a valid token, then plan
// with the revoked one, and then check that state and server still hold the
// group.
func Test_Provider_RevokedToken(t *testing.T) {
	rName := "tf_" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	group := fmt.Sprintf(`
resource "netbird_group" %[1]q {
  name = %[1]q
}
`, rName)
	env := testE2E(t)
	revoked := testRevokedToken(t)
	var groupID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &groupID),
		Steps: []resource.TestStep{
			{
				// A token the server cannot parse is refused with 401.
				Config:      `provider "netbird" { token = "nbp_not_a_token" }` + group,
				ExpectError: regexp.MustCompile(`(?s)Invalid NetBird token.*rejected the token \(HTTP 401\)`),
			},
			{
				Config: group,
				Check:  testRecordID(address, &groupID),
			},
			{
				PreConfig: func() {
					t.Setenv("NB_PAT", revoked)
					// The premise: a revoked PAT reads an existing object as missing.
					_, err := netbird.New(env.ManagementURL, revoked).Groups.Get(context.Background(), groupID)
					if !netbird.IsNotFound(err) {
						// The error's message may carry the token's hash.
						var apiErr *netbird.APIError
						if errors.As(err, &apiErr) {
							t.Fatalf("reading the group with a revoked token: got HTTP %d, want 404", apiErr.StatusCode)
						}
						t.Fatalf("reading the group with a revoked token: got %T (nil: %t), want HTTP 404", err, err == nil)
					}
				},
				// The plan stops, so nothing reaches a refresh or an apply. The
				// token comes from NB_PAT; in the configuration the CLI would
				// print it with the diagnostic.
				Config:      group,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Invalid NetBird token.*rejected the token \(HTTP 404\)`),
			},
			{
				// An empty plan with the valid token: the refresh finds the group
				// in state and on the server, unchanged.
				PreConfig: func() { t.Setenv("NB_PAT", env.Token) },
				Config:    group,
				PlanOnly:  true,
			},
		},
	})
}

// testRevokedToken creates a PAT for the deployment's owner and deletes it.
func testRevokedToken(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	userID := mustE2E().UserID
	created, err := testClient().Tokens.Create(ctx, userID,
		api.PersonalAccessTokenRequest{Name: "tf_revoked_" + acctest.RandString(8), ExpiresIn: 1})
	if err != nil {
		t.Fatalf("create the token to revoke: %v", err)
	}
	if err := testClient().Tokens.Delete(ctx, userID, created.PersonalAccessToken.Id); err != nil {
		t.Fatalf("revoke the token: %v", err)
	}
	return created.PlainToken
}

// account_id, in the provider block or NB_ACCOUNT_ID, must name the account
// the server reports for the token.
func Test_Provider_AccountID(t *testing.T) {
	accountID := testE2E(t).AccountID
	dataSource := `
data "netbird_groups" "all" {
  name = "All"
}
`
	withAccount := func(id string) string {
		return fmt.Sprintf(`provider "netbird" { account_id = %q }`, id) + dataSource
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      withAccount("not-" + accountID),
				ExpectError: regexp.MustCompile(`Wrong NetBird account`),
			},
			{
				PreConfig:   func() { t.Setenv("NB_ACCOUNT_ID", "not-"+accountID) },
				Config:      dataSource,
				ExpectError: regexp.MustCompile(`Wrong NetBird account`),
			},
			{
				// The block wins over the variable the previous step left set.
				Config: withAccount(accountID),
				Check:  resource.TestCheckResourceAttr("data.netbird_groups.all", "ids.0", e2eGroupAllID()),
			},
		},
	})
}
