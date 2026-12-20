//go:build e2e

package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_Token_Create(t *testing.T) {
	testE2E(t)
	rName := "t" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_token." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(func(ctx context.Context, id string) (*api.PersonalAccessToken, error) {
			return testClient().Tokens.Get(ctx, mustE2E().UserID, id)
		}, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testTokenResource(rName, mustE2E().UserID, `180`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttrSet(rNameFull, "token"),
					resource.TestCheckResourceAttrSet(rNameFull, "expiration_date"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "expiration_days", "180"),
					resource.TestCheckResourceAttr(rNameFull, "user_id", mustE2E().UserID),
					func(s *terraform.State) error {
						uID := s.RootModule().Resources[rNameFull].Primary.Attributes["user_id"]
						tID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						token, err := testClient().Tokens.Get(context.Background(), uID, tID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name": {rName, token.Name},
						})
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateIdFunc:       testImportIDFrom(rNameFull, "/", "user_id", "id"),
				ImportStateVerifyIgnore: []string{"token"},
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
		},
	})
}

// Test_Token_CreatedByAnotherUser: a token the provider's user creates for a
// service user is owned by the service user and created by the caller. The
// data source used to report the creator as user_id, which only went unseen
// while every test read a token the caller made for itself.
func Test_Token_CreatedByAnotherUser(t *testing.T) {
	testE2E(t)
	rName := "t" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_token." + rName
	dsName := "data.netbird_token." + rName
	userFull := "netbird_user." + rName
	caller := mustE2E().UserID
	var createdID, ownerID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckGone(func(ctx context.Context, id string) (*api.PersonalAccessToken, error) {
			return testClient().Tokens.Get(ctx, ownerID, id)
		}, &createdID),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "netbird_user" "%[1]s" {
  name            = "%[1]s"
  is_service_user = true
  role            = "user"
}

resource "netbird_token" "%[1]s" {
  user_id         = netbird_user.%[1]s.id
  name            = "%[1]s"
  expiration_days = 30
}

data "netbird_token" "%[1]s" {
  user_id = netbird_user.%[1]s.id
  id      = netbird_token.%[1]s.id
}
`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					testRecordID(userFull, &ownerID),
					resource.TestCheckResourceAttrPair(rNameFull, "user_id", userFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "created_by", caller),
					resource.TestCheckResourceAttrPair(dsName, "user_id", userFull, "id"),
					resource.TestCheckResourceAttr(dsName, "created_by", caller),
					func(s *terraform.State) error {
						token, err := testClient().Tokens.Get(context.Background(), ownerID, createdID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"created_by": {caller, token.CreatedBy},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) {
					return ownerID + "/" + createdID, nil
				},
				ImportStateVerifyIgnore: []string{"token"},
			},
		},
	})
}

func testTokenResource(rName, userID, expiryDays string) string {
	return fmt.Sprintf(`resource "netbird_token" "%s" {
  user_id         = "%s"
  name            = "%s"
  expiration_days = %s
}
`, rName, userID, rName, expiryDays)
}
