//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_UserInvite runs an invite through its life on the harness, which uses
// NetBird's embedded identity provider: create, regenerate in place through
// expires_in, import, replace through role, accept through the public endpoint
// (the resource stays, accepted), and destroy. The accepted user is deleted
// afterwards.
func Test_UserInvite(t *testing.T) {
	testE2E(t)
	rName := "inv" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_user_invite." + rName
	email := rName + "@example.com"
	groupID := e2eGroupNotAllID()
	configGroups := func(role, groups, expiresIn string) string {
		return fmt.Sprintf(`resource "netbird_user_invite" %q {
  email       = %q
  name        = "Invited User"
  role        = %q
  auto_groups = %s
  expires_in  = %s
}`, rName, email, role, groups, expiresIn)
	}
	config := func(role, expiresIn string) string {
		return configGroups(role, fmt.Sprintf("[%q]", groupID), expiresIn)
	}
	var id, token string
	record := func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("not found: %s", address)
		}
		id, token = rs.Primary.ID, rs.Primary.Attributes["invite_token"]
		return nil
	}
	// onServer compares the state with the invite as NetBird lists it.
	onServer := func(role string, validFor time.Duration) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			attrs := s.RootModule().Resources[address].Primary.Attributes
			invite, err := testFindInvite(attrs["id"])
			if err != nil {
				return err
			}
			if invite == nil {
				return fmt.Errorf("invite %s is not on the server", attrs["id"])
			}
			if left := time.Until(invite.ExpiresAt); left > validFor || left < validFor-10*time.Minute {
				return fmt.Errorf("invite expires in %s, expected about %s", left, validFor)
			}
			if !strings.HasPrefix(attrs["invite_token"], "nbi_") {
				return fmt.Errorf("invite_token is not an invite token")
			}
			return matchPairs(map[string][]any{
				"email":         {attrs["email"], invite.Email},
				"name":          {attrs["name"], invite.Name},
				"role":          {attrs["role"], role},
				"server role":   {invite.Role, role},
				"auto_groups.#": {attrs["auto_groups.#"], fmt.Sprint(len(invite.AutoGroups))},
				"auto_groups.0": {attrs["auto_groups.0"], invite.AutoGroups[0]},
				"expires_at":    {attrs["expires_at"], invite.ExpiresAt.UTC().Format(time.RFC3339Nano)},
				"created_at":    {attrs["created_at"], invite.CreatedAt.UTC().Format(time.RFC3339)},
				"expired":       {attrs["expired"], "false"},
				"accepted":      {attrs["accepted"], "false"},
			})
		}
	}
	t.Cleanup(func() {
		users, err := testClient().Users.List(context.Background())
		if err != nil {
			t.Errorf("list users: %v", err)
			return
		}
		for _, u := range users {
			if strings.EqualFold(u.Email, email) {
				if err := testClient().Users.Delete(context.Background(), u.Id); err != nil {
					t.Errorf("delete the accepted user: %v", err)
				}
			}
		}
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// The destroy leaves no invite for the email, and the user who
		// accepted it stays.
		CheckDestroy: func(*terraform.State) error {
			invites, err := testClient().Users.ListInvites(context.Background())
			if err != nil {
				return err
			}
			for _, inv := range invites {
				if strings.EqualFold(inv.Email, email) {
					return fmt.Errorf("invite %s for %s is still on the server", inv.Id, email)
				}
			}
			users, err := testClient().Users.List(context.Background())
			if err != nil {
				return err
			}
			for _, u := range users {
				if strings.EqualFold(u.Email, email) {
					return nil
				}
			}
			return fmt.Errorf("the user who accepted the invite is gone")
		},
		Steps: []resource.TestStep{
			{Config: config("user", "60"), ExpectError: regexp.MustCompile(`expires_in`)},
			{Config: config("owner", "7200"), ExpectError: regexp.MustCompile(`(?s)role.*value must be one of`)},
			// Beyond what the server can turn into a duration.
			{Config: config("user", "9223372037"), ExpectError: regexp.MustCompile(`(?s)expires_in.*between`)},
			{Config: configGroups("user", "[null]", "7200"), ExpectError: regexp.MustCompile(`(?s)auto_groups.*null`)},
			{
				Config: config("user", "7200"),
				Check:  resource.ComposeAggregateTestCheckFunc(onServer("user", 2*time.Hour), record),
			},
			// A new expires_in regenerates the invite in place: same ID, a
			// new token and expiry.
			{
				Config:           config("user", "3600"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(address)}},
				Check: resource.ComposeAggregateTestCheckFunc(
					onServer("user", time.Hour),
					func(s *terraform.State) error {
						attrs := s.RootModule().Resources[address].Primary.Attributes
						if attrs["id"] != id || attrs["invite_token"] == token {
							return fmt.Errorf("expected invite %s with a new token, found %s (token changed: %t)", id, attrs["id"], attrs["invite_token"] != token)
						}
						return nil
					},
					record,
				),
			},
			// NetBird does not return the token or expires_in.
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"invite_token", "expires_in"},
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					// Null attributes are absent from the flattened state; an
					// empty string would be a value.
					for _, attr := range []string{"invite_token", "expires_in"} {
						if _, ok := states[0].Attributes[attr]; ok {
							return fmt.Errorf("%s is not null after the import", attr)
						}
					}
					return nil
				},
			},
			// Import by identity (#209): expires_in is never read back, so the import plans to set it, as the import by ID
			// leaves it out of the comparison.
			{ResourceName: address, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
			// A new role replaces the invite; the old one is gone.
			{
				Config: config("auditor", "3600"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					onServer("auditor", time.Hour),
					func(*terraform.State) error {
						old, err := testFindInvite(id)
						if err != nil || old != nil {
							return fmt.Errorf("the replaced invite %s is still listed (%v)", id, err)
						}
						return nil
					},
					record,
				),
			},
			// Regenerated in NetBird: the token in state is revoked, so the
			// refresh clears it, and nothing is planned.
			{
				PreConfig: func() {
					regenerated, err := testClient().Users.RegenerateInvite(context.Background(), id, api.UserInviteRegenerateRequest{})
					if err != nil {
						t.Fatal("regenerate the invite outside Terraform failed")
					}
					token = regenerated.InviteToken
				},
				Config: config("auditor", "3600"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.TestCheckNoResourceAttr(address, "invite_token"),
			},
			// The user accepts: NetBird deletes the invite and creates the
			// user. The resource stays, accepted, and plans nothing.
			{
				PreConfig: func() {
					// The error would quote the URL, which holds the token.
					if _, err := testClient().Users.AcceptInvite(context.Background(), token,
						api.UserInviteAcceptRequest{Password: "Accept-" + acctest.RandString(8) + "1"}); err != nil {
						t.Fatal("accept the invite failed")
					}
				},
				Config: config("auditor", "3600"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "accepted", "true"),
					resource.TestCheckNoResourceAttr(address, "invite_token"),
					func(*terraform.State) error {
						if inv, err := testFindInvite(id); err != nil || inv != nil {
							return fmt.Errorf("the accepted invite %s is still listed (%v)", id, err)
						}
						return nil
					},
				),
			},
			// The user has the email now: a new role for it is refused at
			// plan, before the replacement could delete the record.
			{Config: config("admin", "3600"), ExpectError: regexp.MustCompile(`Invite already accepted`)},
			// NetBird compares emails case-insensitively: a new case is still
			// the user's email.
			{
				Config:      strings.Replace(config("auditor", "3600"), email, strings.ToUpper(email), 1),
				ExpectError: regexp.MustCompile(`Invite already accepted`),
			},
		},
	})
}

// testFindInvite returns the invite with the ID as NetBird lists it, or nil.
func testFindInvite(id string) (*api.UserInvite, error) {
	invites, err := testClient().Users.ListInvites(context.Background())
	if err != nil {
		return nil, err
	}
	for i := range invites {
		if invites[i].Id == id {
			return &invites[i], nil
		}
	}
	return nil, nil
}
