//go:build e2e

package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_ReverseProxyToken_Create(t *testing.T) {
	testE2E(t)
	rName := "pt" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_token." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckReverseProxyTokenRevoked(&createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyTokenResource(rName, rName, "expires_in = 86400"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					// nbx_ and 36 characters (types.ProxyTokenPrefix and
					// ProxyTokenLength, v0.85.2): the plaintext from create.
					resource.TestMatchResourceAttr(rNameFull, "token", regexp.MustCompile(`^nbx_.{36}$`)),
					resource.TestCheckResourceAttrSet(rNameFull, "created_at"),
					resource.TestCheckResourceAttrSet(rNameFull, "expires_at"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "expires_in", "86400"),
					func(s *terraform.State) error {
						token, err := testReverseProxyToken(createdID)
						if err != nil {
							return err
						}
						if token.ExpiresAt == nil {
							return errors.New("expires_at is null on the server, expected a one day lifetime")
						}
						return matchPairs(map[string][]any{
							"name":     {rName, token.Name},
							"revoked":  {false, token.Revoked},
							"lifetime": {24 * time.Hour, token.ExpiresAt.Sub(token.CreatedAt).Round(time.Second)},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				// The API returns the plaintext token only from create.
				ImportStateVerifyIgnore: []string{"token"},
			},
			{
				// Imported, expires_in comes from the two timestamps, so the
				// configuration that created the token plans no change.
				Config:          testReverseProxyTokenResource(rName, rName, "expires_in = 86400"),
				ResourceName:    rNameFull,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
			},
			{
				// A configuration that leaves expires_in out asks for a token
				// that never expires, which this one is not: it is replaced.
				Config:             testReverseProxyTokenResource(rName, rName, ""),
				ResourceName:       rNameFull,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionReplace),
				}},
			},
		},
	})
}

func Test_ReverseProxyToken_NeverExpires(t *testing.T) {
	testE2E(t)
	rName := "pt" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_token." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckReverseProxyTokenRevoked(&createdID),
		Steps: []resource.TestStep{
			{
				Config: testReverseProxyTokenResource(rName, rName, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckNoResourceAttr(rNameFull, "expires_in"),
					resource.TestCheckNoResourceAttr(rNameFull, "expires_at"),
					func(s *terraform.State) error {
						token, err := testReverseProxyToken(createdID)
						if err != nil {
							return err
						}
						if token.ExpiresAt != nil {
							return fmt.Errorf("expires_at is %s on the server, expected none", token.ExpiresAt)
						}
						return nil
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"token"},
			},
		},
	})
}

// Test_ReverseProxyToken_RejectsLongName: the server limits the name to 255
// bytes (handler.go, v0.85.2), so a name of 255 bytes is created and one of
// 256 bytes is refused at plan time, also when it is 128 characters long.
func Test_ReverseProxyToken_RejectsLongName(t *testing.T) {
	testE2E(t)
	rName := "pt" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_reverse_proxy_token." + rName
	longest := rName + strings.Repeat("x", 255-len(rName))
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckReverseProxyTokenRevoked(&createdID),
		Steps: []resource.TestStep{
			{
				Config:      testReverseProxyTokenResource(rName, strings.Repeat("\u00e9", 128), ""),
				ExpectError: regexp.MustCompile(`(?s)name.*255`),
			},
			{
				Config: testReverseProxyTokenResource(rName, longest, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					func(*terraform.State) error {
						token, err := testReverseProxyToken(createdID)
						if err != nil {
							return err
						}
						if token.Name != longest {
							return fmt.Errorf("name on the server: expected %d bytes, found %q", len(longest), token.Name)
						}
						return nil
					},
				),
			},
		},
	})
}

func Test_ReverseProxyToken_RejectsInvalidLifetime(t *testing.T) {
	testE2E(t)
	rName := "pt" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				// 0 means "never" to the API, which unset already says; one
				// spelling keeps imports from flipping between the two.
				Config:      testReverseProxyTokenResource(rName, rName, "expires_in = 0"),
				ExpectError: regexp.MustCompile(`expires_in`),
			},
			{
				// One past the int range of 32-bit builds.
				Config:      testReverseProxyTokenResource(rName, rName, "expires_in = 2147483648"),
				ExpectError: regexp.MustCompile(`expires_in`),
			},
		},
	})
}

// testReverseProxyToken returns the listed token with the given ID, revoked or
// not, so callers can tell a revoked token from one that was never created.
func testReverseProxyToken(id string) (*api.ProxyToken, error) {
	tokens, err := testClient().ReverseProxyTokens.List(context.Background())
	if err != nil {
		return nil, err
	}
	idx := slices.IndexFunc(tokens, func(t api.ProxyToken) bool { return t.Id == id })
	if idx < 0 {
		return nil, fmt.Errorf("reverse proxy token %s is not among the %d listed tokens", id, len(tokens))
	}
	return &tokens[idx], nil
}

// testReverseProxyTokenReplaced checks a replacement on the server: the token
// in state is active, and every other token named like the old one is revoked.
func testReverseProxyTokenReplaced(address, oldName string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		id := s.RootModule().Resources[address].Primary.Attributes["id"]
		tokens, err := testClient().ReverseProxyTokens.List(context.Background())
		if err != nil {
			return err
		}
		found := false
		for _, t := range tokens {
			switch {
			case t.Id == id && t.Revoked:
				return fmt.Errorf("the replacement token %s is revoked", id)
			case t.Id == id:
				found = true
			case t.Name == oldName && !t.Revoked:
				return fmt.Errorf("the replaced token %s is still active", t.Id)
			}
		}
		if !found {
			return fmt.Errorf("the replacement token %s is not listed", id)
		}
		return nil
	}
}

// testCheckReverseProxyTokenRevoked checks the destroy on the server. The API
// keeps revoked tokens in its list, so gone means revoked, not absent.
func testCheckReverseProxyTokenRevoked(id *string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if *id == "" {
			return errors.New("the destroy check has no ID to look up; the test never recorded one")
		}
		tokens, err := testClient().ReverseProxyTokens.List(context.Background())
		if err != nil {
			return err
		}
		// Destroy revokes, and the server keeps revoked tokens in the list, so a
		// token missing from it means something deleted it instead.
		idx := slices.IndexFunc(tokens, func(t api.ProxyToken) bool { return t.Id == *id })
		if idx < 0 {
			return fmt.Errorf("reverse proxy token %s is missing from the list after destroy, expected it to be listed as revoked", *id)
		}
		if !tokens[idx].Revoked {
			return fmt.Errorf("reverse proxy token %s is still active on the management server after destroy", *id)
		}
		return nil
	}
}

func testReverseProxyTokenResource(rName, name, extra string) string {
	return fmt.Sprintf(`resource "netbird_reverse_proxy_token" "%s" {
  name = %q
  %s
}
`, rName, name, extra)
}
