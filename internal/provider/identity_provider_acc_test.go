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
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_IdentityProvider_Create(t *testing.T) {
	testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_identity_provider." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().IdentityProviders.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testIdentityProviderResource(rName, "jumpcloud", "oidc", "client-id", "client-secret", "https://oauth.id.jumpcloud.com/"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", "jumpcloud"),
					resource.TestCheckResourceAttr(rNameFull, "type", "oidc"),
					resource.TestCheckResourceAttr(rNameFull, "client_id", "client-id"),
					resource.TestCheckResourceAttr(rNameFull, "client_secret", "client-secret"),
					resource.TestCheckResourceAttr(rNameFull, "issuer", "https://oauth.id.jumpcloud.com/"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						idp, err := testClient().IdentityProviders.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						return matchPairs(map[string][]any{
							"name":      {"jumpcloud", idp.Name},
							"type":      {api.IdentityProviderTypeOidc, idp.Type},
							"client_id": {"client-id", idp.ClientId},
							"issuer":    {"https://oauth.id.jumpcloud.com/", idp.Issuer},
						})
					},
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret"},
			},
			// Import by identity (#209): client_secret is never read back, so the import plans to set it, as the import by ID
			// leaves it out of the comparison.
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity, ExpectNonEmptyPlan: true},
		},
	})
}

func Test_IdentityProvider_Update(t *testing.T) {
	testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_identity_provider." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().IdentityProviders.Get, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testIdentityProviderResource(rName, "jumpcloud", "oidc", "client-id", "client-secret", "https://oauth.id.jumpcloud.com/"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
				),
			},
			{
				ResourceName: rName,
				Config:       testIdentityProviderResource(rName, "updated-jumpcloud", "oidc", "new-client-id", "new-secret", "https://oauth.id.jumpcloud.com/"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", "updated-jumpcloud"),
					resource.TestCheckResourceAttr(rNameFull, "type", "oidc"),
					resource.TestCheckResourceAttr(rNameFull, "client_id", "new-client-id"),
					resource.TestCheckResourceAttr(rNameFull, "client_secret", "new-secret"),
					resource.TestCheckResourceAttr(rNameFull, "issuer", "https://oauth.id.jumpcloud.com/"),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						idp, err := testClient().IdentityProviders.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						return matchPairs(map[string][]any{
							"name":      {"updated-jumpcloud", idp.Name},
							"type":      {api.IdentityProviderTypeOidc, idp.Type},
							"client_id": {"new-client-id", idp.ClientId},
							"issuer":    {"https://oauth.id.jumpcloud.com/", idp.Issuer},
						})
					},
				),
			},
		},
	})
}

// Test_IdentityProvider_TypesAddedInNetBird covers the types the provider
// did not accept before (authentik, keycloak and adfs): each is created with a
// type-prefixed ID, renamed in place keeping its ID and type, checked through
// the API, and imported.
func Test_IdentityProvider_TypesAddedInNetBird(t *testing.T) {
	testE2E(t)
	rName := "idp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	added := []string{"authentik", "keycloak", "adfs"}
	ids := map[string]*string{}
	for _, typ := range added {
		ids[typ] = new(string)
	}
	config := func(suffix string) string {
		var b strings.Builder
		for _, typ := range added {
			b.WriteString(testIdentityProviderResource(rName+typ, typ+suffix, typ, "client-id", "client-secret", "https://oauth.id.jumpcloud.com/"))
		}
		return b.String()
	}
	check := func(suffix string, record bool) resource.TestCheckFunc {
		var checks []resource.TestCheckFunc
		for _, typ := range added {
			full := "netbird_identity_provider." + rName + typ
			id := ids[typ]
			if record {
				checks = append(checks, testRecordID(full, id))
			} else {
				checks = append(checks, resource.TestCheckResourceAttrPtr(full, "id", id))
			}
			checks = append(checks,
				resource.TestCheckResourceAttr(full, "type", typ),
				resource.TestCheckResourceAttr(full, "name", typ+suffix),
				resource.TestMatchResourceAttr(full, "id", regexp.MustCompile(`^`+typ+`-`)),
				func(*terraform.State) error {
					idp, err := testClient().IdentityProviders.Get(context.Background(), *id)
					if err != nil {
						return err
					}
					return matchPairs(map[string][]any{
						"name": {typ + suffix, idp.Name},
						"type": {api.IdentityProviderType(typ), idp.Type},
					})
				},
			)
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	steps := []resource.TestStep{
		{Config: config(""), Check: check("", true)},
		{Config: config("-renamed"), Check: check("-renamed", false)},
	}
	for _, typ := range added {
		steps = append(steps, resource.TestStep{
			ResourceName:            "netbird_identity_provider." + rName + typ,
			ImportState:             true,
			ImportStateVerify:       true,
			ImportStateVerifyIgnore: []string{"client_secret"},
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			for _, typ := range added {
				if err := testCheckGone(testClient().IdentityProviders.Get, ids[typ])(s); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: steps,
	})
}

func testIdentityProviderResource(rName, name, idpType, clientID, clientSecret, issuer string) string {
	return fmt.Sprintf(`resource "netbird_identity_provider" "%s" {
  name          = "%s"
  type          = "%s"
  client_id     = "%s"
  client_secret = "%s"
  issuer        = "%s"
}
`, rName, name, idpType, clientID, clientSecret, issuer)
}
