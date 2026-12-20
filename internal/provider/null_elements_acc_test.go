//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// Test_SetupKey_NullGroupKeepsKey: a new name replaces a setup key, and the
// replacement deletes the old key before it creates the new one. A null in
// auto_groups used to pass the plan and fail the create only after the
// delete, so the key (and every device about to enroll with it) was lost.
// The plan now refuses the null element and the key stays (#185).
func Test_SetupKey_NullGroupKeepsKey(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	config := func(name, groups string) string {
		return fmt.Sprintf(`resource "netbird_setup_key" %q {
  name           = %q
  expiry_seconds = 1800
  type           = "reusable"
  auto_groups    = %s
}
`, rName, name, groups)
	}
	var keyID string
	keyExists := func(*terraform.State) error {
		key, err := testClient().SetupKeys.Get(context.Background(), keyID)
		if err != nil {
			return fmt.Errorf("the original setup key is gone: %w", err)
		}
		if key.Name != rName {
			return fmt.Errorf("the setup key is now named %q, want %q", key.Name, rName)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &keyID),
		Steps: []resource.TestStep{
			{
				Config: config(rName, fmt.Sprintf("[%q]", e2eGroupNotAllID())),
				Check:  testRecordID(address, &keyID),
			},
			{
				// Refused while planning, so nothing is applied.
				Config:      config(rName+"-renamed", fmt.Sprintf("[%q, null]", e2eGroupNotAllID())),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Null List Value`),
			},
			{
				// Nothing was deleted: the server still holds the key under
				// its original ID (a Check does not run for a PlanOnly step),
				// and the original configuration plans no change.
				PreConfig: func() {
					if err := keyExists(nil); err != nil {
						t.Fatal(err)
					}
				},
				Config:   config(rName, fmt.Sprintf("[%q]", e2eGroupNotAllID())),
				PlanOnly: true,
			},
		},
	})
}
