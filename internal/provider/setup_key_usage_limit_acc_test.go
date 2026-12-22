// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_SetupKey_UsageLimitBeyondInt32 (#228): NetBird keeps a usage limit
// as a 64-bit integer. A limit above 2147483647 is sent, stored, read back
// by the resource, an import and both data sources as it is, and the next
// plan is empty; so is the largest one, math.MaxInt64 (a replacement, as
// the limit cannot be updated).
func Test_SetupKey_UsageLimitBeyondInt32(t *testing.T) {
	testE2E(t)
	rName := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_setup_key." + rName
	var id string
	config := func(limit int64) string {
		return fmt.Sprintf(`resource "netbird_setup_key" %[1]q {
  name        = %[1]q
  type        = "reusable"
  usage_limit = %[2]d
}

data "netbird_setup_key" "by_id" {
  id = netbird_setup_key.%[1]s.id
}

data "netbird_setup_keys" "by_name" {
  name       = %[1]q
  depends_on = [netbird_setup_key.%[1]s]
}
`, rName, limit)
	}
	check := func(limit int64) resource.TestCheckFunc {
		want := strconv.FormatInt(limit, 10)
		return resource.ComposeAggregateTestCheckFunc(
			testRecordID(address, &id),
			resource.TestCheckResourceAttr(address, "usage_limit", want),
			resource.TestCheckResourceAttr("data.netbird_setup_key.by_id", "usage_limit", want),
			resource.TestCheckResourceAttr("data.netbird_setup_keys.by_name", "setup_keys.#", "1"),
			resource.TestCheckResourceAttr("data.netbird_setup_keys.by_name", "setup_keys.0.usage_limit", want),
			func(*terraform.State) error {
				sk, err := testClient().SetupKeys.Get(context.Background(), id)
				if err != nil {
					return err
				}
				if int64(sk.UsageLimit) != limit {
					return fmt.Errorf("expected usage_limit %d on the server, found %d", limit, sk.UsageLimit)
				}
				return nil
			},
		)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().SetupKeys.Get, &id),
		Steps: []resource.TestStep{
			{Config: config(math.MaxInt32 + 1), Check: check(math.MaxInt32 + 1)},
			{Config: config(math.MaxInt32 + 1), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"key", "expiry_seconds"},
			},
			{
				Config: config(math.MaxInt64),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
				}},
				Check: check(math.MaxInt64),
			},
			{Config: config(math.MaxInt64), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
		},
	})
}

// Test_SetupKey_UsageLimitBeyondInt32Read (#228): a key created through the
// API with a usage limit above 2147483647 is read as it is by the data
// source, not wrapped to a negative value.
func Test_SetupKey_UsageLimitBeyondInt32Read(t *testing.T) {
	testE2E(t)
	testEnsureManagementRunning(t)
	name := "sk" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	const limit = math.MaxInt32 + 1
	sk, err := testClient().SetupKeys.Create(context.Background(), api.CreateSetupKeyRequest{
		Name: name, Type: "reusable", ExpiresIn: 3600, UsageLimit: limit, AutoGroups: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := testClient().SetupKeys.Delete(context.Background(), sk.Id); err != nil {
			t.Error(err)
		}
	})
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf("data \"netbird_setup_key\" \"k\" {\n  id = %q\n}\n", sk.Id),
			Check:  resource.TestCheckResourceAttr("data.netbird_setup_key.k", "usage_limit", strconv.Itoa(limit)),
		}},
	})
}
