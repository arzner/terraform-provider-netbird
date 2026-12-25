// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// testPolicyNamed returns the policy with this name on the server, nil
// without one.
func testPolicyNamed(name string) (*api.Policy, error) {
	policies, err := testClient().Policies.List(context.Background())
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(policies, func(p api.Policy) bool { return p.Name == name })
	if i < 0 {
		return nil, nil
	}
	return &policies[i], nil
}

// Test_Policy_MissingRestriction: an ID that names no object and whose loss
// lets more through than configured, a posture check or a group of a drop
// rule, is refused before the write. NetBird would store the policy without
// it, so a failed create must leave no policy on the server, and a failed
// update the one it holds, unchanged.
func Test_Policy_MissingRestriction(t *testing.T) {
	testE2E(t)
	type refused struct{ config, kind string }
	run := func(t *testing.T, rName, valid, changed string, create, update []refused, holds func(p *api.Policy) error) {
		rNameFull := "netbird_policy." + rName
		var createdID string
		notWritten := func(r refused) *regexp.Regexp {
			words := strings.Fields(r.kind + " not found")
			return regexp.MustCompile(`(?s)` + strings.Join(words, `\s+`) + `.*so\s+the\s+policy\s+was\s+not\s+written`)
		}
		var steps []resource.TestStep
		for _, r := range create {
			steps = append(steps, resource.TestStep{Config: r.config, ExpectError: notWritten(r)})
		}
		steps = append(steps, resource.TestStep{
			PreConfig: func() {
				if p, err := testPolicyNamed(rName); err != nil || p != nil {
					t.Fatalf("expected no policy after the refused create, found %+v, error %v", p, err)
				}
			},
			Config: valid,
			Check:  testRecordID(rNameFull, &createdID),
		})
		for _, r := range update {
			steps = append(steps, resource.TestStep{Config: r.config, ExpectError: notWritten(r)})
		}
		steps = append(steps,
			resource.TestStep{
				PreConfig: func() {
					p, err := testClient().Policies.Get(context.Background(), createdID)
					if err != nil {
						t.Fatalf("read the policy: %v", err)
					}
					if err := holds(p); err != nil || valOr(p.Description, "") != "" {
						t.Fatalf("expected the refused update to change nothing: %v, found %+v", err, p)
					}
				},
				Config:           valid,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			resource.TestStep{
				Config:           changed,
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: func(*terraform.State) error {
					p, err := testClient().Policies.Get(context.Background(), createdID)
					if err != nil {
						return err
					}
					if valOr(p.Description, "") != "changed" {
						return fmt.Errorf("expected the update on the server, found %+v", p)
					}
					return nil
				},
			},
			resource.TestStep{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		)
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { testEnsureManagementRunning(t) },
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
			Steps:                    steps,
		})
	}
	random := func(prefix string) string {
		return prefix + strings.ToLower(acctest.RandStringFromCharSet(10, acctest.CharSetAlpha))
	}

	t.Run("posture check", func(t *testing.T) {
		rName, missing := random("po"), random("nocheck")
		config := func(description, checks string) string {
			return fmt.Sprintf(`resource "netbird_posture_check" %[1]q {
  name = %[1]q
  netbird_version_check {
    min_version = "0.40.0"
  }
}

resource "netbird_policy" %[1]q {
  name                  = %[1]q
  description           = %[2]q
  enabled               = true
  source_posture_checks = %[3]s

  rule {
    name         = %[1]q
    sources      = [%[4]q]
    destinations = [%[5]q]
  }
}`, rName, description, checks, e2eGroupAllID(), e2eGroupNotAllID())
		}
		check := "netbird_posture_check." + rName + ".id"
		run(t, rName, config("", "["+check+"]"), config("changed", "["+check+"]"),
			[]refused{{config("", fmt.Sprintf("[%s, %q]", check, missing)), "Posture check"}},
			[]refused{
				{config("changed", fmt.Sprintf("[%s, %q]", check, missing)), "Posture check"},
				{config("changed", fmt.Sprintf("[%q]", missing)), "Posture check"},
			},
			func(p *api.Policy) error {
				if len(p.SourcePostureChecks) != 1 || p.SourcePostureChecks[0] == missing {
					return fmt.Errorf("posture checks %v", p.SourcePostureChecks)
				}
				return nil
			})
	})

	t.Run("group of a drop rule", func(t *testing.T) {
		rName, missing := random("po"), random("nogroup")
		all, notAll := e2eGroupAllID(), e2eGroupNotAllID()
		config := func(description, action, source, destination string) string {
			return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[2]q
  enabled     = true

  rule {
    name         = %[1]q
    action       = %[3]q
    protocol     = "tcp"
    ports        = ["8443"]
    sources      = [%[4]q]
    destinations = [%[5]q]
  }
}`, rName, description, action, source, destination)
		}
		run(t, rName, config("", "drop", notAll, notAll), config("changed", "drop", notAll, all),
			[]refused{{config("", "drop", missing, notAll), "Group"}},
			[]refused{
				{config("changed", "drop", missing, notAll), "Group"},
				{config("changed", "drop", notAll, missing), "Group"},
			},
			func(p *api.Policy) error {
				if len(p.Rules) != 1 || !sameIDSet(valOr(p.Rules[0].Sources, nil), notAll) ||
					!sameIDSet(valOr(p.Rules[0].Destinations, nil), notAll) {
					return fmt.Errorf("rules %+v", p.Rules)
				}
				return nil
			})
	})
}
