// Copyright (c) HashiCorp, Inc.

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
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Policy_MissingRestriction: an ID that names no object and with which
// the policy lets more through than configured, a posture check or a group,
// peer or network resource of a drop rule, is refused before the write.
// NetBird would store the policy, without a posture check or group and with
// the ID of a peer or network resource, so a failed create must leave no
// policy on the server, and a failed update the one it holds, unchanged.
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
				if id := testPolicyNamed(t, rName); id != "" {
					t.Fatalf("expected no policy after the refused create, found %s", id)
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

	t.Run("resource of a drop rule", func(t *testing.T) {
		rName, missing := random("po"), random("noresource")
		peer, otherPeer, host := testPeerID(t, "peer1"), testPeerID(t, "peer2"), e2eResourceHostID()
		config := func(description, sourceID, destinationType, destinationID string) string {
			return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[2]q
  enabled     = true

  rule {
    name                 = %[1]q
    action               = "drop"
    protocol             = "tcp"
    ports                = ["8443"]
    source_resource      = { id = %[3]q, type = "peer" }
    destination_resource = { id = %[5]q, type = %[4]q }
  }
}`, rName, description, sourceID, destinationType, destinationID)
		}
		run(t, rName, config("", peer, "peer", otherPeer), config("changed", peer, "host", host),
			[]refused{
				{config("", missing, "peer", otherPeer), "Peer"},
				{config("", peer, "peer", missing), "Peer"},
				{config("", peer, "host", missing), "Network resource"},
			},
			[]refused{
				{config("changed", missing, "peer", otherPeer), "Peer"},
				{config("changed", peer, "peer", missing), "Peer"},
				{config("changed", peer, "subnet", missing), "Network resource"},
				// The type has to be that of the object.
				{config("changed", peer, "peer", host), "Peer"},
				{config("changed", peer, "host", otherPeer), "Network resource"},
			},
			func(p *api.Policy) error {
				if len(p.Rules) != 1 || valOr(p.Rules[0].SourceResource, api.Resource{}).Id != peer ||
					valOr(p.Rules[0].DestinationResource, api.Resource{}).Id != otherPeer {
					return fmt.Errorf("rules %+v", p.Rules)
				}
				return nil
			})
	})
}

// Test_Policy_DropResourceDeleted: NetBird keeps a policy whose network
// resource is deleted, with the ID of the resource, unlike the policy of a
// deleted peer. An update of such a drop rule is refused although the policy
// holds the ID, until the rule names a resource that exists.
func Test_Policy_DropResourceDeleted(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	rName := "po" + strings.ToLower(acctest.RandStringFromCharSet(10, acctest.CharSetAlpha))
	rNameFull := "netbird_policy." + rName
	network, err := testClient().Networks.Create(ctx, api.NetworkRequest{Name: rName})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().Networks.Delete(ctx, network.Id) })
	resources := testClient().Networks.Resources(network.Id)
	gone, err := resources.Create(ctx, api.NetworkResourceRequest{Name: rName, Address: "10.98.0.5/32", Enabled: true, Groups: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	config := func(description, id string) string {
		return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[2]q
  enabled     = true

  rule {
    name                 = %[1]q
    action               = "drop"
    protocol             = "tcp"
    ports                = ["8443"]
    sources              = [%[4]q]
    destination_resource = { id = %[3]q, type = "host" }
  }
}`, rName, description, id, e2eGroupNotAllID())
	}
	var createdID string
	holds := func(description, id string) error {
		p, err := testClient().Policies.Get(ctx, createdID)
		if err != nil {
			return err
		}
		if valOr(p.Description, "") != description || len(p.Rules) != 1 || valOr(p.Rules[0].DestinationResource, api.Resource{}).Id != id {
			return fmt.Errorf("expected the description %q and the resource %s, found %+v", description, id, p)
		}
		return nil
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Policies.Get, &createdID),
		Steps: []resource.TestStep{
			{Config: config("", gone.Id), Check: testRecordID(rNameFull, &createdID)},
			{
				PreConfig: func() {
					if err := resources.Delete(ctx, gone.Id); err != nil {
						t.Fatal(err)
					}
					if err := holds("", gone.Id); err != nil {
						t.Fatal(err)
					}
				},
				Config:      config("changed", gone.Id),
				ExpectError: regexp.MustCompile(`(?s)Network\s+resource\s+not\s+found.*so\s+the\s+policy\s+was\s+not\s+written`),
			},
			{
				PreConfig: func() {
					if err := holds("", gone.Id); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config("changed", e2eResourceHostID()),
				ConfigPlanChecks: updatesInPlace(rNameFull),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "rule.0.destination_resource.id", e2eResourceHostID()),
					func(*terraform.State) error { return holds("changed", e2eResourceHostID()) },
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
		},
	})
}
