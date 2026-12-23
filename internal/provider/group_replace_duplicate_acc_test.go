// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// Test_Group_ReplaceDuplicatePeer: a replacement whose new group lists a peer
// twice is refused at plan time, before the current group is destroyed
// (#264). Create refused it only after the destroy, so the group was gone.
// The plan of the create half fails, for a taint and for a
// replace_triggered_by alike. The update half only warns: there,
// ignore_changes may repeat a peer the replacement's new group does not hold,
// and that replacement applies.
func Test_Group_ReplaceDuplicatePeer(t *testing.T) {
	testE2E(t)
	a, c := testPeerID(t, "peer1"), testPeerID(t, "peer2")
	duplicate := regexp.MustCompile(`(?s)peers\[1\]\s+is\s+the\s+peer\s+at\s+peers\[0\]`)
	for _, variant := range []string{"taint", "replace_triggered_by"} {
		t.Run(variant, func(t *testing.T) {
			ctx := context.Background()
			rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			address := "netbird_group." + rName
			config := func(trigger string, ignore bool, peers ...string) string {
				lifecycle := "replace_triggered_by = [terraform_data.trigger]"
				if ignore {
					lifecycle += "\n    ignore_changes       = [peers[0]]"
				}
				return fmt.Sprintf("resource \"terraform_data\" \"trigger\" {\n  triggers_replace = %q\n}\n\n"+
					"resource \"netbird_group\" %q {\n  name  = %q\n  peers = %s\n  lifecycle {\n    %s\n  }\n}",
					trigger, rName, rName, hclList(peers), lifecycle)
			}
			var id, first string
			refused := resource.TestStep{Config: config("1", false, a, a), ExpectError: duplicate}
			if variant == "taint" {
				refused.Taint = []string{address}
			} else {
				refused.Config = config("2", false, a, a)
			}
			// kept fails the test unless the group created first is still on
			// the server with its peer.
			kept := func() {
				g, err := testClient().Groups.Get(ctx, first)
				if err != nil {
					t.Fatalf("the refused replacement destroyed the group: %v", err)
				}
				if len(g.Peers) != 1 || g.Peers[0].Id != a {
					t.Fatalf("the refused replacement changed the group's peers: %d of them", len(g.Peers))
				}
			}
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testEnsureManagementRunning(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testCheckGone(testClient().Groups.Get, &id),
				Steps: []resource.TestStep{
					{Config: config("1", false, a), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), testRecordID(address, &first))},
					refused,
					// The group is still there, and an update half whose
					// ignored index repeats a peer does not block the
					// replacement: its new group holds the configured
					// peers.
					{
						PreConfig: kept,
						Config:    config("3", true, c, a),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(address, plancheck.ResourceActionDestroyBeforeCreate),
						}},
						Check: resource.ComposeAggregateTestCheckFunc(
							testRecordID(address, &id),
							resource.TestCheckResourceAttr(address, "peers.#", "2"),
							resource.TestCheckResourceAttr(address, "peers.0", c),
							resource.TestCheckResourceAttr(address, "peers.1", a),
						),
					},
				},
			})
		})
	}
}
