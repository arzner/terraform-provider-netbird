// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// A create never refuses a peer listed twice (#264). Create refused it, so a
// replacement destroyed the current group first and then failed, and the
// group was gone; failing the plan instead left the group deposed when the
// repeat was known only at apply, with create_before_destroy, as the CLI
// plans the create again after deposing the current object, and failed a
// destroy of a tainted group. Create now sends each peer once and keeps the
// planned list in the state; the next refresh reads one membership per
// peer, so the plan shows a difference until the configuration lists each
// peer once, and an update refuses the repeat before writing. These tests
// run the CLI, for -replace, taint and plan -destroy.

// groupCLIState is the netbird_group instance of the CLI's state.
type groupCLIState struct {
	id, name string
	peers    []string
	deposed  int
	current  int
}

func readGroupCLIState(c *luCLI) groupCLIState {
	c.t.Helper()
	raw, err := os.ReadFile(filepath.Join(c.dir, "terraform.tfstate"))
	if err != nil {
		c.t.Fatal(err)
	}
	var state struct {
		Resources []struct {
			Type      string
			Instances []struct {
				Deposed    string `json:"deposed"`
				Attributes struct {
					ID    string   `json:"id"`
					Name  string   `json:"name"`
					Peers []string `json:"peers"`
				} `json:"attributes"`
			} `json:"instances"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		c.t.Fatal(err)
	}
	var g groupCLIState
	for _, r := range state.Resources {
		if r.Type != "netbird_group" {
			continue
		}
		for _, inst := range r.Instances {
			if inst.Deposed != "" {
				g.deposed++
				continue
			}
			g.current++
			g.id, g.name, g.peers = inst.Attributes.ID, inst.Attributes.Name, inst.Attributes.Peers
		}
	}
	return g
}

// taintCLI taints address; taint takes no -input, which luCLI.run adds.
func taintCLI(c *luCLI, address string) {
	c.t.Helper()
	p := exec.Command(testCLI(), "taint", "-no-color", address)
	p.Dir = c.dir
	p.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(c.dir, "override.tfrc"), "NB_MANAGEMENT_URL="+c.endpoint)
	if out, err := p.CombinedOutput(); err != nil {
		c.t.Fatalf("taint: %v\n%s", err, out)
	}
}

// groupReplaceConfig is a group named name with peers, as HCL expressions,
// and a terraform_data whose change replaces it when trigger is set.
func groupReplaceConfig(rName, name string, cbd bool, trigger string, peers ...string) string {
	var lifecycle []string
	if cbd {
		lifecycle = append(lifecycle, "create_before_destroy = true")
	}
	data := ""
	if trigger != "" {
		data = fmt.Sprintf("resource \"terraform_data\" \"trigger\" {\n  triggers_replace = %q\n}\n\n", trigger)
		lifecycle = append(lifecycle, "replace_triggered_by = [terraform_data.trigger]")
	}
	return fmt.Sprintf("%sresource \"netbird_group\" %q {\n  name  = %q\n  peers = [%s]\n  lifecycle {\n    %s\n  }\n}\n",
		data, rName, name, strings.Join(peers, ", "), strings.Join(lifecycle, "\n    "))
}

// checkGroupServer fails the test unless the group id is on the server under
// name, holding the peer once.
func checkGroupServer(t *testing.T, id, name, peer string) {
	t.Helper()
	g, err := testClient().Groups.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("the group is not on the server: %v", err)
	}
	if g.Name != name || len(g.Peers) != 1 || g.Peers[0].Id != peer {
		t.Fatalf("expected the group with its name and one membership, found the name as expected %t and %d memberships", g.Name == name, len(g.Peers))
	}
}

func checkGroupGone(t *testing.T, id string) {
	t.Helper()
	if _, err := testClient().Groups.Get(context.Background(), id); !netbird.IsNotFound(err) {
		t.Fatalf("expected the replaced group to be gone, found error %v", err)
	}
}

// Test_Group_ReplaceDuplicatePeer: a replacement whose new group lists a
// known peer twice, by -replace, taint and replace_triggered_by, with and
// without create_before_destroy, creates the new group with the peer once,
// keeps the planned list in the state and destroys the current group. The
// next plan shows the difference, an update with the repeat is refused, and
// a configuration that lists the peer once plans nothing.
func Test_Group_ReplaceDuplicatePeer(t *testing.T) {
	// Before the first t.Run: subtests are never made parallel, so the
	// parent runs in parallel with the other tests.
	env := testE2E(t)
	a := testPeerID(t, "peer1")
	pa := fmt.Sprintf("%q", a)
	for _, how := range []string{"replace", "taint", "replace_triggered_by"} {
		for _, cbd := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, create_before_destroy %t", how, cbd), func(t *testing.T) {
				rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
				address := "netbird_group." + rName
				// NetBird refuses two groups with one name, and with
				// create_before_destroy both exist for a moment.
				name := rName
				if cbd {
					name += "-new"
				}
				trigger := ""
				if how == "replace_triggered_by" {
					trigger = "1"
				}
				c := luNewCLI(t, env, luProvider(t))
				c.write("main.tf", luPreamble+groupReplaceConfig(rName, rName, cbd, trigger, pa))
				c.run(0, "apply", "-auto-approve")
				t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
				before := readGroupCLIState(c)

				var args []string
				switch how {
				case "replace":
					args = append(args, "-replace="+address)
				case "taint":
					taintCLI(c, address)
				default:
					trigger = "2"
				}
				c.write("main.tf", luPreamble+groupReplaceConfig(rName, name, cbd, trigger, pa, pa))
				out := c.run(0, "apply", append(args, "-auto-approve")...)
				if !strings.Contains(out, duplicatePeer) {
					t.Errorf("the replacement did not warn about the repeat:\n%s", out)
				}
				after := readGroupCLIState(c)
				if after.current != 1 || after.deposed != 0 || after.id == before.id || strings.Join(after.peers, ",") != a+","+a {
					t.Fatalf("expected one new current group holding the planned peers, found %d current (new %t), %d deposed, %d peers",
						after.current, after.id != before.id, after.deposed, len(after.peers))
				}
				checkGroupGone(t, before.id)
				checkGroupServer(t, after.id, name, a)

				// The refresh reads one membership: the plan shows the
				// difference, and the update is refused before the write.
				c.run(2, "plan", "-detailed-exitcode")
				c.run(1, "apply", "-auto-approve")
				checkGroupServer(t, after.id, name, a)
				c.write("main.tf", luPreamble+groupReplaceConfig(rName, name, cbd, trigger, pa))
				c.run(0, "plan", "-detailed-exitcode")
			})
		}
	}
}

// Test_Group_ReplaceLateDuplicatePeer: the review's case. With
// create_before_destroy, a -replace whose new group lists a peer twice only
// once the apply knows a value is applied: the CLI plans the create again
// after deposing the current group, and a refusal there left it deposed, so
// going back to the original configuration failed on the taken name. The
// new group is now current, and the original configuration updates it in
// place.
func Test_Group_ReplaceLateDuplicatePeer(t *testing.T) {
	env := testE2E(t)
	a := testPeerID(t, "peer1")
	pa := fmt.Sprintf("%q", a)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	c := luNewCLI(t, env, luProvider(t))
	original := luPreamble + groupReplaceConfig(rName, rName, true, "", pa)
	c.write("main.tf", original)
	c.run(0, "apply", "-auto-approve")
	t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
	before := readGroupCLIState(c)

	c.write("main.tf", luPreamble+fmt.Sprintf("resource \"terraform_data\" \"late\" {\n  input = %s\n}\n\n", pa)+
		groupReplaceConfig(rName, rName+"-new", true, "", pa, "terraform_data.late.output"))
	c.run(0, "plan", "-replace="+address, "-out=late")
	c.run(0, "apply", "late")
	after := readGroupCLIState(c)
	if after.current != 1 || after.deposed != 0 || after.id == before.id || strings.Join(after.peers, ",") != a+","+a {
		t.Fatalf("expected one new current group holding the planned peers, found %d current (new %t), %d deposed, %d peers",
			after.current, after.id != before.id, after.deposed, len(after.peers))
	}
	checkGroupGone(t, before.id)
	checkGroupServer(t, after.id, rName+"-new", a)

	// Back to the original configuration: an update in place.
	c.write("main.tf", original)
	c.run(0, "apply", "-auto-approve")
	back := readGroupCLIState(c)
	if back.current != 1 || back.deposed != 0 || back.id != after.id {
		t.Fatalf("expected the group updated in place, found %d current (same %t), %d deposed", back.current, back.id == after.id, back.deposed)
	}
	checkGroupServer(t, after.id, rName, a)
	c.run(0, "plan", "-detailed-exitcode")
}

// Test_Group_DestroyTaintedDuplicatePeer: plan -destroy and destroy of a
// tainted group whose configuration lists a peer twice go through; the
// CLI's refresh plan before them plans a create.
func Test_Group_DestroyTaintedDuplicatePeer(t *testing.T) {
	env := testE2E(t)
	a := testPeerID(t, "peer1")
	pa := fmt.Sprintf("%q", a)
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	c := luNewCLI(t, env, luProvider(t))
	c.write("main.tf", luPreamble+groupReplaceConfig(rName, rName, false, "", pa))
	c.run(0, "apply", "-auto-approve")
	id := readGroupCLIState(c).id
	t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), id) })
	taintCLI(c, "netbird_group."+rName)
	c.write("main.tf", luPreamble+groupReplaceConfig(rName, rName, false, "", pa, pa))
	c.run(0, "plan", "-destroy")
	c.run(0, "destroy", "-auto-approve")
	checkGroupGone(t, id)
}
