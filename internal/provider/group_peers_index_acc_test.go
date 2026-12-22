//go:build e2e

package provider

import (
	"context"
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

	"github.com/netbirdio/netbird/e2e/harness"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// testOwnPeer registers a device of the test's own, in a group of its own
// (testDeviceGroup), and returns its peer ID; the device and its peer are
// removed after the test.
func testOwnPeer(t *testing.T, name string) string {
	t.Helper()
	env := testE2E(t)
	ctx := context.Background()
	group := testDeviceGroup(t, name)
	key, err := testClient().SetupKeys.Create(ctx, api.CreateSetupKeyRequest{Name: name, Type: "reusable", ExpiresIn: 1800, AutoGroups: []string{group}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().SetupKeys.Delete(ctx, key.Id) })
	c, err := harness.StartClient(ctx, env.srv, key.Key, harness.WithClientName(name))
	if err != nil {
		t.Fatal(err)
	}
	find := func() string {
		peers, err := testClient().Peers.List(ctx)
		if err != nil {
			return ""
		}
		for _, p := range peers {
			if p.Hostname == name {
				return p.Id
			}
		}
		return ""
	}
	t.Cleanup(func() {
		_ = c.Terminate(ctx)
		if id := find(); id != "" {
			_ = testClient().Peers.Delete(ctx, id)
		}
	})
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		if id := find(); id != "" {
			return id
		}
		if time.Now().After(deadline) {
			t.Fatal("the device did not register")
		}
	}
}

// Test_Group_PeersIndexIgnoreChanges: NetBird keeps a group's peers as
// memberships and returns them in an order of its own, so the read keeps each
// peer at its index in the state (#243). With ignore_changes on peers[0], a
// peer changed there outside Terraform stays at index 0: the next plan is
// empty and an update keeps it, instead of planning the peer at index 1
// twice. A planned peer listed twice, also through ignore_changes, is refused
// before the write; the check for changes after the plan compares the peers
// as the set NetBird holds. The review of #241 found it with A < B < C,
// configured as [C, A], and the server changed to [B, A].
func Test_Group_PeersIndexIgnoreChanges(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_group." + rName
	ids := []string{testPeerID(t, "peer1"), testPeerID(t, "peer2"), testOwnPeer(t, rName+"dev")}
	slices.Sort(ids)
	a, b, c := ids[0], ids[1], ids[2]
	config := func(name string, ignore bool, peers ...string) string {
		lifecycle := ""
		if ignore {
			lifecycle = "\n  lifecycle {\n    ignore_changes = [peers[0]]\n  }"
		}
		return fmt.Sprintf("resource \"netbird_group\" %q {\n  name  = %q\n  peers = %s%s\n}", rName, name, hclList(peers), lifecycle)
	}
	var id string
	// put sets the group's peers on the server, keeping its name.
	put := func(peers ...string) error {
		g, err := testClient().Groups.Get(ctx, id)
		if err != nil {
			return err
		}
		_, err = testClient().Groups.Update(ctx, id, api.GroupRequest{Name: g.Name, Peers: &peers, Resources: &[]api.Resource{}})
		return err
	}
	// server checks the group's name and its peers, as a set, on the server.
	server := func(name string, peers ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			g, err := testClient().Groups.Get(ctx, id)
			if err != nil {
				return err
			}
			var got []string
			for _, p := range g.Peers {
				got = append(got, p.Id)
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(peers))
			if g.Name != name || !slices.Equal(got, want) {
				return fmt.Errorf("expected %q with %d peers on the server, found %q with %d (as expected: %v)", name, len(want), g.Name, len(got), slices.Equal(got, want))
			}
			return nil
		}
	}
	state := func(peers ...string) resource.TestCheckFunc {
		checks := []resource.TestCheckFunc{resource.TestCheckResourceAttr(address, "peers.#", fmt.Sprint(len(peers)))}
		for i, p := range peers {
			checks = append(checks, resource.TestCheckResourceAttr(address, fmt.Sprintf("peers.%d", i), p))
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	named := func() int {
		groups, err := testClient().Groups.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, g := range groups {
			if strings.HasPrefix(g.Name, rName+"-") {
				n++
			}
		}
		return n
	}
	duplicate := regexp.MustCompile(`(?s)peers\[1\]\s+is\s+the\s+peer\s+at\s+peers\[0\]`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &id),
		Steps: []resource.TestStep{
			// A create with a peer listed twice is refused before the POST.
			{Config: config(rName+"-1", false, a, a), ExpectError: duplicate},
			{
				PreConfig: func() {
					if n := named(); n != 0 {
						t.Fatalf("the refused create wrote %d groups", n)
					}
				},
				Config: config(rName+"-1", true, c, a),
				Check:  resource.ComposeAggregateTestCheckFunc(testRecordID(address, &id), state(c, a), server(rName+"-1", a, c)),
			},
			// The review's case: index 0 changed outside Terraform.
			{
				PreConfig: func() {
					if err := put(b, a); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config(rName+"-1", true, c, a),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check:            resource.ComposeAggregateTestCheckFunc(state(b, a), server(rName+"-1", a, b)),
			},
			// An update keeps the peer at the ignored index.
			{Config: config(rName+"-2", true, c, a), Check: resource.ComposeAggregateTestCheckFunc(state(b, a), server(rName+"-2", a, b))},
			// A peer added outside Terraform goes to the end.
			{
				PreConfig: func() {
					if err := put(a, b, c); err != nil {
						t.Fatal(err)
					}
				},
				RefreshState: true, ExpectNonEmptyPlan: true, Check: state(b, a, c),
			},
			// The peer at index 0 removed outside Terraform: the ignored
			// index then holds A, which the configuration has at index 1
			// too. The plan warns, and the update is refused before the
			// PUT.
			{
				PreConfig: func() {
					if err := put(a); err != nil {
						t.Fatal(err)
					}
				},
				Config:      config(rName+"-3", true, c, a),
				ExpectError: duplicate,
			},
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeAggregateTestCheckFunc(state(a), server(rName+"-2", a))},
			// A saved plan whose peers the server changed after the plan
			// to neither the state's nor the planned ones stops.
			{
				Config: config(rName+"-3", false, c, b),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(func() error { return put(b, a) }),
				}},
				ExpectError: regexp.MustCompile(`changed after the plan`),
			},
			{RefreshState: true, ExpectNonEmptyPlan: true, Check: server(rName+"-2", a, b)},
			// One the server already holds, in its own order, applies.
			{
				Config: config(rName+"-3", false, c, b),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(address), afterPlan(func() error { return put(b, c) }),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(state(c, b), server(rName+"-3", b, c)),
			},
			// An import reads the peers sorted.
			{Config: config(rName+"-3", false, b, c), ResourceName: address, ImportState: true, ImportStateVerify: false,
				ImportStateCheck: testImportedAttrs(&id, map[string]string{"peers.0": b, "peers.1": c})},
			// A destroy with a peer listed twice in the configuration goes
			// through.
			{Config: config(rName+"-3", false, b, b), Destroy: true},
		},
	})
}
