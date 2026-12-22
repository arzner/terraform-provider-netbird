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
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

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

// groupPeersCase holds what the peers tests share: a group named rName with
// peers configured in order and ignore_changes on peers[1], the index the
// #252 review found a neighbour shifted into.
type groupPeersCase struct {
	t       *testing.T
	rName   string
	address string
	id      string
}

func newGroupPeersCase(t *testing.T) *groupPeersCase {
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	return &groupPeersCase{t: t, rName: rName, address: "netbird_group." + rName}
}

func (g *groupPeersCase) config(peers ...string) string {
	return fmt.Sprintf("resource \"netbird_group\" %q {\n  name  = %q\n  peers = %s\n  lifecycle {\n    ignore_changes = [peers[1]]\n  }\n}", g.rName, g.rName, hclList(peers))
}

// put sets the group's peers on the server, as a step's PreConfig.
func (g *groupPeersCase) put(peers ...string) func() {
	return func() {
		if _, err := testClient().Groups.Update(context.Background(), g.id, api.GroupRequest{Name: g.rName, Peers: &peers, Resources: &[]api.Resource{}}); err != nil {
			g.t.Fatal(err)
		}
	}
}

// planned checks the peers the plan writes.
func (g *groupPeersCase) planned(peers ...string) plancheck.PlanCheck {
	values := make([]knownvalue.Check, len(peers))
	for i, p := range peers {
		values[i] = knownvalue.StringExact(p)
	}
	return plancheck.ExpectKnownValue(g.address, tfjsonpath.New("peers"), knownvalue.ListExact(values))
}

func (g *groupPeersCase) state(peers ...string) resource.TestCheckFunc {
	checks := []resource.TestCheckFunc{resource.TestCheckResourceAttr(g.address, "peers.#", fmt.Sprint(len(peers)))}
	for i, p := range peers {
		checks = append(checks, resource.TestCheckResourceAttr(g.address, fmt.Sprintf("peers.%d", i), p))
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// server checks the group's peers, as a set, on the server.
func (g *groupPeersCase) server(peers ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := testClient().Groups.Get(context.Background(), g.id)
		if err != nil {
			return err
		}
		var ids []string
		for _, p := range got.Peers {
			ids = append(ids, p.Id)
		}
		slices.Sort(ids)
		if want := slices.Sorted(slices.Values(peers)); !slices.Equal(ids, want) {
			return fmt.Errorf("expected %d peers on the server, found %d (the same: %v)", len(want), len(ids), slices.Equal(ids, want))
		}
		return nil
	}
}

func (g *groupPeersCase) run(steps ...resource.TestStep) {
	resource.Test(g.t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(g.t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &g.id),
		Steps:                    steps,
	})
}

// Test_Group_PeersIndexRemovedOutside: a peer removed outside Terraform
// moves no peer that keeps its index (#252 review). With [C, B, A]
// configured and peers[1] ignored, NetBird losing C left the read with
// [B, A], so the plan wrote A at index 1 twice; the read now gives [A, B],
// and the plan [C, B, A]. Two changes with a refresh between them keep B at
// index 1 too.
func Test_Group_PeersIndexRemovedOutside(t *testing.T) {
	testE2E(t)
	g := newGroupPeersCase(t)
	ids := []string{testPeerID(t, "peer1"), testPeerID(t, "peer2"), testOwnPeer(t, g.rName+"dev")}
	slices.Sort(ids)
	a, b, c := ids[0], ids[1], ids[2]
	g.run(
		resource.TestStep{Config: g.config(c, b, a), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(g.address, &g.id), g.state(c, b, a), g.server(a, b, c))},
		resource.TestStep{PreConfig: g.put(a, b), RefreshState: true, ExpectNonEmptyPlan: true, Check: g.state(a, b)},
		resource.TestStep{
			Config:           g.config(c, b, a),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{g.planned(c, b, a)}},
			Check:            resource.ComposeAggregateTestCheckFunc(g.state(c, b, a), g.server(a, b, c)),
		},
		// Two changes outside Terraform, a refresh between them.
		resource.TestStep{PreConfig: g.put(a, b), RefreshState: true, ExpectNonEmptyPlan: true, Check: g.state(a, b)},
		resource.TestStep{PreConfig: g.put(b, c), RefreshState: true, ExpectNonEmptyPlan: true, Check: g.state(c, b)},
		resource.TestStep{
			Config:           g.config(c, b, a),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{g.planned(c, b, a)}},
			Check:            resource.ComposeAggregateTestCheckFunc(g.state(c, b, a), g.server(a, b, c)),
		},
	)
}

// Test_Group_PeersIndexDeletedDevice: a peer deleted from NetBird leaves the
// group (#252 review). With [D, A, B] configured, peers[1] ignored and the
// device D deleted, the read gave [A, B] and the plan [D, B, B]; it now
// gives [B, A], so the plan keeps A at index 1.
func Test_Group_PeersIndexDeletedDevice(t *testing.T) {
	testE2E(t)
	g := newGroupPeersCase(t)
	ids := []string{testPeerID(t, "peer1"), testPeerID(t, "peer2")}
	slices.Sort(ids)
	a, b := ids[0], ids[1]
	d := testOwnPeer(t, g.rName+"dev")
	g.run(
		resource.TestStep{Config: g.config(d, a, b), Check: resource.ComposeAggregateTestCheckFunc(testRecordID(g.address, &g.id), g.state(d, a, b), g.server(a, b, d))},
		resource.TestStep{
			PreConfig: func() {
				if err := testClient().Peers.Delete(context.Background(), d); err != nil {
					t.Fatal(err)
				}
			},
			RefreshState: true, ExpectNonEmptyPlan: true, Check: resource.ComposeAggregateTestCheckFunc(g.state(b, a), g.server(a, b)),
		},
		resource.TestStep{
			Config: g.config(d, a, b), PlanOnly: true, ExpectNonEmptyPlan: true,
			ConfigPlanChecks: resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{g.planned(d, a, b)}},
		},
		// Without the deleted peer the configuration applies.
		resource.TestStep{Config: g.config(b, a), Check: resource.ComposeAggregateTestCheckFunc(g.state(b, a), g.server(a, b))},
	)
}
