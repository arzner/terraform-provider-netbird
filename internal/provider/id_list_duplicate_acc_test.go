//go:build e2e

package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
)

// repeatKind is a list the duplicate rule covers (#254): its spec, three
// IDs, and the configuration of a list with ignore_changes on index 0 that
// changes nothing else.
type repeatKind struct {
	spec   reorderSpec
	ids    []string
	ignore func(list []string) string
	// reorderOnly is set where NetBird does not store an update that only
	// reorders the list ("Order not stored").
	reorderOnly bool
}

func repeatKinds() map[string]func(*testing.T) repeatKind {
	viaSpec := func(s reorderSpec, ids []string) repeatKind {
		return repeatKind{spec: s, ids: ids, ignore: func(l []string) string { return s.config(hclList(l), true) }}
	}
	return map[string]func(*testing.T) repeatKind{
		"route groups": func(t *testing.T) repeatKind {
			rName := "rr" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(routeListSpec(rName, "groups"), testGroupTriple(t, rName))
		},
		"route domains": func(t *testing.T) repeatKind {
			rName := "rr" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			low := strings.ToLower(rName)
			return viaSpec(routeListSpec(rName, "domains"), []string{"a." + low + ".example.com", "b." + low + ".example.com", "c." + low + ".example.com"})
		},
		"route peer_groups": func(t *testing.T) repeatKind {
			rName := "rr" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(routeListSpec(rName, "peer_groups"), testGroupTriple(t, rName))
		},
		"route access_control_groups": func(t *testing.T) repeatKind {
			rName := "rr" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(routeListSpec(rName, "access_control_groups"), testGroupTriple(t, rName))
		},
		"budget rule target_groups": func(t *testing.T) repeatKind {
			rName := "rrbud" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(budgetRuleListSpec(rName, "target_groups"), testGroupTriple(t, rName))
		},
		"budget rule target_users": func(t *testing.T) repeatKind {
			rName := "rrbud" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(budgetRuleListSpec(rName, "target_users"), testGroupTriple(t, rName))
		},
		"proxy access_groups": func(t *testing.T) repeatKind {
			rName := "rrp" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			cluster := testRequireProxyCluster(t)
			return viaSpec(reverseProxyListSpec(rName, rName+"."+cluster.Address, testPeerID(t, "peer1"), "access_groups"), testGroupTriple(t, rName))
		},
		"proxy distribution_groups": func(t *testing.T) repeatKind {
			rName := "rrp" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			cluster := testRequireProxyCluster(t)
			return viaSpec(reverseProxyListSpec(rName, rName+"."+cluster.Address, testPeerID(t, "peer1"), "auth.bearer_auth.distribution_groups"), testGroupTriple(t, rName))
		},
		"network router": func(t *testing.T) repeatKind {
			k := keptOrderRouter(t)
			// The spec sets masquerade to whether index 0 is ignored.
			return repeatKind{spec: k.spec, ids: k.ids, reorderOnly: true, ignore: func(l []string) string {
				return strings.Replace(k.spec.config(hclList(l), true), "masquerade  = true", "masquerade  = false", 1)
			}}
		},
		"group": func(t *testing.T) repeatKind {
			// The other client writes the group under the older name.
			k := keptOrderGroup(t)
			return repeatKind{spec: k.spec, ids: k.ids, reorderOnly: true, ignore: k.final}
		},
	}
}

// testIgnoredIndexRepeat: the state and NetBird hold [A,B] after another
// client reordered it from [B,A], or after an update to [B,A] NetBird did
// not store (unstored). A configuration [B,A] with ignore_changes on index 0
// then plans [A,A]: the plan warns, the apply is refused before any write,
// and NetBird keeps B. Configured in NetBird's order, the apply goes through
// and the next plan is empty.
func testIgnoredIndexRepeat(t *testing.T, mk func(*testing.T) repeatKind, unstored bool) {
	env := testE2E(t)
	k := mk(t)
	if unstored && !k.reorderOnly {
		t.Skip("NetBird stores a reorder of this list")
	}
	bin := luProvider(t)
	s := k.spec
	ab, ba := k.ids[:2], descending(k.ids[:2])
	c := luNewCLI(t, env, bin)
	first := ba
	if unstored {
		first = ab
	}
	c.write("main.tf", luPreamble+s.config(hclList(first), false))
	c.run(0, "apply", "-auto-approve")
	var id string
	if !s.noID {
		downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
	}
	t.Cleanup(func() {
		if s.release != "" {
			c.write("main.tf", luPreamble+s.release)
			c.run(0, "apply", "-auto-approve")
		}
		c.run(0, "destroy", "-auto-approve")
	})
	if unstored {
		c.write("main.tf", luPreamble+s.config(hclList(ba), false))
		if out := c.run(0, "apply", "-auto-approve"); !strings.Contains(out, "not stored") {
			t.Fatalf("expected the order not to be stored:\n%s", out)
		}
	} else if err := s.set(id, ab); err != nil {
		t.Fatal(err)
	}
	expect := func(what string) {
		t.Helper()
		if got, err := s.get(id); err != nil || !slices.Equal(got, ab) {
			t.Fatalf("expected NetBird to hold [A,B] %s, found [A,A] %v, %v", what, slices.Equal(got, []string{ab[0], ab[0]}), err)
		}
	}
	expect("before the plan")
	c.write("main.tf", luPreamble+k.ignore(ba))
	out := strings.Join(strings.Fields(c.run(2, "plan", "-out=p", "-detailed-exitcode")), " ")
	if !strings.Contains(out, "Value listed twice") || !strings.Contains(out, "An update stops before writing") {
		t.Fatalf("expected the plan to warn about the repeat:\n%s", out)
	}
	out = strings.Join(strings.Fields(c.run(1, "apply", "p")), " ")
	if !strings.Contains(out, "Error: Value listed twice") || !strings.Contains(out, "drop the index from ignore_changes") {
		t.Fatalf("expected the apply to refuse the repeat:\n%s", out)
	}
	expect("after the refused apply")
	// The advice: the list in NetBird's order. The configuration may still
	// set another attribute back that the other client changed.
	c.write("main.tf", luPreamble+k.ignore(ab))
	if out := c.run(0, "apply", "-auto-approve"); strings.Contains(out, "listed twice") {
		t.Fatalf("NetBird's order still repeats a value:\n%s", out)
	}
	expect("in NetBird's order")
	c.run(0, "plan", "-detailed-exitcode")
}

func Test_IDListOrder_IgnoredIndexRepeat(t *testing.T) {
	for name, mk := range repeatKinds() {
		t.Run(name+"/other client", func(t *testing.T) { testIgnoredIndexRepeat(t, mk, false) })
		t.Run(name+"/unstored", func(t *testing.T) { testIgnoredIndexRepeat(t, mk, true) })
	}
}

func Test_AccountSettings_IDListOrderIgnoredIndexRepeat(t *testing.T) {
	env := testE2E(t)
	keys := []string{"jwt_allow_groups", "network_range_v6", "ipv6_enabled_groups", "peer_expose_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	for _, attr := range []string{"jwt_allow_groups", "ipv6_enabled_groups", "peer_expose_groups"} {
		t.Run(attr, func(t *testing.T) {
			testIgnoredIndexRepeat(t, func(t *testing.T) repeatKind {
				ids := testGroupTriple(t, "rracc"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha))
				// Before the groups are deleted (cleanups run last first).
				t.Cleanup(func() {
					if err := restoreAccountSettingsRaw(env.AccountID, snapshot, keys); err != nil {
						t.Errorf("could not restore the account settings: %v", err)
					}
				})
				s := accountSettingsListSpec(env.AccountID, attr)
				return repeatKind{spec: s, ids: ids, ignore: func(l []string) string { return s.config(hclList(l), true) }}
			}, false)
		})
	}
}

// Test_IDListOrder_RepeatAlreadyHeld: NetBird holds [A,A], written by
// another client; the refresh reads it, and an unrelated update of a
// configuration that lists it so goes through.
func Test_IDListOrder_RepeatAlreadyHeld(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	for name, kind := range map[string]func(*testing.T) keptOrderKind{"network router": keptOrderRouter, "group": keptOrderGroup} {
		t.Run(name, func(t *testing.T) {
			k := kind(t)
			s := k.spec
			ab, aa := k.ids[:2], []string{k.ids[0], k.ids[0]}
			c := luNewCLI(t, env, bin)
			c.write("main.tf", luPreamble+s.config(hclList(ab), false))
			c.run(0, "apply", "-auto-approve")
			var id string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
			t.Cleanup(func() {
				if s.release != "" {
					c.write("main.tf", luPreamble+s.release)
					c.run(0, "apply", "-auto-approve")
				}
				c.run(0, "destroy", "-auto-approve")
			})
			if err := s.set(id, aa); err != nil {
				t.Fatal(err)
			}
			if got, err := s.get(id); err != nil || !slices.Equal(got, aa) {
				t.Fatalf("expected NetBird to hold [A,A], found %v", err)
			}
			// The other client's write changed another attribute too
			// (masquerade, the name), which the configuration sets back.
			c.write("main.tf", luPreamble+s.config(hclList(aa), false))
			out := c.run(2, "plan", "-out=p", "-detailed-exitcode")
			if strings.Contains(out, "listed twice") {
				t.Fatalf("the plan warns about a repeat NetBird already holds:\n%s", out)
			}
			c.run(0, "apply", "p")
			if got, err := s.get(id); err != nil || !slices.Equal(got, aa) {
				t.Fatalf("expected NetBird to keep [A,A], found %v", err)
			}
			c.run(0, "plan", "-detailed-exitcode")
		})
	}
}

// Test_IDListOrder_OrderNotStoredAdvice: each way out the "Order not stored"
// warning names ends with an empty plan: changing another attribute in the
// same apply, which stores the order, or configuring NetBird's order.
func Test_IDListOrder_OrderNotStoredAdvice(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	for name, kind := range map[string]func(*testing.T) keptOrderKind{
		"network router": keptOrderRouter, "policy": keptOrderPolicy, "group": keptOrderGroup,
	} {
		for _, advice := range []string{"another attribute", "NetBird's order"} {
			t.Run(name+"/"+advice, func(t *testing.T) {
				k := kind(t)
				s := k.spec
				ab, ba := k.ids[:2], descending(k.ids[:2])
				c := luNewCLI(t, env, bin)
				c.write("main.tf", luPreamble+s.config(hclList(ab), false))
				c.run(0, "apply", "-auto-approve")
				var id string
				downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
				t.Cleanup(func() {
					if s.release != "" {
						c.write("main.tf", luPreamble+s.release)
						c.run(0, "apply", "-auto-approve")
					}
					c.run(0, "destroy", "-auto-approve")
				})
				c.write("main.tf", luPreamble+s.config(hclList(ba), false))
				if out := c.run(0, "apply", "-auto-approve"); !strings.Contains(out, "not stored") {
					t.Fatalf("expected the order not to be stored:\n%s", out)
				}
				c.run(2, "plan", "-detailed-exitcode")
				want := ba
				if advice == "another attribute" {
					c.write("main.tf", luPreamble+k.olderConfig(ba))
				} else {
					c.write("main.tf", luPreamble+s.config(hclList(ab), false))
					want = ab
				}
				if out := c.run(0, "apply", "-auto-approve"); strings.Contains(out, "not stored") {
					t.Fatalf("the advice did not store the order:\n%s", out)
				}
				if got, err := s.get(id); err != nil || !slices.Equal(got, want) {
					t.Fatalf("expected NetBird to hold the configured order, found %v", err)
				}
				c.run(0, "plan", "-detailed-exitcode")
				c.run(0, "plan", "-detailed-exitcode")
			})
		}
	}
}

// Test_IDListOrder_ReplaceWithIgnoredIndex: Terraform creates a replacement
// from the configuration, without ignore_changes. With NetBird at [A,B] and
// a configuration [B,A] that ignores index 0, whose update the provider
// refuses as it would write [A,A], -replace creates the object with [B,A]:
// a create never repeats a value the configuration does not, which is why
// Create refuses nothing (#254).
func Test_IDListOrder_ReplaceWithIgnoredIndex(t *testing.T) {
	for name, mk := range repeatKinds() {
		t.Run(name, func(t *testing.T) {
			env := testE2E(t)
			k := mk(t)
			bin := luProvider(t)
			s := k.spec
			ab, ba := k.ids[:2], descending(k.ids[:2])
			c := luNewCLI(t, env, bin)
			c.write("main.tf", luPreamble+s.config(hclList(ba), false))
			c.run(0, "apply", "-auto-approve")
			var id string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
			t.Cleanup(func() {
				if s.release != "" {
					c.write("main.tf", luPreamble+s.release)
					c.run(0, "apply", "-auto-approve")
				}
				c.run(0, "destroy", "-auto-approve")
			})
			if err := s.set(id, ab); err != nil {
				t.Fatal(err)
			}
			c.write("main.tf", luPreamble+k.ignore(ba))
			if s.release != "" {
				// NetBird refuses to delete a group that holds network
				// resources: the plan of the replacement shows what the
				// create would send.
				c.run(2, "plan", "-replace="+s.address, "-out=r", "-detailed-exitcode")
				var shown struct {
					ResourceChanges []struct {
						Change struct {
							Actions []string
							After   map[string]any
						}
					} `json:"resource_changes"`
				}
				show := exec.Command(testCLI(), "show", "-json", "r")
				show.Dir = c.dir
				show.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE="+filepath.Join(c.dir, "override.tfrc"))
				raw, err := show.Output()
				if err != nil {
					t.Fatalf("show the plan: %v", err)
				}
				if err := json.Unmarshal(raw, &shown); err != nil || len(shown.ResourceChanges) != 1 {
					t.Fatalf("could not read the plan: %v", err)
				}
				rc := shown.ResourceChanges[0].Change
				var after []string
				l, _ := rc.After[s.attr].([]any)
				for _, v := range l {
					after = append(after, fmt.Sprint(v))
				}
				t.Logf("the replacement plans %v, [B,A]=%t", rc.Actions, slices.Equal(after, ba))
				if !slices.Contains(rc.Actions, "create") || !slices.Equal(after, ba) {
					t.Fatal("the replacement does not create the configuration's [B,A]")
				}
				return
			}
			out := c.run(0, "apply", "-replace="+s.address, "-auto-approve")
			var replaced string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { replaced, _ = attrs["id"].(string) })
			if replaced == id {
				t.Fatal("the object was not replaced")
			}
			got, err := s.get(replaced)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("the replacement holds [B,A]=%t [A,A]=%t, the apply warned about a repeat %t",
				slices.Equal(got, ba), slices.Equal(got, []string{ab[0], ab[0]}), strings.Contains(out, "listed twice"))
			if !slices.Equal(got, ba) {
				t.Fatal("the replacement does not hold the configuration's [B,A]")
			}
			c.run(0, "plan", "-detailed-exitcode")
		})
	}
}

// Test_IDListOrder_RepeatCreatedAndReplaced: a configuration that lists a
// value twice creates the object with the repeat, as before #254; the plan
// warns that NetBird stores it as given. Replacing such an object, which the
// state shows with the repeat, creates it again, also with
// create_before_destroy, instead of destroying it and then refusing.
func Test_IDListOrder_RepeatCreatedAndReplaced(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	for name, tc := range map[string]struct {
		spec func(rName string) reorderSpec
		cbd  bool
	}{
		"route groups":                  {spec: func(rName string) reorderSpec { return routeListSpec(rName, "groups") }},
		"network router":                {spec: networkRouterListSpec},
		"network router/before destroy": {spec: networkRouterListSpec, cbd: true},
	} {
		t.Run(name, func(t *testing.T) {
			rName := "rc" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			s := tc.spec(rName)
			ids := testGroupTriple(t, rName)
			aa := []string{ids[0], ids[0]}
			c := luNewCLI(t, env, bin)
			config := s.config(hclList(aa), false)
			if tc.cbd {
				config = strings.TrimSuffix(strings.TrimSpace(config), "}") + "  lifecycle {\n    create_before_destroy = true\n  }\n}\n"
			}
			c.write("main.tf", luPreamble+config)
			plan := strings.Join(strings.Fields(c.run(2, "plan", "-detailed-exitcode")), " ")
			if !strings.Contains(plan, "the configuration lists a value twice, and NetBird stores it as given") || strings.Contains(plan, "ignore_changes") {
				t.Fatalf("expected the plan of the create to warn about the configuration's repeat:\n%s", plan)
			}
			c.run(0, "apply", "-auto-approve")
			t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
			var id string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
			if got, err := s.get(id); err != nil || !slices.Equal(got, aa) {
				t.Fatalf("expected NetBird to hold [A,A], found %v", err)
			}
			c.run(0, "plan", "-detailed-exitcode")
			c.run(0, "apply", "-replace="+s.address, "-auto-approve")
			var replaced string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { replaced, _ = attrs["id"].(string) })
			if replaced == id || replaced == "" {
				t.Fatal("the object was not replaced")
			}
			if got, err := s.get(replaced); err != nil || !slices.Equal(got, aa) {
				t.Fatalf("expected the replacement to hold [A,A], found %v", err)
			}
			c.run(0, "plan", "-detailed-exitcode")
		})
	}
}
