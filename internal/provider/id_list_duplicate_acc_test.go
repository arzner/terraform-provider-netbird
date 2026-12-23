//go:build e2e

package provider

import (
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
		"budget rule target_groups": func(t *testing.T) repeatKind {
			rName := "rrbud" + acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)
			return viaSpec(budgetRuleListSpec(rName, "target_groups"), testGroupTriple(t, rName))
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
	if !strings.Contains(out, "Value listed twice") || !strings.Contains(out, "stops the apply") {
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
	keys := []string{"jwt_allow_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() { _ = restoreAccountSettingsRaw(env.AccountID, snapshot, keys) })
	s := accountSettingsListSpec(env.AccountID, "jwt_allow_groups")
	testIgnoredIndexRepeat(t, func(*testing.T) repeatKind {
		return repeatKind{spec: s, ids: []string{"team-a", "team-b", "team-c"}, ignore: func(l []string) string { return s.config(hclList(l), true) }}
	}, false)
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
