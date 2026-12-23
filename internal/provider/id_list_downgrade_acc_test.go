//go:build e2e

package provider

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
)

// Terraform keeps the private state keys a provider version does not know
// through that version's refreshes and updates. An older version that writes
// or refreshes a list therefore leaves the record of NetBird's order as this
// version wrote it, for a state that no longer holds the list in that order,
// and a record trusted as it is would keep a foreign ID at an index
// ignore_changes keeps (#254). The record is bound to the state's order, so
// such a record is not trusted. These tests write the state as an older
// version leaves it (the list changed, the private state not) and run the
// Terraform CLI with the provider of this checkout, as a user does after an
// upgrade.

// downgradeInstance is the only resource instance of the CLI's state, as
// edit leaves it; edit gets its attributes and its private state, by key.
func downgradeInstance(c *luCLI, edit func(attrs map[string]any, private map[string][]byte)) {
	c.t.Helper()
	file := filepath.Join(c.dir, "terraform.tfstate")
	raw, err := os.ReadFile(file)
	if err != nil {
		c.t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		c.t.Fatal(err)
	}
	resources, _ := state["resources"].([]any)
	if len(resources) != 1 {
		c.t.Fatalf("expected one resource in the state, found %d", len(resources))
	}
	res, _ := resources[0].(map[string]any)
	instances, _ := res["instances"].([]any)
	if len(instances) != 1 {
		c.t.Fatalf("expected one instance in the state, found %d", len(instances))
	}
	inst, ok := instances[0].(map[string]any)
	if !ok {
		c.t.Fatal("the state's instance is not an object")
	}
	attrs, _ := inst["attributes"].(map[string]any)
	private := map[string][]byte{}
	if p, _ := inst["private"].(string); p != "" {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			c.t.Fatal(err)
		}
		if err := json.Unmarshal(b, &private); err != nil {
			c.t.Fatal(err)
		}
	}
	edit(attrs, private)
	b, err := json.Marshal(private)
	if err != nil {
		c.t.Fatal(err)
	}
	inst["private"] = base64.StdEncoding.EncodeToString(b)
	serial, _ := state["serial"].(float64)
	state["serial"] = serial + 1
	if raw, err = json.MarshalIndent(state, "", "  "); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		c.t.Fatal(err)
	}
}

// listAt is the list at the dotted attribute path at of attrs, as a slice
// the caller may replace through set.
func listAt(t *testing.T, attrs map[string]any, at string) (got []string, set func([]string)) {
	t.Helper()
	names := strings.Split(at, ".")
	parent := attrs
	for _, n := range names[:len(names)-1] {
		next, ok := parent[n].(map[string]any)
		if !ok {
			t.Fatalf("the state holds no %s", at)
		}
		parent = next
	}
	last := names[len(names)-1]
	items, _ := parent[last].([]any)
	for _, item := range items {
		s, _ := item.(string)
		got = append(got, s)
	}
	return got, func(v []string) {
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		parent[last] = out
	}
}

// downgradeCase runs the two orders of events of one list against a state
// an older version wrote: it applies [B,A] (NetBird and the state hold it,
// the record still holds [A,B]), then another client writes [A,B] again.
// Then this version applies [B,C], keeping index 0, from a plan with refresh,
// which must read NetBird's order and keep A, or from a plan without
// refresh, whose apply must refuse and leave NetBird as it is.
func downgradeCase(t *testing.T, env *e2eStack, bin string, ids []string, spec reorderSpec) {
	for _, refresh := range []bool{true, false} {
		name := "saved plan without refresh"
		if refresh {
			name = "plan with refresh"
		}
		t.Run(name, func(t *testing.T) {
			ab, ba, bc, ac := ids[:2], descending(ids[:2]), ids[1:], []string{ids[0], ids[2]}
			c := luNewCLI(t, env, bin)
			cfg := func(v []string, ignore bool) { c.write("main.tf", luPreamble+spec.config(hclList(v), ignore)) }
			cfg(ab, false)
			c.run(0, "apply", "-auto-approve")
			t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
			var id string
			var recorded []byte
			downgradeInstance(c, func(attrs map[string]any, private map[string][]byte) {
				id, _ = attrs["id"].(string)
				recorded = private[idListOrderKey]
			})
			if len(recorded) == 0 {
				t.Fatal("this version recorded no order")
			}
			if err := spec.set(id, ba); err != nil {
				t.Fatal(err)
			}
			downgradeInstance(c, func(attrs map[string]any, private map[string][]byte) {
				_, set := listAt(t, attrs, spec.attr)
				set(ba)
				if !slices.Equal(private[idListOrderKey], recorded) {
					t.Fatal("the record changed")
				}
			})
			if err := spec.set(id, ab); err != nil {
				t.Fatal(err)
			}
			if got, err := spec.get(id); err != nil || !slices.Equal(got, ab) {
				t.Fatalf("expected NetBird to hold [A,B], found %v %v", got, err)
			}
			cfg(bc, true)
			if refresh {
				c.run(2, "plan", "-out=p", "-detailed-exitcode")
				c.run(0, "apply", "p")
				if got, err := spec.get(id); err != nil || !slices.Equal(got, ac) {
					t.Fatalf("expected the ignored index to keep A ([A,C]), found [B,C] %v, %v", slices.Equal(got, bc), err)
				}
				c.run(0, "plan", "-detailed-exitcode")
				return
			}
			c.run(2, "plan", "-refresh=false", "-out=p", "-detailed-exitcode")
			out := c.run(1, "apply", "p")
			if !strings.Contains(out, "not recorded") {
				t.Fatalf("expected the update to ask for a refresh:\n%s", out)
			}
			if got, err := spec.get(id); err != nil || !slices.Equal(got, ab) {
				t.Fatalf("expected NetBird to hold [A,B] still, found %v", err)
			}
			// A refresh records the lists again; the update then keeps A.
			c.run(2, "plan", "-out=p", "-detailed-exitcode")
			c.run(0, "apply", "p")
			if got, err := spec.get(id); err != nil || !slices.Equal(got, ac) {
				t.Fatalf("expected [A,C] after a refresh, found %v", err)
			}
		})
	}
}

func Test_IDListOrder_DowngradedState(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for name, spec := range map[string]func(rName string) reorderSpec{
		"route groups":         func(rName string) reorderSpec { return routeListSpec(rName, "groups") },
		"network router":       networkRouterListSpec,
		"budget target_groups": func(rName string) reorderSpec { return budgetRuleListSpec(rName, "target_groups") },
		"proxy access_groups": func(rName string) reorderSpec {
			return reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, "access_groups")
		},
		"proxy distribution_groups": func(rName string) reorderSpec {
			return reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, "auth.bearer_auth.distribution_groups")
		},
	} {
		t.Run(name, func(t *testing.T) {
			rName := "dg" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			downgradeCase(t, env, bin, testGroupTriple(t, rName), spec(rName))
		})
	}
}

func Test_AccountSettings_IDListOrderDowngradedState(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	keys := []string{"jwt_allow_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() { _ = restoreAccountSettingsRaw(env.AccountID, snapshot, keys) })
	rName := "dga" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	downgradeCase(t, env, bin, testGroupTriple(t, rName), accountSettingsListSpec(env.AccountID, "jwt_allow_groups"))
}

// Test_IDListOrder_ProxyRefreshedByOlderBuild: a build between #205 and #254
// refreshes the record of the service, keeping the state's order of the same
// elements, and leaves the record of the lists. After another client
// reordered a list, the state and the record of the lists hold [A,B], the
// record of the service [B,A]: the record of the lists disagrees with that of
// the service, so it is not trusted, and an update from a plan without
// refresh asks for one instead of writing [A,C] over B.
func Test_IDListOrder_ProxyRefreshedByOlderBuild(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for _, attr := range []string{"access_groups", "auth.bearer_auth.distribution_groups"} {
		t.Run(attr, func(t *testing.T) {
			rName := "dgp" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
			spec := reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, attr)
			ids := testGroupTriple(t, rName)
			ab, ba, bc, ac := ids[:2], descending(ids[:2]), ids[1:], []string{ids[0], ids[2]}
			c := luNewCLI(t, env, bin)
			cfg := func(v []string, ignore bool) { c.write("main.tf", luPreamble+spec.config(hclList(v), ignore)) }
			cfg(ab, false)
			c.run(0, "apply", "-auto-approve")
			t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
			var id string
			downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
			if err := spec.set(id, ba); err != nil {
				t.Fatal(err)
			}
			// The older build's refresh: the record of the service takes
			// NetBird's order, the state and the record of the lists stay.
			downgradeInstance(c, func(attrs map[string]any, private map[string][]byte) {
				if got, _ := listAt(t, attrs, attr); !slices.Equal(got, ab) {
					t.Fatal("expected the state to hold [A,B]")
				}
				var read map[string]any
				if err := json.Unmarshal(private[serviceReadKey], &read); err != nil {
					t.Fatal(err)
				}
				_, set := listAt(t, read, attr)
				set(ba)
				b, err := json.Marshal(read)
				if err != nil {
					t.Fatal(err)
				}
				private[serviceReadKey] = b
			})
			cfg(ac, true)
			c.run(2, "plan", "-refresh=false", "-out=p", "-detailed-exitcode")
			out := c.run(1, "apply", "p")
			if !strings.Contains(out, "not recorded") {
				t.Fatalf("expected the update to ask for a refresh:\n%s", out)
			}
			if got, err := spec.get(id); err != nil || !slices.Equal(got, ba) {
				t.Fatalf("expected NetBird to hold [B,A] still, found %v", err)
			}
			// A refresh reads NetBird's order: the ignored index keeps B.
			c.run(2, "plan", "-out=p", "-detailed-exitcode")
			c.run(0, "apply", "p")
			if got, err := spec.get(id); err != nil || !slices.Equal(got, bc) {
				t.Fatalf("expected [B,C] after a refresh, found [A,C] %v, %v", slices.Equal(got, ac), err)
			}
		})
	}
}
