//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// After an update that only reorders a list, which NetBird does not store
// ("Order not stored"), the record holds NetBird's order and the state the
// new one. An older provider version that then writes the new order together
// with another change, which NetBird stores, leaves that record behind; once
// another client restores the old order, the record matches NetBird again.
// The record of a list the state holds in another order is therefore also
// bound to the rest of the state written with it, so the older write unbinds
// it and the refresh reads NetBird's order: the ignored index keeps A (#254).

// keptOrderKind is one resource of these tests: its reorderSpec, and the
// older version's write, as a configuration (with v0.2.0) or as the API
// write and the state it leaves (edited), both with the list in [B,A].
type keptOrderKind struct {
	spec reorderSpec
	ids  []string
	// olderConfig is the configuration the older version applies.
	olderConfig func(ba []string) string
	// olderWrite writes what the older version's apply stores, and
	// olderState edits the state as it leaves it.
	olderWrite func(id string, ba []string) error
	olderState func(t *testing.T, attrs map[string]any, ba []string)
	// final is the configuration of [B,C] that keeps index 0.
	final func(bc []string) string
}

// setStateList sets the list at the names of attrs, an integer step
// indexing a list, to v.
func setStateList(t *testing.T, attrs map[string]any, v []string, names ...any) {
	t.Helper()
	var cur any = attrs
	for _, n := range names[:len(names)-1] {
		switch n := n.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("the state holds no %v", names)
			}
			cur = m[n]
		case int:
			l, ok := cur.([]any)
			if !ok || len(l) <= n {
				t.Fatalf("the state holds no %v", names)
			}
			cur = l[n]
		}
	}
	m, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("the state holds no %v", names)
	}
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	last, _ := names[len(names)-1].(string)
	m[last] = out
}

func keptOrderRouter(t *testing.T) keptOrderKind {
	rName := "kor" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	s := networkRouterListSpec(rName)
	routers := testClient().Networks.Routers(e2eNetworkID())
	// The configuration sets masquerade to whether index 0 is ignored; the
	// older write sets it too, which makes NetBird store the new order.
	return keptOrderKind{
		spec: s, ids: testGroupTriple(t, rName),
		olderConfig: func(ba []string) string {
			return strings.Replace(s.config(hclList(ba), false), "masquerade  = false", "masquerade  = true", 1)
		},
		olderWrite: func(id string, ba []string) error {
			r, err := routers.Get(context.Background(), id)
			if err != nil {
				return err
			}
			_, err = routers.Update(context.Background(), id, api.NetworkRouterRequest{
				Enabled: r.Enabled, Masquerade: true, Metric: r.Metric, Peer: r.Peer, PeerGroups: &ba})
			return err
		},
		olderState: func(t *testing.T, attrs map[string]any, ba []string) {
			attrs["masquerade"] = true
			setStateList(t, attrs, ba, "peer_groups")
		},
		final: func(bc []string) string { return s.config(hclList(bc), true) },
	}
}

func keptOrderPolicy(t *testing.T) keptOrderKind {
	rName := "kop" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ids := testGroupTriple(t, rName)
	config := func(list, desc, lc string) string {
		return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name        = %[1]q
  description = %[4]q
  enabled     = true
  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "all"
    sources       = %[2]s
    destinations  = [%[3]q]
  }
  %[5]s
}
`, rName, list, e2eGroupAllID(), desc, lc)
	}
	write := func(id string, desc string, sources []string) error {
		p, err := testClient().Policies.Get(context.Background(), id)
		if err != nil {
			return err
		}
		r := p.Rules[0]
		_, err = testClient().Policies.Update(context.Background(), id, api.PolicyCreate{
			Name: p.Name, Description: &desc, Enabled: p.Enabled,
			Rules: []api.PolicyRuleUpdate{{
				Id: r.Id, Name: r.Name, Description: r.Description, Enabled: r.Enabled,
				Action: api.PolicyRuleUpdateAction(r.Action), Bidirectional: r.Bidirectional,
				Protocol: api.PolicyRuleUpdateProtocol(r.Protocol), Sources: &sources, Destinations: groupIDs(r.Destinations),
			}},
		})
		return err
	}
	return keptOrderKind{
		spec: reorderSpec{
			address: "netbird_policy." + rName, attr: "rule[0].sources",
			config: func(list string, ignore bool) string { return config(list, "before", "") },
			get: func(id string) ([]string, error) {
				p, err := testClient().Policies.Get(context.Background(), id)
				if err != nil {
					return nil, err
				}
				return *groupIDs(p.Rules[0].Sources), nil
			},
			// The other client also writes the description the final
			// configuration sets, as NetBird skips a reorder-only write.
			set: func(id string, v []string) error { return write(id, "final", v) },
		},
		ids:         ids,
		olderConfig: func(ba []string) string { return config(hclList(ba), "older", "") },
		olderWrite:  func(id string, ba []string) error { return write(id, "older", ba) },
		olderState: func(t *testing.T, attrs map[string]any, ba []string) {
			attrs["description"] = "older"
			setStateList(t, attrs, ba, "rule", 0, "sources")
		},
		final: func(bc []string) string {
			return config(hclList(bc), "final", "lifecycle { ignore_changes = [rule[0].sources[0]] }")
		},
	}
}

func keptOrderGroup(t *testing.T) keptOrderKind {
	rName := "kog" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	resources := testClient().Networks.Resources(e2eNetworkID())
	ids := make([]string, 0, 3)
	for i := range 3 {
		r, err := resources.Create(context.Background(), api.NetworkResourceRequest{
			Name: fmt.Sprintf("%s-%d", rName, i), Address: fmt.Sprintf("%s-%d.example.com", strings.ToLower(rName), i), Enabled: true, Groups: []string{},
		})
		if err != nil {
			t.Fatalf("create network resource: %v", err)
		}
		t.Cleanup(func() { _ = resources.Delete(context.Background(), r.Id) })
		ids = append(ids, r.Id)
	}
	slices.Sort(ids)
	config := func(name, list, lc string) string {
		return fmt.Sprintf(`resource "netbird_group" %[1]q {
  name      = %[2]q
  resources = %[3]s
  %[4]s
}
`, rName, name, list, lc)
	}
	write := func(id, name string, v []string) error {
		rs := make([]api.Resource, 0, len(v))
		for _, r := range v {
			rs = append(rs, api.Resource{Id: r, Type: api.ResourceTypeDomain})
		}
		_, err := testClient().Groups.Update(context.Background(), id, api.GroupRequest{Name: name, Peers: &[]string{}, Resources: &rs})
		return err
	}
	older := rName + "-older"
	return keptOrderKind{
		spec: reorderSpec{
			address: "netbird_group." + rName, attr: "resources",
			config:  func(list string, _ bool) string { return config(rName, list, "") },
			release: config(older, "[]", ""),
			get: func(id string) ([]string, error) {
				g, err := testClient().Groups.Get(context.Background(), id)
				if err != nil {
					return nil, err
				}
				out := make([]string, 0, len(g.Resources))
				for _, r := range g.Resources {
					out = append(out, r.Id)
				}
				return out, nil
			},
			// NetBird skips a reorder-only write: the other client writes
			// the order under another name, then the name back.
			set: func(id string, v []string) error {
				if err := write(id, older+"-x", v); err != nil {
					return err
				}
				return write(id, older, v)
			},
		},
		ids:         ids,
		olderConfig: func(ba []string) string { return config(older, hclList(ba), "") },
		olderWrite:  func(id string, ba []string) error { return write(id, older, ba) },
		olderState: func(t *testing.T, attrs map[string]any, ba []string) {
			attrs["name"] = older
			setStateList(t, attrs, ba, "resources")
		},
		final: func(bc []string) string {
			return config(older, hclList(bc), "lifecycle { ignore_changes = [resources[0]] }")
		},
	}
}

func Test_IDListOrder_KeptOrderWrittenByOlderVersion(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	older := map[string]string{"edited state": ""}
	if dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR"); dir != "" {
		older["v0.2.0"] = dir
	}
	for name, kind := range map[string]func(*testing.T) keptOrderKind{
		"network router": keptOrderRouter, "policy": keptOrderPolicy, "group": keptOrderGroup,
	} {
		for how, dir := range older {
			t.Run(name+"/"+how, func(t *testing.T) {
				k := kind(t)
				s := k.spec
				ab, ba, ac, bc := k.ids[:2], descending(k.ids[:2]), []string{k.ids[0], k.ids[2]}, k.ids[1:]
				c := luNewCLI(t, env, bin)
				c.write("main.tf", luPreamble+s.config(hclList(ab), false))
				c.run(0, "apply", "-auto-approve")
				var id string
				downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
				t.Cleanup(func() {
					c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", bin))
					if s.release != "" {
						c.write("main.tf", luPreamble+s.release)
						c.run(0, "apply", "-auto-approve")
					}
					c.run(0, "destroy", "-auto-approve")
				})
				expect := func(want []string, what string) {
					t.Helper()
					if got, err := s.get(id); err != nil || !slices.Equal(got, want) {
						t.Fatalf("expected NetBird to hold %s, found %v", what, err)
					}
				}
				// An update that only reorders: NetBird keeps [A,B], the
				// state takes [B,A] until the next refresh, which reads
				// [A,B], so the next plan shows the reorder again.
				c.write("main.tf", luPreamble+s.config(hclList(ba), false))
				if out := c.run(0, "apply", "-auto-approve"); !strings.Contains(out, "not stored") {
					t.Fatalf("expected the order not to be stored:\n%s", out)
				}
				expect(ab, "[A,B]")
				c.run(2, "plan", "-detailed-exitcode")
				// The older version writes [B,A] with another change.
				var recorded []byte
				downgradeInstance(c, func(_ map[string]any, private map[string][]byte) { recorded = private[idListOrderKey] })
				if dir == "" {
					if err := k.olderWrite(id, ba); err != nil {
						t.Fatal(err)
					}
					downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { k.olderState(t, attrs, ba) })
				} else {
					c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", dir))
					c.write("main.tf", luPreamble+k.olderConfig(ba))
					c.run(0, "apply", "-auto-approve")
					c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", bin))
				}
				expect(ba, "[B,A]")
				downgradeInstance(c, func(_ map[string]any, private map[string][]byte) {
					if !slices.Equal(private[idListOrderKey], recorded) {
						t.Fatal("the older write changed the record")
					}
				})
				// Another client restores [A,B]; this version keeps index 0.
				if err := s.set(id, ab); err != nil {
					t.Fatal(err)
				}
				expect(ab, "[A,B]")
				c.write("main.tf", luPreamble+k.final(bc))
				c.run(2, "plan", "-out=p", "-detailed-exitcode")
				c.run(0, "apply", "p")
				if got, err := s.get(id); err != nil || !slices.Equal(got, ac) {
					t.Fatalf("expected the ignored index to keep A ([A,C]), found [B,C] %v, %v", slices.Equal(got, bc), err)
				}
				c.run(0, "plan", "-detailed-exitcode")
			})
		}
	}
}

// Test_AccountSettings_IDListOrderUnboundRecordGuards: where no record
// stands for the state, as when the CLI's Unicode tables differ from the
// provider's, the update is still guarded byte by byte: another client
// respelling a JWT group after the plan, which the state's NFC does not
// show, stops the update, and a refresh then lets it through. jwt_allow_groups
// have the record of #257 (jwtGroupsRecord), not the one of the ID lists.
func Test_AccountSettings_IDListOrderUnboundRecordGuards(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	keys := []string{"jwt_allow_groups"}
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatalf("could not read the account's settings: %v", err)
	}
	t.Cleanup(func() { _ = restoreAccountSettingsRaw(env.AccountID, snapshot, keys) })
	s := accountSettingsListSpec(env.AccountID, "jwt_allow_groups")
	composed, decomposed := "caf\u00e9", "cafe\u0301"
	c := luNewCLI(t, env, bin)
	c.write("main.tf", luPreamble+s.config(hclList([]string{"team", composed}), false))
	c.run(0, "apply", "-auto-approve")
	t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
	// No record stands for the state.
	downgradeInstance(c, func(_ map[string]any, private map[string][]byte) {
		if _, ok := private[accountJWTGroupsReadKey]; !ok {
			t.Fatal("jwt_allow_groups not recorded")
		}
		if _, ok := private[idListOrderKey]; ok {
			var record map[string]idListEntry
			if err := json.Unmarshal(private[idListOrderKey], &record); err != nil {
				t.Fatal(err)
			}
			if _, ok := record["jwt_allow_groups"]; ok {
				t.Fatal("jwt_allow_groups is in the record of the ID lists")
			}
		}
		delete(private, accountJWTGroupsReadKey)
	})
	c.write("main.tf", luPreamble+s.config(hclList([]string{"team", "other"}), false))
	c.run(2, "plan", "-refresh=false", "-out=p", "-detailed-exitcode")
	if err := s.set("", []string{"team", decomposed}); err != nil {
		t.Fatal(err)
	}
	out := c.run(1, "apply", "p")
	if !strings.Contains(out, "not recorded") {
		t.Fatalf("expected the update to ask for a refresh:\n%s", out)
	}
	if got, err := s.get(""); err != nil || !slices.Equal(got, []string{"team", decomposed}) {
		t.Fatalf("expected NetBird to keep the respelled group, found %v", err)
	}
	c.run(2, "plan", "-out=p", "-detailed-exitcode")
	c.run(0, "apply", "p")
	if got, err := s.get(""); err != nil || !slices.Equal(got, []string{"team", "other"}) {
		t.Fatalf("expected the update after a refresh, found %v", err)
	}
}

// Test_IDListOrder_ProxyAlreadyApplied: a saved plan whose request another
// client already applied in full updates the service, as #205 lets it,
// though the lists differ from the record of the refresh; the next plan is
// empty. Both a reorder and a changed member, of both lists.
func Test_IDListOrder_ProxyAlreadyApplied(t *testing.T) {
	env := testE2E(t)
	bin := luProvider(t)
	cluster := testRequireProxyCluster(t)
	peerID := testPeerID(t, "peer1")
	for _, attr := range []string{"access_groups", "auth.bearer_auth.distribution_groups"} {
		for _, replace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replace-%t", attr, replace), func(t *testing.T) {
				rName := "dpa" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
				s := reverseProxyListSpec(rName, rName+"."+cluster.Address, peerID, attr)
				ids := testGroupTriple(t, rName)
				c := luNewCLI(t, env, bin)
				cfg := func(list []string) {
					c.write("main.tf", luPreamble+strings.Replace(s.config(hclList(list), false), `protocol    = "http"`, "protocol    = \"http\"\n    access_action = \"inherit\"\n    path = \"/stay\"", 1))
				}
				cfg(ids[:2])
				c.run(0, "apply", "-auto-approve")
				t.Cleanup(func() { c.run(0, "destroy", "-auto-approve") })
				var id string
				downgradeInstance(c, func(attrs map[string]any, _ map[string][]byte) { id, _ = attrs["id"].(string) })
				planned := descending(ids[:2])
				if replace {
					planned = ids[1:]
				}
				cfg(planned)
				c.run(2, "plan", "-out=p", "-detailed-exitcode")
				if err := s.set(id, planned); err != nil {
					t.Fatal(err)
				}
				c.run(0, "apply", "p")
				if got, err := s.get(id); err != nil || !slices.Equal(got, planned) {
					t.Fatalf("expected the planned list, found %v", err)
				}
				c.run(0, "plan", "-detailed-exitcode")
			})
		}
	}
}
