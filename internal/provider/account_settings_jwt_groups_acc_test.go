//go:build e2e

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/text/unicode/norm"
)

// jwtGroupsCase is a jwt_allow_groups name NetBird holds (raw) and the form
// the CLI may show it in (nfc).
type jwtGroupsCase struct{ name, raw, nfc string }

// jwtGroupsCases: a name in NFD, one in NFC, and one whose composition
// Unicode 16 added, so that a Go 1.26 build of the provider and a CLI built
// with newer tables disagree about it (r3D, r3C).
var jwtGroupsCases = []jwtGroupsCase{{"NFD", "cafe\u0301", "caf\u00e9"}, {"NFC", "caf\u00e9", "caf\u00e9"}, {"newD", r3D, r3C}}

// jwtGroupsTest holds the account and the CLI of one case.
type jwtGroupsTest struct {
	t       *testing.T
	account string
	c       *luCLI
}

// set has NetBird hold names, as given, through the raw path the provider
// uses, so the other settings keep their values.
func (j *jwtGroupsTest) set(names ...string) {
	j.t.Helper()
	current, err := snapshotAccountSettingsRaw(j.account)
	if err != nil {
		j.t.Fatal(err)
	}
	for _, k := range readOnlySettings {
		delete(current, k)
	}
	if current["jwt_allow_groups"], err = json.Marshal(names); err != nil {
		j.t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"settings": current})
	if err != nil {
		j.t.Fatal(err)
	}
	resp, err := testClient().NewRequest(context.Background(), http.MethodPut, "/api/accounts/"+j.account, bytes.NewReader(body), nil)
	if err == nil {
		_, err = readBody(resp)
	}
	if err != nil {
		j.t.Fatal(err)
	}
	if got := j.get(); !slices.Equal(got, names) {
		j.t.Fatalf("NetBird did not keep the names as they were given: %+q", got)
	}
}

func (j *jwtGroupsTest) get() []string {
	j.t.Helper()
	accounts, err := testClient().Accounts.List(context.Background())
	if err != nil {
		j.t.Fatal(err)
	}
	for _, a := range accounts {
		if a.Id == j.account && a.Settings.JwtAllowGroups != nil {
			return *a.Settings.JwtAllowGroups
		}
	}
	return nil
}

func (j *jwtGroupsTest) config(body string) {
	j.c.write("main.tf", luPreamble+"resource \"netbird_account_settings\" \"test\" {\n"+body+"\n}\n")
}

// useProvider switches the CLI to another provider build.
func (j *jwtGroupsTest) useProvider(dir string) {
	j.c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  \"arzner/netbird\" = %q\n }\n direct {}\n}\n", dir))
}

// newJWTGroupsTest starts a case: NetBird holds names, and the CLI imports
// the account settings with the provider in dir.
func newJWTGroupsTest(t *testing.T, env *e2eStack, dir string, names ...string) *jwtGroupsTest {
	t.Helper()
	snapshot, err := snapshotAccountSettingsRaw(env.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restoreAccountSettingsRaw(env.AccountID, snapshot, []string{"jwt_allow_groups", "jwt_groups_claim_name"}); err != nil {
			t.Error(err)
		}
	})
	j := &jwtGroupsTest{t: t, account: env.AccountID, c: luNewCLI(t, env, dir)}
	j.set(names...)
	j.config("")
	j.c.run(0, "import", "netbird_account_settings.test", "current")
	return j
}

// Test_Account_JWTAllowGroupsKeptBytes: NetBird matches jwt_allow_groups
// against a JWT's group claim by their bytes, and Terraform shows them in
// its own NFC. A name the update keeps, held by ignore_changes on its index
// or on the whole list, is sent with NetBird's bytes, so NetBird keeps
// matching it; a name NetBird changed by its bytes after a saved plan stops
// the apply before the write (#257, cases from the #255 review). Each
// provider build runs: Go 1.27, and Go 1.26, whose tables do not compose
// newD.
func Test_Account_JWTAllowGroupsKeptBytes(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	for bin, dir := range r3Providers(t) {
		for _, tc := range jwtGroupsCases {
			for _, mode := range []string{"ignore0", "ignore1", "ignoreAll", "stale"} {
				if mode == "stale" && tc.raw == tc.nfc {
					continue // nothing to change by its bytes
				}
				t.Run(bin+"/"+tc.name+"/"+mode, func(t *testing.T) {
					j := newJWTGroupsTest(t, env, dir, "team", tc.raw)
					if mode == "ignore0" || mode == "ignoreAll" {
						j.set(tc.raw, "team")
					}
					switch mode {
					case "ignoreAll":
						j.config(fmt.Sprintf("jwt_allow_groups = [\"team\", \"other\"]\njwt_groups_claim_name = %q\nlifecycle {\n  ignore_changes = [jwt_allow_groups]\n}", "claim"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)))
					case "ignore1":
						// No reorder: index 1 holds the name.
						j.config(fmt.Sprintf("jwt_allow_groups = [\"team\", \"other\"]\njwt_groups_claim_name = %q\nlifecycle {\n  ignore_changes = [jwt_allow_groups[1]]\n}", "claim"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)))
					default:
						j.config("jwt_allow_groups = [\"team\", \"other\"]\nlifecycle {\n  ignore_changes = [jwt_allow_groups[0]]\n}")
					}
					j.c.run(2, "plan", "-out=saved", "-detailed-exitcode")
					if mode == "stale" {
						j.set("team", tc.nfc)
					}
					code, out := r3Cmd(j.c, "apply", "saved")
					got := j.get()
					if mode == "stale" {
						if code != 1 || !slices.Equal(got, []string{"team", tc.nfc}) || !strings.Contains(out, "changed after the plan") {
							t.Fatalf("expected the apply to stop before the write, exit %d, NetBird holds %+q\n%s", code, got, out)
						}
						if strings.Contains(out, tc.nfc) || strings.Contains(out, tc.raw) {
							t.Errorf("the diagnostic shows a group name\n%s", out)
						}
						return
					}
					// Which name index 0 holds after the reorder is the read's
					// rule for the order; whichever it is, NetBird keeps it
					// with its bytes.
					kept := mode == "ignoreAll" && sameNames(got, []string{tc.raw, "team"}) ||
						mode == "ignore1" && slices.Equal(got, []string{"team", tc.raw}) ||
						mode == "ignore0" && len(got) == 2 && got[1] == "other" && (got[0] == "team" || got[0] == tc.raw)
					if code != 0 || !kept {
						t.Fatalf("expected NetBird to keep the names with their bytes, exit %d, it holds %+q\n%s", code, got, out)
					}
					j.c.run(0, "plan", "-detailed-exitcode")
				})
			}
		}
	}
}

// Test_Account_JWTAllowGroupsCLINormalization: the CLI and the provider may
// normalize with different Unicode tables. A provider built with Go 1.26
// does not compose newD, which OpenTofu 1.13 and a CLI built with Go 1.27
// do, so the state and the provider's NFC of NetBird's name differ. An update
// of another setting, with the name unchanged in the configuration, is no
// change of the list and keeps NetBird's bytes (it was refused as changed
// after the plan); a saved plan after which NetBird changed the name by its
// bytes stops before the write. Each runs with and without a refresh, and
// across provider builds between the import and the plan.
func Test_Account_JWTAllowGroupsCLINormalization(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	bins := r3Providers(t)
	if norm.NFC.String(r3D) == r3C && bins["head126"] == "" {
		t.Log("no Go 1.26 build: the builds compose newD alike")
	}
	t.Logf("the CLI composes newD: %v", r3CLIComposes(t))
	var builds [][2]string
	for a := range bins {
		for b := range bins {
			builds = append(builds, [2]string{a, b})
		}
	}
	for _, b := range builds {
		for _, tc := range []jwtGroupsCase{jwtGroupsCases[0], jwtGroupsCases[2]} {
			for _, refresh := range []bool{true, false} {
				for _, mode := range []string{"unchanged", "saved"} {
					t.Run(fmt.Sprintf("%s-%s/%s/refresh_%v/%s", b[0], b[1], tc.name, refresh, mode), func(t *testing.T) {
						j := newJWTGroupsTest(t, env, bins[b[0]], "team", tc.raw)
						j.useProvider(bins[b[1]])
						if mode == "unchanged" {
							j.config(fmt.Sprintf("jwt_allow_groups = [\"team\", %+q]\njwt_groups_claim_name = %q", tc.raw, "claim"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)))
						} else {
							j.config("jwt_allow_groups = [\"team\", \"other\"]")
						}
						j.c.run(2, "plan", "-out=saved", "-detailed-exitcode", fmt.Sprintf("-refresh=%v", refresh))
						if mode == "saved" {
							j.set("team", tc.nfc)
						}
						code, out := r3Cmd(j.c, "apply", "saved")
						got := j.get()
						if mode == "saved" {
							if code != 1 || !slices.Equal(got, []string{"team", tc.nfc}) {
								t.Fatalf("expected the apply to stop before the write, exit %d, NetBird holds %+q\n%s", code, got, out)
							}
							return
						}
						if code != 0 || !slices.Equal(got, []string{"team", tc.raw}) {
							t.Fatalf("expected NetBird's bytes kept, exit %d, NetBird holds %+q\n%s", code, got, out)
						}
						j.c.run(0, "plan", "-detailed-exitcode")
					})
				}
			}
		}
	}
}
