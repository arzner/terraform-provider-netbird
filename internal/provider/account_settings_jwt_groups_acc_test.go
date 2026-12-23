//go:build e2e

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/text/unicode/norm"
)

// buildComposes reports whether a provider build of r3Providers composes
// r3D into r3C: "head" is built with this test's toolchain, which CI may pin
// to Go 1.26, and "head126" with Go 1.26, whose tables never do.
func buildComposes(bin string) bool {
	return bin == "head" && norm.NFC.String(r3D) == r3C
}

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
	// puts counts the provider's account writes.
	puts atomic.Int32
	// source is the provider's address in the configuration and the CLI
	// configuration.
	source string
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
	preamble := strings.Replace(luPreamble, `source = "arzner/netbird"`, fmt.Sprintf("source = %q", j.source), 1)
	j.c.write("main.tf", preamble+"resource \"netbird_account_settings\" \"test\" {\n"+body+"\n}\n")
}

// useProvider switches the CLI to another provider build.
func (j *jwtGroupsTest) useProvider(dir string) {
	j.c.write("override.tfrc", fmt.Sprintf("provider_installation {\n dev_overrides {\n  %q = %q\n }\n direct {}\n}\n", j.source, dir))
}

// newJWTGroupsTest starts a case: NetBird holds names, and the CLI imports
// the account settings with the provider in dir.
func newJWTGroupsTest(t *testing.T, env *e2eStack, dir string, names ...string) *jwtGroupsTest {
	t.Helper()
	return newJWTGroupsTestAt(t, env, "arzner/netbird", dir, names...)
}

// newJWTGroupsTestAt is newJWTGroupsTest with the provider at source.
func newJWTGroupsTestAt(t *testing.T, env *e2eStack, source, dir string, names ...string) *jwtGroupsTest {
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
	j := &jwtGroupsTest{t: t, account: env.AccountID, c: luNewCLI(t, env, dir), source: source}
	j.useProvider(dir)
	target, err := url.Parse(j.c.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	observer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/accounts/") {
			j.puts.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(observer.Close)
	j.c.endpoint = observer.URL
	j.set(names...)
	j.config("")
	j.c.run(0, "import", "netbird_account_settings.test", "current")
	return j
}

// cliComposes caches r3CLIComposes by CLI.
var cliComposes sync.Map

// sameForCLI reports whether the CLI holds a and b as one string: the CLI
// writes the state again in its own NFC, whose tables may compose r3D where
// this test's do not.
func (j *jwtGroupsTest) sameForCLI(a, b string) bool {
	j.t.Helper()
	composes, ok := cliComposes.Load(testCLI())
	if !ok {
		composes = r3CLIComposes(j.t)
		cliComposes.Store(testCLI(), composes)
	}
	cli := func(s string) string {
		if c, _ := composes.(bool); c && s == r3D {
			return r3C
		}
		return s
	}
	a, b = cli(a), cli(b)
	// The test build's NFC is the CLI's only for a table-independent name.
	return a == b || tableIndependent(a) && tableIndependent(b) && norm.NFC.String(a) == norm.NFC.String(b)
}

// expectWriteOrRefusal applies the saved plan and checks it either wrote want
// with one PUT, leaving a state the CLI holds as want and an empty next
// plan, or stopped with one of reasons before any write, leaving NetBird
// and the state as they were.
func (j *jwtGroupsTest) expectWriteOrRefusal(want []string, reasons ...string) (int, string) {
	j.t.Helper()
	live, state := j.get(), j.state()
	j.puts.Store(0)
	code, out := r3Cmd(j.c, "apply", "saved")
	got, puts := j.get(), j.puts.Load()
	j.t.Logf("exit %d, %d writes, NetBird holds %+q: %s", code, puts, got, r4Reason(out))
	switch {
	case code == 0:
		// The state holds the planned list, which may be the state as
		// another CLI wrote it.
		st := j.state()
		if puts != 1 || !slices.Equal(got, want) || !slices.EqualFunc(st, want, j.sameForCLI) && !slices.Equal(st, state) {
			j.t.Errorf("expected %+q written once, found %d writes, NetBird %+q, state %+q", want, puts, got, j.state())
		}
		if code, out := r3Cmd(j.c, "plan", "-detailed-exitcode"); code != 0 {
			j.t.Errorf("the next plan is not empty: %d %s", code, r4Reason(out))
		}
	case code == 1 && slices.Contains(reasons, r4Reason(out)):
		// A replacement without create_before_destroy has removed the
		// settings from the state before the create was refused.
		// The state may hold the refresh of the saved plan, NetBird's list.
		if st := j.state(); puts != 0 || !slices.Equal(got, live) ||
			st != nil && !slices.EqualFunc(st, state, j.sameForCLI) && !slices.EqualFunc(st, live, j.sameForCLI) {
			j.t.Errorf("the refusal wrote: %d writes, NetBird %+q, state %+q", puts, got, j.state())
		}
	default:
		j.t.Errorf("expected %+q or a refusal (%q), found exit %d: %s", want, reasons, code, r4Reason(out))
	}
	return code, out
}

// stateFile is the CLI's state, as JSON.
func (j *jwtGroupsTest) stateFile() map[string]any {
	j.t.Helper()
	raw, err := os.ReadFile(filepath.Join(j.c.dir, "terraform.tfstate"))
	if err != nil {
		j.t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		j.t.Fatal(err)
	}
	return st
}

// jsonAs is v as a T, failing the test when it is not one.
func jsonAs[T any](t *testing.T, v any) T {
	t.Helper()
	out, ok := v.(T)
	if !ok {
		t.Fatalf("unexpected state JSON: %T", v)
	}
	return out
}

// findInstance is the account settings' instance in st, nil without one.
func (j *jwtGroupsTest) findInstance(st map[string]any) map[string]any {
	j.t.Helper()
	resources, _ := st["resources"].([]any)
	for _, r := range resources {
		res := jsonAs[map[string]any](j.t, r)
		if res["type"] == "netbird_account_settings" {
			return jsonAs[map[string]any](j.t, jsonAs[[]any](j.t, res["instances"])[0])
		}
	}
	return nil
}

// instance is the account settings' instance in st.
func (j *jwtGroupsTest) instance(st map[string]any) map[string]any {
	j.t.Helper()
	inst := j.findInstance(st)
	if inst == nil {
		j.t.Fatal("no account settings in the state")
	}
	return inst
}

// state is jwt_allow_groups as the state holds them, nil without the
// account settings in the state: after a destroy, or the delete a
// replacement starts with.
func (j *jwtGroupsTest) state() []string {
	j.t.Helper()
	inst := j.findInstance(j.stateFile())
	if inst == nil {
		return nil
	}
	var out []string
	attrs := jsonAs[map[string]any](j.t, inst["attributes"])
	for _, v := range jsonAs[[]any](j.t, attrs["jwt_allow_groups"]) {
		out = append(out, jsonAs[string](j.t, v))
	}
	return out
}

// editState writes names into the state's jwt_allow_groups, as another
// provider version such as v0.2.0 does, which keeps the private state; with
// dropPrivate it also removes the private state, as a state such a version
// imported lacks it.
func (j *jwtGroupsTest) editState(names []string, dropPrivate bool) {
	j.t.Helper()
	st := j.stateFile()
	inst := j.instance(st)
	list := make([]any, len(names))
	for i, n := range names {
		list[i] = n
	}
	jsonAs[map[string]any](j.t, inst["attributes"])["jwt_allow_groups"] = list
	if dropPrivate {
		delete(inst, "private")
	}
	st["serial"] = jsonAs[float64](j.t, st["serial"]) + 1
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		j.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(j.c.dir, "terraform.tfstate"), raw, 0600); err != nil {
		j.t.Fatal(err)
	}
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
	composes := r3CLIComposes(t)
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
					before := j.get()
					j.puts.Store(0)
					code, out := r3Cmd(j.c, "apply", "saved")
					got := j.get()
					if mode == "stale" {
						if code != 1 || j.puts.Load() != 0 || !slices.Equal(got, []string{"team", tc.nfc}) || !strings.Contains(out, "changed after the plan") {
							t.Fatalf("expected the apply to stop before the write, exit %d, %d writes, NetBird holds %+q\n%s", code, j.puts.Load(), got, out)
						}
						if strings.Contains(out, tc.nfc) || strings.Contains(out, tc.raw) {
							t.Errorf("the diagnostic shows a group name\n%s", out)
						}
						return
					}
					// The CLI holds newD as C. A Go 1.26 build cannot tell C
					// from another name and refuses every time; a Go 1.27
					// build keeps it as the state's table-dependent name.
					if composes && tc.name == "newD" && !buildComposes(bin) {
						if code != 1 || j.puts.Load() != 0 || !slices.Equal(got, before) || r4Reason(out) != "Account settings not recorded" {
							t.Fatalf("expected a refusal before the write, exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
						}
						return
					}
					want := map[string][]string{"ignore0": {tc.raw, "other"}, "ignore1": {"team", tc.raw}, "ignoreAll": {tc.raw, "team"}}[mode]
					if code != 0 || j.puts.Load() != 1 || !slices.Equal(got, want) {
						t.Fatalf("expected NetBird to hold %+q, exit %d, %d writes, it holds %+q\n%s", want, code, j.puts.Load(), got, out)
					}
					if st := j.state(); len(st) != 2 || norm.NFC.String(st[0]) != norm.NFC.String(want[0]) || norm.NFC.String(st[1]) != norm.NFC.String(want[1]) {
						t.Errorf("the state holds %+q", st)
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
// after the plan), unless the plan's build cannot tell the CLI's form of the
// name from another one: such a build refuses before the write, also after a
// refresh. A saved plan after which NetBird changed the name by its bytes
// stops before the write. Each runs with and without a refresh, and
// across provider builds between the import and the plan.
func Test_Account_JWTAllowGroupsCLINormalization(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	bins := r3Providers(t)
	if norm.NFC.String(r3D) == r3C && bins["head126"] == "" {
		t.Log("no Go 1.26 build: the builds compose newD alike")
	}
	composes := r3CLIComposes(t)
	t.Logf("the CLI composes newD: %v", composes)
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
						j.puts.Store(0)
						code, out := r3Cmd(j.c, "apply", "saved")
						got := j.get()
						if mode == "saved" {
							if code != 1 || j.puts.Load() != 0 || !slices.Equal(got, []string{"team", tc.nfc}) {
								t.Fatalf("expected the apply to stop before the write, exit %d, %d writes, NetBird holds %+q\n%s", code, j.puts.Load(), got, out)
							}
							return
						}
						// A Go 1.26 build cannot tell the CLI's C from another
						// name: it refuses, also after a refresh, and writes
						// nothing.
						if composes && !buildComposes(b[1]) && tc.name == "newD" {
							// The documented refusal, and no second error.
							if code != 1 || j.puts.Load() != 0 || !slices.Equal(got, []string{"team", tc.raw}) || r4Reason(out) != "Account settings not recorded" || strings.Count(out, "Error: ") != 1 {
								t.Fatalf("expected a refusal before the write, exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
							}
							return
						}
						if code != 0 || j.puts.Load() != 1 || !slices.Equal(got, []string{"team", tc.raw}) {
							t.Fatalf("expected NetBird's bytes kept, exit %d, %d writes, NetBird holds %+q\n%s", code, j.puts.Load(), got, out)
						}
						j.c.run(0, "plan", "-detailed-exitcode")
					})
				}
			}
		}
	}
}

// jwtList is an HCL jwt_allow_groups for names.
func jwtList(names ...string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = fmt.Sprintf("%+q", n)
	}
	return "jwt_allow_groups = [" + strings.Join(quoted, ", ") + "]"
}

// refusedBeforeWrite applies a plan saved without a refresh after NetBird
// was set to live, and checks that the apply stopped with reason before any
// write, that NetBird and the state are unchanged, and that a later plan
// works.
func (j *jwtGroupsTest) refusedBeforeWrite(reason string, live ...string) string {
	j.t.Helper()
	j.c.run(2, "plan", "-refresh=false", "-out=saved", "-detailed-exitcode")
	state := j.state()
	j.set(live...)
	j.puts.Store(0)
	code, out := r3Cmd(j.c, "apply", "saved")
	if got := j.get(); code != 1 || j.puts.Load() != 0 || !slices.Equal(got, live) || r4Reason(out) != reason {
		j.t.Errorf("expected %q before any write, exit %d, %d writes, NetBird holds %+q (set %+q): %s", reason, code, j.puts.Load(), got, live, r4Reason(out))
	}
	if st := j.state(); !slices.EqualFunc(st, state, j.sameForCLI) {
		j.t.Errorf("the refused apply changed the state to %+q", st)
	}
	if code, out := r3Cmd(j.c, "plan", "-detailed-exitcode"); code == 1 {
		j.t.Errorf("the next plan fails: %s", r4Reason(out))
	}
	return out
}

// Test_Account_JWTAllowGroupsOtherWriter: cases of the #259 review. A record
// another provider version kept while writing another list into the state,
// as v0.2.0 does, counts as none: a refresh then reads NetBird's names and
// order, and an update without one refuses before the write unless NetBird
// holds exactly the prior or the planned list. With NB_E2E_V020_PROVIDER_DIR
// set, v0.2.0 writes the state; without it, the test edits the state as
// v0.2.0 would. The diagnostics never print the configuration's line.
func Test_Account_JWTAllowGroupsOtherWriter(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	head := luProvider(t)
	old := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	composes := r3CLIComposes(t)
	const claim = "\njwt_groups_claim_name = \"review259\""
	// downgrade has another provider write names into the state.
	downgrade := func(j *jwtGroupsTest, names ...string) {
		j.t.Helper()
		if old == "" {
			j.editState(names, false)
			return
		}
		j.useProvider(old)
		j.config(jwtList(names...))
		j.c.run(0, "apply", "-auto-approve")
		j.useProvider(head)
	}
	// legacy imports names with another provider version, which writes no
	// record.
	legacy := func(t *testing.T, names ...string) *jwtGroupsTest {
		t.Helper()
		if old == "" {
			j := newJWTGroupsTest(t, env, head, names...)
			j.editState(j.state(), true)
			return j
		}
		j := newJWTGroupsTest(t, env, old, names...)
		j.useProvider(head)
		return j
	}
	for _, tc := range []struct {
		name             string
		live, downgraded []string
		plan             string
		reason           string
	}{
		{"NFD", []string{jwtNFD, "team"}, []string{"team", jwtNFC}, jwtList(jwtNFC, "other"), "Account settings not recorded"},
		{"different_length", []string{"a", "b"}, []string{"a"}, jwtList("a") + claim, "Account settings not recorded"},
		{"Kelvin", []string{"\u212a", "K"}, []string{"K", "team"}, jwtList("K", "other"), "Account settings not recorded"},
		// A CLI that composes D holds [C, C] before and after the
		// downgrade, so for a build that composes D too the record stands
		// for the state, and the planned C, a table-dependent name, comes
		// next to NetBird's D and C; a build that does not finds no record.
		{"Unicode16", []string{r3D, r3C}, []string{r3C, r3D}, jwtList(r3D, "other"), map[bool]string{true: "jwt_allow_groups name depends on the Unicode version", false: "Account settings not recorded"}[composes && buildComposes("head")]},
	} {
		t.Run("downgrade/"+tc.name, func(t *testing.T) {
			j := newJWTGroupsTest(t, env, head, tc.live...)
			downgrade(j, tc.downgraded...)
			j.config(tc.plan)
			j.refusedBeforeWrite(tc.reason, tc.live...)
		})
	}
	t.Run("refresh_after_downgrade", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, jwtNFD, "team")
		downgrade(j, "team", jwtNFC)
		j.set(jwtNFD, "team")
		j.config(jwtList(jwtNFC, "other"))
		j.c.run(2, "plan", "-out=saved", "-detailed-exitcode")
		j.puts.Store(0)
		code, out := r3Cmd(j.c, "apply", "saved")
		if got := j.get(); code != 0 || j.puts.Load() != 1 || !slices.Equal(got, []string{jwtNFD, "other"}) {
			t.Fatalf("exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
		}
		j.c.run(0, "plan", "-detailed-exitcode")
	})
	t.Run("hidden_drift", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "a", "b")
		downgrade(j, "a", "c")
		j.set("a", "b")
		j.config(jwtList("a", "c"))
		j.c.run(2, "plan", "-detailed-exitcode")
		j.c.run(0, "apply", "-refresh-only", "-auto-approve")
		if st := j.state(); !slices.Equal(st, []string{"a", "b"}) {
			t.Errorf("the refresh kept %+q", st)
		}
	})
	t.Run("legacy_changed_after_plan", func(t *testing.T) {
		// NetBird replaces D with C after the plan; a CLI that composes D
		// holds C already.
		if composes {
			t.Skip("the CLI holds D as C")
		}
		j := legacy(t, r3D)
		j.config(jwtList(r3D) + claim)
		j.refusedBeforeWrite("Account settings not recorded", r3C)
	})
	t.Run("legacy_diagnostic", func(t *testing.T) {
		j := legacy(t, "ReviewGroup259", "team")
		j.config(jwtList("ReviewGroup259", "team") + claim)
		if out := j.refusedBeforeWrite("Account settings not recorded", "another", "team"); strings.Contains(out, "ReviewGroup259") {
			t.Error("the CLI printed the configured name")
		}
	})
	t.Run("legacy_unchanged", func(t *testing.T) {
		// NetBird holds exactly the state's names: the update writes.
		j := legacy(t, "a", "b")
		j.config(jwtList("a", "b") + claim)
		j.c.run(2, "plan", "-refresh=false", "-out=saved", "-detailed-exitcode")
		j.puts.Store(0)
		code, out := r3Cmd(j.c, "apply", "saved")
		if got := j.get(); code != 0 || j.puts.Load() != 1 || !slices.Equal(got, []string{"a", "b"}) {
			t.Fatalf("exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
		}
		j.c.run(0, "plan", "-detailed-exitcode")
	})
	t.Run("ignored_index", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "team", jwtNFD)
		j.set(jwtNFD, "team")
		j.config(jwtList("team", "other") + "\nlifecycle { ignore_changes = [jwt_allow_groups[0]] }")
		j.c.run(0, "apply", "-auto-approve")
		if got := j.get(); !slices.Equal(got, []string{jwtNFD, "other"}) {
			t.Fatalf("expected NetBird's first name, found %+q", got)
		}
		j.c.run(0, "plan", "-detailed-exitcode")
	})
	t.Run("omitted_reorder", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "a", "b")
		j.config(strings.TrimPrefix(claim, "\n"))
		j.refusedBeforeWrite("Account settings changed after the plan", "b", "a")
	})
	t.Run("planned_reorder_after_plan", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "a", "b")
		j.config(jwtList("a", "b") + claim)
		j.refusedBeforeWrite("Account settings changed after the plan", "b", "a")
	})
	t.Run("server_holds_the_plan", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "a", "b")
		j.config(jwtList("a", "new"))
		j.c.run(2, "plan", "-refresh=false", "-out=saved", "-detailed-exitcode")
		j.set("a", "new")
		j.puts.Store(0)
		code, out := r3Cmd(j.c, "apply", "saved")
		if got := j.get(); code != 0 || j.puts.Load() != 1 || !slices.Equal(got, []string{"a", "new"}) {
			t.Fatalf("exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
		}
		j.c.run(0, "plan", "-detailed-exitcode")
	})
	t.Run("replace", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "team", jwtNFD)
		j.config(jwtList("team", jwtNFC) + "\nlifecycle { ignore_changes = [jwt_allow_groups] }")
		j.c.run(2, "plan", "-out=saved", "-detailed-exitcode", "-replace=netbird_account_settings.test")
		j.puts.Store(0)
		code, out := r3Cmd(j.c, "apply", "saved")
		if got := j.get(); code != 0 || j.puts.Load() != 1 || !slices.Equal(got, []string{"team", jwtNFD}) {
			t.Fatalf("exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
		}
		j.c.run(0, "plan", "-detailed-exitcode")
	})
	// A create, also a replacement, writes over the singleton: it keeps D,
	// or stops before the write where it cannot tell the CLI's spelling of D
	// from another table-dependent name.
	for _, replace := range []bool{false, true} {
		action := map[bool]string{true: "replace", false: "create"}[replace]
		create := func(j *jwtGroupsTest) {
			j.t.Helper()
			args := []string{"-out=saved", "-detailed-exitcode"}
			if replace {
				args = append(args, "-replace=netbird_account_settings.test")
			} else {
				j.c.run(0, "destroy", "-auto-approve")
			}
			j.c.run(2, "plan", args...)
		}
		t.Run(action+"_kept", func(t *testing.T) {
			j := newJWTGroupsTest(t, env, head, r3D, "team")
			j.config(jwtList(r3D, "team") + "\nlifecycle { ignore_changes = [jwt_allow_groups] }")
			create(j)
			j.expectWriteOrRefusal([]string{r3D, "team"}, "jwt_allow_groups name depends on the Unicode version", "Account settings not recorded")
		})
		t.Run(action+"_add_distinct", func(t *testing.T) {
			if composes {
				t.Skip("the CLI holds D and C as one name")
			}
			j := newJWTGroupsTest(t, env, head, r3D)
			j.config(jwtList(r3D, r3C))
			create(j)
			// Another table-dependent name next to NetBird's D: the class
			// changes, so the write stops (matchJWTGroups, step 3).
			j.expectWriteOrRefusal([]string{r3D, r3C}, "jwt_allow_groups name depends on the Unicode version")
		})
	}
	// The list left out, and no record: NetBird changed after a saved plan,
	// so the state cannot stand for what the request would send.
	for _, reorder := range []bool{true, false} {
		t.Run(fmt.Sprintf("legacy_omitted_changed/reorder_%v", reorder), func(t *testing.T) {
			j := legacy(t, "a", "b")
			j.config(strings.TrimPrefix(claim, "\n"))
			after := []string{"b", "a"}
			if !reorder {
				after = []string{"a", "c"}
			}
			j.refusedBeforeWrite("Account settings not recorded", after...)
		})
	}
	// NetBird's Kelvin sign and K are two names the CLI holds as one
	// string: the state lists it twice, which is no repeat the plan
	// introduces, so an update of another setting goes through.
	t.Run("distinct_names_one_string", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "\u212a", "K")
		j.config(jwtList("K", "K") + claim)
		j.c.run(2, "plan", "-out=saved", "-detailed-exitcode")
		j.expectWriteOrRefusal([]string{"\u212a", "K"})
	})
	t.Run("replace_ambiguous", func(t *testing.T) {
		j := newJWTGroupsTest(t, env, head, "x", "\u212b", "A\u030a")
		j.config(jwtList("\u00c5"))
		j.c.run(2, "plan", "-out=saved", "-detailed-exitcode", "-replace=netbird_account_settings.test")
		j.puts.Store(0)
		code, out := r3Cmd(j.c, "apply", "saved")
		if got := j.get(); code != 1 || j.puts.Load() != 0 || !slices.Equal(got, []string{"x", "\u212b", "A\u030a"}) || r4Reason(out) != "Ambiguous jwt_allow_groups name" {
			t.Fatalf("exit %d, %d writes, NetBird holds %+q: %s", code, j.puts.Load(), got, r4Reason(out))
		}
	})
}

// Test_Account_JWTAllowGroupsCLISwitch: the state written with one CLI,
// TF_ACC_TERRAFORM_PATH, then planned and applied with another,
// NB_E2E_SWITCH_CLI (OpenTofu and Terraform, which differ on D), with and
// without a refresh. Whatever the provider decides, it never writes another
// name over NetBird's: an apply writes NetBird's bytes or nothing.
func Test_Account_JWTAllowGroupsCLISwitch(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	second := os.Getenv("NB_E2E_SWITCH_CLI")
	if second == "" {
		t.Skip("set NB_E2E_SWITCH_CLI to a second CLI")
	}
	first := testCLI()
	refusals := []string{"Account settings not recorded", "Ambiguous jwt_allow_groups name", "jwt_allow_groups name depends on the Unicode version"}
	for bin, dir := range r3Providers(t) {
		for _, refresh := range []bool{true, false} {
			for _, names := range [][]string{{r3D, "team"}, {r3D, r3C}} {
				for _, change := range []string{"claim", "partial", "add"} {
					label := map[bool]string{true: "D_C", false: "D_team"}[names[1] == r3C]
					if change == "add" && names[1] == r3C {
						continue // the configuration is NetBird's list already
					}
					t.Run(fmt.Sprintf("%s/refresh_%v/%s/%s", bin, refresh, label, change), func(t *testing.T) {
						t.Setenv("TF_ACC_TERRAFORM_PATH", first)
						// One address for both CLIs: each expands a short
						// one to its own registry.
						j := newJWTGroupsTestAt(t, env, "registry.opentofu.org/arzner/netbird", dir, names...)
						t.Setenv("TF_ACC_TERRAFORM_PATH", second)
						var want []string
						switch change {
						case "claim":
							want = names
							j.config(fmt.Sprintf("%s\njwt_groups_claim_name = %q\nlifecycle { ignore_changes = [jwt_allow_groups] }", jwtList(names...), "claim"+acctest.RandStringFromCharSet(8, acctest.CharSetAlpha)))
						case "partial":
							// Keep index 0, change index 1.
							want = []string{names[0], "other"}
							j.config(jwtList(names[0], "other"))
						default:
							// Keep D by its bytes and add C, which only a CLI
							// that tells them apart can mean.
							want = []string{r3D, r3C}
							j.config(jwtList(r3D, r3C))
						}
						code, out := r3Cmd(j.c, "plan", "-out=saved", fmt.Sprintf("-refresh=%v", refresh))
						if code != 0 {
							t.Fatalf("plan: %s", r4Reason(out))
						}
						reasons := refusals
						if change == "add" {
							// A CLI that composes D lists [C, C]: a repeat the
							// plan introduces, refused before the write
							// (duplicatesIntroduced).
							reasons = append(slices.Clone(refusals), duplicateListedTwice)
						}
						j.expectWriteOrRefusal(want, reasons...)
					})
				}
			}
		}
	}
}

// Test_Account_JWTAllowGroupsRound3: cases of the #259 review round 3, for a
// create and a replacement over NetBird's D and C and for an update after a
// CLI switch. Each apply writes the planned names or stops before the write.
func Test_Account_JWTAllowGroupsRound3(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	head := luProvider(t)
	composes := r3CLIComposes(t)
	refusals := []string{"jwt_allow_groups name depends on the Unicode version", "Ambiguous jwt_allow_groups name", duplicateListedTwice}
	d, c := r3D, r3C
	for _, tc := range []struct {
		name          string
		live, desired []string
		replace       bool
	}{
		{"create_distinct_from_duplicate", []string{d, d}, []string{d, c}, false},
		{"replace_distinct_from_duplicate", []string{d, d}, []string{c, d}, true},
		{"create_change_name", []string{d, "team"}, []string{c, "team"}, false},
		{"replace_change_name", []string{d, "team"}, []string{c, "team"}, true},
		{"replace_change_reverse", []string{c, "team"}, []string{d, "team"}, true},
		{"create_keep_first", []string{d, c}, []string{d}, false},
		{"replace_keep_first", []string{d, c}, []string{d}, true},
		{"replace_keep_first_and_team", []string{d, c, "team"}, []string{d, "team"}, true},
		{"replace_keep_first_among_three", []string{d, c, "team"}, []string{d, c}, true},
		{"replace_nfd_by_new_name", []string{jwtNFD, "team"}, []string{"ops", "team"}, true},
	} {
		if composes && !strings.Contains(tc.name, "keep_first") && !strings.Contains(tc.name, "nfd") {
			continue // the CLI holds D and C as one name
		}
		t.Run(tc.name, func(t *testing.T) {
			j := newJWTGroupsTest(t, env, head, tc.live...)
			args := []string{"-out=saved", "-detailed-exitcode"}
			if tc.replace {
				args = append(args, "-replace=netbird_account_settings.test")
			} else {
				j.c.run(0, "destroy", "-auto-approve")
			}
			j.config(jwtList(tc.desired...))
			j.c.run(2, "plan", args...)
			want := tc.desired
			if strings.Contains(tc.name, "nfd") {
				j.expectWriteOrRefusal(want)
				return
			}
			j.expectWriteOrRefusal(want, refusals...)
		})
	}
	second := os.Getenv("NB_E2E_SWITCH_CLI")
	if second == "" || !composes {
		return
	}
	first := testCLI()
	for _, extra := range []bool{false, true} {
		t.Run(fmt.Sprintf("switch_update_duplicate_extra_%v", extra), func(t *testing.T) {
			t.Setenv("TF_ACC_TERRAFORM_PATH", first)
			live, desired := []string{d, d}, []string{d, c}
			if extra {
				live, desired = []string{d, d, "old"}, []string{c, d, "new"}
			}
			j := newJWTGroupsTestAt(t, env, "registry.opentofu.org/arzner/netbird", head, live...)
			t.Setenv("TF_ACC_TERRAFORM_PATH", second)
			j.config(jwtList(desired...))
			if code, out := r3Cmd(j.c, "plan", "-out=saved"); code != 0 {
				t.Fatalf("plan: %s", r4Reason(out))
			}
			j.expectWriteOrRefusal(desired, append(refusals, "Account settings not recorded")...)
		})
	}
}

// Test_Account_JWTAllowGroupsRound4: cases of the #259 review round 4. An
// index does not say which of two equivalent names a configuration keeps,
// so dropping one of them writes the planned names or stops before the
// write, never the other spelling; lists of ordinary names change as planned.
func Test_Account_JWTAllowGroupsRound4(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	head := luProvider(t)
	const kelvin = "\u212a"
	refusals := []string{"jwt_allow_groups name depends on the Unicode version", "Ambiguous jwt_allow_groups name", "Account settings not recorded", duplicateListedTwice}
	for _, op := range []string{"update", "replace", "create", "no_refresh"} {
		for _, tc := range []struct {
			name          string
			live, desired []string
		}{
			{"drop_kelvin", []string{kelvin, "K"}, []string{"K"}},
			{"drop_c_keep_d", []string{r3C, r3D}, []string{r3D}},
			{"drop_nfd", []string{jwtNFD, jwtNFC}, []string{jwtNFC}},
			{"drop_ascii", []string{"K", kelvin}, []string{kelvin}},
			{"drop_nfc", []string{jwtNFC, jwtNFD}, []string{jwtNFD}},
			{"drop_kelvin_keep_team", []string{kelvin, "K", "team"}, []string{"K", "team"}},
			{"drop_c_keep_d_team", []string{r3C, r3D, "team"}, []string{r3D, "team"}},
			{"add_ascii", []string{kelvin, "team"}, []string{kelvin, "K"}},
			{"add_nfc", []string{jwtNFD, "team"}, []string{jwtNFD, jwtNFC}},
		} {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				j := newJWTGroupsTest(t, env, head, tc.live...)
				args := []string{"-out=saved", "-detailed-exitcode"}
				switch op {
				case "create":
					j.c.run(0, "destroy", "-auto-approve")
				case "replace":
					args = append(args, "-replace=netbird_account_settings.test")
				case "no_refresh":
					args = append(args, "-refresh=false")
				}
				j.config(jwtList(tc.desired...))
				if code, out := r3Cmd(j.c, "plan", args...); code == 1 {
					t.Fatalf("plan: %s", r4Reason(out))
				} else if code == 0 {
					return // the CLI shows no change
				}
				j.expectWriteOrRefusal(tc.desired, refusals...)
			})
		}
	}
	// Ordinary names change as planned, with jwt_groups_claim_name.
	const claim = "\njwt_groups_claim_name = \"review\""
	for _, tc := range []struct {
		name          string
		live, desired []string
		omit          bool
	}{
		{"empty_configured", []string{}, []string{}, false},
		{"empty_omitted", []string{}, []string{}, true},
		{"empty_from_names", []string{jwtNFD, "team"}, []string{}, false},
		{"names_from_empty", []string{}, []string{jwtNFC, "team"}, false},
		{"kept_omitted", []string{jwtNFD, "team"}, []string{jwtNFD, "team"}, true},
		{"duplicate_survives", []string{"team", "team", "ops"}, []string{"ops", "team", "team"}, false},
		{"two_nfd", []string{jwtNFD, jwtNFD}, []string{jwtNFD}, false},
		{"reorder", []string{"team", jwtNFD, "ops"}, []string{"ops", "team", jwtNFD}, false},
		{"swap_add", []string{"team", jwtNFD}, []string{jwtNFD, "team", "ops"}, false},
		{"remove", []string{"team", jwtNFD}, []string{jwtNFD}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJWTGroupsTest(t, env, head, tc.live...)
			body := jwtList(tc.desired...)
			if tc.omit {
				body = ""
			}
			j.config(body + claim)
			j.c.run(2, "plan", "-out=saved", "-detailed-exitcode")
			j.expectWriteOrRefusal(tc.desired)
		})
	}
}
