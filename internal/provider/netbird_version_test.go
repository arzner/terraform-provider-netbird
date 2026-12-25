// Copyright (c) HashiCorp, Inc.

package provider

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// serverNetBird is the NetBird version the server under test is built from
// (serverVersion). It fails the test when the run's settings contradict each
// other.
func serverNetBird(t *testing.T) string {
	t.Helper()
	module, err := moduleNetBird(".")
	if err != nil {
		t.Fatal(err)
	}
	v, err := serverVersion(os.Getenv("NB_SPEC_VERSION"), os.Getenv("NB_E2E_COMBINED_IMAGE"), module)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// serverVersion is the version spec (NB_SPEC_VERSION) names when the run
// supplies the server image of another release (the job against the previous
// NetBird minor), otherwise the netbird module's, which the harness and the
// published images are built from. A run against a newer release moves the
// module, so it is that release there. The server is never asked: one that
// misbehaves would pass as an older one.
//
// The harness uses an image (NB_E2E_COMBINED_IMAGE) as it is only when it
// contains a "/", and builds the server from the module otherwise
// (resolveImage in e2e/harness/combined.go). Then spec cannot be another
// version: a gate would skip a test the server could run. Nor is there a
// version to go by when module is "", the source being a local directory.
func serverVersion(spec, image, module string) (string, error) {
	if spec != "" && strings.Contains(image, "/") {
		return spec, nil
	}
	if module == "" {
		return "", errors.New("the netbird module is a local directory, which does not say which release it is: " +
			"set NB_E2E_COMBINED_IMAGE to an image that contains a \"/\" and NB_SPEC_VERSION to its release")
	}
	if spec == "" {
		return module, nil
	}
	if spec != module {
		return "", fmt.Errorf("NB_SPEC_VERSION is %s, but the harness builds the server from the netbird module, %s: "+
			"set NB_E2E_COMBINED_IMAGE to an image of %[1]s that contains a \"/\", or unset NB_SPEC_VERSION", spec, module)
	}
	return spec, nil
}

// moduleNetBird is the version of the netbird source the module in dir builds
// with: under a replace the replacement's, which is what the harness builds the
// server from too. It is "" for a local directory, named by a replace or a
// go.work.
func moduleNetBird(dir string) (string, error) {
	cmd := exec.Command("go", "list", "-m", "-f", "{{with .Replace}}{{.Version}}{{else}}{{.Version}}{{end}}", "github.com/netbirdio/netbird")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("read the netbird module version: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// netBirdSince is how a test names the release that brought a feature, as the
// documentation does: "0.86", or "0.86.1" for one a patch release added.
var netBirdSince = regexp.MustCompile(`^\d+\.\d+(\.\d+)?$`)

// netBirdHas reports whether a server of the version server has a feature new
// in since. It refuses a since the pinned version does not have: no supported
// line would have the feature, so its test would be skipped everywhere.
func netBirdHas(server, pinned, since string) (bool, error) {
	first := semver.Canonical("v" + since)
	if !netBirdSince.MatchString(since) || first == "" {
		return false, fmt.Errorf("the release a test requires must look like 0.86 or 0.86.1, found %q", since)
	}
	has, err := versionHas(server, first)
	if err != nil {
		return false, fmt.Errorf("the server under test: %w", err)
	}
	pinnedHas, err := versionHas(pinned, first)
	if err != nil {
		return false, fmt.Errorf("the pinned netbird module: %w", err)
	}
	if !pinnedHas {
		return false, fmt.Errorf("NetBird %s is newer than the pinned %s, so no run would have the feature", since, pinned)
	}
	return has, nil
}

// versionHas reports whether the NetBird version v has what the release first
// brought. A pre-release counts as the release it precedes. A pseudo-version
// names a commit after its base release, so it has what the base has; whether
// it has anything newer its name does not say, and that is an error.
func versionHas(v, first string) (bool, error) {
	if v == "" || semver.Canonical(v)+semver.Build(v) != v {
		return false, fmt.Errorf("a NetBird version must look like v1.2.3, found %q", v)
	}
	if module.IsPseudoVersion(v) {
		if _, err := module.PseudoVersionTime(v); err != nil {
			return false, err
		}
		if base, err := module.PseudoVersionBase(v); err == nil && base != "" && semver.Compare(base, first) >= 0 {
			return true, nil
		}
		return false, fmt.Errorf("%s is a pseudo-version, which does not say whether the commit has what NetBird %s brought", v, first)
	}
	return semver.Compare(strings.TrimSuffix(semver.Canonical(v), semver.Prerelease(v)), first) >= 0, nil
}

// netBirdSkip is the reason a test gives for a skip on an older server.
// .github/scripts/e2e-version-skips.sh finds the skips in the log by it
// (Test_versionSkipsScript).
func netBirdSkip(test, since, server string) string {
	return fmt.Sprintf("%s requires NetBird %s or newer; the server under test is %s", test, since, server)
}

func Test_netBirdHas(t *testing.T) {
	for name, tc := range map[string]struct {
		server, pinned, since string
		want                  bool
	}{
		"the pinned release":                 {"v0.86.0", "v0.86.0", "0.86", true},
		"the previous minor":                 {"v0.85.2", "v0.86.0", "0.86", false},
		"compared as numbers":                {"v0.86.0", "v0.100.0", "0.100", false},
		"a feature both lines have":          {"v0.85.2", "v0.86.0", "0.85", true},
		"before a patch release":             {"v0.86.0", "v0.86.1", "0.86.1", false},
		"at a patch release":                 {"v0.86.1", "v0.86.1", "0.86.1", true},
		"a release newer than the pinned":    {"v0.87.0", "v0.86.0", "0.86", true},
		"a newer major":                      {"v1.0.0", "v0.86.0", "0.86", true},
		"a pre-release of the first release": {"v0.86.0-rc.1", "v0.86.0", "0.86", true},
		"a pseudo-version after the release": {
			"v0.86.1-0.20261215144349-e13290061ce1", "v0.86.0", "0.86", true},
		"pinned to a pseudo-version after the release": {
			"v0.85.2", "v0.86.1-0.20261215144349-e13290061ce1", "0.86", false},
	} {
		if got, err := netBirdHas(tc.server, tc.pinned, tc.since); err != nil || got != tc.want {
			t.Errorf("%s: expected %t, found %t, %v", name, tc.want, got, err)
		}
	}
	for name, tc := range map[string]struct{ server, pinned, since string }{
		"no server version":             {"", "v0.86.0", "0.86"},
		"a server version that is none": {"latest", "v0.86.0", "0.86"},
		"a server version cut short":    {"v0.85", "v0.86.0", "0.86"},
		"a server version without v":    {"0.85.2", "v0.86.0", "0.86"},
		"a development build":           {"development", "v0.86.0", "0.86"},
		"no pinned version":             {"v0.85.2", "", "0.86"},
		"no required version":           {"v0.85.2", "v0.86.0", ""},
		"a required major alone":        {"v0.85.2", "v0.86.0", "86"},
		"a required version with a v":   {"v0.85.2", "v0.86.0", "v0.86"},
		"required after the pinned":     {"v0.86.0", "v0.86.0", "0.87"},
		"after the pinned patch":        {"v0.85.2", "v0.86.0", "0.86.1"},
		"a number with a leading zero":  {"v0.085.2", "v0.86.0", "0.86"},
		"a leading zero in a suffix":    {"v0.85.2-rc.01", "v0.86.0", "0.86"},
		"a required leading zero":       {"v0.85.2", "v0.86.0", "0.086"},
		// Its commit has the nameserver change of v0.86.0.
		"a pseudo-version before the release": {"v0.85.1-0.20261215144349-e13290061ce1", "v0.86.0", "0.86"},
		"a pseudo-version of the patch before": {
			"v0.86.1-0.20261215144349-e13290061ce1", "v0.86.1", "0.86.1"},
		"a pseudo-version after a pre-release": {
			"v0.86.0-rc.1.0.20261215144349-e13290061ce1", "v0.86.0", "0.86"},
		"a pseudo-version with a month 13": {
			"v0.86.1-0.20261332144349-e13290061ce1", "v0.86.0", "0.86"},
		"a pseudo-version without a base": {"v0.0.0-20261215144349-e13290061ce1", "v0.86.0", "0.86"},
		"pinned to a pseudo-version before the release": {
			"v0.85.2", "v0.85.3-0.20261215144349-e13290061ce1", "0.86"},
	} {
		if got, err := netBirdHas(tc.server, tc.pinned, tc.since); err == nil {
			t.Errorf("%s: expected an error, found %t", name, got)
		}
	}
}

// Test_serverVersion: NB_SPEC_VERSION names the server only when the run
// supplies its image; the harness builds any other server from the module.
func Test_serverVersion(t *testing.T) {
	const image = "local/netbird-e2e-combined:v0.85.2"
	for name, tc := range map[string]struct{ spec, image, module, want string }{
		"the module":                           {"", "", "v0.86.0", "v0.86.0"},
		"a published image of the module":      {"", "ghcr.io/x/e2e-combined@sha256:0", "v0.86.0", "v0.86.0"},
		"an image of another release":          {"v0.85.2", image, "v0.86.0", "v0.85.2"},
		"the module, named":                    {"v0.86.0", "", "v0.86.0", "v0.86.0"},
		"another release, built from module":   {"v0.85.2", "", "v0.86.0", ""},
		"another release, a tag built locally": {"v0.85.2", "netbird-combined:v0.85.2", "v0.86.0", ""},
		"a directory":                          {"", "", "", ""},
		"a directory, an image left unnamed":   {"", image, "", ""},
		"a directory, given a release":         {"v0.86.0", "", "", ""},
		"an image next to a directory":         {"v0.85.2", image, "", "v0.85.2"},
	} {
		got, err := serverVersion(tc.spec, tc.image, tc.module)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: expected %q, found %q, %v", name, tc.want, got, err)
		}
		if err != nil && !strings.Contains(err.Error(), "set NB_E2E_COMBINED_IMAGE to an image") {
			t.Errorf("%s: expected the error to say what to set, found %v", name, err)
		}
	}
}

// Test_moduleNetBird asks the go command about modules that take NetBird from
// somewhere else than the version they require. A proxy directory stands in
// for the network.
func Test_moduleNetBird(t *testing.T) {
	const requires = "module test\n\ngo 1.25\n\nrequire github.com/netbirdio/netbird v0.86.0\n"
	const netBirdMod = "module github.com/netbirdio/netbird\n\ngo 1.25\n"
	write := func(dir string, files map[string]string) {
		for name, content := range files {
			path := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	proxy := t.TempDir()
	for _, v := range []string{"v0.86.0", "v0.86.0-rc.1"} {
		write(proxy, map[string]string{
			"github.com/netbirdio/netbird/@v/" + v + ".mod":  netBirdMod,
			"github.com/netbirdio/netbird/@v/" + v + ".info": fmt.Sprintf("{\"Version\":%q}", v),
		})
	}
	t.Setenv("GOPROXY", (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(proxy), "/")}).String())
	// A GOPRIVATE of the environment would bypass the proxy.
	t.Setenv("GONOPROXY", "none")
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	for name, tc := range map[string]struct {
		files map[string]string
		mod   string // -mod=mod, which go.work refuses, lets go write go.sum
		want  string
	}{
		"required": {map[string]string{"go.mod": requires}, " -mod=mod", "v0.86.0"},
		"replaced by a release": {map[string]string{
			"go.mod": requires + "\nreplace github.com/netbirdio/netbird => github.com/netbirdio/netbird v0.86.0-rc.1\n",
		}, " -mod=mod", "v0.86.0-rc.1"},
		"replaced by a directory": {map[string]string{
			"go.mod":         requires + "\nreplace github.com/netbirdio/netbird => ./netbird\n",
			"netbird/go.mod": netBirdMod,
		}, " -mod=mod", ""},
		"a directory in go.work": {map[string]string{
			"go.mod":         requires,
			"go.work":        "go 1.25\n\nuse (\n\t.\n\t./netbird\n)\n",
			"netbird/go.mod": netBirdMod,
		}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("GOFLAGS", "-modcacherw"+tc.mod)
			dir := t.TempDir()
			write(dir, tc.files)
			// Named, so that go does not find a go.work above the directory.
			work := "off"
			if _, ok := tc.files["go.work"]; ok {
				work = filepath.Join(dir, "go.work")
			}
			t.Setenv("GOWORK", work)
			if got, err := moduleNetBird(dir); err != nil || got != tc.want {
				t.Errorf("expected %q, found %q, %v", tc.want, got, err)
			}
		})
	}
	t.Setenv("GOWORK", "off")
	if got, err := moduleNetBird(t.TempDir()); err == nil {
		t.Errorf("expected an error outside a module, found %q", got)
	}
}

// Test_serverNetBird reads the run's settings. A run against a newer release
// moves the module and passes the version it moved from as NB_PINNED_VERSION.
func Test_serverNetBird(t *testing.T) {
	t.Setenv("NB_SPEC_VERSION", "")
	t.Setenv("NB_E2E_COMBINED_IMAGE", "")
	t.Setenv("NB_PINNED_VERSION", "v0.1.0")
	want, err := moduleNetBird(".")
	if err != nil {
		t.Fatal(err)
	}
	// A checkout that builds with a local NetBird has no version to compare.
	if want != "" {
		if got := serverNetBird(t); got != want {
			t.Errorf("expected the module version %q, found %q", want, got)
		}
	}
	t.Setenv("NB_SPEC_VERSION", "v0.85.2")
	t.Setenv("NB_E2E_COMBINED_IMAGE", "local/netbird-e2e-combined:v0.85.2")
	if got := serverNetBird(t); got != "v0.85.2" {
		t.Errorf("expected v0.85.2, found %q", got)
	}
}

// Test_versionSkipsScript runs the script that lists the version skips in the
// job summary on logs as `go test -v` writes them. The unit tests need nothing
// but Go, so it is skipped where a tool the script uses is missing, except in
// GitHub Actions, where the script has to work.
func Test_versionSkipsScript(t *testing.T) {
	for _, tool := range []string{"bash", "tr", "awk", "sort"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("GITHUB_ACTIONS") != "" {
				t.Fatalf("the script needs %s: %v", tool, err)
			}
			t.Skipf("the script needs %s: %v", tool, err)
		}
	}
	const header = "### Tests skipped: the feature needs a newer NetBird\n\n"
	const table = header + "| Test | Requires NetBird | Server under test |\n| --- | --- | --- |\n"
	// skipped is what a skipped test leaves in the log, reason quoted by the
	// test that gives it.
	skipped := func(test, reason string) string {
		return "=== RUN   " + test + "\n    x_test.go:12: " + reason + "\n--- SKIP: " + test + " (0.01s)\n"
	}
	gated := func(test string) string { return skipped(test, netBirdSkip(test, "0.86", "v0.85.2")) }
	for name, tc := range map[string]struct{ log, want string }{
		"no log":           {"", header + "The suite did not run, so nothing is known about its skips.\n"},
		"nothing skipped":  {"--- PASS: Test_A (0.01s)\n", header + "None.\n"},
		"skips are sorted": {gated("Test_B") + gated("Test_A"), table + "| `Test_A` | 0.86 | v0.85.2 |\n| `Test_B` | 0.86 | v0.85.2 |\n"},
		"a subtest, its result indented": {
			"    x_test.go:12: " + netBirdSkip("Test_A/a_case", "0.86.1", "v0.86.0") + "\n--- PASS: Test_A (0.01s)\n    --- SKIP: Test_A/a_case (0.00s)\n",
			table + "| `Test_A/a_case` | 0.86.1 | v0.86.0 |\n"},
		"another reason": {skipped("Test_A", "acceptance test skipped; set TF_ACC=1 to run it"), header + "None.\n"},
		"a reason quoted by a test that ran": {
			"    x_test.go:12: " + netBirdSkip("Test_A", "0.86", "v0.85.2") + "\n--- FAIL: Test_A (0.01s)\n", header + "None.\n"},
		"a reason quoted by another skipped test": {
			skipped("Test_B", netBirdSkip("Test_A", "0.86", "v0.85.2")) + "--- PASS: Test_A (0.01s)\n", header + "None.\n"},
		"a NUL byte": {"server log: \x00\n" + gated("Test_A") + "\x00", table + "| `Test_A` | 0.86 | v0.85.2 |\n"},
		"names Markdown would read": {gated("Test_A/a|b") + gated("Test_A/a`<b>_c_"),
			table + "| <code>Test&#95;A/a&#124;b</code> | 0.86 | v0.85.2 |\n| <code>Test&#95;A/a&#96;&lt;b&gt;&#95;c&#95;</code> | 0.86 | v0.85.2 |\n"},
	} {
		log := filepath.Join(t.TempDir(), "acceptance.log")
		if tc.log != "" {
			if err := os.WriteFile(log, []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command("bash", "../../.github/scripts/e2e-version-skips.sh", log).CombinedOutput()
		if err != nil || string(out) != tc.want {
			t.Errorf("%s: expected\n%s\nfound %v\n%s", name, tc.want, err, out)
		}
	}
}
