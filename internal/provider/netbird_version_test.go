// Copyright (c) HashiCorp, Inc.

package provider

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// serverNetBird is the NetBird release the server under test is built from:
// the one NB_SPEC_VERSION names when the run supplies images of another
// release (the job against the previous NetBird minor), otherwise the netbird
// module version, which the harness and the published images are built from. A
// run against a newer release moves the module, so it is that release there.
// The server is never asked: one that misbehaves would pass as an older one.
func serverNetBird(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("NB_SPEC_VERSION"); v != "" {
		return v
	}
	return moduleNetBird(t)
}

// moduleNetBird is the version of the netbird module this checkout builds with.
func moduleNetBird(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Version}}", "github.com/netbirdio/netbird").Output()
	if err != nil {
		t.Fatalf("read the netbird module version: %v", err)
	}
	return strings.TrimSpace(string(out))
}

var (
	// netBirdVersion is a NetBird release or a pre-release or pseudo-version.
	netBirdVersion = regexp.MustCompile(`^v\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	// netBirdSince is how a test names the release that brought a feature, as
	// the documentation does: "0.86", or "0.86.1" for one a patch release added.
	netBirdSince = regexp.MustCompile(`^\d+\.\d+(\.\d+)?$`)
)

// netBirdHas reports whether a server of the release server has a feature new
// in since. A pre-release counts as the release it precedes. It refuses a
// version it cannot read, and a since after the pinned release: no supported
// line would have the feature, so its test would be skipped everywhere.
func netBirdHas(server, pinned, since string) (bool, error) {
	if !netBirdSince.MatchString(since) {
		return false, fmt.Errorf("the release a test requires must look like 0.86 or 0.86.1, found %q", since)
	}
	for name, v := range map[string]string{"server under test": server, "pinned module": pinned} {
		if !netBirdVersion.MatchString(v) {
			return false, fmt.Errorf("the NetBird version of the %s must look like v1.2.3, found %q", name, v)
		}
	}
	first, err := release(since)
	if err != nil {
		return false, err
	}
	pin, err := release(pinned)
	if err != nil {
		return false, err
	}
	if first.GreaterThan(pin) {
		return false, fmt.Errorf("NetBird %s is newer than the pinned %s, so no run would have the feature", since, pinned)
	}
	at, err := release(server)
	if err != nil {
		return false, err
	}
	return !at.LessThan(first), nil
}

// netBirdSkip is the reason a test gives for a skip on an older server.
// .github/scripts/e2e-version-skips.sh finds the skips in the log by it.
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
		"a pseudo-version of the line before": {
			"v0.85.3-0.20261215144349-e13290061ce1", "v0.86.0", "0.86", false},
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
	} {
		if got, err := netBirdHas(tc.server, tc.pinned, tc.since); err == nil {
			t.Errorf("%s: expected an error, found %t", name, got)
		}
	}
}

// Test_serverNetBird: the release the run names wins over the module's.
func Test_serverNetBird(t *testing.T) {
	t.Setenv("NB_SPEC_VERSION", "")
	t.Setenv("NB_PINNED_VERSION", "")
	module := moduleNetBird(t)
	if got := serverNetBird(t); got != module || !netBirdVersion.MatchString(got) {
		t.Errorf("expected the module version %q, found %q", module, got)
	}
	// A run against a newer release: the module is the tested release, and
	// NB_PINNED_VERSION the one it moved from.
	t.Setenv("NB_PINNED_VERSION", "v0.1.0")
	if got := serverNetBird(t); got != module {
		t.Errorf("expected the module version %q, found %q", module, got)
	}
	t.Setenv("NB_SPEC_VERSION", "v0.85.2")
	if got := serverNetBird(t); got != "v0.85.2" {
		t.Errorf("expected v0.85.2, found %q", got)
	}
}

// Test_netBirdSkip: the script that lists the skips in the job summary finds
// this reason in the log, and no other one.
func Test_netBirdSkip(t *testing.T) {
	script, err := os.ReadFile("../../.github/scripts/e2e-version-skips.sh")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^reason='(.+)'$`).FindSubmatch(script)
	if line == nil {
		t.Fatal("the script has no reason='...' line")
	}
	reason := regexp.MustCompile(string(line[1]))
	for _, test := range []string{"Test_Feature", "Test_Feature/a_case"} {
		want := netBirdSkip(test, "0.86", "v0.85.2")
		if got := reason.FindString("    x_test.go:12: " + want); got != want {
			t.Errorf("expected the script to find %q, found %q", want, got)
		}
	}
	if got := reason.FindString("    x_test.go:12: acceptance test skipped; set TF_ACC=1 to run it"); got != "" {
		t.Errorf("expected no match for another skip, found %q", got)
	}
}
