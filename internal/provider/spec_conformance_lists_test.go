// Copyright (c) HashiCorp, Inc.

package provider

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/hashicorp/go-version"
)

// specRenamed maps a spec property to the attribute that models it under a
// different name, as "Schema.property": "attribute".
var specRenamed = map[string]string{
	"Checks.nb_version_check":               "netbird_version_check",
	"CreateScimIntegrationRequest.provider": "provider_name",
	"CreateSetupKeyRequest.expires_in":      "expiry_seconds",
	"PersonalAccessTokenRequest.expires_in": "expiration_days",
	"PolicyUpdate.rules":                    "rule",
	"PolicyRuleUpdate.sourceResource":       "source_resource",
	"PolicyRuleUpdate.destinationResource":  "destination_resource",

	// The OS version check flattens each {min_version} or {min_kernel_version}
	// object into one string attribute.
	"OSVersionCheck.android": "android_min_version",
	"OSVersionCheck.darwin":  "darwin_min_version",
	"OSVersionCheck.ios":     "ios_min_version",
	"OSVersionCheck.linux":   "linux_min_kernel_version",
	"OSVersionCheck.windows": "windows_min_kernel_version",
}

// specProjected lists object properties the provider models as one value,
// as "Schema.property": "member": the value holds that member of the object.
// The object's other members must be read-only or listed in specUnmodelled.
var specProjected = map[string]string{
	"OSVersionCheck.android": "min_version",
	"OSVersionCheck.darwin":  "min_version",
	"OSVersionCheck.ios":     "min_version",
	"OSVersionCheck.linux":   "min_kernel_version",
	"OSVersionCheck.windows": "min_kernel_version",

	// resources is a list of IDs; the provider sends each one's type.
	"GroupRequest.resources": "id",
}

// specNestedFlattened lists nested array properties whose item members the
// provider models directly on the parent block, as "Schema.property".
var specNestedFlattened = map[string]bool{
	// process_check is a list of processes, one block per process.
	"ProcessCheck.processes": true,
}

// specUnmodelled lists the spec request properties a resource deliberately
// does not model, as "Schema.property": "reason". Every entry needs a reason a
// reviewer can check; a property that later gets modelled or leaves the spec
// fails Test_SpecConformance until it is removed here.
var specUnmodelled = map[string]string{
	"GroupRequest.resources.type":                       "not configurable: the provider looks up each resource's type from its ID",
	"AccountSettings.peer_login_select_account_enabled": "new in NetBird v0.86.0, to be modelled by #270; until then an update sends back the value the account holds (mergeSettings)",
}

// specScope limits one entry of a list to the specs of some NetBird releases.
// The check runs against the specs of both supported lines, the pinned one and
// the newest release of the line before it, and an entry no property uses fails
// as stale; an entry for something the two specs write differently therefore
// names the release that changed it. Against any other spec the entry does not
// exist: a property that needs it fails there, and it is not stale.
type specScope struct {
	list, key string
	// since is the first release whose spec the entry is for, before the first
	// one it is no longer for; exactly one of them is set.
	since, before string
}

// specScopes are the entries that hold for one of the two supported lines only.
// Once both lines are past the change the scope says nothing any more, and
// specScopeProblems asks for its removal.
var specScopes = []specScope{
	{list: "specUnmodelled", key: "AccountSettings.peer_login_select_account_enabled", since: "v0.86.0"},
	{list: "specEnumExtra", key: "Resource.type=exit_node", before: "v0.86.0"},
	{list: "specResources", key: "netbird_exit_node", since: "v0.86.0"},
	{list: "specEnumAllOfUnion", key: "Resource.type", before: "v0.86.0"},
}

// release is the major, minor and patch version a NetBird version belongs to,
// without a pre-release or pseudo-version suffix.
func release(v string) (*version.Version, error) {
	parsed, err := version.NewVersion(v)
	if err != nil {
		return nil, fmt.Errorf("NetBird version %q: %w", v, err)
	}
	return parsed.Core(), nil
}

// holds reports whether the entry is for the spec of a NetBird version.
func (s specScope) holds(specVersion string) (bool, error) {
	at, err := release(specVersion)
	if err != nil {
		return false, err
	}
	if s.since != "" {
		since, err := release(s.since)
		return err == nil && !at.LessThan(since), err
	}
	before, err := release(s.before)
	return err == nil && at.LessThan(before), err
}

// specScopeProblems checks the scopes themselves, given the pinned NetBird
// version: each names an entry of its list, once, and one release that
// separates the two supported lines, so one in the pinned minor line and not
// after the pinned release.
func specScopeProblems(scopes []specScope, listed func(list, key string) bool, pinned string) []string {
	var out []string
	pin, err := release(pinned)
	if err != nil {
		return []string{err.Error()}
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		name := s.list + " " + s.key
		if !listed(s.list, s.key) {
			out = append(out, fmt.Sprintf("specScopes limits %s, which that list does not have; remove the scope", name))
		}
		if seen[name] {
			out = append(out, fmt.Sprintf("specScopes limits %s twice", name))
		}
		seen[name] = true
		if (s.since == "") == (s.before == "") {
			out = append(out, fmt.Sprintf("specScopes limits %s without exactly one of since and before", name))
			continue
		}
		bound, err := release(s.since + s.before)
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("specScopes limits %s: %v", name, err))
		case bound.GreaterThan(pin):
			out = append(out, fmt.Sprintf("specScopes limits %s by %s, which is after the pinned %s", name, s.since+s.before, pinned))
		case bound.Segments()[0] == pin.Segments()[0] && bound.Segments()[1] == pin.Segments()[1]:
		case s.since != "":
			out = append(out, fmt.Sprintf("specScopes limits %s to specs since %s, which both supported lines are; remove the scope", name, s.since))
		default:
			out = append(out, fmt.Sprintf("specScopes limits %s to specs before %s, which no supported line has any more; remove the scope and the entry", name, s.before))
		}
	}
	return out
}

// specListHas reports whether a list a scope may name has an entry.
func specListHas(list, key string) bool {
	var ok bool
	switch list {
	case "specUnmodelled":
		_, ok = specUnmodelled[key]
	case "specEnumNotAccepted":
		_, ok = specEnumNotAccepted[key]
	case "specEnumExtra":
		_, ok = specEnumExtra[key]
	case "specResources":
		ok = slices.ContainsFunc(specResources, func(r specResource) bool { return r.typeName == key })
	case "specEnumAllOfUnion":
		_, ok = specEnumAllOfUnion[key]
	}
	return ok
}

// scopeSpecLists drops the entries that are not for the spec of specVersion
// from the lists, until the test ends.
func scopeSpecLists(t *testing.T, specVersion string) {
	t.Helper()
	unmodelled, notAccepted, extra, union, resources := specUnmodelled, specEnumNotAccepted, specEnumExtra, specEnumAllOfUnion, specResources
	t.Cleanup(func() {
		specUnmodelled, specEnumNotAccepted, specEnumExtra, specEnumAllOfUnion, specResources = unmodelled, notAccepted, extra, union, resources
	})
	specUnmodelled, specEnumNotAccepted, specEnumExtra = maps.Clone(unmodelled), maps.Clone(notAccepted), maps.Clone(extra)
	specEnumAllOfUnion, specResources = maps.Clone(union), slices.Clone(resources)
	for _, s := range specScopes {
		ok, err := s.holds(specVersion)
		if err != nil {
			t.Fatalf("specScopes, %s %s: %v", s.list, s.key, err)
		}
		if ok {
			continue
		}
		switch s.list {
		case "specUnmodelled":
			delete(specUnmodelled, s.key)
		case "specEnumNotAccepted":
			delete(specEnumNotAccepted, s.key)
		case "specEnumExtra":
			delete(specEnumExtra, s.key)
		case "specEnumAllOfUnion":
			delete(specEnumAllOfUnion, s.key)
		case "specResources":
			// A resource whose request schema the spec does not have yet.
			specResources = slices.DeleteFunc(specResources, func(r specResource) bool { return r.typeName == s.key })
		default:
			t.Fatalf("specScopes names the list %q, which cannot be scoped", s.list)
		}
	}
}

// Test_specScopes checks the scopes against the version the repository pins,
// whichever spec the other tests compare with: a limit is for the bump to clean
// up, so the daily run against a newer release does not fail on it.
func Test_specScopes(t *testing.T) {
	for _, p := range specScopeProblems(specScopes, specListHas, pinnedNetBird(t)) {
		t.Error(p)
	}
}

// Test_specScope_holds: an entry applies to the specs on its side of the
// release, a pre-release counting as the release it precedes.
func Test_specScope_holds(t *testing.T) {
	since, before := specScope{since: "v0.86.0"}, specScope{before: "v0.86.0"}
	for v, want := range map[string]bool{
		"v0.84.1": false, "v0.85.2": false, "v0.85.10": false,
		"v0.86.0": true, "v0.86.0-canary.pr-1.1": true, "v0.86.1": true, "v0.100.0": true, "v1.0.0": true,
	} {
		if got, err := since.holds(v); err != nil || got != want {
			t.Errorf("since v0.86.0 at %s: expected %t, found %t, %v", v, want, got, err)
		}
		if got, err := before.holds(v); err != nil || got == want {
			t.Errorf("before v0.86.0 at %s: expected %t, found %t, %v", v, !want, got, err)
		}
	}
	if _, err := since.holds("latest"); err == nil {
		t.Error("expected an error for a version that is none")
	}
}

// Test_specScopeProblems: a scope that no longer separates the supported
// lines, or that names nothing, is reported.
func Test_specScopeProblems(t *testing.T) {
	listed := func(list, key string) bool { return list == "list" && key == "key" }
	for name, tc := range map[string]struct {
		scopes []specScope
		pinned string
		want   int
	}{
		"since the pinned line":        {[]specScope{{list: "list", key: "key", since: "v0.86.0"}}, "v0.86.0", 0},
		"before the pinned line":       {[]specScope{{list: "list", key: "key", before: "v0.86.0"}}, "v0.86.3", 0},
		"since a patch release":        {[]specScope{{list: "list", key: "key", since: "v0.86.2"}}, "v0.86.3", 0},
		"both lines have it":           {[]specScope{{list: "list", key: "key", since: "v0.86.0"}}, "v0.87.0", 1},
		"no line has it any more":      {[]specScope{{list: "list", key: "key", before: "v0.86.0"}}, "v0.87.0", 1},
		"after the pinned release":     {[]specScope{{list: "list", key: "key", since: "v0.86.1"}}, "v0.86.0", 1},
		"an entry the list lacks":      {[]specScope{{list: "list", key: "gone", since: "v0.86.0"}}, "v0.86.0", 1},
		"a list that is none":          {[]specScope{{list: "other", key: "key", since: "v0.86.0"}}, "v0.86.0", 1},
		"the same entry twice":         {[]specScope{{list: "list", key: "key", since: "v0.86.0"}, {list: "list", key: "key", before: "v0.86.0"}}, "v0.86.0", 1},
		"neither since nor before":     {[]specScope{{list: "list", key: "key"}}, "v0.86.0", 1},
		"both since and before":        {[]specScope{{list: "list", key: "key", since: "v0.86.0", before: "v0.86.0"}}, "v0.86.0", 1},
		"a release that is no version": {[]specScope{{list: "list", key: "key", since: "next"}}, "v0.86.0", 1},
	} {
		t.Run(name, func(t *testing.T) {
			if got := specScopeProblems(tc.scopes, listed, tc.pinned); len(got) != tc.want {
				t.Errorf("expected %d problems, found %q", tc.want, got)
			}
		})
	}
}
