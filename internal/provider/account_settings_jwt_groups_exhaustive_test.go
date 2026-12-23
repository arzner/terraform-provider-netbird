package provider

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"golang.org/x/text/unicode/norm"
)

// jwtNameList is a known list of names, empty included.
func jwtNameList(names []string) types.List {
	elems := make([]attr.Value, len(names))
	for i, n := range names {
		elems[i] = types.StringValue(n)
	}
	return types.ListValueMust(types.StringType, elems)
}

// Test_matchJWTGroups_exhaustive checks the rule of matchJWTGroups on every
// live list and every intended configuration of up to three names over an
// alphabet of equivalent and table-dependent names (lists of up to two names
// in the normal unit run, up to three with NB_JWT_EXHAUSTIVE_FULL=1, which CI
// runs on its own), for a create and an
// update with and without a trusted record, under two models of how a CLI
// shows raw strings: NFC by Unicode 15 tables, as Terraform 1.17 does (it
// keeps D), and by Unicode 17 tables, which compose D into C. Every result
// is a refusal or (i) sends each NetBird name the intended configuration
// still holds at least as often as both hold it, (ii) sends no NetBird name
// the intended configuration dropped, unless the CLI shows that name's class the
// same before and after, so it cannot show the change, or the name is
// table-independent and the intended configuration holds a name of its class.
// That exemption is no leniency: the CLI has normalized a table-independent
// name before the provider sees it, so the provider cannot see which
// spelling was typed. With NetBird at [K], the configurations [K, K] and
// [Kelvin sign, Kelvin sign] both reach it as [K, K]; the first must not be
// refused, and any write would break (ii) for the second, so no rule could
// pass (ii) without it. (i) has no exemption, and (ii) stays strict for
// table-dependent names. (iii) A class NetBird holds no name of is sent as
// planned, byte for byte and as often. (iv) A table-independent class NetBird
// holds in one spelling is refused when the plan lists more names of it than
// NetBird holds in other bytes: NetBird's [Kelvin sign] with the plan [K, K]
// cannot tell which name is new. Lists of ordinary names, spelled as their
// NFC and none table-dependent, are never refused.
func Test_matchJWTGroups_exhaustive(t *testing.T) {
	alphabet := []string{"\u212a", "K", jwtNFD, jwtNFC, jwtD, jwtC, "a", "b"}
	maxLen := 2
	if os.Getenv("NB_JWT_EXHAUSTIVE_FULL") != "" {
		maxLen = 3
	}
	var lists [][]string
	var grow func(prefix []string)
	grow = func(prefix []string) {
		lists = append(lists, slices.Clone(prefix))
		if len(prefix) == maxLen {
			return
		}
		for _, n := range alphabet {
			grow(append(prefix, n))
		}
	}
	grow(nil)
	nfc15 := func(s string) string {
		switch s {
		case "\u212a":
			return "K"
		case jwtNFD:
			return jwtNFC
		}
		return s
	}
	models := map[string]func(string) string{
		"nfc15": nfc15,
		"nfc17": func(s string) string {
			if s == jwtD {
				return jwtC
			}
			return nfc15(s)
		},
	}
	count := func(l []string, n string) int {
		c := 0
		for _, x := range l {
			if x == n {
				c++
			}
		}
		return c
	}
	ordinary := func(l []string) bool {
		for _, n := range l {
			if !tableIndependent(n) || norm.NFC.String(n) != n {
				return false
			}
		}
		return true
	}
	type failure struct {
		size int
		text string
	}
	var failures []failure
	ordinaryRefusals, checked := 0, 0
	for model, show := range models {
		showAll := func(l []string) []string {
			out := make([]string, len(l))
			for i, n := range l {
				out[i] = show(n)
			}
			return out
		}
		// shownClass is the CLI's view of the names of class c in l.
		shownClass := func(l []string, c string) []string {
			var out []string
			for _, n := range l {
				if jwtGroupClass(n) == c {
					out = append(out, show(n))
				}
			}
			sort.Strings(out)
			return out
		}
		for _, live := range lists {
			for _, intended := range lists {
				planned := showAll(intended)
				prior := showAll(live)
				for _, kind := range []string{"create", "update", "update-trusted"} {
					var sent []string
					var err error
					switch kind {
					case "create":
						sent, err = matchJWTGroups(planned, live, nil, false)
					case "update":
						sent, err = jwtGroupsRequest(jwtNameList(planned), jwtNameList(prior), nil, live, false)
					default:
						sent, err = jwtGroupsRequest(jwtNameList(planned), jwtNameList(prior), jwtRecordOf(live...), live, false)
					}
					checked++
					var problems []string
					// (iv) The plan lists more names of a one-spelling class
					// than NetBird holds, in other bytes.
					for _, c := range classesOf(live) {
						held, shown := namesOf(live, c), namesOf(planned, c)
						if !tableIndependent(held[0]) || len(slices.Compact(slices.Clone(held))) != 1 || len(shown) <= len(held) {
							continue
						}
						if slices.ContainsFunc(shown, func(n string) bool { return n != held[0] }) && err == nil {
							problems = append(problems, fmt.Sprintf("class %+q: %d planned for %d held in other bytes, not refused", c, len(shown), len(held)))
						}
					}
					if err != nil {
						if ordinary(live) && ordinary(intended) {
							ordinaryRefusals++
							failures = append(failures, failure{len(live) + len(intended), fmt.Sprintf("%s %s: live %+q intended %+q refused: %v", model, kind, live, intended, err)})
						}
						continue
					}
					// (iii) A class NetBird holds no name of is sent as
					// planned.
					for _, c := range classesOf(planned) {
						if len(namesOf(live, c)) == 0 && !slices.Equal(namesOf(sent, c), namesOf(planned, c)) {
							problems = append(problems, fmt.Sprintf("new class %+q sent as %+q, planned %+q", c, namesOf(sent, c), namesOf(planned, c)))
						}
					}
					for _, l := range slices.Compact(slices.Sorted(slices.Values(live))) {
						in, have, got := count(intended, l), count(live, l), count(sent, l)
						switch {
						case in > 0 && got < min(in, have):
							problems = append(problems, fmt.Sprintf("%+q sent %d times, kept %d", l, got, min(in, have)))
						case in == 0 && got > 0 && !slices.Equal(shownClass(live, jwtGroupClass(l)), shownClass(intended, jwtGroupClass(l))) &&
							!(tableIndependent(l) && slices.ContainsFunc(intended, func(n string) bool { return jwtGroupClass(n) == jwtGroupClass(l) })):
							problems = append(problems, fmt.Sprintf("%+q sent though dropped", l))
						}
					}
					if len(problems) > 0 {
						failures = append(failures, failure{len(live) + len(intended), fmt.Sprintf("%s %s: live %+q intended %+q planned %+q sent %+q: %s",
							model, kind, live, intended, planned, sent, strings.Join(problems, "; "))})
					}
				}
			}
		}
	}
	sort.SliceStable(failures, func(i, j int) bool { return failures[i].size < failures[j].size })
	for _, f := range failures[:min(len(failures), 15)] {
		t.Error(f.text)
	}
	t.Logf("%d results checked, %d failures, %d refusals of ordinary lists", checked, len(failures), ordinaryRefusals)
}

// classesOf is the classes (jwtGroupClass) of the names of l, each once.
func classesOf(l []string) []string {
	var out []string
	for _, n := range l {
		if c := jwtGroupClass(n); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// namesOf is the names of class c in l, in list order.
func namesOf(l []string, c string) []string {
	var out []string
	for _, n := range l {
		if jwtGroupClass(n) == c {
			out = append(out, n)
		}
	}
	return out
}
