package provider

import (
	"context"
	"errors"
	"strings"
	"testing"

	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

const (
	jwtNFD = "cafe\u0301"
	jwtNFC = "caf\u00e9"
)

func jwtRecordOf(names ...string) *jwtGroupsRecord {
	return &jwtGroupsRecord{Digest: jwtGroupsDigest(names)}
}

// Test_jwtGroupsTrusted: a record stands for the prior state only while
// NetBird holds the bytes it was made from and each index of the state holds
// the name written there, by its bytes or by their NFC; a record another
// public state of the same length kept, as after a downgrade, counts as none
// (#259 review).
func Test_jwtGroupsTrusted(t *testing.T) {
	live := []string{jwtNFD, "team"}
	for name, tc := range map[string]struct {
		record *jwtGroupsRecord
		prior  []string
		live   []string
		want   bool
	}{
		"as written":                         {jwtRecordOf(live...), []string{jwtNFD, "team"}, live, true},
		"as the CLI normalized it":           {jwtRecordOf(live...), []string{jwtNFC, "team"}, live, true},
		"another state of the same length":   {jwtRecordOf(live...), []string{"team", jwtNFC}, live, false},
		"another state of another length":    {jwtRecordOf(live...), []string{jwtNFC}, live, false},
		"NetBird changed since":              {jwtRecordOf(live...), []string{jwtNFC, "team"}, []string{jwtNFC, "team"}, false},
		"NetBird reordered since":            {jwtRecordOf(live...), []string{jwtNFC, "team"}, []string{"team", jwtNFD}, false},
		"the prior in another form than NFC": {jwtRecordOf(jwtNFC), []string{jwtNFD}, []string{jwtNFC}, false},
		"no record":                          {nil, []string{jwtNFD, "team"}, live, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := jwtGroupsTrusted(tc.record, tc.prior, true, tc.live); got != tc.want {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
	if jwtGroupsTrusted(jwtRecordOf(live...), nil, false, live) {
		t.Error("an unknown prior list is not trusted")
	}
}

// Test_jwtGroupsRequest: with a trusted record a planned name of the state
// is sent as NetBird's name at that index; without one the update writes
// only when NetBird holds exactly the prior or the planned list, by bytes and
// positions. Every refusal names indexes only (#257, #259 review).
func Test_jwtGroupsRequest(t *testing.T) {
	live := []string{jwtNFD, "team"}
	record := jwtRecordOf(live...)
	state := strList(jwtNFC, "team") // as the CLI holds it
	for name, tc := range map[string]struct {
		planned  types.List
		prior    types.List
		record   *jwtGroupsRecord
		live     []string
		keepLive bool
		want     string
		refused  string
	}{
		"unchanged":                          {state, state, record, live, false, jwtNFD + "|team", ""},
		"index 0 kept, one changed":          {strList(jwtNFC, "other"), state, record, live, false, jwtNFD + "|other", ""},
		"new names only":                     {strList("a", "b"), state, record, live, false, "a|b", ""},
		"left out":                           {state, state, record, live, true, "", ""},
		"unknown plan":                       {types.ListUnknown(types.StringType), state, record, live, false, "", ""},
		"changed after the plan":             {strList(jwtNFC, "other"), state, record, []string{jwtNFC, "team"}, false, "", "Account settings changed after the plan"},
		"reordered after the plan":           {state, state, record, []string{"team", jwtNFD}, false, "", "Account settings changed after the plan"},
		"left out, reordered":                {state, state, record, []string{"team", jwtNFD}, true, "", "Account settings changed after the plan"},
		"NetBird holds the planned list":     {strList("team", "x"), state, record, []string{"team", "x"}, false, "team|x", ""},
		"NetBird holds the plan reordered":   {strList("team", "x"), state, record, []string{"x", "team"}, false, "", "Account settings changed after the plan"},
		"record from a downgraded state":     {strList(jwtNFC, "other"), strList("team", jwtNFC), record, live, false, "", "Account settings not recorded"},
		"record of another length":           {strList("a"), strList("a"), jwtRecordOf("a", "b"), []string{"a", "b"}, false, "", "Account settings not recorded"},
		"no record, NetBird holds the prior": {strList("team", "other"), strList("team"), nil, []string{"team"}, false, "team|other", ""},
		"no record, left out, as the prior":  {strList("a", "b"), strList("a", "b"), nil, []string{"a", "b"}, true, "", ""},
		"no record, left out, reordered":     {strList("a", "b"), strList("a", "b"), nil, []string{"b", "a"}, true, "", "Account settings not recorded"},
		"no record, NFD on the server":       {strList(jwtNFC, "other"), strList(jwtNFC), nil, []string{jwtNFD}, false, "", "Account settings not recorded"},
		"no record, another name":            {strList("dev", "x"), strList("dev"), nil, []string{"dew"}, false, "", "Account settings not recorded"},
	} {
		t.Run(name, func(t *testing.T) {
			sent, err := jwtGroupsRequest(tc.planned, tc.prior, tc.record, tc.live, tc.keepLive)
			var refused *jwtGroupsRefusal
			switch {
			case tc.refused != "":
				if !errors.As(err, &refused) || refused.summary != tc.refused {
					t.Fatalf("expected %q, found %v", tc.refused, err)
				}
				if strings.Contains(refused.detail, jwtNFC) || strings.Contains(refused.detail, "team") {
					t.Errorf("the message names a group: %s", refused.detail)
				}
			case err != nil:
				t.Fatal(err)
			case strings.Join(sent, "|") != tc.want:
				t.Errorf("expected %q, found %q", tc.want, strings.Join(sent, "|"))
			}
		})
	}
}

const (
	jwtD = "dev\U000105D2\u0307" // composes to jwtC from Unicode 16 on
	jwtC = "dev\U000105C9"
)

// Test_matchJWTGroups: the one rule an update and a create match planned
// names to NetBird's by (#259 review round 3). The rows give the same result
// with any provider build: the rule depends on a fixed Unicode 15.0 baseline,
// not on the build's tables.
func Test_matchJWTGroups(t *testing.T) {
	const refusedDependent, refusedAmbiguous = "jwt_allow_groups name depends on the Unicode version", "Ambiguous jwt_allow_groups name"
	for name, tc := range map[string]struct {
		planned, live []string
		want          string
		refused       string
	}{
		"NetBird holds the plan":                  {[]string{jwtD, jwtC}, []string{jwtD, jwtC}, jwtD + "|" + jwtC, ""},
		"OpenTofu keeps D as C, C lost (P1.1)":    {[]string{jwtC}, []string{jwtD, jwtC}, "", refusedDependent},
		"D, D planned D, C (P1.2)":                {[]string{jwtD, jwtC}, []string{jwtD, jwtD}, "", refusedDependent},
		"D, team replaced by C, team (P1.3)":      {[]string{jwtC, "team"}, []string{jwtD, "team"}, "", refusedDependent},
		"OpenTofu keeps D, changes the rest":      {[]string{jwtC, "ops"}, []string{jwtD, "team"}, "", refusedDependent},
		"C added next to D at its index":          {[]string{jwtD, jwtC}, []string{jwtD, "team"}, jwtD + "|" + jwtC, ""},
		"one D removed":                           {[]string{jwtD}, []string{jwtD, jwtD}, jwtD, ""},
		"D kept, an ASCII name changed":           {[]string{jwtD, "ops"}, []string{jwtD, "team"}, jwtD + "|ops", ""},
		"D dropped for ASCII names":               {[]string{"ops", "team"}, []string{jwtD, "team"}, "ops|team", ""},
		"a new D, no D in NetBird":                {[]string{"team", jwtD}, []string{"team"}, "team|" + jwtD, ""},
		"NFD kept":                                {[]string{jwtNFC, "team"}, []string{jwtNFD, "team"}, jwtNFD + "|team", ""},
		"NFD replaced through a create":           {[]string{"ops", "team"}, []string{jwtNFD, "team"}, "ops|team", ""},
		"NFD moved":                               {[]string{"team", jwtNFC}, []string{jwtNFD, "team"}, "team|" + jwtNFD, ""},
		"Kelvin sign and K kept":                  {[]string{"K", "K"}, []string{"\u212a", "K"}, "\u212a|K", ""},
		"two Kelvin signs":                        {[]string{"K", "K"}, []string{"\u212a", "\u212a"}, "\u212a|\u212a", ""},
		"one K of a Kelvin sign and K":            {[]string{"K"}, []string{"\u212a", "K"}, "\u212a", ""},
		"two spellings, one at the index":         {[]string{"\u00c5"}, []string{"\u212b", "A\u030a"}, "\u212b", ""},
		"two spellings, none at the index":        {[]string{"\u00c5"}, []string{"x", "\u212b", "A\u030a"}, "", refusedAmbiguous},
		"Cyrillic and accented Latin, as planned": {[]string{"\u0434\u0435\u0432", "\u00e9t\u00e9"}, []string{"a"}, "\u0434\u0435\u0432|\u00e9t\u00e9", ""},
		"empty": {[]string{}, []string{jwtD}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			sent, err := matchJWTGroups(tc.planned, tc.live)
			var refused *jwtGroupsRefusal
			switch {
			case tc.refused != "":
				if !errors.As(err, &refused) || refused.summary != tc.refused {
					t.Fatalf("expected %q, found %+q, %v", tc.refused, sent, err)
				}
				if strings.Contains(refused.detail, "team") || strings.Contains(refused.detail, "dev") {
					t.Errorf("the message names a group: %s", refused.detail)
				}
			case err != nil:
				t.Fatal(err)
			case strings.Join(sent, "|") != tc.want:
				t.Errorf("expected %+q, found %+q", tc.want, strings.Join(sent, "|"))
			}
		})
	}
}

// Test_tableIndependent: names every Unicode version from 15.0 on normalizes
// alike, whatever the build's tables.
func Test_tableIndependent(t *testing.T) {
	long := "a" + strings.Repeat("\u0301", maxSafeNonStarters+1)
	for s, want := range map[string]bool{
		"team": true, jwtNFC: true, jwtNFD: true, "\u212a": true, "K": true, "\u0434\u0435\u0432": true, "\u212b": true,
		jwtD: false, jwtC: false, "\u0897": false, "\U000e0080": false, long: false,
	} {
		if got := tableIndependent(s); got != want {
			t.Errorf("%+q: expected %v, found %v", s, want, got)
		}
	}
}

// Test_assignedAfterUnicode15: the generated table holds exactly what Go
// 1.27's tables (Unicode 17.0.0) assign and Go 1.26's (Unicode 15.0.0) do
// not: under 15.0.0 none of it is assigned, under 17.0.0 all of it is. A Go
// with other tables fails, so that the table is generated again.
func Test_assignedAfterUnicode15(t *testing.T) {
	assigned := func(r rune) bool {
		return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
	}
	switch unicode.Version {
	case "15.0.0", "17.0.0":
	default:
		t.Fatalf("Unicode %s: generate assignedAfterUnicode15 for these tables", unicode.Version)
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.Is(assignedAfterUnicode15, r) && assigned(r) != (unicode.Version == "17.0.0") {
			t.Fatalf("U+%04X: assigned %v under Unicode %s", r, assigned(r), unicode.Version)
		}
	}
}

// Test_readJWTGroups: a refresh keeps the state's list while a record stands
// for it, and otherwise takes NetBird's names and order exactly.
func Test_readJWTGroups(t *testing.T) {
	ctx := context.Background()
	live := []string{jwtNFD, "team"}
	account := &api.Account{Settings: api.AccountSettings{JwtAllowGroups: &live}}
	for name, tc := range map[string]struct {
		prior  types.List
		record *jwtGroupsRecord
		want   string
	}{
		"trusted":                          {strList(jwtNFC, "team"), jwtRecordOf(live...), jwtNFC + "|team"},
		"another state of the same length": {strList("team", jwtNFC), jwtRecordOf(live...), jwtNFD + "|team"},
		"no record":                        {strList("team", jwtNFC), nil, jwtNFD + "|team"},
		"import":                           {types.ListNull(types.StringType), nil, jwtNFD + "|team"},
	} {
		t.Run(name, func(t *testing.T) {
			data := AccountSettingsModel{JwtAllowGroups: strList("x")}
			if d := readJWTGroups(ctx, nil, tc.prior, tc.record, account, &data); d.HasError() {
				t.Fatal(d)
			}
			if got := strings.Join(listStrings(data.JwtAllowGroups), "|"); got != tc.want {
				t.Errorf("expected %q, found %q", tc.want, got)
			}
		})
	}
}

// Test_writtenJWTGroups: after a write that NetBird answered with exactly the
// names sent, the state keeps the planned list as the CLI holds it, and
// records NetBird's bytes; otherwise it takes NetBird's answer.
func Test_writtenJWTGroups(t *testing.T) {
	ctx := context.Background()
	sent := []string{"dev\U000105D2\u0307", "team"}
	account := &api.Account{Settings: api.AccountSettings{JwtAllowGroups: &sent}}
	var data AccountSettingsModel
	if d := writtenJWTGroups(ctx, nil, strList("dev\U000105C9", "team"), sent, account, &data); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(data.JwtAllowGroups), "|"); got != "dev\U000105C9|team" {
		t.Errorf("kept: %q", got)
	}
	other := []string{"x"}
	account.Settings.JwtAllowGroups = &other
	if d := writtenJWTGroups(ctx, nil, strList("dev\U000105C9", "team"), sent, account, &data); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(data.JwtAllowGroups), "|"); got != "x" {
		t.Errorf("answered otherwise: %q", got)
	}
}

// Test_jwtGroupsRequest_keptList: a plan that keeps the list a trusted
// record stands for sends NetBird's list (step 1), also OpenTofu's [C, C] for
// NetBird's [D, C], which step 3 would refuse. Whether the record stands for
// that state depends on the build's tables: a Go 1.26 build cannot tell C
// from another name and finds no record.
func Test_jwtGroupsRequest_keptList(t *testing.T) {
	live := []string{jwtD, jwtC}
	sent, err := jwtGroupsRequest(strList(jwtC, jwtC), strList(jwtC, jwtC), jwtRecordOf(live...), live, false)
	if norm.NFC.String(jwtD) != jwtC {
		var refused *jwtGroupsRefusal
		if !errors.As(err, &refused) || refused.summary != "Account settings not recorded" {
			t.Fatalf("expected not recorded, found %+q, %v", sent, err)
		}
		return
	}
	if err != nil || strings.Join(sent, "|") != jwtD+"|"+jwtC {
		t.Errorf("expected NetBird's [D, C], found %+q, %v", sent, err)
	}
}
