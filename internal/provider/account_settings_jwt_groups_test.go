package provider

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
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

// Test_jwtGroupsRequest_oneToOne: a planned name equal to a NetBird name by
// its bytes takes it before another planned name may stand for it through
// the record, so two distinct names are never merged; and a name that two
// NetBird spellings stand for is refused (#259 review round 2).
func Test_jwtGroupsRequest_oneToOne(t *testing.T) {
	// OpenTofu wrote [C, team] for NetBird's [D, team]; Terraform plans
	// [D, C], adding C.
	live := []string{jwtD, "team"}
	sent, err := jwtGroupsFromState([]string{jwtD, jwtC}, []string{jwtC, "team"}, live)
	if err != nil || strings.Join(sent, "|") != jwtD+"|"+jwtC {
		t.Errorf("expected [D, C], found %+q, %v", sent, err)
	}
	// The CLI holds NetBird's [D, C] as [C, C]: each index keeps its name,
	// C at its own index first.
	sent, err = jwtGroupsFromState([]string{jwtC, jwtC}, []string{jwtC, jwtC}, []string{jwtD, jwtC})
	if err != nil || strings.Join(sent, "|") != jwtD+"|"+jwtC {
		t.Errorf("expected [D, C] in order, found %+q, %v", sent, err)
	}
	// OpenTofu holds NetBird's [D, C] as [C, C]; a plan that keeps index 0
	// and changes index 1 cannot say which of the two it keeps.
	if _, err := jwtGroupsFromState([]string{jwtC, "other"}, []string{jwtC, jwtC}, []string{jwtD, jwtC}); err == nil {
		t.Error("expected [C, other] against [D, C] to be ambiguous")
	}
	// Two equal names stay two.
	kelvin := []string{"\u212a", "\u212a"}
	sent, err = jwtGroupsFromState([]string{"K", "K"}, []string{"K", "K"}, kelvin)
	if err != nil || strings.Join(sent, "|") != "\u212a|\u212a" {
		t.Errorf("expected two Kelvin signs, found %+q, %v", sent, err)
	}
	// The state holds two names in NetBird's two spellings of one name.
	live = []string{"\u212b", "A\u030a"}
	_, err = jwtGroupsRequest(strList("\u00c5"), strList("\u00c5", "\u00c5"), jwtRecordOf(live...), live, false)
	var refused *jwtGroupsRefusal
	if !errors.As(err, &refused) || refused.summary != "Ambiguous jwt_allow_groups name" ||
		!strings.HasPrefix(refused.detail, "jwt_allow_groups[0] in the plan") {
		t.Fatalf("expected the ambiguous index, found %v", err)
	}
}

// Test_jwtGroupsCreateRequest: a create writes over the singleton, so planned
// names are matched to NetBird's one to one, by bytes first, then by NFC,
// and sent with NetBird's bytes; an ambiguous name, and a new name while a
// NetBird name the CLI may hold in other bytes is left over, are refused.
func Test_jwtGroupsCreateRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		planned types.List
		live    []string
		want    string
		refused string
	}{
		"kept and added":            {strList("team", jwtNFC, "new"), []string{"team", jwtNFD}, "team|" + jwtNFD + "|new", ""},
		"distinct names not merged": {strList(jwtD, jwtC), []string{jwtD}, jwtD + "|" + jwtC, ""},
		"bytes and NFC disagree":    {strList("K"), []string{"\u212a", "K"}, "", "Ambiguous jwt_allow_groups name"},
		"bytes at its own index":    {strList("K"), []string{"K", "\u212a"}, "K", ""},
		"two equal names":           {strList("K", "K"), []string{"\u212a", "\u212a"}, "\u212a|\u212a", ""},
		"unknown plan":              {types.ListUnknown(types.StringType), []string{"a"}, "", ""},
		"two spellings":             {strList("\u00c5"), []string{"\u212b", "A\u030a"}, "", "Ambiguous jwt_allow_groups name"},
		// What a provider whose tables do not compose D sees when the
		// CLI holds it as C.
		"left over, not vouched": {strList("x", "team"), []string{jwtNFD, "team"}, "", "jwt_allow_groups name not representable"},
		"left over, vouched":     {strList("x", "team"), []string{"old", "team"}, "x|team", ""},
	} {
		t.Run(name, func(t *testing.T) {
			sent, err := jwtGroupsCreateRequest(tc.planned, tc.live)
			var refused *jwtGroupsRefusal
			switch {
			case tc.refused != "":
				if !errors.As(err, &refused) || refused.summary != tc.refused {
					t.Fatalf("expected %q, found %v", tc.refused, err)
				}
				if strings.Contains(refused.detail, "team") {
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
