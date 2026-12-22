package provider

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	jwtNFD = "cafe\u0301"
	jwtNFC = "caf\u00e9"
)

// Test_jwtGroupsRequest: a planned name of the state is sent as the NetBird
// name the record says its index stands for, byte for byte; a new name as
// planned; and an ambiguous, changed or unrecorded list is refused with a
// message that names indexes only (#257).
func Test_jwtGroupsRequest(t *testing.T) {
	live := []string{jwtNFD, "team"}
	record := newJWTGroupsRecord([]string{"team", jwtNFD}, live) // the state as the provider wrote it
	state := strList("team", jwtNFC)                             // as the CLI holds it
	for name, tc := range map[string]struct {
		planned  types.List
		prior    types.List
		record   *jwtGroupsRecord
		live     []string
		keepLive bool
		want     string
		refused  string
	}{
		"unchanged":                {strList("team", jwtNFC), state, record, live, false, "team|" + jwtNFD, ""},
		"index 0 kept, one added":  {strList(jwtNFC, "other"), state, record, live, false, jwtNFD + "|other", ""},
		"whole list kept":          {state, state, record, live, false, "team|" + jwtNFD, ""},
		"new names only":           {strList("a", "b"), state, record, live, false, "a|b", ""},
		"unknown plan":             {types.ListUnknown(types.StringType), state, record, live, false, "", ""},
		"left out":                 {state, state, record, live, true, "", ""},
		"changed after the plan":   {strList(jwtNFC, "other"), state, record, []string{jwtNFC, "team"}, false, "", "Account settings changed after the plan"},
		"left out, changed":        {state, state, record, []string{"other", "team"}, true, "", "Account settings changed after the plan"},
		"server holds the plan":    {strList("team", "x"), state, record, []string{"x", "team"}, false, "team|x", ""},
		"no record, NFD on server": {strList(jwtNFC, "other"), state, nil, live, false, "", "Account settings not recorded"},
		"no record, NFC names":     {strList("team", "other"), strList("team"), nil, []string{"team"}, false, "team|other", ""},
		"record for another state": {strList(jwtNFC), strList(jwtNFC), record, live, false, "", "Account settings not recorded"},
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

// Test_jwtGroupsRequest_ambiguous: NetBird holding a name in two forms the
// CLI shows as one refuses the update, naming the planned indexes.
func Test_jwtGroupsRequest_ambiguous(t *testing.T) {
	live := []string{jwtNFC, jwtNFD}
	record := newJWTGroupsRecord(live, live)
	_, err := jwtGroupsRequest(strList(jwtNFC, "x", jwtNFC), strList(jwtNFC, jwtNFC), record, live, false)
	var refused *jwtGroupsRefusal
	if !errors.As(err, &refused) || refused.summary != "Ambiguous jwt_allow_groups name" ||
		!strings.HasPrefix(refused.detail, "jwt_allow_groups[0], jwt_allow_groups[2] in the plan") {
		t.Fatalf("expected the ambiguous indexes, found %v", err)
	}
}

// Test_jwtGroupsRecord: the record maps each index of the state to the
// NetBird name it holds, duplicates in turn, and holds only for the same
// bytes in the same order.
func Test_jwtGroupsRecord(t *testing.T) {
	r := newJWTGroupsRecord([]string{"b", "a", "b"}, []string{"a", "b", "b"})
	if r == nil || !slices.Equal(r.Order, []int{1, 0, 2}) {
		t.Fatalf("order: %+v", r)
	}
	if !r.holds([]string{"a", "b", "b"}, 3) || r.holds([]string{"b", "a", "b"}, 3) || r.holds([]string{"a", "b", "b"}, 2) {
		t.Error("holds")
	}
	if newJWTGroupsRecord([]string{jwtNFC}, []string{jwtNFD}) != nil {
		t.Error("a name the server does not hold by its bytes has no record")
	}
	var none *jwtGroupsRecord
	if none.holds(nil, 0) {
		t.Error("no record holds nothing")
	}
}

// Test_readJWTGroups: a refresh keeps the state's list, as the CLI holds it,
// while NetBird holds the recorded bytes, and reads NetBird's list otherwise.
func Test_readJWTGroups(t *testing.T) {
	ctx := context.Background()
	live := []string{jwtNFD, "team"}
	record := newJWTGroupsRecord(live, live)
	account := &api.Account{Settings: api.AccountSettings{JwtAllowGroups: &live}}
	data := AccountSettingsModel{JwtAllowGroups: strList(jwtNFD, "team")}
	if d := readJWTGroups(ctx, nil, strList(jwtNFC, "team"), record, account, &data); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(data.JwtAllowGroups), "|"); got != jwtNFC+"|team" {
		t.Errorf("kept: %q", got)
	}
	changed := []string{jwtNFC, "team"}
	account.Settings.JwtAllowGroups = &changed
	data = AccountSettingsModel{JwtAllowGroups: strList(jwtNFC, "team")}
	if d := readJWTGroups(ctx, nil, strList(jwtNFC, "team"), record, account, &data); d.HasError() {
		t.Fatal(d)
	}
	if got := strings.Join(listStrings(data.JwtAllowGroups), "|"); got != jwtNFC+"|team" {
		t.Errorf("read: %q", got)
	}
}
