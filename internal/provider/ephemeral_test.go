// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// ephemeralCall is a request the stub server received.
type ephemeralCall struct {
	method, path string
	body         map[string]any
}

// ephemeralServer answers each "METHOD /path" in answers with its status
// and body, anything else with 500, and records the requests.
func ephemeralServer(t *testing.T, answers map[string]struct {
	status int
	body   string
}) (*netbird.Client, *[]ephemeralCall) {
	t.Helper()
	var calls []ephemeralCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Error(err)
			}
		}
		calls = append(calls, ephemeralCall{method: r.Method, path: r.URL.Path, body: body})
		w.Header().Set("Content-Type", "application/json")
		a, ok := answers[r.Method+" "+r.URL.Path]
		if !ok {
			a.status, a.body = http.StatusInternalServerError, `{"message":"boom","code":500}`
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	t.Cleanup(srv.Close)
	return netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(&http.Client{})), &calls
}

type answer = struct {
	status int
	body   string
}

var (
	answerOK       = answer{http.StatusOK, `{}`}
	answerNotFound = answer{http.StatusNotFound, `{"message":"not found","code":404}`}
	answerFailed   = answer{http.StatusInternalServerError, `{"message":"boom","code":500}`}
)

func callList(calls []ephemeralCall) []string {
	out := []string{}
	for _, c := range calls {
		out = append(out, c.method+" "+c.path)
	}
	return out
}

func Test_setupKeyEphemeralRequest(t *testing.T) {
	ctx := context.Background()
	data := SetupKeyEphemeralModel{
		Name: types.StringValue("run-name-from-a-variable"), ExpiresIn: types.Int64Value(600),
		UsageLimit: types.Int64Null(), Ephemeral: types.BoolNull(), AutoGroups: types.ListNull(types.StringType),
		AllowExtraDnsLabels: types.BoolNull(),
	}
	got, diags := setupKeyEphemeralRequest(ctx, data)
	if diags.HasError() {
		t.Fatal(diags)
	}
	want := api.CreateSetupKeyRequest{Name: "run-name-from-a-variable", Type: "reusable", ExpiresIn: 600, UsageLimit: 1, AutoGroups: []string{}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("defaults: expected %+v, found %+v", want, got)
	}
	data.UsageLimit = types.Int64Value(0)
	data.Ephemeral = types.BoolValue(true)
	data.AllowExtraDnsLabels = types.BoolValue(false)
	data.AutoGroups = testStringList("g1", "g2")
	got, diags = setupKeyEphemeralRequest(ctx, data)
	if diags.HasError() {
		t.Fatal(diags)
	}
	want = api.CreateSetupKeyRequest{Name: "run-name-from-a-variable", Type: "reusable", ExpiresIn: 600, UsageLimit: 0, AutoGroups: []string{"g1", "g2"},
		Ephemeral: ptr(true), AllowExtraDnsLabels: ptr(false)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("set: expected %+v, found %+v", want, got)
	}
}

var (
	answerRefused   = answer{http.StatusBadRequest, `{"message":"refused echo-of-request","code":400}`}
	answerMalformed = answer{http.StatusOK, `not json`}
)

// checkNoServerText fails when a diagnostic carries text the server wrote:
// a close or cleanup warning has fixed text, the outcome, the status and the
// credential's ID only.
func checkNoServerText(t *testing.T, text string) {
	t.Helper()
	for _, s := range []string{"boom", "echo-of-request"} {
		if strings.Contains(text, s) {
			t.Errorf("a diagnostic carries the server's text: %s", text)
		}
	}
}

func Test_SetupKeyEphemeral_create(t *testing.T) {
	const secret = "A6160D58-3A9D-4F41-A0B1-6E6E4C4F2C5E"
	cleanup := []string{"POST /api/setup-keys", "GET /api/setup-keys/k1", "PUT /api/setup-keys/k1", "DELETE /api/setup-keys/k1"}
	for name, tc := range map[string]struct {
		create      answer
		wantOK      bool
		wantCalls   []string
		wantError   string
		wantWarning string
	}{
		"created": {create: answer{http.StatusOK, `{"id":"k1","key":"` + secret + `","expires":"2026-12-20T10:00:00+01:00"}`},
			wantOK: true, wantCalls: []string{"POST /api/setup-keys"}},
		// NetBird refused the request: nothing was created.
		"refused": {create: answerRefused, wantCalls: []string{"POST /api/setup-keys"}, wantError: "Error creating Setup Key"},
		// The create may have succeeded, and the ID is known: clean up.
		"malformed answer with an ID": {create: answer{http.StatusOK, `{"id":"k1","key":"` + secret + `","expires":"not a time"}`},
			wantCalls: cleanup, wantError: "Error creating Setup Key"},
		// The create may have succeeded, and the ID is unknown: say so.
		"server error": {create: answerFailed, wantCalls: []string{"POST /api/setup-keys"}, wantError: "Error creating Setup Key",
			wantWarning: "setup key with the configured name may exist"},
		"malformed answer": {create: answerMalformed, wantCalls: []string{"POST /api/setup-keys"}, wantError: "Error creating Setup Key",
			wantWarning: "setup key with the configured name may exist"},
		"gateway error": {create: answer{http.StatusBadGateway, `<html>bad gateway</html>`}, wantCalls: []string{"POST /api/setup-keys"},
			wantError: "Error creating Setup Key", wantWarning: "setup key with the configured name may exist"},
		"no ID": {create: answer{http.StatusOK, `{"key":"` + secret + `"}`}, wantCalls: []string{"POST /api/setup-keys"}, wantError: "without the key's ID",
			wantWarning: "setup key with the configured name may exist"},
		// A key without its plaintext is of no use: it is revoked and deleted.
		"no key": {create: answer{http.StatusOK, `{"id":"k1"}`}, wantCalls: cleanup, wantError: "without the plaintext key"},
	} {
		t.Run(name, func(t *testing.T) {
			client, calls := ephemeralServer(t, map[string]answer{
				"POST /api/setup-keys":      tc.create,
				"GET /api/setup-keys/k1":    {http.StatusOK, `{"id":"k1","auto_groups":["g1"]}`},
				"PUT /api/setup-keys/k1":    answerOK,
				"DELETE /api/setup-keys/k1": answerOK,
			})
			r := &SetupKeyEphemeral{client: client}
			data := SetupKeyEphemeralModel{
				Name: types.StringValue("run-name-from-a-variable"), ExpiresIn: types.Int64Value(600), UsageLimit: types.Int64Null(),
				Ephemeral: types.BoolNull(), AutoGroups: testStringList("g1"), AllowExtraDnsLabels: types.BoolNull(),
			}
			var diags diag.Diagnostics
			private, ok := r.create(context.Background(), &data, &diags)
			text := diagText(diags)
			if strings.Contains(text, secret) {
				t.Fatal("a diagnostic holds the key")
			}
			// The name may come from a sensitive variable.
			if strings.Contains(text, "run-name-from-a-variable") {
				t.Errorf("a diagnostic holds the configured name: %s", text)
			}
			if ok != tc.wantOK {
				t.Fatalf("expected ok %v, found %v (%s)", tc.wantOK, ok, text)
			}
			if got := callList(*calls); !reflect.DeepEqual(got, tc.wantCalls) {
				t.Errorf("expected calls %v, found %v", tc.wantCalls, got)
			}
			if tc.wantError != "" && !strings.Contains(text, tc.wantError) {
				t.Errorf("expected an error with %q, found %s", tc.wantError, text)
			}
			if tc.wantWarning != "" && (len(diags.Warnings()) == 0 || !strings.Contains(text, tc.wantWarning)) {
				t.Errorf("expected a warning with %q, found %s", tc.wantWarning, text)
			}
			if tc.wantWarning == "" && len(diags.Warnings()) != 0 {
				t.Errorf("expected no warning, found %s", text)
			}
			if !ok {
				return
			}
			if private != (setupKeyPrivate{ID: "k1"}) {
				t.Errorf("unexpected private data %+v", private)
			}
			if data.Id.ValueString() != "k1" {
				t.Errorf("id: expected k1, found %s", data.Id)
			}
			if data.Key.ValueString() != secret {
				t.Error("key: not the plaintext key NetBird answered with")
			}
			if data.Expires.ValueString() != "2026-12-20T09:00:00Z" {
				t.Errorf("expires: expected 2026-12-20T09:00:00Z in UTC, found %s", data.Expires)
			}
		})
	}
}

func Test_SetupKeyEphemeral_revokeAndDelete(t *testing.T) {
	current := answer{http.StatusOK, `{"id":"k1","auto_groups":["g2"]}`}
	for name, tc := range map[string]struct {
		get, revoke, del answer
		wantCalls        []string
		wantWarning      string
	}{
		"revoked and deleted":  {get: current, revoke: answerOK, del: answerOK, wantCalls: []string{"GET", "PUT", "DELETE"}},
		"already gone":         {get: answerNotFound, wantCalls: []string{"GET"}},
		"gone before revoking": {get: current, revoke: answerNotFound, wantCalls: []string{"GET", "PUT"}},
		"gone before deleting": {get: current, revoke: answerOK, del: answerNotFound, wantCalls: []string{"GET", "PUT", "DELETE"}},
		// The delete alone also makes the key unusable.
		"read failed":   {get: answerFailed, del: answerOK, wantCalls: []string{"GET", "DELETE"}},
		"revoke failed": {get: current, revoke: answerRefused, del: answerOK, wantCalls: []string{"GET", "PUT", "DELETE"}},
		"delete failed": {get: current, revoke: answerOK, del: answerFailed, wantCalls: []string{"GET", "PUT", "DELETE"},
			wantWarning: "Setup Key revoked but not deleted"},
		"revoke and delete failed": {get: current, revoke: answerRefused, del: answerFailed, wantCalls: []string{"GET", "PUT", "DELETE"},
			wantWarning: "Setup Key not revoked or deleted"},
		"read and delete failed": {get: answerFailed, del: answerFailed, wantCalls: []string{"GET", "DELETE"},
			wantWarning: "Setup Key not revoked or deleted"},
	} {
		t.Run(name, func(t *testing.T) {
			client, calls := ephemeralServer(t, map[string]answer{
				"GET /api/setup-keys/k1":    tc.get,
				"PUT /api/setup-keys/k1":    tc.revoke,
				"DELETE /api/setup-keys/k1": tc.del,
			})
			r := &SetupKeyEphemeral{client: client}
			var diags diag.Diagnostics
			r.revokeAndDelete(context.Background(), setupKeyPrivate{ID: "k1"}, &diags)
			var methods []string
			for _, c := range *calls {
				methods = append(methods, c.method)
			}
			if !reflect.DeepEqual(methods, tc.wantCalls) {
				t.Errorf("expected %v, found %v", tc.wantCalls, methods)
			}
			// The revocation sends the key's current groups, read just
			// before: the PUT replaces them, and a group deleted since the
			// key was created would make it fail.
			for _, c := range *calls {
				if c.method == http.MethodPut && (c.body["revoked"] != true || !reflect.DeepEqual(c.body["auto_groups"], []any{"g2"})) {
					t.Errorf("unexpected revocation %v", c.body)
				}
			}
			text := diagText(diags)
			if diags.HasError() {
				t.Errorf("expected no error, found %s", text)
			}
			if tc.wantWarning == "" && len(diags) != 0 {
				t.Errorf("expected no warning, found %s", text)
			}
			if tc.wantWarning != "" && (!strings.Contains(text, tc.wantWarning) || !strings.Contains(text, "k1") || !strings.Contains(text, "HTTP 500")) {
				t.Errorf("expected a warning %q naming k1 and the status, found %s", tc.wantWarning, text)
			}
			checkNoServerText(t, text)
		})
	}
}

func Test_TokenEphemeral_create(t *testing.T) {
	const secret = "nbp_EphemeralSecretValue0123456789abcdef"
	cleanup := []string{"POST /api/users/u1/tokens", "DELETE /api/users/u1/tokens/t1"}
	for name, tc := range map[string]struct {
		create      answer
		wantOK      bool
		wantCalls   []string
		wantError   string
		wantWarning string
	}{
		"created": {create: answer{http.StatusOK, `{"plain_token":"` + secret + `","personal_access_token":{"id":"t1","expiration_date":"2026-12-21T10:00:00Z"}}`},
			wantOK: true, wantCalls: []string{"POST /api/users/u1/tokens"}},
		"refused": {create: answerRefused, wantCalls: []string{"POST /api/users/u1/tokens"}, wantError: "Error creating Token"},
		"malformed answer with an ID": {create: answer{http.StatusOK, `{"plain_token":"` + secret + `","personal_access_token":{"id":"t1","expiration_date":"not a time"}}`},
			wantCalls: cleanup, wantError: "Error creating Token"},
		"server error": {create: answerFailed, wantCalls: []string{"POST /api/users/u1/tokens"}, wantError: "Error creating Token",
			wantWarning: "token with the configured name may exist"},
		"malformed answer": {create: answerMalformed, wantCalls: []string{"POST /api/users/u1/tokens"}, wantError: "Error creating Token",
			wantWarning: "token with the configured name may exist"},
		"denied": {create: answer{http.StatusForbidden, `{"message":"user is blocked","code":403}`}, wantCalls: []string{"POST /api/users/u1/tokens"},
			wantError: "Error creating Token"},
		"no ID": {create: answer{http.StatusOK, `{"plain_token":"` + secret + `","personal_access_token":{}}`},
			wantCalls: []string{"POST /api/users/u1/tokens"}, wantError: "without the token's ID", wantWarning: "token with the configured name may exist"},
		"no token": {create: answer{http.StatusOK, `{"personal_access_token":{"id":"t1"}}`}, wantCalls: cleanup, wantError: "without the plaintext token"},
	} {
		t.Run(name, func(t *testing.T) {
			client, calls := ephemeralServer(t, map[string]answer{
				"POST /api/users/u1/tokens":      tc.create,
				"DELETE /api/users/u1/tokens/t1": answerOK,
			})
			r := &TokenEphemeral{client: client}
			data := TokenEphemeralModel{UserID: types.StringValue("u1"), Name: types.StringValue("run-name-from-a-variable"), ExpirationDays: types.Int64Value(1)}
			var diags diag.Diagnostics
			private, ok := r.create(context.Background(), &data, &diags)
			text := diagText(diags)
			if strings.Contains(text, secret) {
				t.Fatal("a diagnostic holds the token")
			}
			if strings.Contains(text, "run-name-from-a-variable") {
				t.Errorf("a diagnostic holds the configured name: %s", text)
			}
			if ok != tc.wantOK {
				t.Fatalf("expected ok %v, found %v (%s)", tc.wantOK, ok, text)
			}
			if got := callList(*calls); !reflect.DeepEqual(got, tc.wantCalls) {
				t.Errorf("expected calls %v, found %v", tc.wantCalls, got)
			}
			if tc.wantError != "" && !strings.Contains(text, tc.wantError) {
				t.Errorf("expected an error with %q, found %s", tc.wantError, text)
			}
			if tc.wantWarning != "" && (len(diags.Warnings()) == 0 || !strings.Contains(text, tc.wantWarning)) {
				t.Errorf("expected a warning with %q, found %s", tc.wantWarning, text)
			}
			if tc.wantWarning == "" && len(diags.Warnings()) != 0 {
				t.Errorf("expected no warning, found %s", text)
			}
			if !ok {
				return
			}
			if (*calls)[0].body["name"] != "run-name-from-a-variable" || (*calls)[0].body["expires_in"] != float64(1) {
				t.Errorf("unexpected request %v", (*calls)[0].body)
			}
			if private != (tokenPrivate{UserID: "u1", ID: "t1"}) {
				t.Errorf("unexpected private data %+v", private)
			}
			if data.Id.ValueString() != "t1" {
				t.Errorf("id: expected t1, found %s", data.Id)
			}
			if data.Token.ValueString() != secret {
				t.Error("token: not the plaintext token NetBird answered with")
			}
			if data.ExpirationDate.ValueString() != "2026-12-21T10:00:00Z" {
				t.Errorf("expiration_date: expected 2026-12-21T10:00:00Z, found %s", data.ExpirationDate)
			}
		})
	}
}

func Test_TokenEphemeral_delete(t *testing.T) {
	for name, tc := range map[string]struct {
		del         answer
		wantWarning bool
	}{
		"deleted":      {del: answerOK},
		"already gone": {del: answerNotFound},
		"failed":       {del: answerFailed, wantWarning: true},
	} {
		t.Run(name, func(t *testing.T) {
			client, calls := ephemeralServer(t, map[string]answer{"DELETE /api/users/u1/tokens/t1": tc.del})
			r := &TokenEphemeral{client: client}
			var diags diag.Diagnostics
			r.delete(context.Background(), tokenPrivate{UserID: "u1", ID: "t1"}, &diags)
			if got := callList(*calls); !reflect.DeepEqual(got, []string{"DELETE /api/users/u1/tokens/t1"}) {
				t.Errorf("unexpected calls %v", got)
			}
			text := diagText(diags)
			if diags.HasError() || (len(diags) != 0) != tc.wantWarning {
				t.Errorf("expected a warning: %v, found %s", tc.wantWarning, text)
			}
			if tc.wantWarning && (!strings.Contains(text, "t1") || !strings.Contains(text, "HTTP 500")) {
				t.Errorf("expected the warning to name the token and the status, found %s", text)
			}
			if strings.Contains(text, "u1") {
				t.Errorf("expected the warning without the user's ID, found %s", text)
			}
			checkNoServerText(t, text)
		})
	}
}
