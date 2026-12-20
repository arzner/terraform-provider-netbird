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

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

func Test_SetupKey_revokeCreated(t *testing.T) {
	for name, tc := range map[string]struct {
		failPut     bool
		failGet     bool
		getRevoked  bool
		wantErr     string
		wantRevoked bool
		wantName    string
	}{
		"revoked":                          {wantRevoked: true, wantName: "updated"},
		"refused, read back unrevoked":     {failPut: true, wantErr: "refused", wantName: "read-back"},
		"refused, read back revoked":       {failPut: true, getRevoked: true, wantErr: "refused", wantRevoked: true, wantName: "read-back"},
		"refused, read-back fails as well": {failPut: true, failGet: true, wantErr: "unavailable", wantName: "created"},
	} {
		t.Run(name, func(t *testing.T) {
			var puts []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/api/setup-keys/k" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				switch r.Method {
				case http.MethodGet:
					if tc.failGet {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
						return
					}
					out, _ := json.Marshal(map[string]any{"id": "k", "name": "read-back", "key": "masked", "revoked": tc.getRevoked, "auto_groups": []string{"g"}})
					_, _ = w.Write(out)
				case http.MethodPut:
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					puts = append(puts, body)
					if tc.failPut {
						w.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = io.WriteString(w, `{"message":"refused","code":422}`)
						return
					}
					out, _ := json.Marshal(map[string]any{"id": "k", "name": "updated", "key": "masked", "revoked": body["revoked"], "auto_groups": body["auto_groups"]})
					_, _ = w.Write(out)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
			}))
			defer srv.Close()
			r := &SetupKey{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			data := SetupKeyModel{
				Id:         types.StringValue("k"),
				Name:       types.StringValue("created"),
				Key:        types.StringValue("created-key-value"),
				AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g")}),
				Revoked:    types.BoolValue(false),
			}
			diags := r.revokeCreated(context.Background(), "k", &data)
			if tc.wantErr == "" && diags.HasError() {
				t.Fatalf("unexpected error: %v", diags)
			}
			if tc.wantErr != "" {
				if !diags.HasError() || !strings.Contains(diags.Errors()[0].Detail(), tc.wantErr) {
					t.Fatalf("expected an error mentioning %q, found %v", tc.wantErr, diags)
				}
				if tc.failGet && !strings.Contains(diags.Errors()[0].Detail(), "refused") {
					t.Errorf("both errors must be reported, found %v", diags)
				}
			}
			if len(puts) != 1 || puts[0]["revoked"] != true || !reflect.DeepEqual(puts[0]["auto_groups"], []any{"g"}) {
				t.Fatalf("expected one update revoking the key and keeping its groups, found %v", puts)
			}
			if data.Revoked.ValueBool() != tc.wantRevoked {
				t.Errorf("expected revoked %v in the state, found %v", tc.wantRevoked, data.Revoked)
			}
			if data.Name.ValueString() != tc.wantName {
				t.Errorf("expected the state to record %q, found %q", tc.wantName, data.Name.ValueString())
			}
			if data.Key.ValueString() != "created-key-value" {
				t.Errorf("the key value from the create must stay in the state, found %q", data.Key.ValueString())
			}
		})
	}
}
