// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// setupKeyStub holds one setup key the way NetBird does: the create answers
// with the key value, every later answer with a masked one, and the create
// ignores revoked.
type setupKeyStub struct {
	mu      sync.Mutex
	created bool
	groups  []string
	revoked bool
	gets    int
	puts    []map[string]any
	setupKeyFaults
}

// setupKeyFaults are the faults setupKeyStub injects.
type setupKeyFaults struct {
	groupAfterCreate string // assigned by someone else right after the create
	failGet          int    // the GET with this number (from 1) fails
	failPut          bool   // the update is refused, unapplied
	losePut          bool   // the update is applied, its answer lost
}

// setupKeyStubSecret is the key value only the create returns.
const setupKeyStubSecret = "created-key-value"

func (s *setupKeyStub) key(value string) map[string]any {
	return map[string]any{
		"id": "k", "name": "n", "type": "reusable", "key": value, "auto_groups": s.groups, "revoked": s.revoked,
		"valid": !s.revoked, "state": map[bool]string{true: "revoked", false: "valid"}[s.revoked],
		"expires": "2030-01-01T00:00:00Z", "updated_at": "2030-01-01T00:00:00Z", "last_used": "0001-01-01T00:00:00Z",
	}
}

func (s *setupKeyStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"message":%q,"code":%d}`, message, status)
	}
	answer := func(v any) {
		out, _ := json.Marshal(v)
		_, _ = w.Write(out)
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/setup-keys":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.created, s.groups = true, []string{}
		for _, g := range body["auto_groups"].([]any) {
			s.groups = append(s.groups, g.(string)) //nolint:forcetypeassert // test stub
		}
		answer(s.key(setupKeyStubSecret))
		if s.groupAfterCreate != "" {
			s.groups = append(s.groups, s.groupAfterCreate)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/api/setup-keys/k" && s.created:
		s.gets++
		if s.gets == s.failGet {
			fail(http.StatusServiceUnavailable, "get-unavailable")
			return
		}
		answer(s.key("masked"))
	case r.Method == http.MethodPut && r.URL.Path == "/api/setup-keys/k" && s.created:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.puts = append(s.puts, body)
		if s.failPut {
			fail(http.StatusUnprocessableEntity, "put-refused")
			return
		}
		s.groups = []string{}
		for _, g := range body["auto_groups"].([]any) {
			s.groups = append(s.groups, g.(string)) //nolint:forcetypeassert // test stub
		}
		s.revoked = body["revoked"] == true
		if s.losePut {
			fail(http.StatusBadGateway, "put-answer-lost")
			return
		}
		answer(s.key("masked"))
	default:
		fail(http.StatusNotFound, "unexpected "+r.Method+" "+r.URL.Path)
	}
}

// Test_setupKeyCreate_revoked runs Create with revoked = true and auto_groups
// left out against a stub, and checks the state it records, the key value
// from the create among it, also when revoking fails.
func Test_setupKeyCreate_revoked(t *testing.T) {
	for name, tc := range map[string]struct {
		faults      setupKeyFaults
		wantErr     []string // each in the error detail; none for no error
		wantPuts    int
		wantGroups  []string // in the update and in the state
		wantRevoked bool
	}{
		"revoked": {
			wantPuts: 1, wantGroups: []string{}, wantRevoked: true,
		},
		"group assigned between create and revoke": {
			faults:   setupKeyFaults{groupAfterCreate: "h"},
			wantPuts: 1, wantGroups: []string{"h"}, wantRevoked: true,
		},
		"update answer lost, read back revoked": {
			faults:   setupKeyFaults{losePut: true},
			wantPuts: 1, wantGroups: []string{}, wantRevoked: true,
		},
		"update refused, read back unrevoked": {
			faults:   setupKeyFaults{failPut: true},
			wantErr:  []string{"put-refused", "is not revoked", "next apply replaces it"},
			wantPuts: 1, wantGroups: []string{},
		},
		"update refused, read-back fails": {
			faults:   setupKeyFaults{failPut: true, failGet: 2},
			wantErr:  []string{"put-refused", "get-unavailable", "not known whether"},
			wantPuts: 1, wantGroups: []string{},
		},
		"read before the update fails": {
			faults:  setupKeyFaults{failGet: 1},
			wantErr: []string{"get-unavailable", "is not revoked"}, wantGroups: []string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			stub := &setupKeyStub{setupKeyFaults: tc.faults}
			srv := httptest.NewServer(stub)
			defer srv.Close()
			ctx := context.Background()
			r := &SetupKey{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, tftypes.UnknownValue)
			}
			values["name"] = tftypes.NewValue(tftypes.String, "n")
			values["type"] = tftypes.NewValue(tftypes.String, "reusable")
			values["expiry_seconds"] = tftypes.NewValue(tftypes.Number, 86400)
			values["revoked"] = tftypes.NewValue(tftypes.Bool, true)
			req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}}
			resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
			r.Create(ctx, req, &resp)

			if len(tc.wantErr) == 0 && resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", resp.Diagnostics)
			}
			if len(tc.wantErr) > 0 {
				if !resp.Diagnostics.HasError() {
					t.Fatal("expected an error")
				}
				detail := resp.Diagnostics.Errors()[0].Detail()
				for _, want := range tc.wantErr {
					if !strings.Contains(detail, want) {
						t.Errorf("expected the error to mention %q, found %q", want, detail)
					}
				}
			}
			if len(stub.puts) != tc.wantPuts {
				t.Fatalf("expected %d updates, found %d: %v", tc.wantPuts, len(stub.puts), stub.puts)
			}
			if tc.wantPuts == 1 {
				var sent []string
				for _, g := range stub.puts[0]["auto_groups"].([]any) {
					sent = append(sent, g.(string)) //nolint:forcetypeassert // test stub
				}
				if stub.puts[0]["revoked"] != true || len(sent) != len(tc.wantGroups) || len(sent) > 0 && !reflect.DeepEqual(sent, tc.wantGroups) {
					t.Errorf("expected an update revoking the key with auto groups %v, found %v", tc.wantGroups, stub.puts[0])
				}
			}
			// Without a state the key would be lost to Terraform, and with no
			// error the failure would go unnoticed.
			if resp.State.Raw.IsNull() {
				t.Fatal("Create recorded no state")
			}
			var data SetupKeyModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &data)...)
			if data.Id.ValueString() != "k" {
				t.Errorf("expected ID k in the state, found %q", data.Id.ValueString())
			}
			if data.Key.ValueString() != setupKeyStubSecret {
				t.Error("the key value in the state differs from the one the create returned")
			}
			if data.Revoked.ValueBool() != tc.wantRevoked {
				t.Errorf("expected revoked %v in the state, found %v", tc.wantRevoked, data.Revoked)
			}
			var groups []string
			resp.Diagnostics.Append(data.AutoGroups.ElementsAs(ctx, &groups, false)...)
			if len(groups) != len(tc.wantGroups) || len(groups) > 0 && !reflect.DeepEqual(groups, tc.wantGroups) {
				t.Errorf("expected auto groups %v in the state, found %v", tc.wantGroups, groups)
			}
		})
	}
}
