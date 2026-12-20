// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// planPassword is a password_auth object; nil leaves a value out.
func (p hostPlanner) planPassword(enabled bool, password, wo any, version any) tftypes.Value {
	objType, _ := p.authType.AttributeTypes["password_auth"].(tftypes.Object)
	return tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":             tftypes.NewValue(tftypes.Bool, enabled),
		"password":            tftypes.NewValue(tftypes.String, password),
		"password_wo":         tftypes.NewValue(tftypes.String, wo),
		"password_wo_version": tftypes.NewValue(tftypes.Number, version),
	})
}

// planHeaders is a header_auths list of enabled header auths with stored
// values, in pairs of name and value.
func (p hostPlanner) planHeaders(pairs ...string) tftypes.Value {
	listType, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	objType, _ := listType.ElementType.(tftypes.Object)
	var elems []tftypes.Value
	for i := 0; i+1 < len(pairs); i += 2 {
		elems = append(elems, tftypes.NewValue(objType, map[string]tftypes.Value{
			"enabled":          tftypes.NewValue(tftypes.Bool, true),
			"header":           tftypes.NewValue(tftypes.String, pairs[i]),
			"value":            tftypes.NewValue(tftypes.String, pairs[i+1]),
			"value_wo":         tftypes.NewValue(tftypes.String, nil),
			"value_wo_version": tftypes.NewValue(tftypes.Number, nil),
		}))
	}
	return tftypes.NewValue(listType, elems)
}

// Test_ReverseProxyService_planSkipsStateDependentSecretChecks: a -replace
// (or a taint) first plans an update of the current service with
// ignore_changes applied to the configuration, which the provider cannot
// tell from a real update, and only then plans the new service from the
// configuration as written. So the secret checks that depend on the state
// or on the live service ("New secret required", "Stored secret kept", names
// repeated in a plan merged from the state) run before the update is sent,
// not at plan: here each first plan passes, and so does the second.
func Test_ReverseProxyService_planSkipsStateDependentSecretChecks(t *testing.T) {
	p := newHostPlanner(t)
	peer := hostTarget{id: "peer1", targetType: "peer"}
	for name, tc := range map[string]struct {
		attr string
		// state is the current auth attribute; ignored the configuration's
		// as the first plan sees it (ignore_changes applied), written as
		// the configuration has it.
		state, ignored, written tftypes.Value
	}{
		// ignore_changes = [auth.password_auth.password] on a service
		// whose password method is disabled; the replacement has a fresh
		// stored password.
		"replace with a fresh stored password": {
			attr:    "password_auth",
			state:   p.planPassword(false, nil, nil, 1),
			ignored: p.planPassword(true, nil, nil, nil),
			written: p.planPassword(true, "fresh-password", nil, nil),
		},
		// ignore_changes = [auth.header_auths[0].header] with the list
		// reordered: each list has its own names, only the merge repeats
		// one.
		"replace with unique headers": {
			attr:    "header_auths",
			state:   p.planHeaders("X-A", "a-value", "X-B", "b-value"),
			ignored: p.planHeaders("X-A", "b-value", "X-A", "a-value"),
			written: p.planHeaders("X-B", "b-value", "X-A", "a-value"),
		},
		// ignore_changes = [auth.password_auth.password_wo]: an in-place
		// enable with a bumped version; the update reads the write-only
		// password from the configuration as written.
		"enable with an ignored password_wo and a new version": {
			attr:    "password_auth",
			state:   p.planPassword(false, nil, nil, 1),
			ignored: p.planPassword(true, nil, nil, 2),
			written: p.planPassword(true, nil, "new-password", 2),
		},
		// password = "" kept the server's password; ignore_changes on it
		// while moving to password_wo: "" is no stored secret.
		"placeholder password with password_wo": {
			attr:    "password_auth",
			state:   p.planPassword(true, "", nil, 1),
			ignored: p.planPassword(true, "", "new-password", 2),
			written: p.planPassword(true, nil, "new-password", 2),
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			state := p.withAuth(p.public(p.service("http", true, peer)), tc.attr, tc.state)
			first := p.plan(state, p.withAuth(p.public(p.service("http", false, peer)), tc.attr, tc.ignored))
			second := p.plan(tftypes.NewValue(p.typ, nil), p.withAuth(p.public(p.service("http", false, peer)), tc.attr, tc.written))
			for i, diags := range [][]*tfprotov6.Diagnostic{first, second} {
				for _, d := range diags {
					if d.Severity == tfprotov6.DiagnosticSeverityError {
						t.Errorf("plan %d: unexpected error %s: %s (%v)", i+1, d.Summary, d.Detail, d.Attribute)
					}
				}
			}
		})
	}
}

// headerRow is one header auth of header_auths; nil leaves a value out.
type headerRow struct {
	enabled          bool
	header           string
	value, wo, woVer any
}

func (p hostPlanner) headerRows(rows ...headerRow) tftypes.Value {
	listType, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	objType, _ := listType.ElementType.(tftypes.Object)
	var elems []tftypes.Value
	for _, r := range rows {
		elems = append(elems, tftypes.NewValue(objType, map[string]tftypes.Value{
			"enabled":          tftypes.NewValue(tftypes.Bool, r.enabled),
			"header":           tftypes.NewValue(tftypes.String, r.header),
			"value":            tftypes.NewValue(tftypes.String, r.value),
			"value_wo":         tftypes.NewValue(tftypes.String, r.wo),
			"value_wo_version": tftypes.NewValue(tftypes.Number, r.woVer),
		}))
	}
	return tftypes.NewValue(listType, elems)
}

// Test_reverseProxyService_updateChecksSentHeaderAuths: the validation of
// the configuration skips a disabled header auth, but ignore_changes on its
// enabled keeps it enabled in the plan, and the update sends it so. Before
// the update, the header auths as sent are checked: NetBird would answer an
// invalid name with a 400 that quotes it. Nothing is sent, and the
// diagnostic names the index only.
func Test_reverseProxyService_updateChecksSentHeaderAuths(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http",`+
				`"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true}],`+
				`"auth":{"header_auths":[{"enabled":true,"header":"X-Key","value":""}]},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`)
			return
		}
		writes.Add(1)
		raw, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "invalid header auth " + string(raw), "code": 400})
	}))
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	long := strings.Repeat("v", maxCustomHeaderValLen+1)
	for name, tc := range map[string]struct {
		state, plan, config headerRow
	}{
		"invalid name": {
			state:  headerRow{enabled: true, header: "X-Key", value: "a-value"},
			plan:   headerRow{enabled: true, header: "Bad Sensitive Name", value: "a-value"},
			config: headerRow{enabled: false, header: "Bad Sensitive Name", value: "a-value"},
		},
		"write-only value too long": {
			state:  headerRow{enabled: true, header: "X-Key"},
			plan:   headerRow{enabled: true, header: "X-Key", woVer: 1},
			config: headerRow{enabled: false, header: "X-Key", wo: long, woVer: 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			writes.Store(0)
			// withAuth writes into the value's own map: each from a new one.
			stored := func(row headerRow) tftypes.Value {
				return p.withAuth(p.public(p.service("http", true, peer)), "header_auths", p.headerRows(row))
			}
			state, plan, config := stored(tc.state), stored(tc.plan), stored(tc.config)
			updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
			r.Update(ctx, resource.UpdateRequest{
				Plan:   tfsdk.Plan{Schema: p.schema, Raw: plan},
				Config: tfsdk.Config{Schema: p.schema, Raw: config},
				State:  tfsdk.State{Schema: p.schema, Raw: state},
			}, &updated)
			text := diagText(updated.Diagnostics)
			if !strings.Contains(text, "Header auth not usable") {
				t.Errorf("expected the header auth refused, found %s", text)
			}
			if n := writes.Load(); n != 0 {
				t.Errorf("expected nothing sent, found %d writes", n)
			}
			if strings.Contains(text, "Sensitive") || strings.Contains(text, "X-Key") || strings.Contains(text, long) {
				t.Errorf("a diagnostic holds a header name or value: %s", text)
			}
		})
	}
}
