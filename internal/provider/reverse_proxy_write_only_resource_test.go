// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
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
// enabled keeps it enabled in the plan, and the update would send it so.
// Partial ignore_changes inside header_auths is refused before the update;
// NetBird would answer an invalid name with a 400 that quotes it. Nothing is
// sent, and the diagnostic names no header.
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
			if !strings.Contains(text, "Header auths partly ignored") {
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

// fakeServices is a NetBird management API for one reverse proxy service:
// GET returns the live service, PUT records the request and stores it the
// way NetBird answers it, without any secret.
type fakeServices struct {
	t      *testing.T
	live   api.Service
	bodies []api.ServiceRequest
}

func (f *fakeServices) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPut {
		var req api.ServiceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.t.Errorf("decode the request: %v", err)
		}
		f.bodies = append(f.bodies, req)
		f.live.Name, f.live.Domain, f.live.Enabled = req.Name, req.Domain, req.Enabled
		if req.Targets != nil {
			f.live.Targets = *req.Targets
		}
		f.live.Auth = api.ServiceAuthConfig{}
		if a := req.Auth; a != nil {
			if a.PasswordAuth != nil {
				f.live.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: a.PasswordAuth.Enabled}
			}
			if a.PinAuth != nil {
				f.live.Auth.PinAuth = &api.PINAuthConfig{Enabled: a.PinAuth.Enabled}
			}
			if a.HeaderAuths != nil {
				var hs []api.HeaderAuthConfig
				for _, h := range *a.HeaderAuths {
					hs = append(hs, api.HeaderAuthConfig{Enabled: h.Enabled, Header: h.Header})
				}
				f.live.Auth.HeaderAuths = &hs
			}
		}
	}
	_ = json.NewEncoder(w).Encode(f.live)
}

// planPin is a pin_auth object; nil leaves a value out.
func (p hostPlanner) planPin(enabled bool, wo any, version any) tftypes.Value {
	objType, _ := p.authType.AttributeTypes["pin_auth"].(tftypes.Object)
	return tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":        tftypes.NewValue(tftypes.Bool, enabled),
		"pin":            tftypes.NewValue(tftypes.String, nil),
		"pin_wo":         tftypes.NewValue(tftypes.String, wo),
		"pin_wo_version": tftypes.NewValue(tftypes.Number, version),
	})
}

// Test_reverseProxyService_writeOnlyAcrossUpdates runs successive updates
// through Update against a fake NetBird, checking the request bodies and the
// versions the state records each time:
//   - a header list reordered while ignore_changes keeps the header names is
//     refused before any write: the plan holds the versions by position;
//   - every update sends the configured secrets, whatever the versions:
//     a rename, a version bump, a version ignore_changes keeps, a version
//     removed;
//   - a disabled header sends "".
func Test_reverseProxyService_writeOnlyAcrossUpdates(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	mode := api.ServiceMode("http")
	fake := &fakeServices{t: t, live: api.Service{
		Id: "s1", Name: "svc", Domain: "svc.example", Enabled: true, Mode: &mode,
		Targets: []api.ServiceTarget{{TargetId: "peer1", TargetType: "peer", Port: 8080, Protocol: "http", Enabled: true}},
		Auth: api.ServiceAuthConfig{
			PasswordAuth: &api.PasswordAuthConfig{Enabled: true},
			PinAuth:      &api.PINAuthConfig{Enabled: true},
			HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}},
		},
	}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	// service is a state, plan or configuration: a new value each time,
	// since withAuth writes into the value's own map.
	type secrets struct {
		pwWo, pinWo   any
		pwVer, pinVer any
		headers       []headerRow
	}
	service := func(name string, s secrets) tftypes.Value {
		v := p.set(p.public(p.service("http", true, peer)), "name", tftypes.NewValue(tftypes.String, name))
		v = p.withAuth(v, "password_auth", p.planPassword(true, nil, s.pwWo, s.pwVer))
		v = p.withAuth(v, "pin_auth", p.planPin(true, s.pinWo, s.pinVer))
		if s.headers == nil {
			return p.withAuth(v, "header_auths", tftypes.NewValue(p.authType.AttributeTypes["header_auths"], nil))
		}
		return p.withAuth(v, "header_auths", p.headerRows(s.headers...))
	}
	// planned drops the write-only values, as the plan holds them.
	planned := func(s secrets) secrets {
		out := s
		out.pwWo, out.pinWo = nil, nil
		out.headers = nil
		if s.headers != nil {
			out.headers = []headerRow{}
		}
		for _, h := range s.headers {
			h.wo = nil
			out.headers = append(out.headers, h)
		}
		return out
	}
	row := func(header string, wo, version any) headerRow {
		return headerRow{enabled: true, header: header, wo: wo, woVer: version}
	}
	off := func(header string, wo, version any) headerRow {
		return headerRow{header: header, wo: wo, woVer: version}
	}
	stored := func(header, value string) headerRow {
		return headerRow{enabled: true, header: header, value: value}
	}
	state := service("svc", planned(secrets{pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", nil, 1), row("X-B", nil, 1)}}))
	type sent struct {
		password, pin string
		headers       []string
	}
	for _, step := range []struct {
		name     string
		service  string
		config   secrets
		plan     *secrets // default: the configuration's, planned
		refused  string
		live     func(*api.Service) // a change on the server after the plan
		want     sent
		versions []any // the header versions the state records
		// emptyList: the state's header_auths is [] rather than null.
		emptyList bool
	}{
		{
			name:    "reordered under ignored names",
			service: "svc",
			config:  secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-B", "b-2", 2), row("X-A", "a-1", 1)}},
			plan:    &secrets{pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", nil, 2), row("X-B", nil, 1)}},
			refused: "Header auths partly ignored",
		},
		{
			// Stored values in the other order while each header name is
			// ignored: the plan pairs X-A with X-B's value.
			name:    "stored values swapped under ignored names",
			service: "svc",
			config:  secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{stored("X-B", "b-cred"), stored("X-A", "a-cred")}},
			plan:    &secrets{pwVer: 1, pinVer: 1, headers: []headerRow{stored("X-A", "b-cred"), stored("X-B", "a-cred")}},
			refused: "Header auths partly ignored",
		},
		{
			// The same configuration with auth.header_auths ignored as a
			// whole: the state's list is kept, nothing is taken from it.
			name:     "whole list ignored",
			service:  "renamed",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{stored("X-B", "b-cred"), stored("X-A", "a-cred")}},
			plan:     &secrets{pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", nil, 1), row("X-B", nil, 1)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-cred", "b-cred"}},
			versions: []any{int64(1), int64(1)},
		},
		{
			name:     "rename",
			service:  "renamed",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", "a-1", 1), row("X-B", "b-1", 1)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-1", "b-1"}},
			versions: []any{int64(1), int64(1)},
		},
		{
			name:     "genuine bump",
			service:  "renamed",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", "a-2", 2), row("X-B", "b-1", 1)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-2", "b-1"}},
			versions: []any{int64(2), int64(1)},
		},
		{
			name:     "rename again",
			service:  "svc",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", "a-2", 2), row("X-B", "b-1", 1)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-2", "b-1"}},
			versions: []any{int64(2), int64(1)},
		},
		{
			name:     "ignored version",
			service:  "renamed",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", "a-3", 3), row("X-B", "b-1", 1)}},
			plan:     &secrets{pwVer: 1, pinVer: 1, headers: []headerRow{row("X-A", nil, 2), row("X-B", nil, 1)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-3", "b-1"}},
			versions: []any{int64(2), int64(1)},
		},
		{
			// Reordered while each value_wo_version is ignored: the names
			// line up, the versions are the state's by position.
			name:    "reordered under ignored versions",
			service: "renamed",
			config:  secrets{pwWo: "pw-1", pinWo: "111111", pwVer: 1, pinVer: 1, headers: []headerRow{row("X-B", "b-1", 1), row("X-A", "a-3", 2)}},
			plan:    &secrets{pwVer: 1, pinVer: 1, headers: []headerRow{row("X-B", nil, 2), row("X-A", nil, 1)}},
			refused: "Header auths partly ignored",
		},
		{
			// A write-only value without its version is refused at plan;
			// planned anyway, the secrets are sent as always.
			name:     "versions removed",
			service:  "svc",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{row("X-A", "a-3", 2), row("X-B", "b-1", nil)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-3", "b-1"}},
			versions: []any{int64(2), nil},
		},
		{
			name:     "header disabled",
			service:  "svc",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{off("X-A", "a-3", 2), row("X-B", "b-1", nil)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"", "b-1"}},
			versions: []any{int64(2), nil},
		},
		{
			name:     "enabled again, same version",
			service:  "svc",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{row("X-A", "a-4", 2), row("X-B", "b-1", nil)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-4", "b-1"}},
			versions: []any{int64(2), nil},
		},
		{
			name:     "enabled again, new version",
			service:  "svc",
			config:   secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{row("X-A", "a-4", 3), row("X-B", "b-1", nil)}},
			want:     sent{password: "pw-1", pin: "111111", headers: []string{"a-4", "b-1"}},
			versions: []any{int64(3), nil},
		},
		{
			// header_auths = [], planned [], stays [] though NetBird
			// returns none.
			name:      "headers removed, empty list",
			service:   "svc",
			config:    secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{}},
			want:      sent{password: "pw-1", pin: "111111"},
			emptyList: true,
		},
		{
			name:    "headers left out",
			service: "renamed",
			config:  secrets{pwWo: "pw-1", pinWo: "111111"},
			want:    sent{password: "pw-1", pin: "111111"},
		},
		{
			// auth.header_auths ignored with none in the state: a header
			// added on the server after the plan would be removed by the
			// update, which sends none.
			name:    "header added on the server after the plan",
			service: "renamed",
			config:  secrets{pwWo: "pw-1", pinWo: "111111", headers: []headerRow{row("X-C", "c-1", 1)}},
			plan:    &secrets{},
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-C"}}
			},
			refused: "changed after the plan",
		},
	} {
		// The record a refresh leaves before the plan (serviceReadKey). A
		// change on the server that the step does not expect refused is
		// taken as refreshed: the fake does not answer in NetBird's exact
		// shape, which the guard's "already applied" comparison needs.
		private := recordOf(t, r, ctx)
		if step.live != nil {
			step.live(&fake.live)
			if step.refused == "" {
				private = recordOf(t, r, ctx)
			}
		}
		plan := planned(step.config)
		if step.plan != nil {
			plan = *step.plan
		}
		before := len(fake.bodies)
		updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
		r.update(ctx, resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: p.schema, Raw: service(step.service, plan)},
			Config: tfsdk.Config{Schema: p.schema, Raw: service(step.service, step.config)},
			State:  tfsdk.State{Schema: p.schema, Raw: state},
		}, private, &updated)
		text := diagText(updated.Diagnostics)
		if step.refused != "" {
			if !strings.Contains(text, step.refused) {
				t.Fatalf("%s: expected %q, found %s", step.name, step.refused, text)
			}
			if len(fake.bodies) != before {
				t.Fatalf("%s: expected nothing sent", step.name)
			}
			if strings.Contains(text, "X-A") || strings.Contains(text, "X-B") {
				t.Errorf("%s: a diagnostic holds a header name: %s", step.name, text)
			}
			continue
		}
		if updated.Diagnostics.HasError() {
			t.Fatalf("%s: unexpected diagnostics: %s", step.name, text)
		}
		if len(fake.bodies) != before+1 {
			t.Fatalf("%s: expected one write, found %d", step.name, len(fake.bodies)-before)
		}
		body := fake.bodies[len(fake.bodies)-1]
		got := sent{password: body.Auth.PasswordAuth.Password, pin: body.Auth.PinAuth.Pin}
		if body.Auth.HeaderAuths != nil {
			for _, h := range *body.Auth.HeaderAuths {
				got.headers = append(got.headers, h.Value)
			}
		}
		if !reflect.DeepEqual(got, step.want) {
			t.Errorf("%s: expected %+v sent, found %+v", step.name, step.want, got)
		}
		var list types.List
		updated.Diagnostics.Append(updated.State.GetAttribute(ctx, path.Root("auth").AtName("header_auths"), &list)...)
		if empty := !list.IsNull() && len(list.Elements()) == 0; empty != step.emptyList {
			t.Errorf("%s: expected an empty header list %v, found %v", step.name, step.emptyList, list)
		}
		var headers []ReverseProxyHeaderAuthModel
		if !list.IsNull() {
			updated.Diagnostics.Append(list.ElementsAs(ctx, &headers, false)...)
		}
		var versions []any
		for _, h := range headers {
			if h.ValueWoVersion.IsNull() {
				versions = append(versions, nil)
			} else {
				versions = append(versions, h.ValueWoVersion.ValueInt64())
			}
		}
		if !reflect.DeepEqual(versions, step.versions) {
			t.Errorf("%s: expected the state's versions %v, found %v", step.name, step.versions, versions)
		}
		state = updated.State.Raw
	}
}

// Test_requestHeaderAuthProblems: the header auths a request sends are
// checked as NetBird checks them, enabled ones only, naming indices.
func Test_requestHeaderAuthProblems(t *testing.T) {
	long := strings.Repeat("v", maxCustomHeaderValLen+1)
	req := api.ServiceRequest{Auth: &api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{
		{Enabled: true, Header: "X-Key", Value: "ok"},
		{Enabled: true, Header: "Bad Sensitive Name", Value: "ok"},
		{Enabled: true, Header: "X-Long", Value: long},
		{Enabled: false, Header: "Also Bad", Value: long},
	}}}
	d := requestHeaderAuthProblems(req)
	if n := d.ErrorsCount(); n != 2 {
		t.Errorf("expected 2 errors, found %s", diagText(d))
	}
	text := diagText(d)
	if strings.Contains(text, "Sensitive") || strings.Contains(text, "X-Long") || strings.Contains(text, long) {
		t.Errorf("a diagnostic holds a header name or value: %s", text)
	}
}

// Test_reverseProxyService_headerSecretsAcrossUpdates runs successive
// updates of a stored header auth X-A and a write-only X-B against a fake
// NetBird:
//   - a disabled header carries no value, also on the next rename;
//   - every enabled header carries its configured value on every update,
//     whatever its version and whatever the server holds;
//   - an update is refused when X-A was disabled on the server after the
//     plan, or when a second enabled x-a appeared there.
func Test_reverseProxyService_headerSecretsAcrossUpdates(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	mode := api.ServiceMode("http")
	fake := &fakeServices{t: t, live: api.Service{
		Id: "s1", Name: "svc", Domain: "svc.example", Enabled: true, Mode: &mode,
		Targets: []api.ServiceTarget{{TargetId: "peer1", TargetType: "peer", Port: 8080, Protocol: "http", Enabled: true}},
		Auth:    api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}}},
	}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	service := func(name string, rows ...headerRow) tftypes.Value {
		v := p.set(p.public(p.service("http", true, peer)), "name", tftypes.NewValue(tftypes.String, name))
		return p.withAuth(v, "header_auths", p.headerRows(rows...))
	}
	a := func(enabled bool) headerRow {
		return headerRow{enabled: enabled, header: "X-A", value: "a-cred"}
	}
	b := func(wo, version any) headerRow {
		return headerRow{enabled: true, header: "X-B", wo: wo, woVer: version}
	}
	state := service("svc", a(true), b(nil, 1))
	for _, step := range []struct {
		name    string
		service string
		a       headerRow
		version int
		live    func(*api.Service)
		refused string
		want    []string
		// c adds a write-only X-C with that version (nil: none).
		c    bool
		cVer any
	}{
		{name: "X-A disabled", service: "svc", a: a(false), version: 1, want: []string{"", "b-1"}},
		{name: "rename, X-A disabled", service: "renamed", a: a(false), version: 1, want: []string{"", "b-1"}},
		{name: "X-A enabled again", service: "renamed", a: a(true), version: 1, want: []string{"a-cred", "b-1"}},
		{
			name: "X-B rotates, X-A disabled on the server", service: "renamed", a: a(true), version: 2,
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-A"}, {Enabled: true, Header: "X-B"}}
			},
			refused: "changed after the plan",
		},
		{
			name: "X-B rotates, x-a added on the server", service: "renamed", a: a(true), version: 2,
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}, {Enabled: true, Header: "x-a"}}
			},
			refused: "Header auth names repeat",
		},
		{
			name: "X-B rotates", service: "renamed", a: a(true), version: 2,
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}}
			},
			want: []string{"a-cred", "b-2"},
		},
		{name: "rename", service: "svc", a: a(true), version: 2, want: []string{"a-cred", "b-2"}},
		{name: "X-A disabled again", service: "svc", a: a(false), version: 2, want: []string{"", "b-2"}},
		{
			// Someone enabled X-A on the server with another value after
			// the plan: the plan's enable sends X-A's own value.
			name: "X-A enabled, swapped on the server", service: "svc", a: a(true), version: 2,
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}}
			},
			want: []string{"a-cred", "b-2"},
		},
		{
			// X-C added with value_wo but no version, and on the server
			// too after the plan: its value is sent rather than the
			// server's kept.
			name: "X-C added without a version", service: "svc", a: a(true), version: 2, c: true,
			live: func(s *api.Service) {
				s.Auth.HeaderAuths = &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-A"}, {Enabled: true, Header: "X-B"}, {Enabled: true, Header: "X-C"}}
			},
			want: []string{"a-cred", "b-2", "c-1"},
		},
		{name: "X-C added with a version", service: "svc", a: a(true), version: 2, c: true, cVer: 1, want: []string{"a-cred", "b-2", "c-1"}},
		{name: "rename with X-C", service: "renamed", a: a(true), version: 2, c: true, cVer: 1, want: []string{"a-cred", "b-2", "c-1"}},
	} {
		// The record a refresh leaves before the plan (serviceReadKey). A
		// change on the server that the step does not expect refused is
		// taken as refreshed: the fake does not answer in NetBird's exact
		// shape, which the guard's "already applied" comparison needs.
		private := recordOf(t, r, ctx)
		if step.live != nil {
			step.live(&fake.live)
			if step.refused == "" {
				private = recordOf(t, r, ctx)
			}
		}
		// rows are the plan's, or with the write-only values the
		// configuration's.
		rows := func(config bool) []headerRow {
			out := []headerRow{step.a, b(nil, step.version)}
			if config {
				out[1] = b("b-"+strconv.Itoa(step.version), step.version)
			}
			if step.c {
				c := headerRow{enabled: true, header: "X-C", woVer: step.cVer}
				if config {
					c.wo = "c-1"
				}
				out = append(out, c)
			}
			return out
		}
		before := len(fake.bodies)
		updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
		r.update(ctx, resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: p.schema, Raw: service(step.service, rows(false)...)},
			Config: tfsdk.Config{Schema: p.schema, Raw: service(step.service, rows(true)...)},
			State:  tfsdk.State{Schema: p.schema, Raw: state},
		}, private, &updated)
		text := diagText(updated.Diagnostics)
		if step.refused != "" {
			if !strings.Contains(text, step.refused) || len(fake.bodies) != before {
				t.Fatalf("%s: expected %q and nothing sent, found %s (%d writes)", step.name, step.refused, text, len(fake.bodies)-before)
			}
			if strings.Contains(strings.ToLower(text), "x-a") || strings.Contains(strings.ToLower(text), "x-b") {
				t.Errorf("%s: a diagnostic holds a header name: %s", step.name, text)
			}
			continue
		}
		if updated.Diagnostics.HasError() || len(fake.bodies) != before+1 {
			t.Fatalf("%s: expected one write, found %s (%d writes)", step.name, text, len(fake.bodies)-before)
		}
		var got []string
		for _, h := range *fake.bodies[len(fake.bodies)-1].Auth.HeaderAuths {
			got = append(got, h.Value)
		}
		if !reflect.DeepEqual(got, step.want) {
			t.Errorf("%s: expected %q sent, found %q", step.name, step.want, got)
		}
		state = updated.State.Raw
	}
}

// Test_reverseProxyService_disabledMethodsSendNothing: NetBird stores the
// secret of a disabled password or pin method in plaintext, so an update
// sends none for it: a rename, and a password moved from password_wo to a
// stored password while disabled.
func Test_reverseProxyService_disabledMethodsSendNothing(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	mode := api.ServiceMode("http")
	fake := &fakeServices{t: t, live: api.Service{
		Id: "s1", Name: "svc", Domain: "svc.example", Enabled: true, Mode: &mode,
		Targets: []api.ServiceTarget{{TargetId: "peer1", TargetType: "peer", Port: 8080, Protocol: "http", Enabled: true}},
		Auth:    api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{}, PinAuth: &api.PINAuthConfig{}},
	}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	pinType, _ := p.authType.AttributeTypes["pin_auth"].(tftypes.Object)
	service := func(name string, password, passwordWo, passwordVer any) tftypes.Value {
		v := p.set(p.public(p.service("http", true, peer)), "name", tftypes.NewValue(tftypes.String, name))
		v = p.withAuth(v, "password_auth", p.planPassword(false, password, passwordWo, passwordVer))
		return p.withAuth(v, "pin_auth", tftypes.NewValue(pinType, map[string]tftypes.Value{
			"enabled":        tftypes.NewValue(tftypes.Bool, false),
			"pin":            tftypes.NewValue(tftypes.String, "482916"),
			"pin_wo":         tftypes.NewValue(tftypes.String, nil),
			"pin_wo_version": tftypes.NewValue(tftypes.Number, nil),
		}))
	}
	state := service("svc", nil, nil, 1)
	for _, step := range []struct{ name, service string }{
		{name: "rename", service: "renamed"},
		{name: "password moved to a stored one", service: "renamed"},
		{name: "rename again", service: "svc"},
	} {
		plan, config := service(step.service, nil, nil, 1), service(step.service, nil, "pw-wo", 1)
		if step.name != "rename" {
			plan, config = service(step.service, "pw-plain", nil, nil), service(step.service, "pw-plain", nil, nil)
		}
		// The record a refresh leaves before the plan (serviceReadKey).
		private := recordOf(t, r, ctx)
		before := len(fake.bodies)
		updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
		r.update(ctx, resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: p.schema, Raw: plan},
			Config: tfsdk.Config{Schema: p.schema, Raw: config},
			State:  tfsdk.State{Schema: p.schema, Raw: state},
		}, private, &updated)
		if updated.Diagnostics.HasError() || len(fake.bodies) != before+1 {
			t.Fatalf("%s: expected one write, found %s", step.name, diagText(updated.Diagnostics))
		}
		body := fake.bodies[len(fake.bodies)-1]
		if got := [2]string{body.Auth.PasswordAuth.Password, body.Auth.PinAuth.Pin}; got != [2]string{} {
			t.Errorf("%s: expected no secret sent for the disabled methods, found %q", step.name, got)
		}
		state = updated.State.Raw
	}
}

// Test_reverseProxyService_unknownHeaderAuthValidates: a header auth not
// known at validation (a whole element from a value known only at apply)
// is skipped by the repeated-name check, not converted, and two of them do
// not repeat a name.
func Test_reverseProxyService_unknownHeaderAuthValidates(t *testing.T) {
	p := newHostPlanner(t)
	list, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	unknown := tftypes.NewValue(list, []tftypes.Value{
		tftypes.NewValue(list.ElementType, tftypes.UnknownValue), tftypes.NewValue(list.ElementType, tftypes.UnknownValue),
	})
	config := p.withAuth(p.public(p.service("http", false, hostTarget{id: "peer1", targetType: "peer"})), "header_auths", unknown)
	for _, d := range p.validate(config) {
		if strings.Contains(d.Summary, "Value Conversion Error") || strings.Contains(d.Summary, "Header auth names repeat") {
			t.Errorf("unexpected %s: %s", d.Summary, d.Detail)
		}
	}
}

// Test_reverseProxyService_methodWithoutSecretValidates: validation refuses
// an enabled password method with no secret in the configuration, and takes
// one with a write-only password.
func Test_reverseProxyService_methodWithoutSecretValidates(t *testing.T) {
	p := newHostPlanner(t)
	for name, tc := range map[string]struct {
		wo, version any
		refused     bool
	}{
		"no secret":  {refused: true},
		"write-only": {wo: "pw", version: 1},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			config := p.withAuth(p.public(p.service("http", false, hostTarget{id: "peer1", targetType: "peer"})), "password_auth", p.planPassword(true, nil, tc.wo, tc.version))
			var refused bool
			for _, d := range p.validate(config) {
				refused = refused || d.Summary == "Secret required"
			}
			if refused != tc.refused {
				t.Errorf("expected refused %v, found %v", tc.refused, refused)
			}
		})
	}
}

// Test_reverseProxyService_methodsEnabledAcrossUpdates: a password or pin
// method carries its configured write-only secret on every update: enabled
// again with the state's version or a new one, added with or without a
// version, while the server holds another one, and on a rename.
func Test_reverseProxyService_methodsEnabledAcrossUpdates(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	mode := api.ServiceMode("http")
	fake := &fakeServices{t: t, live: api.Service{
		Id: "s1", Name: "svc", Domain: "svc.example", Enabled: true, Mode: &mode,
		Targets: []api.ServiceTarget{{TargetId: "peer1", TargetType: "peer", Port: 8080, Protocol: "http", Enabled: true}},
		Auth:    api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{}},
	}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	hc, err := newAPIClient(5*time.Second, 0, connection{})
	if err != nil {
		t.Fatal(err)
	}
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"), netbird.WithHttpClient(hc))}
	peer := hostTarget{id: "peer1", targetType: "peer"}
	// service has the password (enabled, version) and, with pin, the pin.
	service := func(name string, enabled bool, version any, wo bool, pin bool, pinVersion any) tftypes.Value {
		v := p.set(p.public(p.service("http", true, peer)), "name", tftypes.NewValue(tftypes.String, name))
		var pwWo, pinWo any
		if wo {
			pwWo, pinWo = "pw-"+name, "123456"
		}
		v = p.withAuth(v, "password_auth", p.planPassword(enabled, nil, pwWo, version))
		if !pin {
			return v
		}
		return p.withAuth(v, "pin_auth", p.planPin(true, pinWo, pinVersion))
	}
	state := service("svc", false, 1, false, false, nil)
	for _, step := range []struct {
		name           string
		service        string
		version        any
		pin            bool
		pinVersion     any
		live           func(*api.Service)
		refused        string
		password, pin2 string
	}{
		{
			// Enabled on the server after the plan, maybe with another
			// password.
			name: "password enabled again, same version", service: "svc", version: 1,
			live:     func(s *api.Service) { s.Auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: true} },
			password: "pw-svc",
		},
		{name: "password enabled again, new version", service: "svc", version: 2, password: "pw-svc"},
		{
			// A pin added without a version while the server has one.
			name: "pin added without a version", service: "svc", version: 2, pin: true,
			live:     func(s *api.Service) { s.Auth.PinAuth = &api.PINAuthConfig{Enabled: true} },
			password: "pw-svc", pin2: "123456",
		},
		{name: "pin added with a version", service: "svc", version: 2, pin: true, pinVersion: 1, password: "pw-svc", pin2: "123456"},
		{name: "rename", service: "renamed", version: 2, pin: true, pinVersion: 1, password: "pw-renamed", pin2: "123456"},
	} {
		// The record a refresh leaves before the plan (serviceReadKey). A
		// change on the server that the step does not expect refused is
		// taken as refreshed: the fake does not answer in NetBird's exact
		// shape, which the guard's "already applied" comparison needs.
		private := recordOf(t, r, ctx)
		if step.live != nil {
			step.live(&fake.live)
			if step.refused == "" {
				private = recordOf(t, r, ctx)
			}
		}
		before := len(fake.bodies)
		updated := resource.UpdateResponse{State: tfsdk.State{Schema: p.schema, Raw: state}}
		r.update(ctx, resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: p.schema, Raw: service(step.service, true, step.version, false, step.pin, step.pinVersion)},
			Config: tfsdk.Config{Schema: p.schema, Raw: service(step.service, true, step.version, true, step.pin, step.pinVersion)},
			State:  tfsdk.State{Schema: p.schema, Raw: state},
		}, private, &updated)
		text := diagText(updated.Diagnostics)
		if step.refused != "" {
			if !strings.Contains(text, step.refused) || len(fake.bodies) != before {
				t.Fatalf("%s: expected %q and nothing sent, found %s (%d writes)", step.name, step.refused, text, len(fake.bodies)-before)
			}
			continue
		}
		if updated.Diagnostics.HasError() || len(fake.bodies) != before+1 {
			t.Fatalf("%s: expected one write, found %s (%d writes)", step.name, text, len(fake.bodies)-before)
		}
		body := fake.bodies[len(fake.bodies)-1]
		var pinSent string
		if body.Auth.PinAuth != nil {
			pinSent = body.Auth.PinAuth.Pin
		}
		if body.Auth.PasswordAuth.Password != step.password || pinSent != step.pin2 {
			t.Errorf("%s: expected password %q and pin %q sent, found %q and %q", step.name, step.password, step.pin2, body.Auth.PasswordAuth.Password, pinSent)
		}
		state = updated.State.Raw
	}
}
