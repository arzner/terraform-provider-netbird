// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

func testUserInviteModel(email string, expiresIn types.Int64) UserInviteModel {
	return UserInviteModel{
		Id: types.StringValue("inv"), Email: types.StringValue(email), Name: types.StringValue("N"),
		Role: types.StringValue("user"), AutoGroups: types.SetValueMust(types.StringType, nil),
		ExpiresIn: expiresIn, InviteToken: types.StringValue("nbi_old"), ExpiresAt: types.StringValue("2026-12-23T00:00:00Z"),
		CreatedAt: types.StringValue("2026-12-20T00:00:00Z"), Expired: types.BoolValue(false), Accepted: types.BoolValue(false),
	}
}

// Test_UserInvite_Read: an invite NetBird no longer lists stays, accepted,
// while a user has its email; otherwise it is gone. An email nobody has, or
// none at all as after an import, matches no user, also not a service user
// without an email.
func Test_UserInvite_Read(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		email, users string
		invites      string
		wantGone     bool
		wantAccepted bool
	}{
		"listed":           {email: "a@example.com", invites: `[{"id":"inv","email":"a@example.com","name":"N","role":"user","auto_groups":[],"expires_at":"2026-12-23T00:00:00Z","created_at":"2026-12-20T00:00:00Z","expired":true}]`, users: `[]`},
		"accepted":         {email: "a@example.com", invites: `[]`, users: `[{"id":"u","email":"A@example.com"}]`, wantAccepted: true},
		"deleted":          {email: "a@example.com", invites: `[]`, users: `[{"id":"u","email":"b@example.com"}]`, wantGone: true},
		"imported, absent": {email: "", invites: `[]`, users: `[{"id":"svc","email":""}]`, wantGone: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/users/invites":
					_, _ = io.WriteString(w, tc.invites)
				case "/api/users":
					_, _ = io.WriteString(w, tc.users)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			r := &UserInvite{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			state := tfsdk.State{Schema: sch.Schema}
			if d := state.Set(ctx, testUserInviteModel(tc.email, types.Int64Null())); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			if gone := resp.State.Raw.IsNull(); gone != tc.wantGone {
				t.Fatalf("expected gone %v, found %v", tc.wantGone, gone)
			}
			if tc.wantGone {
				return
			}
			var got UserInviteModel
			if d := resp.State.Get(ctx, &got); d.HasError() {
				t.Fatal(d)
			}
			if got.Accepted.ValueBool() != tc.wantAccepted {
				t.Errorf("expected accepted %v, found %s", tc.wantAccepted, got.Accepted)
			}
			if tc.wantAccepted && !got.InviteToken.IsNull() {
				t.Error("an accepted invite keeps no token")
			}
			if !tc.wantAccepted && (got.InviteToken.ValueString() != "nbi_old" || !got.Expired.ValueBool()) {
				t.Errorf("a listed invite keeps its token (%v) and reads expired (%s)", got.InviteToken.ValueString() == "nbi_old", got.Expired)
			}
		})
	}
}

// Test_UserInvite_ModifyPlan: a new expires_in plans a regeneration, so the
// token and expiry are unknown; an unchanged one keeps them.
func Test_UserInvite_ModifyPlan(t *testing.T) {
	ctx := context.Background()
	r := &UserInvite{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	for name, tc := range map[string]struct {
		planned     types.Int64
		wantUnknown bool
	}{
		"unchanged":    {planned: types.Int64Value(7200)},
		"new value":    {planned: types.Int64Value(3600), wantUnknown: true},
		"left out now": {planned: types.Int64Null(), wantUnknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			state := tfsdk.State{Schema: sch.Schema}
			plan := tfsdk.Plan{Schema: sch.Schema}
			if d := state.Set(ctx, testUserInviteModel("a@example.com", types.Int64Value(7200))); d.HasError() {
				t.Fatal(d)
			}
			if d := plan.Set(ctx, testUserInviteModel("a@example.com", tc.planned)); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: state, Plan: plan}, &resp)
			var got UserInviteModel
			if d := resp.Plan.Get(ctx, &got); d.HasError() {
				t.Fatal(d)
			}
			if got.InviteToken.IsUnknown() != tc.wantUnknown || got.ExpiresAt.IsUnknown() != tc.wantUnknown {
				t.Errorf("expected unknown %v, found token unknown %v, expires_at %s", tc.wantUnknown, got.InviteToken.IsUnknown(), got.ExpiresAt)
			}
		})
	}
}

// Test_UserInvite_Read_regeneratedElsewhere: an expiry the list reports that
// differs from the state's, even within the same second, means the invite was
// regenerated outside Terraform, which revoked the token in state. A
// difference below a millisecond is a database rounding, not a rotation.
func Test_UserInvite_Read_regeneratedElsewhere(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		listed    string
		wantToken bool
	}{
		"same expiry":             {listed: "2026-12-23T00:00:00.123456Z", wantToken: true},
		"rounded by the store":    {listed: "2026-12-23T00:00:00.1234Z", wantToken: true},
		"rounded up to a ms":      {listed: "2026-12-23T00:00:00.124Z", wantToken: true},
		"regenerated same second": {listed: "2026-12-23T00:00:00.523456Z"},
		"regenerated later":       {listed: "2026-12-24T00:00:00Z"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"id":"inv","email":"a@example.com","name":"N","role":"user","auto_groups":[],"expires_at":"`+
					tc.listed+`","created_at":"2026-12-20T00:00:00Z","expired":false}]`)
			}))
			defer srv.Close()
			r := &UserInvite{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			m := testUserInviteModel("a@example.com", types.Int64Null())
			m.ExpiresAt = types.StringValue("2026-12-23T00:00:00.123456Z")
			state := tfsdk.State{Schema: sch.Schema}
			if d := state.Set(ctx, m); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			var got UserInviteModel
			if d := resp.State.Get(ctx, &got); d.HasError() {
				t.Fatal(d)
			}
			if kept := !got.InviteToken.IsNull(); kept != tc.wantToken {
				t.Errorf("expected the token kept: %v, found kept: %v", tc.wantToken, kept)
			}
		})
	}
}

// Test_UserInvite_ModifyPlan_accepted: once accepted, the email belongs to a
// user, so a new name, role or auto_groups for it cannot become an invite
// again; a new email starts a new invite.
func Test_UserInvite_ModifyPlan_accepted(t *testing.T) {
	ctx := context.Background()
	r := &UserInvite{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	for name, tc := range map[string]struct {
		change  func(*UserInviteModel)
		wantErr bool
	}{
		"nothing": {change: func(*UserInviteModel) {}},
		"name":    {change: func(m *UserInviteModel) { m.Name = types.StringValue("Other") }, wantErr: true},
		"role":    {change: func(m *UserInviteModel) { m.Role = types.StringValue("admin") }, wantErr: true},
		"groups": {change: func(m *UserInviteModel) {
			m.AutoGroups = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("g")})
		}, wantErr: true},
		"new email": {change: func(m *UserInviteModel) {
			m.Email = types.StringValue("b@example.com")
			m.Name = types.StringValue("Other")
		}},
		// Unknown at plan, it may be the user's email: replacing would
		// delete the record and then get a 409.
		"email unknown": {change: func(m *UserInviteModel) { m.Email = types.StringUnknown() }, wantErr: true},
		"email unknown, groups known": {change: func(m *UserInviteModel) {
			m.Email = types.StringUnknown()
			m.AutoGroups = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("g")})
		}, wantErr: true},
		// NetBird compares emails case-insensitively: still the user's.
		"email case only": {change: func(m *UserInviteModel) { m.Email = types.StringValue("A@Example.com") }, wantErr: true},
		"email case and name": {change: func(m *UserInviteModel) {
			m.Email = types.StringValue("A@example.com")
			m.Name = types.StringValue("Other")
		}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			prior := testUserInviteModel("a@example.com", types.Int64Null())
			prior.Accepted, prior.InviteToken = types.BoolValue(true), types.StringNull()
			planned := prior
			tc.change(&planned)
			state := tfsdk.State{Schema: sch.Schema}
			plan := tfsdk.Plan{Schema: sch.Schema}
			if d := state.Set(ctx, prior); d.HasError() {
				t.Fatal(d)
			}
			if d := plan.Set(ctx, planned); d.HasError() {
				t.Fatal(d)
			}
			resp := resource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: state, Plan: plan}, &resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Fatalf("expected error %v, found %v", tc.wantErr, resp.Diagnostics)
			}
			if tc.wantErr && !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "netbird_user") {
				t.Errorf("expected a pointer to netbird_user, found %v", resp.Diagnostics)
			}
		})
	}
}

// Test_UserInvite_Create_readBackFails: the invite is created, but the list
// that follows fails: the state keeps the created invite and its one-time
// token, with a warning, instead of losing the token.
func Test_UserInvite_Create_readBackFails(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `{"id":"inv","email":"a@example.com","name":"N","role":"user","auto_groups":[],"expires_at":"2026-12-23T00:00:00Z","created_at":"2026-12-20T00:00:00Z","expired":false,"invite_token":"nbi_created"}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
	}))
	defer srv.Close()
	r := &UserInvite{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	planned := testUserInviteModel("a@example.com", types.Int64Null())
	planned.Id, planned.InviteToken = types.StringUnknown(), types.StringUnknown()
	planned.ExpiresAt, planned.CreatedAt = types.StringUnknown(), types.StringUnknown()
	planned.Expired, planned.Accepted = types.BoolUnknown(), types.BoolUnknown()
	plan := tfsdk.Plan{Schema: sch.Schema}
	if d := plan.Set(ctx, planned); d.HasError() {
		t.Fatal(d)
	}
	resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("expected one warning and no error, found %v", resp.Diagnostics)
	}
	var got UserInviteModel
	if d := resp.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "inv" || got.InviteToken.ValueString() != "nbi_created" || got.CreatedAt.IsUnknown() {
		t.Errorf("expected the created invite with its token in state (id %s, token kept: %v)", got.Id, got.InviteToken.ValueString() == "nbi_created")
	}
}

// Test_inviteTokenKept: the token stays only while the listed expiry is the
// one it was issued with. A write answer has the server's full precision,
// which the store may round, so it matches within a millisecond; a listed
// expiry matches only exactly.
func Test_inviteTokenKept(t *testing.T) {
	at := time.Date(2026, 12, 23, 0, 0, 0, 123456789, time.UTC)
	for name, tc := range map[string]struct {
		issued   inviteTokenExpiry
		listed   time.Time
		wantKeep bool
	}{
		"write, stored as is":        {issued: inviteTokenExpiry{At: at, FromWrite: true}, listed: at, wantKeep: true},
		"write, rounded by store":    {issued: inviteTokenExpiry{At: at, FromWrite: true}, listed: at.Round(time.Millisecond), wantKeep: true},
		"write, rotated before read": {issued: inviteTokenExpiry{At: at, FromWrite: true}, listed: at.Add(time.Hour)},
		"listed, ordinary refresh":   {issued: inviteTokenExpiry{At: at}, listed: at, wantKeep: true},
		"listed, rotated 400µs on":   {issued: inviteTokenExpiry{At: at}, listed: at.Add(400 * time.Microsecond)},
	} {
		t.Run(name, func(t *testing.T) {
			next, keep := tc.issued.next(tc.listed)
			if keep != tc.wantKeep {
				t.Fatalf("expected keep %v, found %v", tc.wantKeep, keep)
			}
			if keep && (next.FromWrite || !next.At.Equal(tc.listed)) {
				t.Errorf("a kept token is issued with the listed expiry from then on, found %+v", next)
			}
		})
	}
}

// Test_UserInvite_readBack_rotated: the invite was regenerated outside
// Terraform between the write and the list that follows: the state takes the
// listed expiry, but not with the token of the write, which is revoked.
func Test_UserInvite_readBack_rotated(t *testing.T) {
	ctx := context.Background()
	written := time.Date(2026, 12, 23, 0, 0, 0, 123456789, time.UTC)
	for name, tc := range map[string]struct {
		listed    time.Time
		wantToken bool
	}{
		"not rotated": {listed: written.Round(time.Microsecond), wantToken: true},
		"rotated":     {listed: written.Add(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"id":"inv","email":"a@example.com","name":"N","role":"user","auto_groups":[],"expires_at":"`+
					tc.listed.Format(time.RFC3339Nano)+`","created_at":"2026-12-20T00:00:00Z","expired":false}]`)
			}))
			defer srv.Close()
			r := &UserInvite{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			data := testUserInviteModel("a@example.com", types.Int64Null())
			data.InviteToken = types.StringValue("nbi_written")
			var diags diag.Diagnostics
			issued := r.readBack(ctx, &data, inviteTokenExpiry{At: written, FromWrite: true}, &diags)
			if kept := data.InviteToken.ValueString() == "nbi_written"; kept != tc.wantToken {
				t.Fatalf("expected the token kept: %v, found kept: %v", tc.wantToken, kept)
			}
			if !tc.wantToken && (issued != nil || !data.InviteToken.IsNull() || diags.WarningsCount() != 1) {
				t.Errorf("a rotated invite keeps no token and no issued expiry, and warns (warnings %d)", diags.WarningsCount())
			}
			if data.ExpiresAt.ValueString() != tc.listed.Format(time.RFC3339Nano) {
				t.Errorf("expected the listed expiry %s, found %s", tc.listed.Format(time.RFC3339Nano), data.ExpiresAt)
			}
		})
	}
}
