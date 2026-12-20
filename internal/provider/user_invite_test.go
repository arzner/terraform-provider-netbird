// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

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
				t.Errorf("an accepted invite keeps no token, found %s", got.InviteToken)
			}
			if !tc.wantAccepted && (got.InviteToken.ValueString() != "nbi_old" || !got.Expired.ValueBool()) {
				t.Errorf("a listed invite keeps its token and reads expired, found %s %s", got.InviteToken, got.Expired)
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
				t.Errorf("expected unknown %v, found token %s expires_at %s", tc.wantUnknown, got.InviteToken, got.ExpiresAt)
			}
		})
	}
}
