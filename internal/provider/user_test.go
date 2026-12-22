package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	resourceschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_userAPIToTerraform(t *testing.T) {
	timeNow := time.Now()

	cases := []struct {
		resource *api.User
		expected UserModel
	}{
		{
			resource: &api.User{
				Id:            "r1",
				AutoGroups:    []string{"g1"},
				Name:          "sk",
				LastLogin:     &timeNow,
				Email:         "me@me.com",
				IsBlocked:     true,
				IsCurrent:     valPtr(true),
				IsServiceUser: valPtr(true),
				Issued:        valPtr("api"),
				Role:          "admin",
				Status:        api.UserStatusActive,
			},
			expected: UserModel{
				Id:            types.StringValue("r1"),
				Name:          types.StringValue("sk"),
				AutoGroups:    types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
				LastLogin:     types.StringValue(timeNow.Format(time.RFC3339Nano)),
				IsBlocked:     types.BoolValue(true),
				IsCurrent:     types.BoolValue(true),
				IsServiceUser: types.BoolValue(true),
				Issued:        types.StringValue("api"),
				Email:         types.StringValue("me@me.com"),
				Role:          types.StringValue("admin"),
				Status:        types.StringValue(string(api.UserStatusActive)),

				IdpId:           types.StringNull(),
				PendingApproval: types.BoolValue(false),
				Permissions:     types.ObjectNull(userPermissionsAttrTypes),
			},
		},
		{
			// Only GET /users/current reports permissions, and only a user
			// of the embedded identity provider has an idp_id.
			resource: &api.User{
				Id:              "r2",
				AutoGroups:      []string{},
				Name:            "Alice",
				Email:           "alice@example.com",
				Role:            "user",
				Status:          api.UserStatusInvited,
				Issued:          valPtr("integration"),
				IsServiceUser:   valPtr(false),
				IdpId:           valPtr("local"),
				PendingApproval: true,
				Permissions: &api.UserPermissions{
					IsRestricted: true,
					Modules:      map[string]map[string]bool{"peers": {"read": true, "delete": false}},
				},
			},
			expected: UserModel{
				Id:            types.StringValue("r2"),
				Name:          types.StringValue("Alice"),
				AutoGroups:    types.ListValueMust(types.StringType, []attr.Value{}),
				LastLogin:     types.StringNull(),
				IsBlocked:     types.BoolValue(false),
				IsCurrent:     types.BoolNull(),
				IsServiceUser: types.BoolValue(false),
				Issued:        types.StringValue("integration"),
				Email:         types.StringValue("alice@example.com"),
				Role:          types.StringValue("user"),
				Status:        types.StringValue(string(api.UserStatusInvited)),

				IdpId:           types.StringValue("local"),
				PendingApproval: types.BoolValue(true),
				Permissions: types.ObjectValueMust(userPermissionsAttrTypes, map[string]attr.Value{
					"is_restricted": types.BoolValue(true),
					"modules": types.MapValueMust(userPermissionsModulesType.ElemType, map[string]attr.Value{
						"peers": types.MapValueMust(types.BoolType, map[string]attr.Value{
							"read":   types.BoolValue(true),
							"delete": types.BoolValue(false),
						}),
					}),
				}),
			},
		},
		{
			// NetBird's fallback for a regular user its external identity
			// provider does not return (#112): no issue method, and false
			// for the flags it does not know, pending approval included.
			resource: &api.User{
				Id:            "r3",
				AutoGroups:    []string{},
				Email:         "bob@example.com",
				Role:          "user",
				Status:        api.UserStatusActive,
				IsCurrent:     valPtr(false),
				IsServiceUser: valPtr(false),
			},
			expected: UserModel{
				Id:            types.StringValue("r3"),
				Name:          types.StringValue(""),
				AutoGroups:    types.ListValueMust(types.StringType, []attr.Value{}),
				LastLogin:     types.StringNull(),
				IsBlocked:     types.BoolValue(false),
				IsCurrent:     types.BoolValue(false),
				IsServiceUser: types.BoolValue(false),
				Issued:        types.StringNull(),
				Email:         types.StringValue("bob@example.com"),
				Role:          types.StringValue("user"),
				Status:        types.StringValue(string(api.UserStatusActive)),

				IdpId:           types.StringNull(),
				PendingApproval: types.BoolNull(),
				Permissions:     types.ObjectNull(userPermissionsAttrTypes),
			},
		},
		{
			// The same fallback for a service user, which is never pending.
			resource: &api.User{
				Id:            "r4",
				AutoGroups:    []string{},
				Name:          "ci",
				Role:          "user",
				Status:        api.UserStatusActive,
				IsCurrent:     valPtr(false),
				IsServiceUser: valPtr(true),
			},
			expected: UserModel{
				Id:            types.StringValue("r4"),
				Name:          types.StringValue("ci"),
				AutoGroups:    types.ListValueMust(types.StringType, []attr.Value{}),
				LastLogin:     types.StringNull(),
				IsBlocked:     types.BoolValue(false),
				IsCurrent:     types.BoolValue(false),
				IsServiceUser: types.BoolValue(true),
				Issued:        types.StringNull(),
				Email:         types.StringValue(""),
				Role:          types.StringValue("user"),
				Status:        types.StringValue(string(api.UserStatusActive)),

				IdpId:           types.StringNull(),
				PendingApproval: types.BoolValue(false),
				Permissions:     types.ObjectNull(userPermissionsAttrTypes),
			},
		},
	}

	for _, c := range cases {
		var out UserModel
		outDiag := userAPIToTerraform(context.Background(), c.resource, &out)
		if outDiag.HasError() {
			t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
		}

		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

// Test_withCallerPermissions: NetBird reports permissions only on
// GET /users/current, so they are read there for the caller and for no other
// user. It refuses that endpoint to service users, so they are not asked, and
// a failed request leaves the permissions out instead of failing the read.
func Test_withCallerPermissions(t *testing.T) {
	ctx := context.Background()
	var calls int
	refuse := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/users/current" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if refuse {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"permission denied","code":403}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"me","permissions":{"is_restricted":false,"modules":{"users":{"read":true}}}}`)
	}))
	defer srv.Close()
	client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))

	for name, u := range map[string]api.User{
		"another user":                 {Id: "other", IsCurrent: valPtr(false), IsServiceUser: valPtr(false)},
		"a user without is_current":    {Id: "me", IsServiceUser: valPtr(false)},
		"a service user as the caller": {Id: "me", IsCurrent: valPtr(true), IsServiceUser: valPtr(true)},
		"a caller of unreported kind":  {Id: "me", IsCurrent: valPtr(true)},
	} {
		withCallerPermissions(ctx, client, &u)
		if u.Permissions != nil {
			t.Fatalf("%s: expected no permissions, found %#v", name, u.Permissions)
		}
	}
	if calls != 0 {
		t.Fatalf("expected no request for users other than a regular caller, found %d", calls)
	}

	me := api.User{Id: "me", IsCurrent: valPtr(true), IsServiceUser: valPtr(false)}
	withCallerPermissions(ctx, client, &me)
	if me.Permissions == nil || !me.Permissions.Modules["users"]["read"] || calls != 1 {
		t.Fatalf("expected the caller's permissions from one request, found %#v after %d", me.Permissions, calls)
	}

	// A caller that changed between the listing and this read (another
	// token) does not lend its permissions.
	stale := api.User{Id: "was-me", IsCurrent: valPtr(true), IsServiceUser: valPtr(false)}
	withCallerPermissions(ctx, client, &stale)
	if stale.Permissions != nil {
		t.Fatalf("another caller: expected no permissions, found %#v", stale.Permissions)
	}

	refuse = true
	denied := api.User{Id: "me", IsCurrent: valPtr(true), IsServiceUser: valPtr(false)}
	withCallerPermissions(ctx, client, &denied)
	if denied.Permissions != nil {
		t.Fatalf("a refused request: expected no permissions, found %#v", denied.Permissions)
	}
}

func Test_userAPIToTerraform_keepsConfiguredServiceUser(t *testing.T) {
	// is_service_user is Required on netbird_user: an API response without it
	// must leave the configured value in place, not null it.
	out := UserModel{IsServiceUser: types.BoolValue(true)}
	if d := userAPIToTerraform(context.Background(), &api.User{Id: "r1", Status: api.UserStatusActive}, &out); d.HasError() {
		t.Fatalf("Expected no error diagnostics, found %d errors", d.ErrorsCount())
	}
	if !out.IsServiceUser.Equal(types.BoolValue(true)) {
		t.Fatalf("Expected the configured is_service_user to be kept, found %s", out.IsServiceUser)
	}
}

func Test_user_modifyPlanNameEmail(t *testing.T) {
	ctx := context.Background()
	r := &User{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	object := func(name, email any, service any) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "u1")
		values["name"] = tftypes.NewValue(tftypes.String, name)
		values["email"] = tftypes.NewValue(tftypes.String, email)
		values["is_service_user"] = tftypes.NewValue(tftypes.Bool, service)
		values["issued"] = tftypes.NewValue(tftypes.String, "api")
		return tftypes.NewValue(typ, values)
	}
	with := func(v tftypes.Value, attr string, value tftypes.Value) tftypes.Value {
		var m map[string]tftypes.Value
		if err := v.As(&m); err != nil {
			t.Fatal(err)
		}
		m[attr] = value
		return tftypes.NewValue(typ, m)
	}
	blocked := func(v tftypes.Value) tftypes.Value {
		return with(v, "is_blocked", tftypes.NewValue(tftypes.Bool, true))
	}
	owner := func(v tftypes.Value) tftypes.Value { return with(v, "role", tftypes.NewValue(tftypes.String, "owner")) }
	for name, tc := range map[string]struct {
		state, config tftypes.Value
		wantError     string
	}{
		"new regular user without email":     {tftypes.NewValue(typ, nil), object("Alice", nil, nil), "Name and email required"},
		"new service user without email":     {tftypes.NewValue(typ, nil), object("ci", nil, true), ""},
		"new regular user with both":         {tftypes.NewValue(typ, nil), object("Alice", "a@example.com", false), ""},
		"new service user with an email":     {tftypes.NewValue(typ, nil), object("ci", "ci@example.com", true), "Service users have no email"},
		"new blocked user":                   {tftypes.NewValue(typ, nil), blocked(object("ci", nil, true)), "Cannot create a blocked user"},
		"new service user as owner":          {tftypes.NewValue(typ, nil), owner(object("ci", nil, true)), "Cannot create an owner"},
		"invitation as owner":                {tftypes.NewValue(typ, nil), owner(object("Alice", "a@example.com", false)), "Cannot create an owner"},
		"kind changed":                       {object("ci", "", true), object("Alice", "a@example.com", false), "User kind cannot be changed"},
		"kind left out":                      {object("ci", "", true), object("ci", nil, nil), ""},
		"kind not known":                     {object("ci", "", true), object("ci", nil, tftypes.UnknownValue), ""},
		"new user, kind unknown, neither":    {tftypes.NewValue(typ, nil), object(nil, "a@example.com", tftypes.UnknownValue), "Name and email required"},
		"new user, kind unknown, service ok": {tftypes.NewValue(typ, nil), object("ci", nil, tftypes.UnknownValue), ""},
		"new user, kind unknown, both ok":    {tftypes.NewValue(typ, nil), object("Alice", tftypes.UnknownValue, tftypes.UnknownValue), ""},
		"service user renamed":               {object("ci", "", true), object("ci2", nil, true), "Name cannot be changed"},
		"service rename, kind left out":      {object("ci", "", true), object("ci2", nil, nil), "Name cannot be changed"},
		"regular user renamed":               {object("alice", "a@example.com", false), object("alicia", nil, false), "Name cannot be changed"},
		"email changed":                      {object("ci", "a@example.com", true), object(nil, "b@example.com", true), "Email cannot be changed"},
		"email not known":                    {object("alice", "a@example.com", false), object("alice", tftypes.UnknownValue, false), ""},
		"name from an expression":            {object("alice", "a@example.com", false), object(tftypes.UnknownValue, nil, false), ""},
		"unchanged name":                     {object("alice", "a@example.com", false), object("alice", "a@example.com", false), ""},
		"name and email left out":            {object("alice", "a@example.com", false), object(nil, nil, false), ""},
		"existing user blocked":              {object("ci", "", true), blocked(object("ci", nil, true)), ""},
		"owner blocked":                      {with(owner(object("Alice", "a@example.com", false)), "is_blocked", tftypes.NewValue(tftypes.Bool, false)), blocked(owner(object("Alice", nil, false))), "The owner cannot be blocked"},
		// NetBird refuses only blocking an unblocked owner; an unreported
		// flag (#112) may already be set.
		"owner with an unreported flag kept blocked": {owner(object("Alice", "a@example.com", false)), blocked(owner(object("Alice", nil, false))), ""},
		// Not fully reported (#112): the update refuses it with the reason.
		"unreported name and email": {with(object("", "", false), "issued", tftypes.NewValue(tftypes.String, "")), object("alice", "a@example.com", false), ""},
		// A service user's name is reported even then: a rename is refused
		// at plan time, also under -replace, which skips the update.
		"unreported service user renamed":        {with(object("ci", "", true), "issued", tftypes.NewValue(tftypes.String, "")), object("ci2", nil, true), "Name cannot be changed"},
		"unreported service user given an email": {with(object("ci", "", true), "issued", tftypes.NewValue(tftypes.String, "")), object("ci", "ci@example.com", true), "Email cannot be changed"},
		"unreported unnamed service user named":  {with(object("", "", true), "issued", tftypes.NewValue(tftypes.String, "")), object("ci", nil, true), "Name cannot be changed"},
	} {
		t.Run(name, func(t *testing.T) {
			req := resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: sch.Schema, Raw: tc.config},
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tc.config},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tc.state},
			}
			resp := resource.ModifyPlanResponse{Plan: req.Plan}
			r.ModifyPlan(ctx, req, &resp)
			if tc.wantError == "" {
				if resp.Diagnostics.HasError() {
					t.Fatalf("expected no error, found %v", resp.Diagnostics)
				}
				return
			}
			found := false
			for _, d := range resp.Diagnostics.Errors() {
				found = found || d.Summary() == tc.wantError
			}
			if !found {
				t.Fatalf("expected %q, found %v", tc.wantError, resp.Diagnostics)
			}
		})
	}
}

// The resource reads a response without the service-user flag (compatibility;
// current servers always send it) as the kind it knows, and leaves it
// unreported without one, as on import.
func Test_userResourceAPIToTerraform_absentFlag(t *testing.T) {
	for name, tc := range map[string]struct{ prior, want types.Bool }{
		"known service user": {types.BoolValue(true), types.BoolValue(true)},
		"import":             {types.BoolNull(), types.BoolNull()},
		"unknown prior":      {types.BoolUnknown(), types.BoolNull()},
	} {
		data := UserModel{IsServiceUser: tc.prior, AutoGroups: types.ListNull(types.StringType)}
		if d := userResourceAPIToTerraform(context.Background(), &api.User{Id: "u1", Role: "user", Status: api.UserStatusActive}, &data); d.HasError() {
			t.Fatal(d)
		}
		if !data.IsServiceUser.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, data.IsServiceUser)
		}
	}
}

// A new user with is_service_user left out is planned as a regular user.
func Test_user_planRegularByDefault(t *testing.T) {
	ctx := context.Background()
	r := &User{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["name"] = tftypes.NewValue(tftypes.String, "Alice")
	values["email"] = tftypes.NewValue(tftypes.String, "a@example.com")
	config := tftypes.NewValue(typ, values)
	planned := map[string]tftypes.Value{}
	for k, v := range values {
		planned[k] = v
	}
	planned["is_service_user"] = tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	plan := tftypes.NewValue(typ, planned)
	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: sch.Schema, Raw: config},
		Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: plan},
		State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)},
	}
	resp := resource.ModifyPlanResponse{Plan: req.Plan}
	r.ModifyPlan(ctx, req, &resp)
	var got types.Bool
	if d := resp.Plan.GetAttribute(ctx, path.Root("is_service_user"), &got); d.HasError() || resp.Diagnostics.HasError() {
		t.Fatal(d, resp.Diagnostics)
	}
	if !got.Equal(types.BoolValue(false)) {
		t.Errorf("expected is_service_user planned false, found %v", got)
	}
}

// A name known only at apply that resolves to another name is refused by the
// update before it writes anything; it only reads the user.
func Test_user_updateRefusesResolvedRename(t *testing.T) {
	ctx := context.Background()
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/users" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"u1","name":"ci","email":"","role":"user","status":"active","issued":"api","auto_groups":[],"is_service_user":true,"is_blocked":false}]`)
			return
		}
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := &User{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	value := func(name string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "u1")
		values["name"] = tftypes.NewValue(tftypes.String, name)
		values["email"] = tftypes.NewValue(tftypes.String, "")
		values["role"] = tftypes.NewValue(tftypes.String, "user")
		values["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
		values["is_blocked"] = tftypes.NewValue(tftypes.Bool, false)
		values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
		return tftypes.NewValue(typ, values)
	}
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: value("ci")}}
	r.Update(ctx, resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: value("ci2")},
		Config: tfsdk.Config{Schema: sch.Schema, Raw: value("ci2")},
		State:  tfsdk.State{Schema: sch.Schema, Raw: value("ci")},
	}, &resp)
	found := false
	for _, d := range resp.Diagnostics.Errors() {
		found = found || d.Summary() == "Name cannot be changed"
	}
	if !found || requests != 0 {
		t.Errorf("expected the rename refused without a request, found %v after %d requests", resp.Diagnostics, requests)
	}
}

// The create checks the resolved configuration again and sends nothing for
// a user it cannot make as configured.
func Test_user_createRefusesResolvedBlock(t *testing.T) {
	ctx := context.Background()
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := &User{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["name"] = tftypes.NewValue(tftypes.String, "ci")
	values["role"] = tftypes.NewValue(tftypes.String, "user")
	values["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
	values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
	values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
	v := tftypes.NewValue(typ, values)
	resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: v}, Config: tfsdk.Config{Schema: sch.Schema, Raw: v}}, &resp)
	if !resp.Diagnostics.HasError() || requests != 0 {
		t.Errorf("expected the create refused without a request, found %v after %d requests", resp.Diagnostics, requests)
	}
}

// staleUserPlan refuses an attribute the plan shows unchanged that changed on
// the server since; a planned change and an unchanged server pass, and the
// auto group order does not count.
func Test_staleUserPlan(t *testing.T) {
	ctx := context.Background()
	groups := func(ids ...string) types.List {
		v := make([]attr.Value, len(ids))
		for i, id := range ids {
			v[i] = types.StringValue(id)
		}
		return types.ListValueMust(types.StringType, v)
	}
	user := func(role string, autoGroups types.List) UserModel {
		return UserModel{
			Name: types.StringValue("ci"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
			Role: types.StringValue(role), AutoGroups: autoGroups, IsBlocked: types.BoolValue(false),
		}
	}
	for name, tc := range map[string]struct {
		plan, state, current UserModel
		wantError            bool
		// config is the configuration; unset, the plan's.
		config *UserModel
	}{
		"unchanged everywhere":       {user("user", groups("a")), user("user", groups("a")), user("user", groups("a")), false, nil},
		"changed on the server only": {user("user", groups("a")), user("user", groups("a")), user("admin", groups("a")), true, nil},
		// The plan changes the role, the server holds a third one by then.
		"planned change, third value":   {user("auditor", groups("a")), user("user", groups("a")), user("admin", groups("a")), true, nil},
		"planned change, already held":  {user("auditor", groups("a")), user("user", groups("a")), user("auditor", groups("a")), false, nil},
		"groups changed on the server":  {user("user", groups("a")), user("user", groups("a")), user("user", groups("a", "b")), true, nil},
		"groups in another order":       {user("user", groups("a", "b")), user("user", groups("a", "b")), user("user", groups("b", "a")), false, nil},
		"unknown planned value is left": {user("user", types.ListUnknown(types.StringType)), user("user", groups("a")), user("user", groups("b")), false, nil},
		// ignore_changes = [auto_groups[0]] kept g1 from the last read; the
		// server changed it to g0 since.
		"partly ignored list changed on the server": {user("user", groups("g1", "g4")), user("user", groups("g1", "g2")), user("user", groups("g0", "g2")), true,
			&UserModel{Name: types.StringValue("ci"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("user"), AutoGroups: groups("g9", "g4"), IsBlocked: types.BoolValue(false)}},
		// Indices 0 and 1 ignored: the configured groups sort like the
		// plan, but the plan keeps a from the last read, changed to x since.
		"partly ignored list in another order": {user("user", groups("a", "b", "d")), user("user", groups("a", "b", "c")), user("user", groups("x", "b", "c")), true,
			&UserModel{Name: types.StringValue("ci"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("user"), AutoGroups: groups("b", "a", "d"), IsBlocked: types.BoolValue(false)}},
		// An imported name in decomposed form, configured composed, with a
		// role change: the same name, no reason to stop.
		"name in another Unicode form, role changed": {
			UserModel{Name: types.StringValue("cafe\u0301"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("auditor"), AutoGroups: groups("a"), IsBlocked: types.BoolValue(false)},
			UserModel{Name: types.StringValue("cafe\u0301"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("user"), AutoGroups: groups("a"), IsBlocked: types.BoolValue(false)},
			UserModel{Name: types.StringValue("caf\u00e9"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("user"), AutoGroups: groups("a"), IsBlocked: types.BoolValue(false)},
			false,
			&UserModel{Name: types.StringValue("caf\u00e9"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("auditor"), AutoGroups: groups("a"), IsBlocked: types.BoolValue(false)}},
		// A group ID is compared on its bytes: NetBird keeps IDs as they
		// come, so one in another Unicode form names another group.
		"group ID in another Unicode form, role changed": {user("auditor", groups("caf\u00e9")), user("user", groups("caf\u00e9")),
			user("user", groups("cafe\u0301")), true, nil},
		// The server already holds the planned groups: nothing is lost.
		"server already holds the plan": {user("user", groups("a", "c")), user("user", groups("a", "b")), user("user", groups("a", "c")), false,
			&UserModel{Name: types.StringValue("ci"), Email: types.StringValue(""), IsServiceUser: types.BoolValue(true),
				Role: types.StringValue("user"), AutoGroups: groups("x", "c"), IsBlocked: types.BoolValue(false)}},
	} {
		t.Run(name, func(t *testing.T) {
			config := tc.plan
			if tc.config != nil {
				config = *tc.config
			}
			if d := staleUserPlan(ctx, tc.plan, config, tc.state, tc.current); d.HasError() != tc.wantError {
				t.Errorf("expected error %v, found %v", tc.wantError, d)
			}
		})
	}
}

// The update sends what the configuration leaves out as the server has it
// now, and refuses to write a user the server does not fully report.
func Test_user_updateSendsLiveValues(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		// issued is the live user's issue method; "" leaves it out, as the
		// server does for a user the external identity provider omits.
		issued    string
		blocked   bool
		configure func(values map[string]tftypes.Value)
		wantBody  string // "" expects no write
		wantError string
		// afterWrite is how complete the answer to the write and the reads
		// after it are: "" both complete; "retry" an incomplete answer and
		// a complete read; "none" both incomplete; "denied" an incomplete
		// answer and a refused read. Incomplete leaves out the issue method
		// and reads as unblocked, as NetBird's fallback does (#112).
		afterWrite string
		// wantState is what the state must end with, by attribute.
		wantState map[string]string
		// wantDetail is part of the error's detail.
		wantDetail string
		// wantAlso is the summary of another error expected beside it.
		wantAlso string
		// current marks the user as the caller.
		current bool
		// nullBlock leaves the block flag null in state, as read unreported.
		nullBlock bool
		// regular makes the user a regular admin rather than a service user
		// with role user: an incomplete listing leaves out its name, where
		// a service user's comes from NetBird's store.
		regular bool
		// noName leaves the live user's name out, as an incomplete listing
		// does for a regular user.
		noName bool
		// keepName plans the name from the state, as ignore_changes does,
		// whatever the configuration says.
		keepName bool
		// keepBlock does the same for the block flag.
		keepBlock bool
		// renamed has the answer to the write report another name, as when
		// the identity provider renamed the user meanwhile.
		renamed bool
		// regrouped has the read after an incomplete answer report other
		// groups, as when another writer changed them meanwhile.
		regrouped bool
		// liveRole overrides the role NetBird holds; with it the
		// configuration leaves role out.
		liveRole string
	}{
		{
			name: "left out values follow the server", issued: "api", blocked: true,
			wantBody: `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
		},
		{
			// The listing that answers the write leaves the user out, but a
			// new read has it again: the state takes the read.
			name: "an incomplete answer is read again", issued: "api", afterWrite: "retry",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
			wantState: map[string]string{"is_blocked": "true", "issued": "api", "role": "admin"},
		},
		{
			name: "an answer that stays incomplete is not verified", issued: "api", afterWrite: "none",
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":false,"role":"admin"}`,
			wantError: "User updated, but not verified",
			// Groups the read reports differently are reported too.
			wantAlso: "User updated, but its auto_groups differs",
			// The read after the answer reports other groups: it is the
			// latest, so the state takes it.
			wantState: map[string]string{"role": "admin", "auto_groups": `["c"]`},
		},
		{
			// The configured flag was sent and NetBird stores it: known
			// though the answer and the read after it leave it out. The read
			// reports other groups, which is reported.
			name: "a configured block flag is known after an incomplete answer", issued: "api", afterWrite: "none",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
			wantError: "User updated, but its auto_groups differs",
			wantState: map[string]string{"is_blocked": "true", "role": "admin", "auto_groups": `["c"]`},
		},
		{
			name: "a refused read after an incomplete answer is not verified", issued: "api", afterWrite: "denied",
			wantBody:   `{"auto_groups":["b","a"],"is_blocked":false,"role":"admin"}`,
			wantError:  "User updated, but not verified",
			wantState:  map[string]string{"role": "admin"},
			wantDetail: "permission denied",
		},
		{
			// The caller: NetBird refuses a blocked one, so its flag is known.
			// An admin changing its own groups; the answer leaves out its
			// profile, which the read before the write had. The name left out
			// is planned unknown, and the state takes the answer.
			name: "the caller's groups are written though the answer is incomplete", issued: "api", current: true, regular: true, afterWrite: "retry",
			configure: func(values map[string]tftypes.Value) {
				values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "c")})
			},
			wantBody:  `{"auto_groups":["c"],"is_blocked":false,"role":"admin"}`,
			wantState: map[string]string{"name": "", "issued": "", "role": "admin", "auto_groups": `["c"]`, "is_blocked": "false"},
		},
		{
			// A caller not fully reported is written too.
			name: "the caller is written though not fully reported", issued: "", current: true, regular: true, noName: true,
			configure: func(values map[string]tftypes.Value) {
				values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "c")})
			},
			wantBody:  `{"auto_groups":["c"],"is_blocked":false,"role":"admin"}`,
			wantState: map[string]string{"role": "admin", "auto_groups": `["c"]`},
		},
		{
			// Its name is left out too, so a planned one cannot be checked.
			name: "the caller's unreported name is not written", issued: "", current: true, regular: true, noName: true,
			configure: func(values map[string]tftypes.Value) {
				values["name"] = tftypes.NewValue(tftypes.String, "Alice")
			},
			wantError: "User not fully reported",
		},
		{
			// The read after an incomplete answer is complete but reports
			// groups another writer set meanwhile: kept and reported.
			name: "groups changed meanwhile are reported after the write", issued: "api", afterWrite: "retry", regrouped: true,
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":false,"role":"admin"}`,
			wantError: "User updated, but its auto_groups differs",
			wantState: map[string]string{"auto_groups": `["z"]`},
		},
		{
			// A role NetBird holds but refuses in a write is not sent back.
			name: "a role NetBird refuses in a write is not sent", issued: "api", liveRole: "unknown",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantError: "Role not accepted by NetBird",
		},
		{
			// The write is stored; the answer's name is kept in the state
			// and the change against the configured one reported.
			name: "a name renamed meanwhile is reported after the write", issued: "api", current: true, regular: true, renamed: true,
			configure: func(values map[string]tftypes.Value) {
				values["name"] = tftypes.NewValue(tftypes.String, "ci")
				values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "c")})
			},
			wantBody:  `{"auto_groups":["c"],"is_blocked":false,"role":"admin"}`,
			wantError: "User updated, but its name differs",
			wantState: map[string]string{"name": "Alicia", "auto_groups": `["c"]`},
		},
		{
			// NetBird's fallback reports the locally stored email, which the
			// identity provider's can differ from: even a matching one is
			// not confirmed.
			name: "the caller's unreported email is refused even when it matches", issued: "", current: true, regular: true, noName: true,
			configure: func(values map[string]tftypes.Value) {
				values["email"] = tftypes.NewValue(tftypes.String, "")
			},
			wantError: "User not fully reported",
		},
		{
			// Under ignore_changes the plan keeps the reported name: the
			// configured one is not what the state is to end with.
			name: "the caller's ignored name does not stop the write", issued: "", current: true, keepName: true,
			configure: func(values map[string]tftypes.Value) {
				values["name"] = tftypes.NewValue(tftypes.String, "old-ci")
				values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "c")})
			},
			wantBody:  `{"auto_groups":["c"],"is_blocked":false,"role":"admin"}`,
			wantState: map[string]string{"name": "ci", "auto_groups": `["c"]`},
		},
		{
			// Imported unreported: the flag is null in state, the configured
			// false planned and sent, and known after the write.
			name: "a null block flag planned from the configuration is written", issued: "", nullBlock: true,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, false)
			},
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":false,"role":"admin"}`,
			wantState: map[string]string{"is_blocked": "false", "role": "admin"},
		},
		{
			// Configured, but ignore_changes keeps the unreported flag out of
			// the plan: the flag sent would be NetBird's fallback.
			name: "a block flag kept out of the plan is not written", issued: "", nullBlock: true, keepBlock: true,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantError: "User not fully reported",
		},
		{
			// ignore_changes keeps a flag from an older read against the
			// configured one: the user may have been blocked since.
			name: "a block flag ignore_changes keeps from an older read is not written", issued: "", keepBlock: true,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantError: "User not fully reported",
		},
		{
			// Another regular user: an email matching what NetBird lists is
			// written with the configured flag.
			name: "a regular user's listed email passes with a configured flag", issued: "", regular: true, noName: true,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
				values["email"] = tftypes.NewValue(tftypes.String, "")
			},
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
			wantState: map[string]string{"is_blocked": "true", "email": ""},
		},
		{
			// A name NetBird's fallback does not list cannot be confirmed.
			name: "a regular user's unlisted name is refused", issued: "", regular: true, noName: true,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
				values["name"] = tftypes.NewValue(tftypes.String, "Alice")
			},
			wantError: "User not fully reported",
		},
		{
			name: "a user not fully reported is not written", issued: "",
			wantError: "User not fully reported",
		},
		{
			// A configured flag is the operator's choice: sent, and known
			// after the write though the server reports it unblocked.
			name: "a configured block flag lifts the refusal", issued: "",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantBody:  `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
			wantState: map[string]string{"is_blocked": "true", "role": "admin"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			issued := ""
			if c.issued != "" {
				issued = `"issued":"` + c.issued + `",`
			}
			liveName, role := "ci", "user"
			if c.noName {
				liveName = ""
			}
			if c.regular || c.current {
				role = "admin" // NetBird refuses the caller a new role
			}
			if c.liveRole != "" {
				role = c.liveRole
			}
			live := `{"id":"u1","name":"` + liveName + `","email":"","role":"` + role + `","status":"active",` + issued +
				`"auto_groups":["b","a"],"is_service_user":` + strconv.FormatBool(!c.regular) + `,"is_current":` + strconv.FormatBool(c.current) + `,"is_blocked":` + strconv.FormatBool(c.blocked) + `}`
			var bodies []string
			// incomplete is NetBird's fallback for a user: no issue method,
			// unblocked.
			// A regular user's name comes from the identity provider and is
			// left out with the rest.
			incomplete := func(u string) string {
				u = strings.Replace(strings.Replace(u, issued, `"issued":"",`, 1), `"is_blocked":true`, `"is_blocked":false`, 1)
				if c.regular {
					u = strings.Replace(u, `"name":"ci"`, `"name":""`, 1)
				}
				return u
			}
			// answer is the user after the write: the new role and block flag.
			answer := ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && r.URL.Path == "/api/users/current" {
					// The caller's permissions, read after the write.
					_, _ = io.WriteString(w, `{"id":"u1","permissions":{"is_restricted":false,"modules":{"peers":{"read":true}}}}`)
					return
				}
				if r.Method == http.MethodGet && r.URL.Path == "/api/users" {
					switch {
					case len(bodies) == 0:
						_, _ = io.WriteString(w, "["+live+"]")
					case c.afterWrite == "denied":
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"message":"permission denied","code":403}`)
					case c.afterWrite == "none":
						_, _ = io.WriteString(w, "["+strings.Replace(incomplete(answer), `"auto_groups":["b","a"]`, `"auto_groups":["c"]`, 1)+"]")
					case c.regrouped:
						_, _ = io.WriteString(w, "["+strings.Replace(answer, `"auto_groups":["b","a"]`, `"auto_groups":["z"]`, 1)+"]")
					default:
						_, _ = io.WriteString(w, "["+answer+"]")
					}
					return
				}
				b, _ := io.ReadAll(r.Body)
				body := strings.TrimSpace(string(b))
				bodies = append(bodies, r.Method+" "+r.URL.Path+" "+body)
				// The answer holds the role and groups sent.
				var sent api.UserRequest
				if err := json.Unmarshal(b, &sent); err != nil {
					t.Errorf("request body: %v", err)
				}
				sentGroups, _ := json.Marshal(sent.AutoGroups)
				answer = strings.Replace(live, `"role":"`+role+`"`, `"role":"`+sent.Role+`"`, 1)
				answer = strings.Replace(answer, `"auto_groups":["b","a"]`, `"auto_groups":`+string(sentGroups), 1)
				if c.renamed {
					answer = strings.Replace(answer, `"name":"ci"`, `"name":"Alicia"`, 1)
				}
				answer = strings.Replace(answer, `"is_blocked":`+strconv.FormatBool(c.blocked),
					`"is_blocked":`+strconv.FormatBool(strings.Contains(body, `"is_blocked":true`)), 1)
				if c.afterWrite != "" {
					_, _ = io.WriteString(w, incomplete(answer))
					return
				}
				_, _ = io.WriteString(w, answer)
			}))
			defer srv.Close()
			r := &User{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			// config: only the role, and what the case adds.
			config := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				config[n] = tftypes.NewValue(at, nil)
			}
			config["role"] = tftypes.NewValue(tftypes.String, "admin")
			if c.liveRole != "" {
				config["role"] = tftypes.NewValue(tftypes.String, nil)
			}
			if c.configure != nil {
				c.configure(config)
			}
			// state and plan: the user as last read, the plan with the new role.
			state := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				state[n] = tftypes.NewValue(at, nil)
			}
			state["id"] = tftypes.NewValue(tftypes.String, "u1")
			state["name"] = tftypes.NewValue(tftypes.String, liveName)
			state["email"] = tftypes.NewValue(tftypes.String, "")
			state["role"] = tftypes.NewValue(tftypes.String, role)
			state["is_service_user"] = tftypes.NewValue(tftypes.Bool, !c.regular)
			if c.issued != "" {
				state["issued"] = tftypes.NewValue(tftypes.String, c.issued)
			}
			state["is_blocked"] = tftypes.NewValue(tftypes.Bool, c.blocked)
			// The state holds the groups in NetBird's order, as a refresh
			// without a record of that order reads them; another order would
			// ask for a refresh (idListsChangedAfterPlan).
			state["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
				tftypes.NewValue(tftypes.String, "b"), tftypes.NewValue(tftypes.String, "a"),
			})
			if c.nullBlock {
				state["is_blocked"] = tftypes.NewValue(tftypes.Bool, nil)
			}
			plan := map[string]tftypes.Value{}
			for n, v := range state {
				plan[n] = v
			}
			if !config["role"].IsNull() {
				plan["role"] = config["role"]
			}
			for _, n := range []string{"is_blocked", "auto_groups", "name"} {
				if !config[n].IsNull() && (n != "name" || !c.keepName) && (n != "is_blocked" || !c.keepBlock) {
					plan[n] = config[n]
				}
			}
			// As ModifyPlan plans it: a regular user's name and email left
			// out are known only after the update.
			if c.regular {
				for _, n := range []string{"name", "email"} {
					if config[n].IsNull() {
						plan[n] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
					}
				}
			}
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)}}
			r.Update(ctx, resource.UpdateRequest{
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, plan)},
				Config: tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, config)},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)},
			}, &resp)
			if c.wantError != "" {
				found, also := false, c.wantAlso == ""
				for _, d := range resp.Diagnostics.Errors() {
					found = found || (d.Summary() == c.wantError && strings.Contains(d.Detail(), c.wantDetail))
					also = also || d.Summary() == c.wantAlso
				}
				found = found && also
				want := []string{}
				if c.wantBody != "" {
					want = []string{"PUT /api/users/u1 " + c.wantBody}
				}
				if !found || !slices.Equal(bodies, want) {
					t.Fatalf("expected %q after %v, found %v and %v", c.wantError, want, resp.Diagnostics, bodies)
				}
			} else {
				if resp.Diagnostics.HasError() {
					t.Fatalf("unexpected errors: %v", resp.Diagnostics)
				}
				if want := []string{"PUT /api/users/u1 " + c.wantBody}; !slices.Equal(bodies, want) {
					t.Fatalf("expected %v, found %v", want, bodies)
				}
			}
			for name, want := range c.wantState {
				var got attr.Value
				resp.State.GetAttribute(ctx, path.Root(name), &got)
				if got == nil || strings.Trim(got.String(), `"`) != want {
					t.Errorf("expected %s %s in the state, found %v", name, want, got)
				}
			}
		})
	}
}

// A block flag the server does not report reads as null, with the status,
// except for the caller, whom NetBird would refuse if blocked.
func Test_userResourceAPIToTerraform_unreportedBlock(t *testing.T) {
	yes, no, api1, none := true, false, "api", ""
	for name, c := range map[string]struct {
		issued      *string
		current     *bool
		wantBlocked types.Bool
	}{
		"reported":          {&api1, &no, types.BoolValue(false)},
		"not reported":      {&none, &no, types.BoolNull()},
		"no issue method":   {nil, nil, types.BoolNull()},
		"the caller anyway": {&none, &yes, types.BoolValue(false)},
	} {
		data := UserModel{AutoGroups: types.ListNull(types.StringType)}
		u := &api.User{Id: "u1", Role: "user", Status: api.UserStatusActive, Issued: c.issued, IsCurrent: c.current, IsServiceUser: valPtr(true)}
		if d := userResourceAPIToTerraform(context.Background(), u, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if !data.IsBlocked.Equal(c.wantBlocked) || data.Status.IsNull() != c.wantBlocked.IsNull() {
			t.Errorf("%s: expected is_blocked %s with status null %t, found %s and %s", name, c.wantBlocked, c.wantBlocked.IsNull(), data.IsBlocked, data.Status)
		}
	}
}

// is_blocked left out is planned from a known stored value, but stays
// unknown when the stored one is null (read unreported), so an answer that
// reports it is no inconsistent result.
func Test_user_isBlockedPlanModifier(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&User{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	a, ok := sch.Schema.Attributes["is_blocked"].(resourceschema.BoolAttribute)
	if !ok {
		t.Fatal("is_blocked is not a bool attribute")
	}
	for name, c := range map[string]struct{ state, want types.Bool }{
		"stored true": {types.BoolValue(true), types.BoolValue(true)},
		"stored null": {types.BoolNull(), types.BoolUnknown()},
	} {
		// An existing user: the state is an object, the flag in it as given.
		typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
		if !ok {
			t.Fatal("schema type is not an object")
		}
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		if !c.state.IsNull() {
			values["is_blocked"] = tftypes.NewValue(tftypes.Bool, c.state.ValueBool())
		}
		req := planmodifier.BoolRequest{
			Path: path.Root("is_blocked"), ConfigValue: types.BoolNull(), PlanValue: types.BoolUnknown(), StateValue: c.state,
			State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)},
			Plan:  tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)},
		}
		resp := &planmodifier.BoolResponse{PlanValue: req.PlanValue}
		for _, m := range a.PlanModifiers {
			m.PlanModifyBool(ctx, req, resp)
		}
		if !resp.PlanValue.Equal(c.want) {
			t.Errorf("%s: expected %s planned, found %s", name, c.want, resp.PlanValue)
		}
	}
}

// Test_user_idpIDPlanModifier: a known idp_id is kept through the plan, but a
// null one is not. A state from a provider without the attribute, or from a
// create whose read-back failed, holds null for a user that has one; keeping
// it would plan null, and the update's answer would contradict the plan.
func Test_user_idpIDPlanModifier(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&User{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	a, ok := sch.Schema.Attributes["idp_id"].(resourceschema.StringAttribute)
	if !ok {
		t.Fatal("idp_id is not a string attribute")
	}
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	for name, c := range map[string]struct{ state, want types.String }{
		"stored":         {types.StringValue("local"), types.StringValue("local")},
		"legacy or null": {types.StringNull(), types.StringUnknown()},
	} {
		// An existing user with a planned change (role), so the computed
		// attribute starts out unknown in the plan.
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "u1")
		if !c.state.IsNull() {
			values["idp_id"] = tftypes.NewValue(tftypes.String, c.state.ValueString())
		}
		req := planmodifier.StringRequest{
			Path: path.Root("idp_id"), ConfigValue: types.StringNull(), PlanValue: types.StringUnknown(), StateValue: c.state,
			State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)},
			Plan:  tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)},
		}
		resp := &planmodifier.StringResponse{PlanValue: req.PlanValue}
		for _, m := range a.PlanModifiers {
			m.PlanModifyString(ctx, req, resp)
		}
		if !resp.PlanValue.Equal(c.want) {
			t.Errorf("%s: expected %s planned, found %s", name, c.want, resp.PlanValue)
		}
	}
}

// Test_user_updateDecomposedName drives an imported service user whose name
// NetBird holds in decomposed form ("cafe\u0301") through a role change. The
// state and the plan hold the name composed, as Terraform normalizes strings,
// so every comparison with the server's name must be in normal form C: the
// update is no rename, it is sent, and its answer is no different name.
func Test_user_updateDecomposedName(t *testing.T) {
	ctx := context.Background()
	role := "user"
	var puts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			puts = append(puts, body)
			role, _ = body["role"].(string)
		}
		user := `{"id":"u1","name":"cafe\u0301","email":"","role":"` + role + `","status":"active","issued":"api","auto_groups":[],"is_service_user":true,"is_blocked":false}`
		if r.Method == http.MethodGet {
			user = "[" + user + "]"
		}
		_, _ = io.WriteString(w, user)
	}))
	defer srv.Close()
	r := &User{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	value := func(role string, named bool) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "u1")
		values["name"] = tftypes.NewValue(tftypes.String, "caf\u00e9")
		if !named {
			values["name"] = tftypes.NewValue(tftypes.String, nil)
		}
		values["email"] = tftypes.NewValue(tftypes.String, "")
		values["role"] = tftypes.NewValue(tftypes.String, role)
		values["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
		values["is_blocked"] = tftypes.NewValue(tftypes.Bool, false)
		values["issued"] = tftypes.NewValue(tftypes.String, "api")
		values["status"] = tftypes.NewValue(tftypes.String, "active")
		values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
		return tftypes.NewValue(typ, values)
	}
	state := tfsdk.State{Schema: sch.Schema, Raw: value("user", true)}
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: value("admin", true)},
		Config: tfsdk.Config{Schema: sch.Schema, Raw: value("admin", false)},
		State:  state,
	}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("expected the role change applied, found %v", resp.Diagnostics)
	}
	if len(puts) != 1 || puts[0]["role"] != "admin" {
		t.Errorf("expected one update with the new role, found %v", puts)
	}
}
