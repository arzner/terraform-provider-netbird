package provider

import (
	"context"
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
				LastLogin:     types.StringValue(timeNow.Format(time.RFC3339)),
				IsBlocked:     types.BoolValue(true),
				IsCurrent:     types.BoolValue(true),
				IsServiceUser: types.BoolValue(true),
				Issued:        types.StringValue("api"),
				Email:         types.StringValue("me@me.com"),
				Role:          types.StringValue("admin"),
				Status:        types.StringValue(string(api.UserStatusActive)),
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
			_, _ = io.WriteString(w, `[{"id":"u1","name":"ci","email":"","role":"user","status":"active","auto_groups":[],"is_service_user":true,"is_blocked":false}]`)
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
	}{
		"unchanged everywhere":          {user("user", groups("a")), user("user", groups("a")), user("user", groups("a")), false},
		"changed on the server only":    {user("user", groups("a")), user("user", groups("a")), user("admin", groups("a")), true},
		"planned change wins":           {user("auditor", groups("a")), user("user", groups("a")), user("admin", groups("a")), false},
		"groups changed on the server":  {user("user", groups("a")), user("user", groups("a")), user("user", groups("a", "b")), true},
		"groups in another order":       {user("user", groups("a", "b")), user("user", groups("a", "b")), user("user", groups("b", "a")), false},
		"unknown planned value is left": {user("user", types.ListUnknown(types.StringType)), user("user", groups("a")), user("user", groups("b")), false},
	} {
		t.Run(name, func(t *testing.T) {
			if d := staleUserPlan(ctx, tc.plan, tc.state, tc.current); d.HasError() != tc.wantError {
				t.Errorf("expected error %v, found %v", tc.wantError, d)
			}
		})
	}
}

// The update sends what the configuration leaves out as the server has it
// now, and refuses to send a block flag the server did not report.
func Test_user_updateSendsLiveValues(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		// issued is the live user's issue method; "" leaves it out, as the
		// server does for a user the external identity provider omits.
		issued    string
		blocked   bool
		configure func(values map[string]tftypes.Value)
		// plan overrides the planned block flag; nil plans the configured one.
		plan      *bool
		wantBody  string // "" expects no write
		wantError string
		// wantBlocked is the block flag the state must end with.
		wantBlocked *bool
	}{
		{
			name: "left out values follow the server", issued: "api", blocked: true,
			wantBody: `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
		},
		{
			name: "an unreported block flag is not sent", issued: "",
			wantError: "Block state not reported",
		},
		{
			name: "a configured block flag is sent", issued: "",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, false)
			},
			wantBody: `{"auto_groups":["b","a"],"is_blocked":false,"role":"admin"}`,
		},
		{
			// ignore_changes keeps the read value in the plan while the
			// configuration says otherwise.
			name: "an unreported block flag planned against the configuration is not sent", issued: "",
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			plan:      valPtr(false),
			wantError: "Block state not reported",
		},
		{
			// The server stores the flag but answers without it: the state
			// keeps the value sent.
			name: "a block flag the response leaves out keeps the value sent", issued: "", blocked: false,
			configure: func(values map[string]tftypes.Value) {
				values["is_blocked"] = tftypes.NewValue(tftypes.Bool, true)
			},
			wantBody:    `{"auto_groups":["b","a"],"is_blocked":true,"role":"admin"}`,
			wantBlocked: valPtr(true),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			issued := ""
			if c.issued != "" {
				issued = `"issued":"` + c.issued + `",`
			}
			live := `{"id":"u1","name":"ci","email":"","role":"user","status":"active",` + issued +
				`"auto_groups":["b","a"],"is_service_user":true,"is_blocked":` + strconv.FormatBool(c.blocked) + `}`
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && r.URL.Path == "/api/users" {
					_, _ = io.WriteString(w, "["+live+"]")
					return
				}
				b, _ := io.ReadAll(r.Body)
				bodies = append(bodies, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(b)))
				_, _ = io.WriteString(w, strings.Replace(live, `"role":"user"`, `"role":"admin"`, 1))
			}))
			defer srv.Close()
			r := &User{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			groups := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
				tftypes.NewValue(tftypes.String, "a"), tftypes.NewValue(tftypes.String, "b"),
			})
			// config: only the role, and what the case adds.
			config := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				config[n] = tftypes.NewValue(at, nil)
			}
			config["role"] = tftypes.NewValue(tftypes.String, "admin")
			if c.configure != nil {
				c.configure(config)
			}
			// state and plan: the user as last read, the plan with the new role.
			state := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				state[n] = tftypes.NewValue(at, nil)
			}
			state["id"] = tftypes.NewValue(tftypes.String, "u1")
			state["name"] = tftypes.NewValue(tftypes.String, "ci")
			state["email"] = tftypes.NewValue(tftypes.String, "")
			state["role"] = tftypes.NewValue(tftypes.String, "user")
			state["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
			state["is_blocked"] = tftypes.NewValue(tftypes.Bool, c.blocked)
			state["auto_groups"] = groups
			plan := map[string]tftypes.Value{}
			for n, v := range state {
				plan[n] = v
			}
			plan["role"] = config["role"]
			if !config["is_blocked"].IsNull() {
				plan["is_blocked"] = config["is_blocked"]
			}
			if c.plan != nil {
				plan["is_blocked"] = tftypes.NewValue(tftypes.Bool, *c.plan)
			}
			resp := resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)}}
			r.Update(ctx, resource.UpdateRequest{
				Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(typ, plan)},
				Config: tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, config)},
				State:  tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, state)},
			}, &resp)
			if c.wantError != "" {
				found := false
				for _, d := range resp.Diagnostics.Errors() {
					found = found || d.Summary() == c.wantError
				}
				if !found || len(bodies) != 0 {
					t.Fatalf("expected %q without a write, found %v and %v", c.wantError, resp.Diagnostics, bodies)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", resp.Diagnostics)
			}
			if want := []string{"PUT /api/users/u1 " + c.wantBody}; !slices.Equal(bodies, want) {
				t.Fatalf("expected %v, found %v", want, bodies)
			}
			if c.wantBlocked != nil {
				var got types.Bool
				resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("is_blocked"), &got)...)
				if !got.Equal(types.BoolValue(*c.wantBlocked)) {
					t.Fatalf("expected is_blocked %t in the state, found %s (%v)", *c.wantBlocked, got, resp.Diagnostics)
				}
				var status types.String
				resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("status"), &status)...)
				if *c.wantBlocked && !status.Equal(types.StringValue("blocked")) {
					t.Fatalf("expected the blocked status in the state, found %s", status)
				}
			}
		})
	}
}

// A block flag the server leaves out keeps the known prior value; a reported
// one, or none known, is taken from the server.
func Test_userResourceAPIToTerraform_unreportedBlock(t *testing.T) {
	api1 := "api"
	for name, c := range map[string]struct {
		issued *string
		prior  types.Bool
		want   types.Bool
	}{
		"unreported keeps the prior": {nil, types.BoolValue(true), types.BoolValue(true)},
		"unreported without a prior": {nil, types.BoolUnknown(), types.BoolNull()},
		"unreported on import":       {nil, types.BoolNull(), types.BoolNull()},
		"reported wins":              {&api1, types.BoolValue(true), types.BoolValue(false)},
	} {
		data := UserModel{IsBlocked: c.prior, AutoGroups: types.ListNull(types.StringType)}
		u := &api.User{Id: "u1", Role: "user", Status: api.UserStatusActive, Issued: c.issued, IsServiceUser: valPtr(true)}
		if d := userResourceAPIToTerraform(context.Background(), u, &data); d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if !data.IsBlocked.Equal(c.want) {
			t.Errorf("%s: expected %s, found %s", name, c.want, data.IsBlocked)
		}
	}
}

// A regular user's name and email the server leaves out keep a known prior
// value and are otherwise null, so an unchanged configuration is no rename.
func Test_userResourceAPIToTerraform_unreportedProfile(t *testing.T) {
	no := false
	u := &api.User{Id: "u1", Role: "user", Status: api.UserStatusActive, IsServiceUser: &no}
	data := UserModel{Name: types.StringValue("Alice"), Email: types.StringValue("alice@example.com"), IsBlocked: types.BoolValue(false), AutoGroups: types.ListNull(types.StringType)}
	if d := userResourceAPIToTerraform(context.Background(), u, &data); d.HasError() {
		t.Fatal(d)
	}
	if data.Name.ValueString() != "Alice" || data.Email.ValueString() != "alice@example.com" {
		t.Errorf("expected the known name and email kept, found %s and %s", data.Name, data.Email)
	}
	imported := UserModel{IsServiceUser: types.BoolUnknown(), AutoGroups: types.ListNull(types.StringType)}
	if d := userResourceAPIToTerraform(context.Background(), u, &imported); d.HasError() {
		t.Fatal(d)
	}
	if !imported.Name.IsNull() || !imported.Email.IsNull() || !imported.IsBlocked.IsNull() {
		t.Errorf("expected null name, email and block flag on import, found %s, %s and %s", imported.Name, imported.Email, imported.IsBlocked)
	}
}
