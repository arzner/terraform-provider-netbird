package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_filterUsers checks each users filter in isolation and combined.
func Test_filterUsers(t *testing.T) {
	yes, no := true, false
	apiIssued, integration, none := "api", "integration", ""
	users := []api.User{
		{Id: "u1", Name: "Alice", Email: "alice@example.com", Role: "admin", Status: api.UserStatusActive,
			Issued: &apiIssued, IsServiceUser: &no, AutoGroups: []string{"g1", "g2"}},
		{Id: "u2", Name: "Bob", Email: "bob@example.com", Role: "user", Status: api.UserStatusBlocked,
			Issued: &integration, IsServiceUser: &no, IsBlocked: true, AutoGroups: []string{"g1"}},
		{Id: "u3", Name: "ci", Role: "user", Status: api.UserStatusActive, Issued: &apiIssued, IsServiceUser: &yes},
		// Optional pointers left unset must not crash the filter.
		{Id: "u4", Name: "Carol", Role: "user", Status: api.UserStatusInvited},
		// u5 and u6 each match only one of status = active and issued = api.
		{Id: "u5", Name: "Dave", Email: "dave@example.com", Role: "user", Status: api.UserStatusActive,
			Issued: &integration, IsServiceUser: &no},
		{Id: "u6", Name: "Erin", Email: "erin@example.com", Role: "admin", Status: api.UserStatusInvited,
			Issued: &apiIssued, IsServiceUser: &no},
		// A service user created without a name: no name, no email.
		{Id: "u7", Role: "user", Status: api.UserStatusActive, Issued: &apiIssued, IsServiceUser: &yes},
		// Listed through an external identity provider that does not return
		// it: the server sends an empty issuer.
		{Id: "u8", Name: "svc", Role: "user", Status: api.UserStatusActive, Issued: &none, IsServiceUser: &yes},
	}

	cases := []struct {
		name     string
		filter   UsersModel
		expected []string
	}{
		{
			name:     "no filter returns every user",
			filter:   UsersModel{},
			expected: []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"},
		},
		{
			name:     "service users",
			filter:   UsersModel{IsServiceUser: types.BoolValue(true)},
			expected: []string{"u3", "u7", "u8"},
		},
		{
			name:     "a user without is_service_user matches neither selector",
			filter:   UsersModel{IsServiceUser: types.BoolValue(false)},
			expected: []string{"u1", "u2", "u5", "u6"},
		},
		{
			name:     "role and is_blocked are both required",
			filter:   UsersModel{Role: types.StringValue("user"), IsBlocked: types.BoolValue(false)},
			expected: []string{"u3", "u4", "u5", "u7", "u8"},
		},
		{
			name:     "status and issued",
			filter:   UsersModel{Status: types.StringValue("active"), Issued: types.StringValue("api")},
			expected: []string{"u1", "u3", "u7"},
		},
		{
			name:     "status alone",
			filter:   UsersModel{Status: types.StringValue("active")},
			expected: []string{"u1", "u3", "u5", "u7", "u8"},
		},
		{
			name:     "issued alone",
			filter:   UsersModel{Issued: types.StringValue("api")},
			expected: []string{"u1", "u3", "u6", "u7"},
		},
		{
			name:     "invited",
			filter:   UsersModel{Status: types.StringValue("invited")},
			expected: []string{"u4", "u6"},
		},
		{
			name:     "issued by an integration",
			filter:   UsersModel{Issued: types.StringValue("integration")},
			expected: []string{"u2", "u5"},
		},
		{
			name:     "an empty issued matches users without one",
			filter:   UsersModel{Issued: types.StringValue("")},
			expected: []string{"u4", "u8"},
		},
		{
			name:     "an empty name matches users without one",
			filter:   UsersModel{Name: types.StringValue("")},
			expected: []string{"u7"},
		},
		{
			name:     "an empty email matches users without one",
			filter:   UsersModel{Email: types.StringValue("")},
			expected: []string{"u3", "u4", "u7", "u8"},
		},
		{
			name: "auto_groups contains all listed ids",
			filter: UsersModel{
				AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1")}),
			},
			expected: []string{"u1", "u2"},
		},
		{
			name:     "name",
			filter:   UsersModel{Name: types.StringValue("Bob")},
			expected: []string{"u2"},
		},
		{
			name:     "email",
			filter:   UsersModel{Email: types.StringValue("alice@example.com")},
			expected: []string{"u1"},
		},
		{
			name: "auto_groups requires every listed id",
			filter: UsersModel{
				AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("g1"), types.StringValue("g2")}),
			},
			expected: []string{"u1"},
		},
		{
			name:     "no match is an empty result",
			filter:   UsersModel{Email: types.StringValue("nobody@example.com")},
			expected: []string{},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, d := filterUsers(context.Background(), users, c.filter)
			if d.HasError() {
				t.Fatalf("Expected no error diagnostics, found %d errors", d.ErrorsCount())
			}
			ids := make([]string, len(out))
			for i, u := range out {
				ids[i] = u.Id
			}
			if !slices.Equal(ids, c.expected) {
				t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, ids)
			}
		})
	}
}

// Test_usersAPIToTerraform checks API users map to the Terraform list.
func Test_usersAPIToTerraform(t *testing.T) {
	yes, no := true, false
	issued := "api"
	// Fractional seconds are kept, as the server reports them.
	login := time.Date(2026, 9, 30, 8, 0, 35, 477782000, time.UTC)
	users := []api.User{
		{Id: "u1", Name: "Alice", Email: "alice@example.com", Role: "admin", Status: api.UserStatusActive,
			Issued: &issued, IsServiceUser: &no, IsCurrent: &yes, LastLogin: &login, AutoGroups: []string{"g1"}},
	}

	var data UsersModel
	if d := usersAPIToTerraform(context.Background(), users, &data); d.HasError() {
		t.Fatalf("Expected no error diagnostics, found %d errors", d.ErrorsCount())
	}

	var ids []string
	data.Ids.ElementsAs(context.Background(), &ids, false)
	if !slices.Equal(ids, []string{"u1"}) {
		t.Fatalf("Expected ids [u1], found %v", ids)
	}
	if len(data.Users) != 1 || data.Users[0].Email.ValueString() != "alice@example.com" ||
		data.Users[0].LastLogin.ValueString() != "2026-09-30T08:00:35.477782Z" || !data.Users[0].IsCurrent.ValueBool() {
		t.Fatalf("Unexpected user mapping: %#v", data.Users)
	}
}

// Test_usersAPIToTerraform_absentOptionalFields checks absent optional user fields become null.
func Test_usersAPIToTerraform_absentOptionalFields(t *testing.T) {
	// The optional pointers are omitempty in the API types: a user the filter
	// accepts without them must map to nulls, not crash the provider.
	users := []api.User{{Id: "u4", Name: "Carol", Role: "user", Status: api.UserStatusInvited}}

	var data UsersModel
	if d := usersAPIToTerraform(context.Background(), users, &data); d.HasError() {
		t.Fatalf("Expected no error diagnostics, found %d errors", d.ErrorsCount())
	}

	u := data.Users[0]
	if !u.LastLogin.IsNull() || !u.IsCurrent.IsNull() || !u.IsServiceUser.IsNull() || !u.Issued.IsNull() {
		t.Fatalf("Expected nulls for the absent fields, found %#v", u)
	}
	if u.Name.ValueString() != "Carol" || u.Status.ValueString() != "invited" {
		t.Fatalf("Unexpected user mapping: %#v", u)
	}
}

// Test_listUsers_serviceUserQuery checks that is_service_user reaches the
// server as the service_user query, so the server does the filtering.
func Test_listUsers_serviceUserQuery(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Query().Get("service_user")+"|"+strconv.FormatBool(r.URL.Query().Has("service_user")))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"u1","name":"a","email":"","role":"user","status":"active","auto_groups":[],"is_blocked":false,"is_service_user":true}]`))
	}))
	defer srv.Close()
	client := netbird.New(srv.URL, "token")
	for _, sel := range []types.Bool{types.BoolValue(true), types.BoolValue(false), types.BoolNull()} {
		users, err := listUsers(context.Background(), client, sel)
		if err != nil {
			t.Fatal(err)
		}
		if len(users) != 1 || users[0].Id != "u1" {
			t.Fatalf("expected the server's user, found %+v", users)
		}
	}
	if want := []string{"true|true", "false|true", "|false"}; !slices.Equal(got, want) {
		t.Errorf("expected the queries %v, found %v", want, got)
	}
}

// Terraform hands configured strings over in Unicode normal form C, while
// NetBird keeps the spelling it was given; a name, email or auto group
// spelled decomposed still matches.
func Test_filterUsers_unicodeNormalForm(t *testing.T) {
	users := []api.User{
		{Id: "u1", Name: "René", Email: "rené@example.com", Role: "user", Status: api.UserStatusActive,
			AutoGroups: []string{"Café"}},
		{Id: "u2", Name: "Rene", Email: "rene@example.com", Role: "user", Status: api.UserStatusActive,
			AutoGroups: []string{"Cafe"}},
	}
	got, d := filterUsers(context.Background(), users, UsersModel{
		Name: types.StringValue("René"), Email: types.StringValue("rené@example.com"),
		AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("Café")}),
	})
	if d.HasError() {
		t.Fatal(d)
	}
	if len(got) != 1 || got[0].Id != "u1" {
		t.Errorf("expected u1, found %v", got)
	}
	// The group selector alone too.
	got, d = filterUsers(context.Background(), users, UsersModel{
		AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("Café")}),
	})
	if d.HasError() {
		t.Fatal(d)
	}
	if len(got) != 1 || got[0].Id != "u1" {
		t.Errorf("expected u1 by auto group, found %v", got)
	}
}

// Two stored group IDs that differ only in Unicode normal form cannot be
// told apart from the configuration: the selector is refused.
func Test_filterUsers_ambiguousAutoGroup(t *testing.T) {
	composed, decomposed := "Caf\u00e9", "Cafe\u0301"
	users := []api.User{
		{Id: "u1", Role: "user", Status: api.UserStatusActive, AutoGroups: []string{composed}},
		{Id: "u2", Role: "user", Status: api.UserStatusActive, AutoGroups: []string{decomposed}},
	}
	_, d := filterUsers(context.Background(), users, UsersModel{
		AutoGroups: types.ListValueMust(types.StringType, []attr.Value{types.StringValue(composed)}),
	})
	if !hasAttributeError(d, "Ambiguous auto group ID", path.Root("auto_groups")) {
		t.Errorf("expected the ambiguous selector refused on auto_groups, found %v", d)
	}
}

// hasAttributeError reports whether d holds an error with the summary on the
// attribute.
func hasAttributeError(d diag.Diagnostics, summary string, p path.Path) bool {
	for _, e := range d.Errors() {
		if a, ok := e.(diag.DiagnosticWithPath); ok && e.Summary() == summary && a.Path().Equal(p) {
			return true
		}
	}
	return false
}

// The server-side is_service_user filter must not hide a user whose auto
// group ID makes the selector ambiguous: with auto_groups set the read
// lists every user.
func Test_usersDataSource_ambiguityBeforeServiceFilter(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		regular := `{"id":"u1","name":"a","email":"","role":"user","status":"active","auto_groups":["Café"],"is_blocked":false,"is_service_user":false}`
		service := `{"id":"u2","name":"b","email":"","role":"user","status":"active","auto_groups":["Café"],"is_blocked":false,"is_service_user":true}`
		switch r.URL.Query().Get("service_user") {
		case "true":
			_, _ = io.WriteString(w, "["+service+"]")
		case "false":
			_, _ = io.WriteString(w, "["+regular+"]")
		default:
			_, _ = io.WriteString(w, "["+regular+","+service+"]")
		}
	}))
	defer srv.Close()
	d := &UsersDataSource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
	values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "Café")})
	config := tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}}
	d.Read(ctx, datasource.ReadRequest{Config: config}, &resp)
	if !hasAttributeError(resp.Diagnostics, "Ambiguous auto group ID", path.Root("auto_groups")) {
		t.Errorf("expected the ambiguous auto group refused on auto_groups, found %v", resp.Diagnostics)
	}
}

// An auto group ID in NetBird's ID alphabet has no other normal form: the
// server keeps filtering service users, and an ID outside it lists all.
func Test_usersDataSource_serviceFilterQuery(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		group, wantQuery string
	}{
		{"d4kfh2hm0ehc73a3fnu0", "true|true"},
		{"0b8d5a3e-6c1f-4f0e-9a4b-2f6d7c8e9a10", "true|true"},
		{"Grp", "true|true"},
		{"Café", "|false"},
		{"Kelvin", "|false"},
	} {
		t.Run(c.group, func(t *testing.T) {
			var got []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = append(got, r.URL.Query().Get("service_user")+"|"+strconv.FormatBool(r.URL.Query().Has("service_user")))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"id":"u1","name":"a","email":"","role":"user","status":"active","auto_groups":[`+strconv.Quote(c.group)+`],"is_blocked":false,"is_service_user":true}]`)
			}))
			defer srv.Close()
			d := &UsersDataSource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			var sch datasource.SchemaResponse
			d.Schema(ctx, datasource.SchemaRequest{}, &sch)
			typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			if !ok {
				t.Fatal("schema type is not an object")
			}
			values := map[string]tftypes.Value{}
			for n, at := range typ.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["is_service_user"] = tftypes.NewValue(tftypes.Bool, true)
			values["auto_groups"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, c.group)})
			config := tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
			resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}}
			d.Read(ctx, datasource.ReadRequest{Config: config}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", resp.Diagnostics)
			}
			if !slices.Equal(got, []string{c.wantQuery}) {
				t.Errorf("expected the query %s, found %v", c.wantQuery, got)
			}
			var ids []string
			resp.State.GetAttribute(ctx, path.Root("ids"), &ids)
			if !slices.Equal(ids, []string{"u1"}) {
				t.Errorf("expected [u1], found %v", ids)
			}
		})
	}
}

// Users are ordered as Terraform shows their IDs: by normal form, then by
// the stored ID.
func Test_usersAPIToTerraform_normalFormOrder(t *testing.T) {
	decomposed, composed := "é", "é"
	users := []api.User{{Id: "z"}, {Id: decomposed}, {Id: composed}, {Id: "a"}}
	var data UsersModel
	if d := usersAPIToTerraform(context.Background(), users, &data); d.HasError() {
		t.Fatalf("Expected no error diagnostics, found %d errors", d.ErrorsCount())
	}
	var ids []string
	data.Ids.ElementsAs(context.Background(), &ids, false)
	if want := []string{"a", "z", decomposed, composed}; !slices.Equal(ids, want) {
		t.Fatalf("Expected %q, found %q", want, ids)
	}
}
