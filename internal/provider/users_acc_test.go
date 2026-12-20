//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Users_DataSource checks netbird_users filtering against a live NetBird.
func Test_Users_DataSource(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	ds := "data.netbird_users." + rName

	// testUserResource creates a service user: every selector
	// it satisfies, combined, finds only it.
	allSelectors := fmt.Sprintf(`
data "netbird_users" "%[1]s" {
  name            = netbird_user.%[1]s.name
  role            = "user"
  status          = "active"
  issued          = "api"
  is_service_user = true
  is_blocked      = false
  auto_groups     = [%[2]q]
}
`, rName, e2eGroupNotAllID())
	cfg := testUserResource(rName, fmt.Sprintf("[%q]", e2eGroupNotAllID()), `false`, `user`)
	dsCase(t, cfg+allSelectors, resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(ds, "ids.#", "1"),
		resource.TestCheckResourceAttrPair(ds, "ids.0", "netbird_user."+rName, "id"),
		checkUsersAgainstAPI(ds, func(u api.User) bool { return u.Name == rName }),
	))

	// Two users behind one selector: both are returned, in ID order, each
	// with its own attributes. The group is new, so nothing else matches.
	twoUsers := fmt.Sprintf(`
resource "netbird_group" "%[1]s" {
  name = %[1]q
}

resource "netbird_user" "%[1]s_a" {
  name            = "%[1]s-a"
  is_service_user = true
  role            = "user"
  auto_groups     = [netbird_group.%[1]s.id]
}

resource "netbird_user" "%[1]s_b" {
  name            = "%[1]s-b"
  is_service_user = true
  role            = "admin"
  auto_groups     = [netbird_group.%[1]s.id]
}

data "netbird_users" "%[1]s" {
  auto_groups = [netbird_group.%[1]s.id]
  depends_on  = [netbird_user.%[1]s_a, netbird_user.%[1]s_b]
}
`, rName)
	dsCase(t, twoUsers, resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(ds, "ids.#", "2"),
		checkUsersAgainstAPI(ds, func(u api.User) bool {
			return u.Name == rName+"-a" || u.Name == rName+"-b"
		}),
	))

	// "" selects users without a name or email: a named and an unnamed
	// service user both have no email, and only the second has no name.
	emptySelectors := fmt.Sprintf(`
resource "netbird_user" "%[1]s_named" {
  name            = "%[1]s-named"
  is_service_user = true
  role            = "user"
}

resource "netbird_user" "%[1]s_unnamed" {
  is_service_user = true
  role            = "user"
}

data "netbird_users" "%[1]s" {
  email      = ""
  depends_on = [netbird_user.%[1]s_named, netbird_user.%[1]s_unnamed]
}

data "netbird_users" "%[1]s_noname" {
  name       = ""
  depends_on = [netbird_user.%[1]s_named, netbird_user.%[1]s_unnamed]
}
`, rName)
	dsNoName := "data.netbird_users." + rName + "_noname"
	dsCase(t, emptySelectors, resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckTypeSetElemAttrPair(ds, "ids.*", "netbird_user."+rName+"_named", "id"),
		resource.TestCheckTypeSetElemAttrPair(ds, "ids.*", "netbird_user."+rName+"_unnamed", "id"),
		resource.TestCheckTypeSetElemAttrPair(dsNoName, "ids.*", "netbird_user."+rName+"_unnamed", "id"),
		checkUsersAgainstAPI(ds, func(u api.User) bool { return u.Email == "" }),
		checkUsersAgainstAPI(dsNoName, func(u api.User) bool { return u.Name == "" }),
	))

	// Selectors that would match nothing or everything by mistake are refused
	// before any request: a null auto group, an empty list, a role the server
	// does not know.
	refused := func(selector, want string) resource.TestStep {
		return resource.TestStep{
			Config: fmt.Sprintf(`
data "netbird_users" "%s" {
  %s
}
`, rName, selector),
			ExpectError: regexp.MustCompile(want),
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			refused(`auto_groups = [null]`, `Null List Value`),
			refused(`auto_groups = []`, `(?s)Invalid Attribute Value.*auto_groups`),
			refused(`role = "admn"`, `(?s)Invalid Attribute Value Match.*role`),
			{
				// A read deferred to apply by depends_on is still refused at
				// plan time, before the dependency is created.
				Config: fmt.Sprintf(`
resource "netbird_group" "%[1]s" {
  name = %[1]q
}

data "netbird_users" "%[1]s" {
  depends_on = [netbird_group.%[1]s]
}
`, rName),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Missing Attribute Configuration.*At least one of these attributes must be configured`),
			},
		},
	})

	// The server filters on is_service_user itself (service_user query);
	// the account's owner is a regular user.
	regularUsers := fmt.Sprintf(`
data "netbird_users" "%s" {
  is_service_user = false
}
`, rName)
	dsCase(t, regularUsers, checkUsersAgainstAPI(ds, func(u api.User) bool { return u.IsServiceUser != nil && !*u.IsServiceUser }))

	// An email no user has is an empty result, where netbird_user fails with No match.
	missing := fmt.Sprintf(`
data "netbird_users" "%[1]s" {
  email = "%[1]s@never-created.invalid"
}
`, rName)
	// Empty lists, not null: iterating over the result must work.
	dsCaseState(t, missing,
		statecheck.ExpectKnownValue(ds, tfjsonpath.New("ids"), knownvalue.ListSizeExact(0)),
		statecheck.ExpectKnownValue(ds, tfjsonpath.New("users"), knownvalue.ListSizeExact(0)),
	)

	// A role filter returns every user the server holds with that role.
	byRole := fmt.Sprintf(`
data "netbird_users" "%s" {
  role = "owner"
}
`, rName)
	dsCase(t, byRole, checkUsersAgainstAPI(ds, func(u api.User) bool { return u.Role == "owner" }))

	// A blocked service user is found by status = "blocked" and is_blocked.
	// NetBird creates users unblocked, so the block is a second step.
	blocked := func(isBlocked bool) string {
		return fmt.Sprintf(`
resource "netbird_user" "%[1]s" {
  name            = %[1]q
  is_service_user = true
  role            = "user"
  is_blocked      = %[2]t
}

data "netbird_users" "%[1]s" {
  status     = "blocked"
  is_blocked = true
  depends_on = [netbird_user.%[1]s]
}
`, rName, isBlocked)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: blocked(false)},
			{
				Config: blocked(true),
				// last_login is known only after the update: a login between
				// plan and apply must not fail the apply.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue("netbird_user."+rName, tfjsonpath.New("last_login")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckTypeSetElemAttrPair(ds, "ids.*", "netbird_user."+rName, "id"),
					checkUsersAgainstAPI(ds, func(u api.User) bool { return string(u.Status) == "blocked" && u.IsBlocked }),
				),
			},
		},
	})

	// Every other value the selectors document is accepted through Terraform
	// and returns what the server holds, which may be nothing here.
	type selector struct {
		attr, value string
		keep        func(api.User) bool
	}
	selectors := []selector{
		{"status", "invited", func(u api.User) bool { return u.Status == api.UserStatusInvited }},
		{"issued", "integration", func(u api.User) bool { return u.Issued != nil && *u.Issued == "integration" }},
		{"issued", "", func(u api.User) bool { return u.Issued == nil || *u.Issued == "" }},
	}
	for _, sel := range selectors {
		cfg := fmt.Sprintf(`
data "netbird_users" "%s" {
  %s = %q
}
`, rName, sel.attr, sel.value)
		dsCase(t, cfg, checkUsersMatchAPI(ds, sel.keep, true))
	}

	// Every role NetBird knows (management/server/types/user.go, not the
	// validator's list) selects a user holding it: the account's owner, and
	// a service user created with each other role.
	for _, role := range []string{"owner", "admin", "user", "billing_admin", "auditor", "network_admin", "agent_network_admin", "usage_viewer"} {
		cfg := fmt.Sprintf(`
data "netbird_users" "%s" {
  role = %q
}
`, rName, role)
		keep := func(u api.User) bool { return u.Role == role }
		if role == "owner" {
			dsCase(t, cfg, checkUsersAgainstAPI(ds, keep))
			continue
		}
		id := testServiceUser(t, rName+"-"+role, role)
		dsCase(t, cfg, resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckTypeSetElemAttr(ds, "ids.*", id),
			checkUsersAgainstAPI(ds, keep),
		))
	}

	// An accepted invitation keeps a role NetBird does not know, as
	// "unknown", and an empty group ID: both select that user.
	invited := testAcceptedInvite(t, rName)
	for _, sel := range []struct {
		attr string
		keep func(api.User) bool
	}{
		{`role = "unknown"`, func(u api.User) bool { return u.Role == "unknown" }},
		{`auto_groups = [""]`, func(u api.User) bool { return slices.Contains(u.AutoGroups, "") }},
	} {
		cfg := fmt.Sprintf(`
data "netbird_users" "%s" {
  %s
}
`, rName, sel.attr)
		dsCase(t, cfg, resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckTypeSetElemAttr(ds, "ids.*", invited),
			checkUsersAgainstAPI(ds, sel.keep),
		))
	}
}

// testServiceUser creates a service user with the role and returns its ID;
// the user is deleted when the test ends.
func testServiceUser(t *testing.T, name, role string) string {
	t.Helper()
	u, err := testClient().Users.Create(context.Background(), api.UserCreateRequest{
		Name: &name, Role: role, IsServiceUser: true, AutoGroups: []string{},
	})
	if err != nil {
		t.Fatalf("create %s service user: %v", role, err)
	}
	t.Cleanup(func() {
		if err := testClient().Users.Delete(context.Background(), u.Id); err != nil {
			t.Errorf("delete %s service user: %v", role, err)
		}
	})
	return u.Id
}

// testAcceptedInvite invites a user with a role NetBird does not know and an
// empty group ID, accepts the invitation and returns the user's ID; the user
// is deleted when the test ends. Invitations need the embedded identity
// provider, which the acceptance setup runs.
func testAcceptedInvite(t *testing.T, name string) string {
	t.Helper()
	ctx := context.Background()
	email := strings.ToLower(name) + "@example.com"
	inv, err := testClient().Users.CreateInvite(ctx, api.PostApiUsersInvitesJSONRequestBody{
		Name: name, Email: email, Role: "nosuchrole", AutoGroups: []string{""},
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	// Whatever fails below, neither the user nor a pending invitation stays.
	var id string
	t.Cleanup(func() {
		ctx := context.Background()
		if id == "" {
			id = invitedUserID(t, email)
		}
		if id != "" {
			if err := testClient().Users.Delete(ctx, id); err != nil {
				t.Errorf("delete invited user: %v", err)
			}
			return
		}
		// An accepted invitation is gone already; anything else is left over.
		if err := testClient().Users.DeleteInvite(ctx, inv.Id); err != nil && !strings.Contains(err.Error(), "not found") {
			t.Errorf("delete invitation: %v", err)
		}
	})
	if inv.InviteToken == nil {
		t.Fatal("the invite came back without a token")
	}
	// The token is in the request URL; an error must not carry it into the log.
	token := *inv.InviteToken
	if _, err := testClient().Users.AcceptInvite(ctx, token, api.PostApiUsersInvitesTokenAcceptJSONRequestBody{Password: "Passw0rd!x"}); err != nil {
		t.Fatalf("accept invite: %s", strings.ReplaceAll(err.Error(), token, "<token>"))
	}
	id = invitedUserID(t, email)
	if id == "" {
		t.Fatalf("the accepted invite for %s is not listed", email)
	}
	return id
}

// invitedUserID is the ID of the user with this email, or "" if none.
func invitedUserID(t *testing.T, email string) string {
	t.Helper()
	users, err := testClient().Users.List(context.Background())
	if err != nil {
		t.Errorf("list users: %v", err)
		return ""
	}
	for _, u := range users {
		if u.Email == email {
			return u.Id
		}
	}
	return ""
}

// checkUsersAgainstAPI asserts the data source returned exactly the API users
// keep selects, sorted by ID, with every attribute mapped from the API value.
// At least one user must match, or the case tests nothing.
func checkUsersAgainstAPI(ds string, keep func(api.User) bool) resource.TestCheckFunc {
	return checkUsersMatchAPI(ds, keep, false)
}

// checkUsersMatchAPI is checkUsersAgainstAPI; with allowNone, no match is
// an empty result rather than an error.
func checkUsersMatchAPI(ds string, keep func(api.User) bool, allowNone bool) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		users, err := testClient().Users.List(context.Background())
		if err != nil {
			return fmt.Errorf("list users: %w", err)
		}
		var want []api.User
		for _, u := range users {
			if keep(u) {
				want = append(want, u)
			}
		}
		if len(want) == 0 && !allowNone {
			return fmt.Errorf("no API user matches, the case tests nothing")
		}
		// Only this endpoint reports permissions, for the caller.
		me, err := testClient().Users.Current(context.Background())
		if err != nil {
			return fmt.Errorf("read the current user: %w", err)
		}
		// The data source lists users by ID; auto groups are compared as a set.
		slices.SortFunc(want, func(a, b api.User) int { return strings.Compare(a.Id, b.Id) })
		checks := []resource.TestCheckFunc{
			resource.TestCheckResourceAttr(ds, "ids.#", strconv.Itoa(len(want))),
			resource.TestCheckResourceAttr(ds, "users.#", strconv.Itoa(len(want))),
		}
		for i, u := range want {
			p := fmt.Sprintf("users.%d.", i)
			var lastLogin *string
			if u.LastLogin != nil {
				v := u.LastLogin.Format(time.RFC3339Nano)
				lastLogin = &v
			}
			checks = append(checks,
				resource.TestCheckResourceAttr(ds, fmt.Sprintf("ids.%d", i), u.Id),
				resource.TestCheckResourceAttr(ds, p+"id", u.Id),
				resource.TestCheckResourceAttr(ds, p+"name", u.Name),
				resource.TestCheckResourceAttr(ds, p+"email", u.Email),
				resource.TestCheckResourceAttr(ds, p+"role", u.Role),
				resource.TestCheckResourceAttr(ds, p+"status", string(u.Status)),
				resource.TestCheckResourceAttr(ds, p+"is_blocked", strconv.FormatBool(u.IsBlocked)),
				resource.TestCheckResourceAttr(ds, p+"auto_groups.#", strconv.Itoa(len(u.AutoGroups))),
				checkOptionalAttr(ds, p+"last_login", lastLogin),
				checkOptionalAttr(ds, p+"issued", u.Issued),
				checkOptionalAttr(ds, p+"is_current", boolString(u.IsCurrent)),
				checkOptionalAttr(ds, p+"is_service_user", boolString(u.IsServiceUser)),
				checkOptionalAttr(ds, p+"idp_id", u.IdpId),
				resource.TestCheckResourceAttr(ds, p+"pending_approval", strconv.FormatBool(u.PendingApproval)),
			)
			if u.Id == me.Id {
				checks = append(checks, checkPermissions(ds, p+"permissions.", me.Permissions))
			} else {
				checks = append(checks, resource.TestCheckNoResourceAttr(ds, p+"permissions.is_restricted"))
			}
			for _, g := range u.AutoGroups {
				checks = append(checks, resource.TestCheckTypeSetElemAttr(ds, p+"auto_groups.*", g))
			}
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)(s)
	}
}

// checkPermissions expects the permissions under prefix to be exactly want,
// which must not be empty: an empty want would let the check pass on nothing.
func checkPermissions(ds, prefix string, want *api.UserPermissions) resource.TestCheckFunc {
	if want == nil || len(want.Modules) == 0 {
		return func(*terraform.State) error { return fmt.Errorf("the server reports no permissions to compare") }
	}
	checks := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(ds, prefix+"is_restricted", strconv.FormatBool(want.IsRestricted)),
		resource.TestCheckResourceAttr(ds, prefix+"modules.%", strconv.Itoa(len(want.Modules))),
	}
	for module, ops := range want.Modules {
		checks = append(checks, resource.TestCheckResourceAttr(ds, prefix+"modules."+module+".%", strconv.Itoa(len(ops))))
		for op, allowed := range ops {
			checks = append(checks, resource.TestCheckResourceAttr(ds, prefix+"modules."+module+"."+op, strconv.FormatBool(allowed)))
		}
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// checkOptionalAttr expects key to equal *want, or to be null when want is nil.
func checkOptionalAttr(ds, key string, want *string) resource.TestCheckFunc {
	if want == nil {
		return resource.TestCheckNoResourceAttr(ds, key)
	}
	return resource.TestCheckResourceAttr(ds, key, *want)
}

// boolString formats an optional bool, keeping nil as nil.
func boolString(b *bool) *string {
	if b == nil {
		return nil
	}
	v := strconv.FormatBool(*b)
	return &v
}

// The log tail leaves invitation tokens out, also from a URL the log cuts
// off before its end.
func Test_logTailRedactsInviteTokens(t *testing.T) {
	log := "POST /api/users/invites/nbi_Secret-1/accept 400\nPOST /api/users/invites/nbi_Secret-2"
	got := logTail(log, 10)
	if strings.Contains(got, "Secret") {
		t.Fatalf("expected the tokens redacted, found %q", got)
	}
	if !strings.Contains(got, "/api/users/invites/<redacted>/accept 400") {
		t.Fatalf("expected the rest of the line kept, found %q", got)
	}
}

// The log tail leaves out the hash the server logs for an unknown PAT, also
// from a log the harness cut off right after it.
func Test_logTailRedactsPATHashes(t *testing.T) {
	log := `level=debug msg="Error when validating PAT: invalid Token: PAT: Secret+hash/1= not found"` +
		"\nlevel=debug msg=\"Error when validating PAT: invalid Token: PAT: Secret+hash/2="
	got := logTail(log, 10)
	if strings.Contains(got, "Secret") || !strings.Contains(got, "PAT: <redacted> not found") {
		t.Fatalf("expected the hashes redacted and the rest kept, found %q", got)
	}
}

// last_login keeps its fractional seconds through a create, an update and
// the refreshes after them. The deployment's service users never log in, so
// a server stand-in supplies the timestamps.
func Test_User_LastLoginFractional(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	const created, updated = "2026-01-02T03:04:05.123456789Z", "2026-01-02T03:04:06.5Z"
	var mu sync.Mutex
	exists, blocked, lastLogin := false, false, created
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user := func() string {
			return fmt.Sprintf(`{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":[],`+
				`"is_blocked":%t,"is_current":false,"is_service_user":true,"issued":"api","last_login":%q}`, blocked, lastLogin)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/users":
			exists = true
			_, _ = io.WriteString(w, user())
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			if !exists {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, "["+user()+"]")
		case r.Method == http.MethodPut && r.URL.Path == "/api/users/u1":
			var body api.UserRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			blocked, lastLogin = body.IsBlocked, updated
			_, _ = io.WriteString(w, user())
		case r.Method == http.MethodDelete && r.URL.Path == "/api/users/u1":
			exists = false
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
	}))
	defer srv.Close()
	config := func(isBlocked bool) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "netbird_user" "ci" {
  name            = "ci"
  is_service_user = true
  is_blocked      = %t
}
`, srv.URL, isBlocked)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if exists {
				return fmt.Errorf("the destroy did not delete the user")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config(false),
				Check:  resource.TestCheckResourceAttr("netbird_user.ci", "last_login", created),
			},
			{
				Config: config(true),
				Check:  resource.TestCheckResourceAttr("netbird_user.ci", "last_login", updated),
			},
			{
				// A read keeps the fractions too.
				ResourceName:      "netbird_user.ci",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// An invited user is selected by status = "invited" through a Terraform
// read. The embedded identity provider lists every user as active, so a
// server stand-in reports one invited and one active user.
func Test_Users_InvitedStatus(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet || r.URL.Path != "/api/users" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"unexpected","code":400}`)
			return
		}
		_, _ = io.WriteString(w, `[`+
			`{"id":"u-active","name":"a","email":"a@example.com","role":"user","status":"active","auto_groups":[],"is_blocked":false,"is_service_user":false,"issued":"api"},`+
			`{"id":"u-invited","name":"i","email":"i@example.com","role":"user","status":"invited","auto_groups":[],"is_blocked":false,"is_service_user":false,"issued":"api"}]`)
	}))
	defer srv.Close()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

data "netbird_users" "invited" {
  status = "invited"
}
`, srv.URL),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.netbird_users.invited", "ids.#", "1"),
					resource.TestCheckResourceAttr("data.netbird_users.invited", "ids.0", "u-invited"),
					resource.TestCheckResourceAttr("data.netbird_users.invited", "users.0.status", "invited"),
				),
			},
		},
	})
}
