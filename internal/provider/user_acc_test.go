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
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_User_Create(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	var createdID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testCheckAbsentFromList(testClient().Users.List,
			func(u api.User) string { return u.Id }, &createdID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testUserResource(rName, fmt.Sprintf("[%q]", e2eGroupNotAllID()), `false`, `user`),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					resource.TestCheckResourceAttr(rNameFull, "is_service_user", "true"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.0", e2eGroupNotAllID()),
					resource.TestCheckResourceAttr(rNameFull, "is_blocked", "false"),
					resource.TestCheckResourceAttr(rNameFull, "role", "user"),
					// A service user has no identity provider, and NetBird
					// reports permissions for the caller only.
					resource.TestCheckNoResourceAttr(rNameFull, "idp_id"),
					resource.TestCheckResourceAttr(rNameFull, "pending_approval", "false"),
					resource.TestCheckNoResourceAttr(rNameFull, "permissions.is_restricted"),
					func(s *terraform.State) error {
						uID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						users, err := testClient().Users.List(context.Background())
						if err != nil {
							return err
						}
						var user *api.User
						for _, u := range users {
							if u.Id == uID {
								user = &u
							}
						}
						if user == nil {
							return fmt.Errorf("User not found")
						}
						// IsServiceUser is an optional *bool, so a server that
						// omits it would panic the dereference below rather than
						// failing the assertion.
						if user.IsServiceUser == nil {
							return fmt.Errorf("User %s has no is_service_user on management server", uID)
						}
						return matchPairs(map[string][]any{
							"name":             {rName, user.Name},
							"is_service_user":  {true, *user.IsServiceUser},
							"auto_groups.#":    {int(1), len(user.AutoGroups)},
							"auto_groups.0":    {e2eGroupNotAllID(), user.AutoGroups[0]},
							"is_blocked":       {false, user.IsBlocked},
							"role":             {"user", user.Role},
							"idp_id":           {nil, user.IdpId},
							"pending_approval": {false, user.PendingApproval},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
		},
	})
}

// Users are always created as service users: inviting a regular user needs an
// IdP that can deliver the invitation, which a self-hosted test deployment has
// no way to satisfy.

func testUserResource(rName, groups, blocked, role string) string {
	return fmt.Sprintf(`resource "netbird_user" "%s" {
	name            = "%s"
  is_service_user = true
  auto_groups     = %s
  is_blocked      = %s
  role            = "%s"
}`, rName, rName, groups, blocked, role)
}

// Test_User_ServiceUserNameAndKind: the API does not change a user's name,
// email or kind, so changes are refused at plan time, or at apply for a value
// known only then; is_service_user left out keeps what the user is.
func Test_User_ServiceUserNameAndKind(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	var createdID string
	config := func(name, extra string) string {
		return fmt.Sprintf(`resource "netbird_user" %q {
  name = %q
  role = "user"
  %s
}`, rName, name, extra)
	}
	// fromApply sets the name from a value Terraform knows only at apply.
	fromApply := func(name, role string) string {
		return fmt.Sprintf(`resource "terraform_data" "name" {
  input = %q
}

resource "netbird_user" %q {
  name            = terraform_data.name.output
  role            = %q
  is_service_user = true
}`, name, rName, role)
	}
	roleOnServer := func(want string) error {
		users, err := testClient().Users.List(context.Background())
		if err != nil {
			return err
		}
		for _, u := range users {
			if u.Id == createdID {
				if u.Name != rName || u.Role != want {
					return fmt.Errorf("user %s on the server: expected %s with role %s, found %s with role %s", createdID, rName, want, u.Name, u.Role)
				}
				return nil
			}
		}
		return fmt.Errorf("user %s is not on the server", createdID)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config(rName, "is_service_user = true"),
				Check:  testRecordID(rNameFull, &createdID),
			},
			{
				// Left out, the user stays a service user.
				Config:   config(rName, ""),
				PlanOnly: true,
			},
			{
				PlanOnly:    true,
				Config:      config(rName, `email = "someone@example.com"`),
				ExpectError: regexp.MustCompile(`Email cannot be changed`),
			},
			{
				// NetBird does not rename users: refused at plan time.
				PlanOnly:    true,
				Config:      config(rName+"-renamed", "is_service_user = true"),
				ExpectError: regexp.MustCompile(`Name cannot be changed`),
			},
			{
				PlanOnly:    true,
				Config:      config(rName, "is_service_user = false\n  email = \"someone@example.com\""),
				ExpectError: regexp.MustCompile(`User kind cannot be changed`),
			},
			{
				// A name known only at apply that resolves to the current one
				// applies, with the role change next to it.
				Config: fromApply(rName, "auditor"),
				Check:  func(*terraform.State) error { return roleOnServer("auditor") },
			},
			{
				// One that resolves to another name is refused at apply,
				// before anything is written (the role change too).
				Config:      fromApply(rName+"-renamed", "network_admin"),
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*Name cannot be changed`),
			},
			{
				PreConfig: func() {
					if err := roleOnServer("auditor"); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(rName, "is_service_user = true"),
				Check:  func(*terraform.State) error { return roleOnServer("user") },
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// An import block with the kind left out plans the import and
				// nothing else.
				Config:          config(rName, ""),
				ResourceName:    rNameFull,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop),
				}},
			},
		},
	})
}

// Test_User_CreateChecks: a new user is planned as the create will make it,
// and one the create cannot make as configured is refused at plan time. No
// step applies, so no invitation is sent.
func Test_User_CreateChecks(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	config := func(body string) string {
		return fmt.Sprintf(`resource "netbird_user" %q {
  name = %q
  %s
}`, rName, rName, body)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Left out, the kind is planned as a regular user.
				Config:             config(`email = "` + rName + `@example.com"`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
				ConfigPlanChecks: resource.ConfigPlanChecks{PostApplyPreRefresh: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionCreate),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("is_service_user"), knownvalue.Bool(false)),
				}},
			},
			{Config: config(`email = "` + rName + `@example.com"` + "\n  is_blocked = true"), PlanOnly: true, ExpectError: regexp.MustCompile(`Cannot create a blocked user`)},
			{Config: config("is_service_user = true\n  role = \"owner\""), PlanOnly: true, ExpectError: regexp.MustCompile(`Cannot create an owner`)},
			{Config: config("is_service_user = true\n  email = \"" + rName + "@example.com\""), PlanOnly: true, ExpectError: regexp.MustCompile(`Service users have no email`)},
			{Config: config(""), PlanOnly: true, ExpectError: regexp.MustCompile(`Name and email required`)},
			{
				// The kind known only at apply, an email and no name: neither
				// kind can be created.
				Config: fmt.Sprintf(`resource "terraform_data" "kind" {
  input = false
}

resource "netbird_user" %q {
  email           = %q
  is_service_user = terraform_data.kind.output
}`, rName, rName+"@example.com"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Name and email required`),
			},
			{
				// A block flag known only at apply passes the plan; the create
				// refuses it before sending anything, so no user is left.
				Config: fmt.Sprintf(`resource "terraform_data" "blocked" {
  input = true
}

resource "netbird_user" %q {
  name            = %q
  is_service_user = true
  is_blocked      = terraform_data.blocked.output
}`, rName, rName),
				ExpectError: regexp.MustCompile(`(?s)Error running apply.*Cannot create a blocked user`),
			},
			{
				PreConfig: func() {
					users, err := testClient().Users.List(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					for _, u := range users {
						if u.Name == rName {
							t.Fatalf("user %s (%s) was created although the create was refused", rName, u.Id)
						}
					}
				},
				Config:             config(`email = "` + rName + `@example.com"`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// An invitation with an email but no name.
				Config:      fmt.Sprintf("resource \"netbird_user\" %q {\n  email = %q\n}", rName, rName+"@example.com"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Name and email required`),
			},
		},
	})
}

// Test_User_ImportKeepsRoleAndGroups: an import with role and auto_groups
// left out adopts the user's values. Defaults applied to an existing user
// would demote this admin and clear its groups.
func Test_User_ImportKeepsRoleAndGroups(t *testing.T) {
	testE2E(t)
	testEnsureManagementRunning(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	name := rName
	created, err := testClient().Users.Create(context.Background(), api.UserCreateRequest{
		Name: &name, Role: "admin", IsServiceUser: true, AutoGroups: []string{e2eGroupNotAllID()},
	})
	if err != nil {
		t.Fatalf("create the user to import: %v", err)
	}
	createdID := created.Id
	t.Cleanup(func() { _ = testClient().Users.Delete(context.Background(), createdID) })
	config := fmt.Sprintf(`resource "netbird_user" %q {}`, rName)
	imported := fmt.Sprintf(`
import {
  to = netbird_user.%s
  id = %q
}
`, rName, createdID) + config
	// onServer checks the user's role and groups as NetBird has them.
	onServer := func(role string, groups ...string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			users, err := testClient().Users.List(context.Background())
			if err != nil {
				return err
			}
			for _, u := range users {
				if u.Id == createdID {
					if u.Role != role || !slices.Equal(u.AutoGroups, groups) {
						return fmt.Errorf("expected role %s and auto groups %v on the server, found role %s and %v", role, groups, u.Role, u.AutoGroups)
					}
					return nil
				}
			}
			return fmt.Errorf("user %s is not on the server", createdID)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, &createdID),
		Steps: []resource.TestStep{
			{
				// Imported under an empty configuration: nothing to change.
				Config: imported,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionNoop),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("role"), knownvalue.StringExact("admin")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "role", "admin"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					onServer("admin", e2eGroupNotAllID()),
				),
			},
			{
				// Managed with the same configuration: still nothing to change.
				Config:           config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check:            onServer("admin", e2eGroupNotAllID()),
			},
			{
				// A service user cannot become an owner.
				Config:      fmt.Sprintf(`resource "netbird_user" %q { role = "owner" }`, rName),
				ExpectError: regexp.MustCompile(`A service user cannot be an owner`),
			},
			{
				// Blocking alone keeps the role and groups the configuration
				// leaves out.
				Config: fmt.Sprintf(`resource "netbird_user" %q { is_blocked = true }`, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "id", createdID),
					resource.TestCheckResourceAttr(rNameFull, "role", "admin"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "1"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.0", e2eGroupNotAllID()),
					resource.TestCheckResourceAttr(rNameFull, "is_blocked", "true"),
					onServer("admin", e2eGroupNotAllID()),
					func(*terraform.State) error {
						users, err := testClient().Users.List(context.Background())
						if err != nil {
							return err
						}
						for _, u := range users {
							if u.Id == createdID && !u.IsBlocked {
								return fmt.Errorf("expected user %s blocked on the server", createdID)
							}
						}
						return nil
					},
				),
			},
			{
				// The groups change on the server after a plan that changes only
				// the role: the apply writes nothing, so the outside change and
				// the role survive.
				Config: fmt.Sprintf(`resource "netbird_user" %q { role = "user" }`, rName),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull), userChangedOutside{id: createdID, role: "admin", groups: []string{}, blocked: true},
				}},
				ExpectError: regexp.MustCompile(`(?s)User changed after the plan.*- auto_groups`),
			},
			{
				Config:           config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: resource.ComposeAggregateTestCheckFunc(
					onServer("admin"),
					resource.TestCheckResourceAttr(rNameFull, "is_blocked", "true"),
				),
			},
		},
	})
}

// userChangedOutside changes a user's role and groups through the API, as an
// operator would between plan and apply.
type userChangedOutside struct {
	id, role string
	groups   []string
	blocked  bool
}

func (c userChangedOutside) CheckPlan(ctx context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	_, resp.Error = testClient().Users.Update(ctx, c.id, api.UserRequest{Role: c.role, AutoGroups: c.groups, IsBlocked: c.blocked})
}

// Test_User_RegularUserDefaultKind: with is_service_user left out, a new user
// is created as a regular user. The harness's embedded identity provider
// creates the local account, so the invitation applies here.
func Test_User_RegularUserDefaultKind(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	var createdID string
	config := func(email, role string) string {
		return fmt.Sprintf(`resource "netbird_user" %q {
  name  = %q
  email = %q
  role  = %q
}`, rName, rName, email, role)
	}
	email := rName + "@example.com"
	// onServer checks the user NetBird holds: still the one created, with
	// its email and role.
	onServer := func(*terraform.State) error {
		users, err := testClient().Users.List(context.Background())
		if err != nil {
			return err
		}
		for _, u := range users {
			if u.Id == createdID {
				if u.IsServiceUser == nil || *u.IsServiceUser || u.Role != "user" || u.Email != email {
					return fmt.Errorf("expected a regular user with role user and email %s, found %+v", email, u)
				}
				return nil
			}
		}
		return fmt.Errorf("user %s is not on the server", createdID)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, &createdID),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`resource "netbird_user" %q {
  name  = %q
  email = %q
}`, rName, rName, email),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "is_service_user", "false"),
					resource.TestCheckResourceAttr(rNameFull, "role", "user"),
					resource.TestCheckResourceAttr(rNameFull, "auto_groups.#", "0"),
					// Known right after the create, though its answer
					// leaves it out: the embedded identity provider's
					// connector, as the listing reports it.
					resource.TestCheckResourceAttr(rNameFull, "idp_id", "local"),
					onServer,
				),
			},
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true},
			{
				// NetBird cannot change an email: the change is refused with
				// the role change beside it, and nothing is written.
				Config:      config(rName+"-new@example.com", "admin"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile("Email cannot be changed"),
			},
			{
				PreConfig: func() {
					if err := onServer(nil); err != nil {
						t.Fatal(err)
					}
				},
				Config: config(email, "user"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr(rNameFull, "id", &createdID),
					onServer,
				),
			},
		},
	})
}

// Test_User_NullAutoGroup: a null auto group is refused at plan time,
// before anything is sent.
func Test_User_NullAutoGroup(t *testing.T) {
	testE2E(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `resource "netbird_user" "null_group" {
  name            = "null-group"
  is_service_user = true
  auto_groups     = [null]
}`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)Null List Value.*auto_groups`),
			},
		},
	})
}

// Test_User_NewerRoles: the roles NetBird added after the first six are
// accepted, created and changed, and read back.
func Test_User_NewerRoles(t *testing.T) {
	testE2E(t)
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_user." + rName
	var createdID string
	config := func(role string) string {
		return fmt.Sprintf(`resource "netbird_user" %q {
  name            = %q
  is_service_user = true
  role            = %q
}`, rName, rName, role)
	}
	onServer := func(role string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			users, err := testClient().Users.List(context.Background())
			if err != nil {
				return err
			}
			for _, u := range users {
				if u.Id == createdID {
					if u.Role != role {
						return fmt.Errorf("expected role %s on the server, found %s", role, u.Role)
					}
					return nil
				}
			}
			return fmt.Errorf("user %s is not on the server", createdID)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckAbsentFromList(testClient().Users.List, func(u api.User) string { return u.Id }, &createdID),
		Steps: []resource.TestStep{
			{
				Config: config("usage_viewer"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(rNameFull, &createdID),
					resource.TestCheckResourceAttr(rNameFull, "role", "usage_viewer"),
					onServer("usage_viewer"),
				),
			},
			{
				Config:           config("agent_network_admin"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(rNameFull)}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "role", "agent_network_admin"),
					onServer("agent_network_admin"),
				),
			},
		},
	})
}

// Blocking the account owner is refused at plan time; the owner is imported
// for the plan only, so nothing is applied.
func Test_User_OwnerCannotBeBlocked(t *testing.T) {
	testE2E(t)
	testEnsureManagementRunning(t)
	users, err := testClient().Users.List(context.Background())
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	ownerID := ""
	for _, u := range users {
		if u.Role == "owner" && !u.IsBlocked {
			ownerID = u.Id
		}
	}
	if ownerID == "" {
		t.Fatal("the deployment has no unblocked owner")
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
import {
  to = netbird_user.owner
  id = %q
}

resource "netbird_user" "owner" {
  is_blocked = true
}
`, ownerID),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`The owner cannot be blocked`),
			},
		},
	})
}

// A user imported while NetBird does not report its block flag (#112) has
// it null; configuring is_blocked = false alone plans an update, which
// sends the configured flag and keeps it as sent, and the data source reads
// the flag and status as null too. An external identity provider is needed for
// that, so a server stand-in reports the user as NetBird's fallback does.
func Test_User_UnreportedBlockFlag(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	var mu sync.Mutex
	var writes []string
	deleted := false
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/api/users" {
			if deleted {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			// The fallback: no issue method, unblocked, active.
			_, _ = io.WriteString(w, `[{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":[],`+
				`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"","last_login":"0001-01-01T00:00:00Z"}]`)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/api/users/u1" {
			deleted = true
			_, _ = io.WriteString(w, `{}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		writes = append(writes, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(b)))
		if r.Method == http.MethodPut && r.URL.Path == "/api/users/u1" {
			// The answer comes from the same incomplete listing.
			_, _ = io.WriteString(w, `{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":[],`+
				`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"","last_login":"0001-01-01T00:00:00Z"}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"unexpected","code":400}`)
	}))
	defer srv.Close()
	provider := fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

data "netbird_user" "ci" {
  id = "u1"
}
`, srv.URL)
	user := provider + `
resource "netbird_user" "ci" {
  is_service_user = true
  is_blocked      = false
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if !deleted {
				return fmt.Errorf("the destroy did not delete the user")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: provider,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("data.netbird_user.ci", "is_blocked"),
					resource.TestCheckNoResourceAttr("data.netbird_user.ci", "status"),
				),
			},
			{
				Config:             user,
				ResourceName:       "netbird_user.ci",
				ImportState:        true,
				ImportStateId:      "u1",
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected one imported user, found %d", len(states))
					}
					if v, ok := states[0].Attributes["is_blocked"]; ok && v != "" {
						return fmt.Errorf("expected is_blocked null after the import, found %q", v)
					}
					return nil
				},
			},
			{
				Config: user,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("netbird_user.ci", plancheck.ResourceActionUpdate),
				}},
				// The next read leaves the flag out again (#112).
				ExpectNonEmptyPlan: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_user.ci", "is_blocked", "false"),
					func(*terraform.State) error {
						mu.Lock()
						defer mu.Unlock()
						want := []string{`PUT /api/users/u1 {"auto_groups":[],"is_blocked":false,"role":"user"}`}
						if !slices.Equal(writes, want) {
							return fmt.Errorf("expected %v, found %v", want, writes)
						}
						return nil
					},
				),
			},
			{
				// The flag is unreported again on the next read, so the
				// configured one is planned again; the destroy that follows
				// deletes the user.
				Config:             user,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// A saved plan keeps a block flag ignore_changes took from the last read,
// against a configured other one. When NetBird stops reporting the flag
// before the apply (#112), the user may have been blocked since: the
// update is refused and nothing is written.
func Test_User_IgnoredBlockFlagUnreportedAtApply(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	var mu sync.Mutex
	var writes []string
	unreported, deleted := false, false
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			switch {
			case deleted:
				_, _ = io.WriteString(w, `[]`)
			case unreported:
				// Blocked meanwhile, and listed with the fallback.
				_, _ = io.WriteString(w, `[{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":[],`+
					`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"","last_login":"0001-01-01T00:00:00Z"}]`)
			default:
				_, _ = io.WriteString(w, `[{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":[],`+
					`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"api","last_login":"0001-01-01T00:00:00Z"}]`)
			}
		case r.Method == http.MethodDelete && r.URL.Path == "/api/users/u1":
			deleted = true
			_, _ = io.WriteString(w, `{}`)
		default:
			writes = append(writes, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"unexpected","code":400}`)
		}
	}))
	defer srv.Close()
	config := func(role string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "netbird_user" "ci" {
  is_service_user = true
  role            = %q
  is_blocked      = true
  lifecycle {
    ignore_changes = [is_blocked]
  }
}
`, srv.URL, role)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if !deleted {
				return fmt.Errorf("the destroy did not delete the user")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:             config("user"),
				ResourceName:       "netbird_user.ci",
				ImportState:        true,
				ImportStateId:      "u1",
				ImportStatePersist: true,
			},
			{
				Config: config("admin"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("netbird_user.ci", plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue("netbird_user.ci", tfjsonpath.New("is_blocked"), knownvalue.Bool(false)),
					stopReportingBlock{func() {
						mu.Lock()
						defer mu.Unlock()
						unreported = true
					}},
				}},
				ExpectError: regexp.MustCompile(`User not fully reported`),
			},
			{
				PreConfig: func() {
					mu.Lock()
					defer mu.Unlock()
					if len(writes) != 0 {
						t.Fatalf("expected no write, found %v", writes)
					}
				},
				Config:             config("admin"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// userStandIn is a server stand-in for one service user u1: it lists the
// user as the JSON userJSON returns, records every write, and answers a
// PUT through put (nil refuses it). The returned check fails unless the
// destroy deleted the user.
func userStandIn(t *testing.T, userJSON func() string, put func(api.UserRequest) string) (*httptest.Server, func() []string, *sync.Mutex, resource.TestCheckFunc) {
	var mu sync.Mutex
	var writes []string
	deleted := false
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			if deleted {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, "["+userJSON()+"]")
		case r.Method == http.MethodDelete && r.URL.Path == "/api/users/u1":
			deleted = true
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/users/u1" && put != nil:
			b, _ := io.ReadAll(r.Body)
			writes = append(writes, "PUT "+strings.TrimSpace(string(b)))
			var body api.UserRequest
			if err := json.Unmarshal(b, &body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, put(body))
		default:
			writes = append(writes, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"unexpected","code":400}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(writes)
		}, &mu, func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if !deleted {
				return fmt.Errorf("the destroy did not delete the user")
			}
			return nil
		}
}

// ignore_changes on one auto group keeps it from the last read in the plan.
// When the server changes that group after the plan, the saved plan would
// write the old one back: the update is refused and nothing is written.
func Test_User_PartlyIgnoredGroupsChangedAfterPlan(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	first := "g1"
	srv, writes, srvMu, gone := userStandIn(t, func() string {
		return `{"id":"u1","email":"","name":"ci","role":"user","status":"active","auto_groups":["` + first + `","g2"],` +
			`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"api","last_login":"0001-01-01T00:00:00Z"}`
	}, nil)
	config := func(groups string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "netbird_user" "ci" {
  is_service_user = true
  auto_groups     = %s
  lifecycle {
    ignore_changes = [auto_groups[0]]
  }
}
`, srv.URL, groups)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             gone,
		Steps: []resource.TestStep{
			{
				Config:             config(`["g1", "g2"]`),
				ResourceName:       "netbird_user.ci",
				ImportState:        true,
				ImportStateId:      "u1",
				ImportStatePersist: true,
			},
			{
				Config: config(`["g9", "g4"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectKnownValue("netbird_user.ci", tfjsonpath.New("auto_groups"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("g1"), knownvalue.StringExact("g4")})),
					stopReportingBlock{func() {
						srvMu.Lock()
						defer srvMu.Unlock()
						first = "g0"
					}},
				}},
				ExpectError: regexp.MustCompile(`User changed after the plan`),
			},
			{
				PreConfig: func() {
					if w := writes(); len(w) != 0 {
						t.Fatalf("expected no write, found %v", w)
					}
				},
				Config:             config(`["g9", "g4"]`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// A regular user NetBird holds with the role "unknown" (from an accepted
// invitation with a role it does not know): an update that leaves role out
// is refused before anything is written, and configuring a supported role
// fixes the user.
func Test_User_UnknownRoleFixedByConfiguring(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	role, blocked := "unknown", false
	user := func() string {
		return fmt.Sprintf(`{"id":"u1","email":"alice@example.com","name":"Alice","role":%q,"status":"active","auto_groups":[],`+
			`"is_blocked":%t,"is_current":false,"is_service_user":false,"issued":"api","last_login":"0001-01-01T00:00:00Z"}`, role, blocked)
	}
	srv, writes, _, gone := userStandIn(t, user, func(body api.UserRequest) string {
		role, blocked = body.Role, body.IsBlocked
		return user()
	})
	config := func(attrs string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "netbird_user" "ci" {
  %s
}
`, srv.URL, attrs)
	}
	var id string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             gone,
		Steps: []resource.TestStep{
			{
				Config:             config(``),
				ResourceName:       "netbird_user.ci",
				ImportState:        true,
				ImportStateId:      "u1",
				ImportStatePersist: true,
			},
			{
				Config:      config(`is_blocked = true`),
				ExpectError: regexp.MustCompile(`Role not accepted by NetBird`),
			},
			{
				PreConfig: func() {
					if w := writes(); len(w) != 0 {
						t.Fatalf("expected no write, found %v", w)
					}
				},
				Config: config("is_blocked = true\n  role = \"user\""),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID("netbird_user.ci", &id),
					resource.TestCheckResourceAttr("netbird_user.ci", "id", "u1"),
					resource.TestCheckResourceAttr("netbird_user.ci", "role", "user"),
					resource.TestCheckResourceAttr("netbird_user.ci", "is_blocked", "true"),
					func(*terraform.State) error {
						want := []string{`PUT {"auto_groups":[],"is_blocked":true,"role":"user"}`}
						if w := writes(); !slices.Equal(w, want) {
							return fmt.Errorf("expected %v, found %v", want, w)
						}
						return nil
					},
				),
			},
		},
	})
}

// stopReportingBlock switches the server stand-in between plan and apply.
type stopReportingBlock struct{ switchOver func() }

func (c stopReportingBlock) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	c.switchOver()
}

// The caller can change its groups while NetBird does not report its
// profile (#112): the name, email and issue method it read empty are known
// only after the update, whose answer can report them again.
func Test_User_CallerProfileReappears(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	// Reported or not when planned, the answer to the update reports the
	// profile as the identity provider now has it.
	for name, before := range map[string]string{"unreported before": "", "renamed since": "Al"} {
		t.Run(name, func(t *testing.T) { testCallerProfileChanges(t, before) })
	}
}

func testCallerProfileChanges(t *testing.T, before string) {
	var mu sync.Mutex
	groups, reported, deleteSent := `[]`, false, false
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user := func() string {
			name, email, issued := "", "", ""
			if before != "" {
				name, email, issued = before, "al@example.com", "api"
			}
			if reported {
				name, email, issued = "Alice", "alice@example.com", "api"
			}
			return fmt.Sprintf(`{"id":"u1","email":%q,"name":%q,"role":"admin","status":"active","auto_groups":%s,`+
				`"is_blocked":false,"is_current":true,"is_service_user":false,"issued":%q,"last_login":"0001-01-01T00:00:00Z"}`, email, name, groups, issued)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			_, _ = io.WriteString(w, "["+user()+"]")
		case r.Method == http.MethodGet && r.URL.Path == "/api/users/current":
			// Only this endpoint reports permissions.
			u := strings.TrimSuffix(user(), "}") + `,"permissions":{"is_restricted":false,"modules":{"peers":{"read":true,"delete":false}}}}`
			_, _ = io.WriteString(w, u)
		case r.Method == http.MethodPut && r.URL.Path == "/api/users/u1":
			var body api.UserRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			b, _ := json.Marshal(body.AutoGroups)
			groups, reported = string(b), true // the identity provider answers again
			_, _ = io.WriteString(w, user())
		case r.Method == http.MethodDelete && r.URL.Path == "/api/users/u1":
			// NetBird refuses to delete the caller and keeps it.
			deleteSent = true
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"message":"self deletion is not allowed","code":422}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
	}))
	defer srv.Close()
	config := func(autoGroups string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "netbird_user" "me" {
  auto_groups = %s
}
`, srv.URL, autoGroups)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// NetBird refuses to delete the caller, so the test ends by removing
		// it from the state only, and the user must still be there.
		CheckDestroy: func(*terraform.State) error {
			mu.Lock()
			defer mu.Unlock()
			if deleteSent {
				return fmt.Errorf("a delete of the caller was sent")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:             config(`[]`),
				ResourceName:       "netbird_user.me",
				ImportState:        true,
				ImportStateId:      "u1",
				ImportStatePersist: true,
			},
			{
				Config: config(`["c"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("netbird_user.me", plancheck.ResourceActionUpdate),
					plancheck.ExpectUnknownValue("netbird_user.me", tfjsonpath.New("name")),
					plancheck.ExpectUnknownValue("netbird_user.me", tfjsonpath.New("is_current")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_user.me", "is_current", "true"),
					resource.TestCheckResourceAttr("netbird_user.me", "name", "Alice"),
					resource.TestCheckResourceAttr("netbird_user.me", "email", "alice@example.com"),
					resource.TestCheckResourceAttr("netbird_user.me", "auto_groups.0", "c"),
					resource.TestCheckResourceAttr("netbird_user.me", "permissions.is_restricted", "false"),
					resource.TestCheckResourceAttr("netbird_user.me", "permissions.modules.peers.read", "true"),
					resource.TestCheckResourceAttr("netbird_user.me", "permissions.modules.peers.delete", "false"),
				),
			},
			{
				Config: fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

removed {
  from = netbird_user.me
  lifecycle {
    destroy = false
  }
}
`, srv.URL),
			},
		},
	})
}

// A kind known only at apply that resolves to the user's own kind updates
// the user in place: a replacement would delete it and its tokens.
func Test_User_UnknownKindUpdatesInPlace(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test skipped; set TF_ACC=1 to run it")
	}
	var mu sync.Mutex
	role, exists, creates := "user", false, 0
	srv := httptest.NewServer(withStubAccount(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user := func() string {
			return fmt.Sprintf(`{"id":"u1","email":"","name":"ci","role":%q,"status":"active","auto_groups":[],`+
				`"is_blocked":false,"is_current":false,"is_service_user":true,"issued":"api","last_login":"0001-01-01T00:00:00Z"}`, role)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/users":
			exists, creates = true, creates+1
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
			role = body.Role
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
	// The kind comes from a terraform_data replaced on every change of
	// trigger, so it is unknown at plan time.
	config := func(trigger, role string) string {
		return fmt.Sprintf(`
provider "netbird" {
  management_url = %q
  token          = "t"
}

resource "terraform_data" "kind" {
  input            = true
  triggers_replace = [%q]
}

resource "netbird_user" "ci" {
  name            = "ci"
  is_service_user = terraform_data.kind.output
  role            = %q
}
`, srv.URL, trigger, role)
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
			{Config: config("one", "user")},
			{
				Config: config("two", "admin"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue("netbird_user.ci", tfjsonpath.New("is_service_user")),
					plancheck.ExpectResourceAction("netbird_user.ci", plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_user.ci", "id", "u1"),
					resource.TestCheckResourceAttr("netbird_user.ci", "role", "admin"),
					func(*terraform.State) error {
						mu.Lock()
						defer mu.Unlock()
						if creates != 1 {
							return fmt.Errorf("expected the user created once, found %d creates", creates)
						}
						return nil
					},
				),
			},
		},
	})
}

// Test_User_ServiceUserReadsItself: NetBird refuses GET /users/current to
// every service user, admins included, so a provider authenticated with a
// service user's token reads itself without permissions, and the refusal
// does not fail the read: the data sources, an import and a refresh.
func Test_User_ServiceUserReadsItself(t *testing.T) {
	env := testE2E(t)
	testEnsureManagementRunning(t)
	ctx := context.Background()
	rName := "u" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	self, err := testClient().Users.Create(ctx, api.UserCreateRequest{
		Name: &rName, IsServiceUser: true, Role: "admin", AutoGroups: []string{},
	})
	if err != nil {
		t.Fatalf("create the service user: %v", err)
	}
	t.Cleanup(func() {
		if err := testClient().Users.Delete(context.Background(), self.Id); err != nil && !netbird.IsNotFound(err) {
			t.Errorf("delete the service user: %v", err)
		}
	})
	pat, err := testClient().Tokens.Create(ctx, self.Id, api.PersonalAccessTokenRequest{Name: rName, ExpiresIn: 1})
	if err != nil {
		t.Fatalf("create the service user's token: %v", err)
	}
	// The premise: the endpoint the permissions come from refuses this user.
	if _, err := netbird.New(env.ManagementURL, pat.PlainToken).Users.Current(ctx); err == nil {
		t.Fatal("NetBird answered GET /users/current for a service user; the case tests nothing")
	}
	// The provider authenticates as the service user through the
	// environment: a token in the configuration would be written to disk
	// and to trace logs. The harness set NB_PAT before; this overrides it
	// for this test only.
	t.Setenv("NB_PAT", pat.PlainToken)
	userRes := fmt.Sprintf(`
resource "netbird_user" "self" {
  name            = %q
  is_service_user = true
  role            = "admin"
}
`, rName)
	dataSources := fmt.Sprintf(`
data "netbird_user" "self" {
  id = %[1]q
}

data "netbird_users" "self" {
  name = %[2]q
}
`, self.Id, rName)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: dataSources,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.netbird_user.self", "is_current", "true"),
					resource.TestCheckNoResourceAttr("data.netbird_user.self", "permissions.is_restricted"),
					resource.TestCheckResourceAttr("data.netbird_users.self", "users.#", "1"),
					resource.TestCheckResourceAttr("data.netbird_users.self", "users.0.is_current", "true"),
					resource.TestCheckNoResourceAttr("data.netbird_users.self", "users.0.permissions.is_restricted"),
				),
			},
			{
				Config:             userRes,
				ResourceName:       "netbird_user.self",
				ImportState:        true,
				ImportStateId:      self.Id,
				ImportStatePersist: true,
			},
			{
				// A refresh reads the user again, and the plan is empty.
				Config: userRes,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("netbird_user.self", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("netbird_user.self", "id", self.Id),
					resource.TestCheckResourceAttr("netbird_user.self", "is_current", "true"),
					resource.TestCheckNoResourceAttr("netbird_user.self", "permissions.is_restricted"),
				),
			},
			{
				// NetBird refuses a user's deletion of itself: leave it to
				// the cleanup.
				Config: `
removed {
  from = netbird_user.self
  lifecycle {
    destroy = false
  }
}
`,
			},
		},
	})
}
