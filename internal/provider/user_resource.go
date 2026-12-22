// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &User{}
var _ resource.ResourceWithImportState = &User{}
var _ resource.ResourceWithModifyPlan = &User{}

func NewUser() resource.Resource {
	return &User{}
}

// User defines the resource implementation.
type User struct {
	client *netbird.Client
}

// UserModel describes the resource data model.
type UserModel struct {
	Id            types.String `tfsdk:"id"`
	Email         types.String `tfsdk:"email"`
	Name          types.String `tfsdk:"name"`
	LastLogin     types.String `tfsdk:"last_login"`
	Role          types.String `tfsdk:"role"`
	Status        types.String `tfsdk:"status"`
	Issued        types.String `tfsdk:"issued"`
	AutoGroups    types.List   `tfsdk:"auto_groups"`
	IsCurrent     types.Bool   `tfsdk:"is_current"`
	IsServiceUser types.Bool   `tfsdk:"is_service_user"`
	IsBlocked     types.Bool   `tfsdk:"is_blocked"`

	IdpId           types.String `tfsdk:"idp_id"`
	PendingApproval types.Bool   `tfsdk:"pending_approval"`
	Permissions     types.Object `tfsdk:"permissions"`
}

func (r *User) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (r *User) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Invite and Manage Users",
		MarkdownDescription: "Invite and Manage Users, see [NetBird Docs](https://docs.netbird.io/how-to/add-users-to-your-network) for more information, existing users should be imported.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The unique identifier of a user",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"email": schema.StringAttribute{
				MarkdownDescription: "User Email. NetBird does not change a user's email: a change is refused at plan time, or by the apply before it writes when the value is known only then. While NetBird does not report a regular user's profile (#112), it lists the locally stored email instead of the identity provider's, and when that one is not empty the plan compares a configured email with it: the identity provider's address can then be refused as a change, and an outdated one plans nothing, until the profile is reported again (an empty one is refused by the apply instead). Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "User Name. NetBird does not change a user's name, so a change is refused at plan time (or by the apply before it writes, for a value known only then); for a service user under a new name, declare a new `netbird_user` (with new tokens) and remove the old one; this holds for in-place updates: applying a replacement plan, such as one from `-replace`, deletes the old user and all its personal access tokens. A new regular user needs `name` and `email`: NetBird creates it through an identity provider that can create users (not all can; Keycloak, for one, cannot). Depending on the provider, the user gets an invitation, or an account with a generated password: NetBird's embedded identity provider returns that password, which this resource does not keep, and Dex does not return it; the user then needs a password reset to sign in. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"last_login": schema.StringAttribute{
				MarkdownDescription: "User Last Login timedate",
				Computed:            true,
				// No UseStateForUnknown: a login between plan and apply, or a
				// state written before fractional seconds were kept, would make
				// the update answer differ from the plan.
			},
			"role": schema.StringAttribute{
				MarkdownDescription: "User's NetBird account role (" + strings.Join(userRoles, "|") + "). Left out, a new user gets `user` and an existing one keeps its role.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.OneOf(userRoles...)},
			},
			"status": schema.StringAttribute{
				// No UseStateForUnknown: status tracks is_blocked, so keeping the
				// prior value through the plan made Terraform expect "active" while
				// the apply returned "blocked", which it reports as the provider
				// producing an inconsistent result. It has to be planned as unknown
				// because it is a value only the server can supply.
				MarkdownDescription: "User status (active, invited or blocked)",
				Computed:            true,
			},
			"issued": schema.StringAttribute{
				// No UseStateForUnknown, like is_current: NetBird reports it
				// differently depending on its identity provider's answer.
				MarkdownDescription: "User issue method",
				Computed:            true,
			},
			"auto_groups": schema.ListAttribute{
				MarkdownDescription: "Group IDs to auto-assign to peers registered by this user. Left out, a new user gets none and an existing one keeps its groups. The update sends the whole list. NetBird keeps it in the order given, and an update compares NetBird's order with the one the refresh before the plan read, position by position, so an element changed on the server after the plan, also one under `ignore_changes`, stops the update (\"User changed after the plan\") instead of being written back.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"is_current": schema.BoolAttribute{
				// No UseStateForUnknown: it depends on the token of the run,
				// which can differ between plan and apply.
				MarkdownDescription: "Set to true if the caller user is the same as the resource user",
				Computed:            true,
			},
			"is_service_user": schema.BoolAttribute{
				MarkdownDescription: "If set to true, creates a Service Account User. Left out, a new user is a regular user and an existing one keeps what it is, as for an imported identity provider user. NetBird does not change a user's kind, so a change is refused; declare a new `netbird_user` of the other kind and remove the old one. Removing a regular user deletes the peers it registered, which the new user does not take over.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"is_blocked": schema.BoolAttribute{
				MarkdownDescription: "If set to true then user is blocked and can't use the system. With an external identity provider, when the provider returns profiles but not this user's (as for service users), NetBird does not report the flag and lists the user as unblocked (#112): the provider then reads it as null (and `status` too), so a configured value plans an update, sent as configured and planned again after the next read (also under `ignore_changes`, when the kept value equals the configured one, since the two cannot be told apart); a regular user's name and email, if planned, must then match what NetBird lists. Without a planned flag (left out, or kept by `ignore_changes` with another value), an update of such a user is refused, since the update sends the flag and could unblock it. The user the provider authenticates as is the exception: NetBird refuses a blocked caller, so it is not blocked and is updated; for it, as a regular user, a planned name or email is refused instead, since NetBird lists its profile incompletely and the answer can report the real one.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
			},
			"idp_id": schema.StringAttribute{
				// NetBird derives it from the user ID, so a known one does not
				// change. A null one is not kept: a state written before the
				// attribute existed, or by a create whose read-back failed,
				// holds null for a user that has one.
				MarkdownDescription: userIdpIdDescription,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseNonNullStateForUnknown()},
			},
			"pending_approval": schema.BoolAttribute{
				// No UseStateForUnknown: an approval clears it outside Terraform.
				MarkdownDescription: userPendingApprovalDescription,
				Computed:            true,
			},
			"permissions": schema.SingleNestedAttribute{
				// No UseStateForUnknown: it follows the role.
				MarkdownDescription: userPermissionsDescription,
				Computed:            true,
				Attributes: map[string]schema.Attribute{
					"is_restricted": schema.BoolAttribute{MarkdownDescription: userPermissionsRestrictedDescription, Computed: true},
					"modules":       schema.MapAttribute{MarkdownDescription: userPermissionsModulesDescription, ElementType: userPermissionsModulesType.ElemType, Computed: true},
				},
			},
		},
	}
}

func (r *User) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

// Descriptions of the attributes netbird_user, its data source and the
// items of netbird_users share.
const (
	userIdpIdDescription                 = "ID of the identity provider (connector) encoded in the user's ID, as NetBird's embedded identity provider (Dex) encodes it; NetBird decodes it from any ID in that form, also with another identity provider. Null for a user whose ID encodes none, such as a service user."
	userPendingApprovalDescription       = "Whether the user waits for an administrator's approval before it is activated, as a user who joined through domain matching does while the account requires user approval. Null for a regular user whose profile an external identity provider does not return, as `is_blocked` is (#112): NetBird then does not report the flag."
	userPermissionsDescription           = "What the user may do. NetBird reports it only to a regular user about itself, so it is known only for the user the provider authenticates as (`is_current`), read with one more request. Null for every other user, and also with `is_current` true when that user is a service user (NetBird refuses it the request) or the request fails; a read does not fail for it."
	userPermissionsRestrictedDescription = "Whether the user's view of peers is restricted."
	userPermissionsModulesDescription    = "Map of module (such as `peers` or `users`) to a map of operation (`create`, `read`, `update`, `delete`) to whether the user may perform it."
)

// userPermissionsModulesType is the type of permissions.modules.
var userPermissionsModulesType = types.MapType{ElemType: types.MapType{ElemType: types.BoolType}}

// userPermissionsAttrTypes are the attribute types of permissions.
var userPermissionsAttrTypes = map[string]attr.Type{
	"is_restricted": types.BoolType,
	"modules":       userPermissionsModulesType,
}

// userPermissionsValue maps the permissions NetBird reported, null when it
// reported none.
func userPermissionsValue(ctx context.Context, p *api.UserPermissions) (types.Object, diag.Diagnostics) {
	if p == nil {
		return types.ObjectNull(userPermissionsAttrTypes), nil
	}
	modules := p.Modules
	if modules == nil {
		modules = map[string]map[string]bool{}
	}
	m, d := types.MapValueFrom(ctx, userPermissionsModulesType.ElemType, modules)
	if d.HasError() {
		return types.ObjectNull(userPermissionsAttrTypes), d
	}
	return types.ObjectValue(userPermissionsAttrTypes, map[string]attr.Value{
		"is_restricted": types.BoolValue(p.IsRestricted),
		"modules":       m,
	})
}

// withCallerPermissions adds the caller's permissions to a user that is the
// caller. NetBird reports them only on GET /users/current, never in a listing
// or in the answer to a write, and refuses that endpoint to every service
// user. A refused or failed request leaves them unknown, which reads as null:
// permissions are informational and must not fail the read of a user.
func withCallerPermissions(ctx context.Context, client *netbird.Client, user *api.User) {
	if user.Permissions != nil || user.IsCurrent == nil || !*user.IsCurrent ||
		user.IsServiceUser == nil || *user.IsServiceUser {
		return
	}
	me, err := client.Users.Current(ctx)
	if err != nil {
		tflog.Debug(ctx, "permissions of the current user not read", map[string]any{"error": errorSummary(err)})
		return
	}
	if me.Id == user.Id {
		user.Permissions = me.Permissions
	}
}

// userDataSourceAPIToTerraform is userAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func userDataSourceAPIToTerraform(ctx context.Context, v *api.User, data *UserModel) diag.Diagnostics {
	ret := userAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.AutoGroups: types.ListNull(types.StringType),
	})...)
	return ret
}

// userAPIToTerraform copies an API user into the Terraform model, mapping absent optional fields to null.
func userAPIToTerraform(ctx context.Context, user *api.User, data *UserModel) diag.Diagnostics {
	var ret diag.Diagnostics
	data.Id = types.StringValue(user.Id)
	data.Name = types.StringValue(user.Name)
	data.LastLogin = types.StringNull()
	if user.LastLogin != nil {
		data.LastLogin = types.StringValue(user.LastLogin.Format(time.RFC3339Nano))
	}
	data.Email = types.StringValue(user.Email)
	data.IsBlocked = types.BoolValue(user.IsBlocked)
	data.IsCurrent = types.BoolPointerValue(user.IsCurrent)
	// is_service_user: keep the prior value when the API omits it. Fresh
	// data source models are already null; the resource keeps a known kind
	// and leaves an unreported one null (userResourceAPIToTerraform).
	if user.IsServiceUser != nil {
		data.IsServiceUser = types.BoolValue(*user.IsServiceUser)
	}
	data.Issued = types.StringPointerValue(user.Issued)
	data.Role = types.StringValue(user.Role)
	data.Status = types.StringValue(string(user.Status))
	l, diag := apiOrderStringList(ctx, data.AutoGroups, user.AutoGroups)
	ret.Append(diag...)
	data.AutoGroups = l
	data.IdpId = types.StringPointerValue(user.IdpId)
	data.PendingApproval = types.BoolValue(user.PendingApproval)
	// The fallback NetBird lists for a user its external identity provider
	// does not return carries no pending flag, as it carries no block flag
	// (#112). A service user is never pending.
	if !blockReported(user) && (user.IsServiceUser == nil || !*user.IsServiceUser) {
		data.PendingApproval = types.BoolNull()
	}
	p, diag := userPermissionsValue(ctx, user.Permissions)
	ret.Append(diag...)
	data.Permissions = p
	return ret
}

func (r *User) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data UserModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var config UserModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Values known only now are checked before anything is sent.
	if d := newUserProblems(config); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}

	userReq := api.UserCreateRequest{
		AutoGroups:    stringListDefault(ctx, data.AutoGroups, []string{}),
		IsServiceUser: data.IsServiceUser.ValueBool(),
		Role:          stringValueOr(data.Role, defaultUserRole),
		Email:         stringDefaultPointer(data.Email, nil),
		Name:          stringDefaultPointer(data.Name, nil),
	}

	user, err := r.client.Users.Create(ctx, userReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating user", err)
		return
	}
	// The answer to the create leaves idp_id out, which the listing derives
	// from the ID of a regular user of the embedded identity provider.
	if user.IdpId == nil && (user.IsServiceUser == nil || !*user.IsServiceUser) {
		listed, err := findUser(ctx, r.client, user.Id)
		if err != nil {
			resp.Diagnostics.AddWarning("User identity provider not read",
				"The user was created, but reading it back for its idp_id failed ("+errorSummary(err)+"), so idp_id is null until the next refresh.")
		} else {
			user.IdpId = listed.IdpId
		}
	}

	resp.Diagnostics.Append(userResourceAPIToTerraform(ctx, user, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, userIDLists(user.AutoGroups), userIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
}

// userIDLists are the user's ID lists NetBird keeps in the order given, at
// their attributes.
func userIDLists(autoGroups []string) []idListOrder {
	return []idListOrder{{path.Root("auto_groups"), autoGroups}}
}

func (r *User) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data UserModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	users, err := r.client.Users.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing users", err)
		return
	}
	for _, u := range users {
		if u.Id == data.Id.ValueString() {
			withCallerPermissions(ctx, r.client, &u)
			resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, userIDLists(u.AutoGroups), map[string]*types.List{"auto_groups": &data.AutoGroups}, req.State)...)
			resp.Diagnostics.Append(userResourceAPIToTerraform(ctx, &u, &data)...)

			if resp.Diagnostics.HasError() {
				return
			}

			// Save updated data into Terraform state
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
			resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, userIDLists(u.AutoGroups), userIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
			return
		}
	}

	resp.State.RemoveResource(ctx)
}

func (r *User) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data UserModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	var state, config UserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The checks run against the user as it is now, not as the plan saw it:
	// a saved plan can be applied after the user changed on the server.
	live, err := findUser(ctx, r.client, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error reading User", err)
		return
	}
	if !blockReported(live) && (config.IsBlocked.IsNull() || !data.IsBlocked.Equal(config.IsBlocked)) {
		// The flag goes out with every change, and the answer comes from the
		// same incomplete listing: an update could unblock a blocked user
		// unseen. A planned flag equal to the configured one is the
		// operator's choice and is sent; one ignore_changes kept from an
		// older read is not, since the user may have changed since.
		resp.Diagnostics.AddAttributeError(path.Root("is_blocked"), "User not fully reported",
			"NetBird did not report this user's block flag: with an external identity provider it lists users the provider does not return, such as service users, as unblocked (#112). "+
				"An update sends the block flag with every change and could unblock the user, so nothing was written. Configure is_blocked, or change the user in NetBird until #112 is fixed.")
		return
	}
	// A user passes the check above with its profile still left out: the
	// caller, or one with a planned block flag. A regular user's name and
	// email then read as NetBird's fallback (an empty name, the locally
	// stored email), not as the identity provider has them. For the caller
	// the answer to the write can report the real ones, so a planned value
	// cannot be confirmed and is refused; otherwise a planned value must
	// match what NetBird lists. The plan, not the configuration, holds what
	// the state is to end with (under ignore_changes the two differ).
	if live.Issued == nil || *live.Issued == "" {
		strict := (live.IsServiceUser == nil || !*live.IsServiceUser) && live.IsCurrent != nil && *live.IsCurrent
		for _, f := range []struct {
			name    string
			planned types.String
			live    string
		}{{"name", data.Name, live.Name}, {"email", data.Email, live.Email}} {
			if !f.planned.IsNull() && !f.planned.IsUnknown() && (strict || !sameText(f.planned.ValueString(), f.live)) {
				resp.Diagnostics.AddAttributeError(path.Root(f.name), "User not fully reported",
					"NetBird did not report this user's "+f.name+" (#112), so the planned one cannot be checked, and NetBird does not change it. Nothing was written. Leave "+f.name+" out of the configuration (and out of ignore_changes) and plan again until #112 is fixed.")
			}
		}
		if resp.Diagnostics.HasError() {
			return
		}
	}
	current := state
	resp.Diagnostics.Append(userResourceAPIToTerraform(ctx, live, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(staleUserPlan(ctx, data, config, state, current)...)
	if resp.Diagnostics.HasError() ||
		idListsChangedAfterPlan(ctx, req.Private, "user", userIDLists(live.AutoGroups), userIDLists(listIDs(ctx, state.AutoGroups)), req.State, &resp.Diagnostics) {
		return
	}
	// Values not known at plan time are checked now, before any write.
	if d := immutableUserChanges(data, current); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}

	// The request replaces role, groups and block flag together: what the
	// configuration leaves out is sent as the server has it now, in its order.
	userReq := api.UserRequest{
		AutoGroups: stringListDefault(ctx, data.AutoGroups, live.AutoGroups),
		IsBlocked:  boolDefault(data.IsBlocked, live.IsBlocked),
		Role:       stringValueOr(data.Role, live.Role),
	}
	if config.AutoGroups.IsNull() {
		userReq.AutoGroups = live.AutoGroups
	}
	// An unreported live flag never gets here unconfigured (the check
	// above), so the live flag sent is one NetBird reported.
	sentPlanned := !config.IsBlocked.IsNull()
	if !sentPlanned {
		userReq.IsBlocked = live.IsBlocked
	}
	if config.Role.IsNull() {
		userReq.Role = live.Role
	}
	// NetBird can hold a role it does not accept in a write, such as
	// "unknown" from an invitation with an unrecognized role.
	if !slices.Contains(userRoles, userReq.Role) {
		resp.Diagnostics.AddAttributeError(path.Root("role"), "Role not accepted by NetBird",
			"The update would send a role NetBird refuses, such as one it holds for this user from an invitation, and the update sends the role with every change. Nothing was written; configure a supported role, and let the plan change it (not under ignore_changes).")
		return
	}
	user, err := r.client.Users.Update(ctx, data.Id.ValueString(), userReq)

	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating User", err)
		return
	}

	// The answer comes from a new listing, which can leave the user out
	// even though the read before the write had it; read once more. A
	// configured flag was sent and NetBird stores it, so it is known.
	unverified := ""
	if !blockReported(user) {
		again, err := findUser(ctx, r.client, data.Id.ValueString())
		if err == nil {
			user = again // the latest the server reported
		}
		if !blockReported(user) && !sentPlanned {
			unverified = "NetBird took the update, but its answer did not report the user's block flag (#112), and "
			if err != nil {
				unverified += "reading the user again failed: " + apiErrorDetail(err)
			} else {
				unverified += "neither did a new read."
			}
		}
	}
	// The answer comes from a fresh listing: another writer or the identity
	// provider can have changed the user since the read. The write is
	// stored either way, so the state takes the answer and the mismatch is
	// reported.
	planned := data
	withCallerPermissions(ctx, r.client, user)
	resp.Diagnostics.Append(userResourceAPIToTerraform(ctx, user, &data)...)
	// The answer comes from a listing after the write: what NetBird stores.
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, userIDLists(user.AutoGroups), userIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !blockReported(user) && sentPlanned {
		data.IsBlocked = types.BoolValue(userReq.IsBlocked)
	}
	if unverified != "" {
		resp.Diagnostics.AddError("User updated, but not verified",
			unverified+" The state holds what NetBird reported; check the user in NetBird.")
	}
	for _, f := range []struct {
		name         string
		planned, got attr.Value
	}{
		{"name", planned.Name, data.Name}, {"email", planned.Email, data.Email}, {"role", planned.Role, data.Role},
		{"auto_groups", planned.AutoGroups, data.AutoGroups}, {"is_blocked", planned.IsBlocked, data.IsBlocked},
	} {
		if !f.planned.IsNull() && !f.planned.IsUnknown() && !f.got.IsNull() && !sameCanonical(ctx, f.planned, f.got) {
			resp.Diagnostics.AddAttributeError(path.Root(f.name), "User updated, but its "+f.name+" differs",
				"NetBird took the update, but its answer reports another "+f.name+" than planned: it changed meanwhile (another writer, or the identity provider), or NetBird reported it incompletely before (#112). The state holds the answer; review a fresh plan.")
		}
	}
	if resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
		return
	}

	// If applicable, this is a great opportunity to initialize any necessary
	// provider client data and make a call using it.
	// httpResp, err := r.client.Do(httpReq)
	// if err != nil {
	//     resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Unable to update user, got error: %s", err))
	//     return
	// }

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *User) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data UserModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.Users.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting User", err)
	}
}

func (r *User) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}

// ModifyPlan refuses what the API cannot do. UserRequest (v0.83, v0.82)
// carries only role, auto_groups and is_blocked, so a change of name, email
// or kind is impossible; the create request has no block flag, NetBird
// refuses an owner as a service user or an invitation, and a new regular user
// is an invitation, which needs a name and an email.
func (r *User) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var config, plan, state UserModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if !req.State.Raw.IsNull() {
		// Unknown values are checked by the update, before it writes.
		resp.Diagnostics.Append(immutableUserChanges(plan, state)...)
		// NetBird refuses only to block an unblocked owner; one whose flag
		// it did not report (#112) may already be blocked.
		if state.Role.Equal(types.StringValue("owner")) && plan.IsBlocked.Equal(types.BoolValue(true)) && state.IsBlocked.Equal(types.BoolValue(false)) {
			resp.Diagnostics.AddAttributeError(path.Root("is_blocked"), "The owner cannot be blocked",
				"NetBird refuses to block the account owner; transfer ownership in NetBird first.")
		}
		if state.IsServiceUser.ValueBool() && plan.Role.Equal(types.StringValue("owner")) && !state.Role.Equal(plan.Role) {
			resp.Diagnostics.AddAttributeError(path.Root("role"), "A service user cannot be an owner",
				"NetBird refuses the owner role for a service user; choose another role.")
		}
		// The answer to an update comes from a new listing, which can report
		// a profile the read before left out (#112), or leave out one it had:
		// the issue method is known only after an update. A regular user's name and email come from the identity
		// provider and the answer to an update can report others (a profile
		// reported again, or renamed there), so left out they are known only
		// after an update; a service user's come from NetBird's store.
		if !req.Plan.Raw.Equal(req.State.Raw) {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("issued"), types.StringUnknown())...)
			if !state.IsServiceUser.ValueBool() {
				if config.Name.IsNull() {
					resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("name"), types.StringUnknown())...)
				}
				if config.Email.IsNull() {
					resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("email"), types.StringUnknown())...)
				}
			}
		}
		return
	}

	// Left out, a new user is a regular user with the user role and no auto
	// groups: plan it as such. An existing user keeps what it has instead.
	if config.IsServiceUser.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("is_service_user"), types.BoolValue(false))...)
	}
	if config.Role.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("role"), types.StringValue(defaultUserRole))...)
	}
	if config.AutoGroups.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("auto_groups"), types.ListValueMust(types.StringType, []attr.Value{}))...)
	}
	resp.Diagnostics.Append(newUserProblems(config)...)
}

// newUserProblems reports what the create cannot make as configured. The
// plan runs it on the configuration and the create again on the resolved
// one, before it sends anything: a value known only at apply passes the plan.
func newUserProblems(config UserModel) diag.Diagnostics {
	var d diag.Diagnostics
	known := func(v types.String) bool { return !v.IsNull() && !v.IsUnknown() }
	missing := func(v types.String) bool { return v.IsNull() || (known(v) && v.ValueString() == "") }
	service := config.IsServiceUser.Equal(types.BoolValue(true))
	regular := config.IsServiceUser.IsNull() || config.IsServiceUser.Equal(types.BoolValue(false))
	if config.IsBlocked.Equal(types.BoolValue(true)) {
		d.AddAttributeError(path.Root("is_blocked"), "Cannot create a blocked user",
			"NetBird creates users unblocked (the create request has no block flag); create the user first, then set is_blocked = true. "+
				"With an external identity provider that does not return the user, such as a service user, NetBird does not report the flag (#112): the configured one is still sent, and planned again after each read.")
	}
	if config.Role.Equal(types.StringValue("owner")) {
		detail := "NetBird does not invite an owner; invite the user with another role and transfer ownership in NetBird."
		if service {
			detail = "NetBird refuses the owner role for a service user, also by transfer; choose another role."
		}
		d.AddAttributeError(path.Root("role"), "Cannot create an owner", detail)
	}
	// What each kind cannot take; with the kind not known yet, the plan is
	// refused only when neither kind could be created.
	regularFails := missing(config.Email) || missing(config.Name)
	serviceFails := known(config.Email) && config.Email.ValueString() != ""
	switch {
	case regular && regularFails, config.IsServiceUser.IsUnknown() && regularFails && serviceFails:
		d.AddError("Name and email required",
			"A regular user is created as an invitation, which needs a name and an email; set both, or is_service_user = true (without an email) for a service user.")
	case service && serviceFails:
		d.AddAttributeError(path.Root("email"), "Service users have no email",
			"NetBird creates service users without an email; leave email out for a service user.")
	}
	return d
}

// immutableUserChanges reports a known planned name, email or kind that
// differs from the user's: NetBird changes none of them. Unknown values are
// left to the update, which sees them resolved.
func immutableUserChanges(plan, state UserModel) diag.Diagnostics {
	var d diag.Diagnostics
	// A value the server never reported (null in state) is not compared.
	changed := func(p, s attr.Value) bool {
		return !p.IsNull() && !p.IsUnknown() && !s.IsNull() && !sameCanonical(context.Background(), p, s)
	}
	// A user NetBird does not fully report (#112) can read with an empty
	// name or email; the update refuses it with the reason, so an empty one
	// is not compared. A value it does report (a service user's name) is.
	reported := !state.Issued.IsNull() && !state.Issued.IsUnknown() && state.Issued.ValueString() != ""
	// A service user's name is its stored one, even "", in every answer.
	shown := func(s types.String) bool { return reported || s.ValueString() != "" }
	nameShown := shown(state.Name) || state.IsServiceUser.ValueBool()
	// A service user has no email, so its "" is its email too.
	emailShown := shown(state.Email) || state.IsServiceUser.ValueBool()
	if emailShown && changed(plan.Email, state.Email) {
		d.AddAttributeError(path.Root("email"), "Email cannot be changed",
			"NetBird does not change a user's email. Keep the current email in the configuration, or leave it out.")
	}
	if nameShown && changed(plan.Name, state.Name) {
		if state.IsServiceUser.ValueBool() {
			d.AddAttributeError(path.Root("name"), "Name cannot be changed",
				"NetBird does not change a service user's name. Keep the current name, or declare a new netbird_user under the new name (with new tokens) and remove this one.")
		} else {
			d.AddAttributeError(path.Root("name"), "Name cannot be changed",
				"A regular user's name comes from the identity provider and NetBird does not change it. Keep the current name in the configuration, or leave it out.")
		}
	}
	if !plan.IsServiceUser.IsNull() && !plan.IsServiceUser.IsUnknown() && state.IsServiceUser.IsNull() {
		d.AddAttributeError(path.Root("is_service_user"), "User kind not reported",
			"The server does not report this user's kind, so a configured is_service_user cannot be checked; leave it out.")
	}
	if changed(plan.IsServiceUser, state.IsServiceUser) {
		d.AddAttributeError(path.Root("is_service_user"), "User kind cannot be changed",
			"NetBird does not turn a regular user into a service user or back. Keep the current kind, or declare a new netbird_user of the other kind and remove this one; removing a regular user deletes the peers it registered, which the new user does not take over.")
	}
	return d
}

// userResourceAPIToTerraform maps a user for the resource: an
// is_service_user the API omits keeps a known prior kind and otherwise, as
// on import, stays null.
func userResourceAPIToTerraform(ctx context.Context, user *api.User, data *UserModel) diag.Diagnostics {
	prior := data.IsServiceUser
	d := userAPIToTerraform(ctx, user, data)
	// Compatibility: a response without the flag keeps a known kind; with
	// none known (an import) the kind stays unreported, as in the data
	// sources. Current servers always send it.
	if user.IsServiceUser == nil {
		data.IsServiceUser = prior
		if prior.IsUnknown() {
			data.IsServiceUser = types.BoolNull()
		}
	}
	// A block flag the server did not report is not known: the fallback's
	// false and active could hide a blocked user (#112). Null, a configured
	// value plans an update, which refuses such a user with the reason.
	if !blockReported(user) {
		data.IsBlocked = types.BoolNull()
		data.Status = types.StringNull()
	}
	return d
}

// blockReported reports whether the server said if the user is blocked. A
// stored user always has an issue method (the column defaults to "api"); the
// server leaves it, with the block flag, out of the users an external
// identity provider does not return (management/server/user.go, v0.84.1 and
// v0.83.2), and reports them unblocked.
//
// The caller is the exception: NetBird refuses a blocked caller before it
// lists anything, so the caller is not blocked.
func blockReported(u *api.User) bool {
	return (u.Issued != nil && *u.Issued != "") || (u.IsCurrent != nil && *u.IsCurrent)
}

// stringValueOr returns a known value, or fallback for a null or unknown one.
func stringValueOr(v types.String, fallback string) string {
	if v.IsNull() || v.IsUnknown() {
		return fallback
	}
	return v.ValueString()
}

// defaultUserRole is the role a new user gets when the configuration has none.
const defaultUserRole = "user"

// findUser returns the user with the given ID. The API has no single-user
// GET, so the list is searched.
func findUser(ctx context.Context, client *netbird.Client, id string) (*api.User, error) {
	users, err := client.Users.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].Id == id {
			return &users[i], nil
		}
	}
	return nil, providerErrorf("user %s not found", id)
}

// staleUserPlan runs the shared changed-after-plan guard on a user: an
// attribute whose live value is neither the one the plan was made from nor
// the planned one stops the update before it writes. A value the server did
// not report (a block flag, #112) is not known to have changed.
func staleUserPlan(ctx context.Context, plan, config, state, current UserModel) diag.Diagnostics {
	var sch resource.SchemaResponse
	(&User{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	var diags diag.Diagnostics
	priorState := tfsdk.State{Schema: sch.Schema}
	liveState := tfsdk.State{Schema: sch.Schema}
	planned := tfsdk.Plan{Schema: sch.Schema}
	configured := tfsdk.Plan{Schema: sch.Schema}
	for _, set := range []struct {
		m   UserModel
		set func(context.Context, any) diag.Diagnostics
	}{{state, priorState.Set}, {current, liveState.Set}, {plan, planned.Set}, {config, configured.Set}} {
		m := set.m
		if len(m.Permissions.AttributeTypes(ctx)) == 0 {
			m.Permissions = types.ObjectNull(userPermissionsAttrTypes)
		}
		if m.AutoGroups.ElementType(ctx) == nil {
			m.AutoGroups = types.ListNull(types.StringType)
		}
		diags.Append(set.set(ctx, m)...)
	}
	if diags.HasError() {
		return diags
	}
	stale, d := changedAfterPlan(ctx, "netbird_user", priorState, planned, tfsdk.Config{Schema: sch.Schema, Raw: configured.Raw}, liveState, userChangedAfterPlanOptions)
	diags.Append(d...)
	if len(stale) > 0 {
		diags.AddError(changedAfterPlanSummary("user"), changedAfterPlanDetail("user", stale))
	}
	return diags
}

// userChangedAfterPlanOptions declares what only a user has: NetBird reports
// no block flag for a user an external identity provider does not return
// (#112), so a null one is not a change.
var userChangedAfterPlanOptions = changedAfterPlanOptions{unreported: []string{"is_blocked"}}
