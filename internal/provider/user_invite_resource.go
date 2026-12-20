// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ resource.Resource = &UserInvite{}
var _ resource.ResourceWithImportState = &UserInvite{}
var _ resource.ResourceWithModifyPlan = &UserInvite{}

func NewUserInvite() resource.Resource {
	return &UserInvite{}
}

// UserInvite defines the resource implementation.
type UserInvite struct {
	client *netbird.Client
}

// UserInviteModel describes the resource data model.
type UserInviteModel struct {
	Id          types.String `tfsdk:"id"`
	Email       types.String `tfsdk:"email"`
	Name        types.String `tfsdk:"name"`
	Role        types.String `tfsdk:"role"`
	AutoGroups  types.Set    `tfsdk:"auto_groups"`
	ExpiresIn   types.Int64  `tfsdk:"expires_in"`
	InviteToken types.String `tfsdk:"invite_token"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
	CreatedAt   types.String `tfsdk:"created_at"`
	Expired     types.Bool   `tfsdk:"expired"`
	Accepted    types.Bool   `tfsdk:"accepted"`
}

// minInviteExpiresIn is the shortest validity NetBird accepts for an invite
// (types.MinInviteExpirationSeconds, NetBird 0.84 and 0.85).
const minInviteExpiresIn = 3600

// maxInviteExpiresIn bounds expires_in so that it fits the API's int on any
// platform and the server's seconds-to-Duration conversion, which overflows
// above 9223372036 into an invite that expired already.
const maxInviteExpiresIn = math.MaxInt32

// inviteRoles are the roles an invite can carry: NetBird refuses owner.
var inviteRoles = slices.DeleteFunc(slices.Clone(userRoles), func(r string) bool { return r == "owner" })

func (r *UserInvite) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user_invite"
}

func (r *UserInvite) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An invite link for a new local user of NetBird's embedded identity provider. It needs the " +
			"embedded identity provider with local authentication enabled; otherwise NetBird refuses to create or accept " +
			"an invite (HTTP 412). The user is created when they accept the invite with `invite_token` " +
			"and a password; until then the invite is pending. NetBird has no update for an invite: changing `email`, `name`, " +
			"`role` or `auto_groups` replaces it, which invalidates the link sent before. Changing `expires_in` " +
			"regenerates the invite in place: it keeps its ID and gets a new `invite_token` and `expires_at`, and the link " +
			"sent before stops working. Accepting the invite deletes it on the server; as long as a user with its " +
			"email exists, the resource stays in the state with `accepted = true` instead of being created again, and " +
			"destroying it then deletes nothing. A new `name`, `role` or `auto_groups` for that email, or the same email in " +
			"other case (NetBird compares emails case-insensitively), is refused at plan (manage the user with " +
			"`netbird_user`); a different `email` starts a new invite, and it must be known at plan to tell. If that user is deleted, the next " +
			"plan creates the invite again. A regeneration outside Terraform revokes the token in state: the next read sets " +
			"`invite_token` to null, and a new `expires_in` regenerates it again. " +
			"Import by the invite ID; the import cannot recover `invite_token` or `expires_in`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Invite ID",
				Computed:            true,
				PlanModifiers:       keep,
			},
			"email": schema.StringAttribute{
				MarkdownDescription: "Email address of the user to invite. NetBird refuses an invite for an email that a user " +
					"or another invite of the account already has.",
				Required:      true,
				PlanModifiers: replace,
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Full name of the user to invite",
				Required:            true,
				PlanModifiers:       replace,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"role": schema.StringAttribute{
				MarkdownDescription: "NetBird account role the user gets (" + strings.Join(inviteRoles, "|") + "); an invite cannot carry `owner`.",
				Required:            true,
				PlanModifiers:       replace,
				Validators:          []validator.String{stringvalidator.OneOf(inviteRoles...)},
			},
			"auto_groups": schema.SetAttribute{
				MarkdownDescription: "Group IDs to auto-assign to peers the user registers. NetBird does not check them when " +
					"the invite is created.",
				ElementType:   types.StringType,
				Required:      true,
				PlanModifiers: []planmodifier.Set{setplanmodifier.RequiresReplace()},
				Validators:    []validator.Set{setvalidator.NoNullValues(), setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
			"expires_in": schema.Int64Attribute{
				MarkdownDescription: "How long the invite is valid, in seconds, from its creation or regeneration; 3600 to " +
					"2147483647. Left out, NetBird uses 259200 (72 hours). NetBird does not return it, so it stays as configured; " +
					"a change regenerates the invite.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(minInviteExpiresIn, maxInviteExpiresIn)},
			},
			"invite_token": schema.StringAttribute{
				MarkdownDescription: "The invite token to share with the user. NetBird returns it only when the invite is " +
					"created or regenerated: an import cannot recover it, and it is null once the invite is accepted or was " +
					"regenerated outside Terraform.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: keep,
			},
			"expires_at": schema.StringAttribute{
				MarkdownDescription: "When the invite expires (RFC 3339 in UTC, with fractional seconds when the server has them)",
				Computed:            true,
				PlanModifiers:       keep,
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "When the invite was created (RFC 3339 in UTC)",
				Computed:            true,
				PlanModifiers:       keep,
			},
			"expired": schema.BoolAttribute{
				MarkdownDescription: "Whether the invite has expired, as of the last read",
				Computed:            true,
			},
			"accepted": schema.BoolAttribute{
				MarkdownDescription: "Whether the invite was accepted: NetBird no longer has it, and a user with its email exists",
				Computed:            true,
			},
		},
	}
}

func (r *UserInvite) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData))
		return
	}
	r.client = client
}

// ModifyPlan plans a regeneration: a changed expires_in gives the invite a
// new token and expiry, which only the server knows.
func (r *UserInvite) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var state, plan UserInviteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// An email known only at apply may be the user's: replacing would delete
	// the record and then get a 409.
	if state.Accepted.ValueBool() && plan.Email.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("email"), "Invite already accepted",
			"The invite was accepted, and its replacement needs an email known at plan, to tell whether it is the "+
				"user's: NetBird refuses a new invite for an email a user has, and the replacement would delete the "+
				"record of this invite first. Set an email known at plan, or manage the user with netbird_user.")
		return
	}
	// NetBird compares emails case-insensitively (strings.EqualFold, without
	// other normalization), so a new case is still the user's email.
	sameEmail := strings.EqualFold(plan.Email.ValueString(), state.Email.ValueString())
	if state.Accepted.ValueBool() && sameEmail && (!plan.Email.Equal(state.Email) ||
		!plan.Name.Equal(state.Name) || !plan.Role.Equal(state.Role) || !plan.AutoGroups.Equal(state.AutoGroups)) {
		resp.Diagnostics.AddError("Invite already accepted",
			"The invite was accepted: NetBird created the user and no longer has the invite, and it refuses a new invite "+
				"for an email a user has, so replacing it would delete the record of the invite and fail. Manage the user's "+
				"name, role and groups with netbird_user. A new email starts a new invite.")
		return
	}
	if plan.ExpiresIn.Equal(state.ExpiresIn) {
		return
	}
	plan.InviteToken = types.StringUnknown()
	plan.ExpiresAt = types.StringUnknown()
	plan.Expired = types.BoolUnknown()
	plan.Accepted = types.BoolUnknown()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// userInviteAPIToTerraform maps an invite as the list returns it. The token
// is kept as it is: the list never returns it.
func userInviteAPIToTerraform(invite *api.UserInvite, data *UserInviteModel) {
	data.Id = types.StringValue(invite.Id)
	data.Email = types.StringValue(invite.Email)
	data.Name = types.StringValue(invite.Name)
	data.Role = types.StringValue(invite.Role)
	groups := make([]attr.Value, 0, len(invite.AutoGroups))
	for _, g := range invite.AutoGroups {
		groups = append(groups, types.StringValue(g))
	}
	data.AutoGroups = types.SetValueMust(types.StringType, groups)
	data.ExpiresAt = types.StringValue(invite.ExpiresAt.UTC().Format(time.RFC3339Nano))
	data.CreatedAt = types.StringValue(invite.CreatedAt.UTC().Format(time.RFC3339))
	data.Expired = types.BoolValue(invite.Expired)
	data.Accepted = types.BoolValue(false)
}

// inviteTokenExpiry is the expiry the token in state was issued with, kept in
// private state. A regeneration, also one outside Terraform, sets a new
// expiry and revokes the token, so the token stays only while the listed
// expiry is this one. A write answer carries the server's full precision,
// which the store may round to microseconds or milliseconds, so it matches a
// listed expiry within a millisecond; after the first match the listed value
// is kept, and matches only exactly.
type inviteTokenExpiry struct {
	At        time.Time `json:"at"`
	FromWrite bool      `json:"from_write"`
}

const inviteTokenExpiryKey = "token_expiry"

// next reports whether the token stays with the listed expiry, and the
// expiry it is issued with from then on.
func (e inviteTokenExpiry) next(listed time.Time) (inviteTokenExpiry, bool) {
	same := e.At.Equal(listed)
	if e.FromWrite {
		same = e.At.Sub(listed).Abs() < time.Millisecond
	}
	return inviteTokenExpiry{At: listed}, same
}

// applyListed takes the listed invite with the token only when its expiry is
// the one the token was issued with, and returns the issued expiry to keep,
// nil when no token is left.
func applyListed(invite *api.UserInvite, data *UserInviteModel, issued *inviteTokenExpiry) *inviteTokenExpiry {
	userInviteAPIToTerraform(invite, data)
	if issued == nil || data.InviteToken.IsNull() || data.InviteToken.IsUnknown() {
		data.InviteToken = types.StringNull()
		return nil
	}
	next, keep := issued.next(invite.ExpiresAt)
	if !keep {
		data.InviteToken = types.StringNull()
		return nil
	}
	return &next
}

// loadTokenExpiry reads the issued expiry from private state. A state without
// one holds no token from this provider, or one whose expiry is expires_at
// as a write answer gave it.
func loadTokenExpiry(ctx context.Context, private interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}, data UserInviteModel) *inviteTokenExpiry {
	if b, d := private.GetKey(ctx, inviteTokenExpiryKey); !d.HasError() && len(b) > 0 {
		var e inviteTokenExpiry
		if json.Unmarshal(b, &e) == nil {
			return &e
		}
	}
	if at, err := time.Parse(time.RFC3339Nano, data.ExpiresAt.ValueString()); err == nil {
		return &inviteTokenExpiry{At: at, FromWrite: true}
	}
	return nil
}

// storeTokenExpiry writes the issued expiry to private state, or removes it.
func storeTokenExpiry(ctx context.Context, private interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}, e *inviteTokenExpiry, diags *diag.Diagnostics) {
	var b []byte
	if e != nil {
		b, _ = json.Marshal(e)
	}
	diags.Append(private.SetKey(ctx, inviteTokenExpiryKey, b)...)
}

// findUserInvite returns the invite with the given ID, or nil when the
// account has none.
func (r *UserInvite) findUserInvite(ctx context.Context, id string) (*api.UserInvite, error) {
	invites, err := r.client.Users.ListInvites(ctx)
	if err != nil {
		return nil, err
	}
	for i := range invites {
		if invites[i].Id == id {
			return &invites[i], nil
		}
	}
	return nil, nil
}

// userWithEmail reports whether the account has a user with the email, as
// NetBird compares it when it refuses an invite (case-insensitive). No email
// (an import, which knows only the ID) matches no user: service users have
// none.
func (r *UserInvite) userWithEmail(ctx context.Context, email string) (bool, error) {
	if email == "" {
		return false, nil
	}
	users, err := r.client.Users.List(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(users, func(u api.User) bool { return strings.EqualFold(u.Email, email) }), nil
}

func (r *UserInvite) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data UserInviteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var groups []string
	resp.Diagnostics.Append(data.AutoGroups.ElementsAs(ctx, &groups, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	created, err := r.client.Users.CreateInvite(ctx, api.UserInviteCreateRequest{
		Email:      data.Email.ValueString(),
		Name:       data.Name.ValueString(),
		Role:       data.Role.ValueString(),
		AutoGroups: groups,
		ExpiresIn:  intPointer(data.ExpiresIn),
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating User Invite", err)
		return
	}
	data.InviteToken = types.StringPointerValue(created.InviteToken)
	userInviteAPIToTerraform(created, &data)
	// The answer to the create carries the time of the answer as created_at,
	// not the stored one, and the expiry before the store rounds it; the list
	// has both. Without it the state keeps the answer and its one-time token.
	issued := r.readBack(ctx, &data, inviteTokenExpiry{At: created.ExpiresAt, FromWrite: true}, &resp.Diagnostics)
	if resp.Private != nil {
		storeTokenExpiry(ctx, resp.Private, issued, &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *UserInvite) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data UserInviteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	invite, err := r.findUserInvite(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing User Invites", err)
		return
	}
	if invite != nil {
		issued := applyListed(invite, &data, loadTokenExpiry(ctx, req.Private, data))
		if resp.Private != nil {
			storeTokenExpiry(ctx, resp.Private, issued, &resp.Diagnostics)
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
		resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
		return
	}
	// Accepting an invite deletes it and creates the user. Removing the
	// resource then would plan the invite again, which NetBird refuses for
	// an email a user has.
	accepted, err := r.userWithEmail(ctx, data.Email.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing Users", err)
		return
	}
	if !accepted {
		resp.State.RemoveResource(ctx)
		return
	}
	data.Accepted = types.BoolValue(true)
	data.Expired = types.BoolValue(false)
	data.InviteToken = types.StringNull()
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

// Update regenerates the invite: expires_in is the only attribute that
// changes in place.
func (r *UserInvite) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data, state UserInviteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.Accepted.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("expires_in"), "Invite already accepted",
			"The invite was accepted, so NetBird no longer has it and there is nothing to regenerate. Nothing was changed.")
		return
	}
	regenerated, err := r.client.Users.RegenerateInvite(ctx, data.Id.ValueString(), api.UserInviteRegenerateRequest{
		ExpiresIn: intPointer(data.ExpiresIn),
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error regenerating User Invite", err)
		return
	}
	data.InviteToken = types.StringValue(regenerated.InviteToken)
	data.ExpiresAt = types.StringValue(regenerated.InviteExpiresAt.UTC().Format(time.RFC3339Nano))
	data.Expired = types.BoolValue(false)
	data.Accepted = types.BoolValue(false)
	issued := r.readBack(ctx, &data, inviteTokenExpiry{At: regenerated.InviteExpiresAt, FromWrite: true}, &resp.Diagnostics)
	if resp.Private != nil {
		storeTokenExpiry(ctx, resp.Private, issued, &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

// readBack takes the invite as the list holds it after a write, with the
// write's token only while the listed expiry is the one the write returned
// (applyListed): a regeneration in between revoked it. A failed read keeps
// what the write returned and warns: the write took effect, and its token is
// returned only once. It returns the issued expiry to keep.
func (r *UserInvite) readBack(ctx context.Context, data *UserInviteModel, written inviteTokenExpiry, diags *diag.Diagnostics) *inviteTokenExpiry {
	listed, err := r.findUserInvite(ctx, data.Id.ValueString())
	switch {
	case err != nil:
		diags.AddWarning("Could not read the invite back",
			"The invite was written and is saved with what NetBird answered; the next refresh reads it again.\n\n"+apiErrorDetail(err))
		return &written
	case listed == nil:
		diags.AddWarning("Could not read the invite back",
			"The invite was written, but NetBird does not list it; it is saved with what NetBird answered, and the next refresh reads it again.")
		return &written
	}
	issued := applyListed(listed, data, &written)
	if issued == nil {
		diags.AddWarning("Invite regenerated meanwhile",
			"The invite was regenerated outside Terraform right after this write, which revoked the token it returned, so "+
				"invite_token is null. Change expires_in to regenerate it again.")
	}
	return issued
}

func (r *UserInvite) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data UserInviteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// An accepted invite is gone already; deleteError takes not found as done.
	if err := deleteError(r.client.Users.DeleteInvite(ctx, data.Id.ValueString())); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting User Invite", err)
	}
}

func (r *UserInvite) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}

// intPointer returns the value as the API's *int, nil when null.
func intPointer(v types.Int64) *int {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	i := int(v.ValueInt64())
	return &i
}

// IdentitySchema names the object by its ID (#209).
func (r *UserInvite) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = idIdentity("the user invite")
}
