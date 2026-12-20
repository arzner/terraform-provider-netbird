// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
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

// inviteRoles are the roles an invite can carry: NetBird refuses owner.
var inviteRoles = slices.DeleteFunc(slices.Clone(userRoles), func(r string) bool { return r == "owner" })

func (r *UserInvite) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user_invite"
}

func (r *UserInvite) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An invite link for a new local user of NetBird's embedded identity provider; with an external " +
			"identity provider NetBird refuses invites. The user is created when they accept the invite with `invite_token` " +
			"and a password; until then the invite is pending. NetBird has no update for an invite: changing `email`, `name`, " +
			"`role` or `auto_groups` replaces it, which invalidates the link sent before. Changing `expires_in` " +
			"regenerates the invite in place: it keeps its ID and gets a new `invite_token` and `expires_at`, and the link " +
			"sent before stops working. Accepting the invite deletes it on the server; as long as a user with its " +
			"email exists, the resource stays in the state with `accepted = true` instead of being created again, and " +
			"destroying it then deletes nothing. If that user is deleted too, the next plan creates the invite again. " +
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
				Validators:    []validator.Set{setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
			"expires_in": schema.Int64Attribute{
				MarkdownDescription: "How long the invite is valid, in seconds, from its creation or regeneration; at least " +
					"3600. Left out, NetBird uses 259200 (72 hours). NetBird does not return it, so it stays as configured; " +
					"a change regenerates the invite.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.AtLeast(minInviteExpiresIn)},
			},
			"invite_token": schema.StringAttribute{
				MarkdownDescription: "The invite token to share with the user. NetBird returns it only when the invite is " +
					"created or regenerated: an import cannot recover it, and it is null once the invite is accepted.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: keep,
			},
			"expires_at": schema.StringAttribute{
				MarkdownDescription: "When the invite expires (RFC 3339 in UTC)",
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
	if resp.Diagnostics.HasError() || plan.ExpiresIn.Equal(state.ExpiresIn) {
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
	data.ExpiresAt = types.StringValue(invite.ExpiresAt.UTC().Format(time.RFC3339))
	data.CreatedAt = types.StringValue(invite.CreatedAt.UTC().Format(time.RFC3339))
	data.Expired = types.BoolValue(invite.Expired)
	data.Accepted = types.BoolValue(false)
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
	// not the stored one; the list has that.
	if listed, err := r.findUserInvite(ctx, created.Id); err == nil && listed != nil {
		userInviteAPIToTerraform(listed, &data)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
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
		userInviteAPIToTerraform(invite, &data)
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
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
	data.ExpiresAt = types.StringValue(regenerated.InviteExpiresAt.UTC().Format(time.RFC3339))
	data.Expired = types.BoolValue(false)
	data.Accepted = types.BoolValue(false)
	if listed, err := r.findUserInvite(ctx, data.Id.ValueString()); err == nil && listed != nil {
		userInviteAPIToTerraform(listed, &data)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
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
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// intPointer returns the value as the API's *int, nil when null.
func intPointer(v types.Int64) *int {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	i := int(v.ValueInt64())
	return &i
}
