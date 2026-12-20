// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &Scim{}
var _ resource.ResourceWithImportState = &Scim{}

func NewScim() resource.Resource {
	return &Scim{}
}

// Scim defines the resource implementation.
type Scim struct {
	client *netbird.Client
}

// ScimModel describes the resource data model.
type ScimModel struct {
	Id                types.String `tfsdk:"id"`
	ProviderName      types.String `tfsdk:"provider_name"`
	Prefix            types.String `tfsdk:"prefix"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	GroupPrefixes     types.List   `tfsdk:"group_prefixes"`
	UserGroupPrefixes types.List   `tfsdk:"user_group_prefixes"`
	ConnectorId       types.String `tfsdk:"connector_id"`
	AuthToken         types.String `tfsdk:"auth_token"`
	LastSyncedAt      types.String `tfsdk:"last_synced_at"`
}

func (r *Scim) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scim"
}

func (r *Scim) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage SCIM integrations",
		MarkdownDescription: "Create and manage SCIM integrations, see [NetBird Docs](https://docs.netbird.io/manage/team/idp-sync) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "SCIM integration ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"provider_name": schema.StringAttribute{
				MarkdownDescription: "Name of the SCIM identity provider",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"prefix": schema.StringAttribute{
				MarkdownDescription: "The connection prefix used for the SCIM provider. A change is made in place, so the integration keeps its ID and token. Left out, a new integration is requested with an empty prefix and the state records the prefix NetBird returns; an update keeps the server's value and plans it as known after apply, so configure it when something depends on it.",
				Optional:            true,
				Computed:            true,
			},
			"connector_id": schema.StringAttribute{
				MarkdownDescription: "Dex connector ID, for setups with the embedded identity provider. Left out, the server's value is kept and an update plans it as known after apply, so configure it when something depends on it.",
				Optional:            true,
				Computed:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Indicates whether the integration is enabled",
				Optional:            true,
				Computed:            true,
			},
			"group_prefixes": schema.ListAttribute{
				MarkdownDescription: "List of start_with string patterns for groups to sync",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"user_group_prefixes": schema.ListAttribute{
				MarkdownDescription: "List of start_with string patterns for groups which users to sync",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"auth_token": schema.StringAttribute{
				MarkdownDescription: "SCIM API token (only available in full after creation)",
				Computed:            true,
				Sensitive:           true,
				// An update keeps the token, so it is not unknown in its plan.
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"last_synced_at": schema.StringAttribute{
				MarkdownDescription: "Timestamp of when the integration was last synced",
				Computed:            true,
			},
		},
	}
}

func (r *Scim) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func scimAPIToTerraform(ctx context.Context, scim *api.ScimIntegration, data *ScimModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(strconv.FormatInt(scim.Id, 10))
	data.ProviderName = types.StringValue(scim.Provider)
	data.Enabled = types.BoolValue(scim.Enabled)
	data.LastSyncedAt = types.StringValue(scim.LastSyncedAt.Format("2006-01-02T15:04:05Z"))
	data.GroupPrefixes, d = sortedStringList(ctx, data.GroupPrefixes, scim.GroupPrefixes)
	ret.Append(d...)
	data.UserGroupPrefixes, d = sortedStringList(ctx, data.UserGroupPrefixes, scim.UserGroupPrefixes)
	ret.Append(d...)
	data.ConnectorId = types.StringPointerValue(scim.ConnectorId)
	// The prefix is read (a required response field, "" included), so a
	// change outside Terraform shows and an import has it. auth_token is
	// preserved from state by the callers.
	data.Prefix = types.StringValue(scim.Prefix)
	return ret
}

func (r *Scim) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ScimModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scimReq := api.CreateScimIntegrationRequest{
		Provider:          data.ProviderName.ValueString(),
		Prefix:            data.Prefix.ValueString(),
		GroupPrefixes:     stringListDefaultPointer(ctx, data.GroupPrefixes, nil),
		UserGroupPrefixes: stringListDefaultPointer(ctx, data.UserGroupPrefixes, nil),
		ConnectorId:       stringDefaultPointer(data.ConnectorId, nil),
	}

	planned := data
	scim, err := r.client.SCIM.Create(ctx, scimReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating SCIM integration", err)
		return
	}

	resp.Diagnostics.Append(scimAPIToTerraform(ctx, scim, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Capture the full auth_token from the create response
	authToken := types.StringValue(scim.AuthToken)

	// The create request has no enabled field, so a planned value the new
	// integration does not have is set by an update right after the create.
	// Enabling waits when the create's answer already differs from the plan
	// otherwise, so the integration is not turned on with other settings
	// than planned; disabling always goes out. The check below then
	// reports the difference.
	created := scimChangedSince(planned, data)
	differs := slices.ContainsFunc(created, func(a string) bool { return a != "enabled" })
	if !planned.Enabled.IsNull() && !planned.Enabled.IsUnknown() && planned.Enabled.ValueBool() != scim.Enabled &&
		(!planned.Enabled.ValueBool() || !differs) {
		enabled := planned.Enabled.ValueBool()
		// Only enabled: the create already set the rest, and sending it
		// again could overwrite a change made in between.
		updated, err := r.client.SCIM.Update(ctx, data.Id.ValueString(), api.UpdateScimIntegrationRequest{Enabled: &enabled})
		if err != nil {
			// Keep the created integration in state so it is not orphaned.
			data.AuthToken = authToken
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
			resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
			detail := apiErrorDetail(err)
			if differs {
				// The create's answer already differed; name it too.
				detail += fmt.Sprintf(" The new integration also has other values than planned for %s.", strings.Join(created, ", "))
			}
			resp.Diagnostics.AddError("Error setting enabled on the new SCIM integration", detail+scimKeepNote)
			return
		}
		// The answer is the integration as it is now. A known planned value
		// it contradicts fails the apply, naming the attribute, while the
		// state takes the answer and keeps the new integration and its token.
		// The filters are mapped against the plan, not the create's answer,
		// so an answer with the planned elements keeps the configured order.
		data.GroupPrefixes, data.UserGroupPrefixes = planned.GroupPrefixes, planned.UserGroupPrefixes
		resp.Diagnostics.Append(scimAPIToTerraform(ctx, updated, &data)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	data.AuthToken = authToken

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
	// The new integration as last returned, with or without the update.
	if changed := scimChangedSince(planned, data); len(changed) > 0 {
		resp.Diagnostics.AddError("SCIM integration differs from the plan",
			fmt.Sprintf("The new integration has other values than planned for %s.%s", strings.Join(changed, ", "), scimKeepNote))
	}
}

// scimKeepNote explains the state a failed create leaves: Terraform marks the
// new integration tainted, and the next apply would replace it.
const scimKeepNote = " The new integration and its token are kept in the state, marked tainted, so the next apply would replace it with a new token. To keep it, check it in NetBird, run terraform untaint (tofu untaint with OpenTofu) with the resource address, and check the next plan before applying it: a provider_name other than configured still replaces the integration, so align the configuration first. Create-time provisioners did not run for it; do their work separately."

// scimChangedSince lists the attributes with a known planned value that the
// read differs from.
func scimChangedSince(planned, read ScimModel) []string {
	var changed []string
	for _, a := range []struct {
		name          string
		planned, read attr.Value
	}{
		{"provider_name", planned.ProviderName, read.ProviderName},
		{"prefix", planned.Prefix, read.Prefix},
		{"enabled", planned.Enabled, read.Enabled},
		{"group_prefixes", planned.GroupPrefixes, read.GroupPrefixes},
		{"user_group_prefixes", planned.UserGroupPrefixes, read.UserGroupPrefixes},
		{"connector_id", planned.ConnectorId, read.ConnectorId},
	} {
		if !a.planned.IsUnknown() && !a.planned.IsNull() && !a.planned.Equal(a.read) {
			changed = append(changed, a.name)
		}
	}
	return changed
}

func (r *Scim) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data ScimModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scim, err := r.client.SCIM.Get(ctx, data.Id.ValueString())
	if err != nil {
		// By status only: the server's message is "Not found", and a gateway
		// error whose text says "not found" must not drop the integration.
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error getting SCIM integration", err)
		return
	}

	// Preserve auth_token from state
	authToken := data.AuthToken

	resp.Diagnostics.Append(scimAPIToTerraform(ctx, scim, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.AuthToken = authToken

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *Scim) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data ScimModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if guardFromRead(ctx, "SCIM integration", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *ScimModel) (diag.Diagnostics, error) {
		scim, err := r.client.SCIM.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		// NetBird does not return the token; Read keeps it from the state.
		authToken := live.AuthToken
		d := scimAPIToTerraform(ctx, scim, live)
		live.AuthToken = authToken
		return d, nil
	}) {
		return
	}

	var state ScimModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Only what the plan changes is sent, so an update for one attribute does
	// not write back another that ignore_changes keeps at its prior value,
	// reverting a change made in NetBird since. A left-out attribute is
	// unknown in the plan and takes the answer.
	var scimReq api.UpdateScimIntegrationRequest
	if scimPlanChanges(data.ConnectorId, state.ConnectorId) {
		scimReq.ConnectorId = data.ConnectorId.ValueStringPointer()
	}
	if scimPlanChanges(data.Prefix, state.Prefix) {
		scimReq.Prefix = data.Prefix.ValueStringPointer()
	}
	if scimPlanChanges(data.Enabled, state.Enabled) {
		scimReq.Enabled = data.Enabled.ValueBoolPointer()
	}
	if scimPlanChanges(data.GroupPrefixes, state.GroupPrefixes) {
		scimReq.GroupPrefixes = stringListDefaultPointer(ctx, data.GroupPrefixes, nil)
	}
	if scimPlanChanges(data.UserGroupPrefixes, state.UserGroupPrefixes) {
		scimReq.UserGroupPrefixes = stringListDefaultPointer(ctx, data.UserGroupPrefixes, nil)
	}

	planned := data
	scim, err := r.client.SCIM.Update(ctx, data.Id.ValueString(), scimReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating SCIM integration", err)
		return
	}

	resp.Diagnostics.Append(scimAPIToTerraform(ctx, scim, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.AuthToken = state.AuthToken
	// The answer is the integration as it is now. A known planned value it
	// contradicts fails the apply, naming the attribute, and the state takes
	// the answer, so nothing depending on the integration uses a stale value.
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
	if changed := scimChangedSince(planned, data); len(changed) > 0 {
		resp.Diagnostics.AddError("SCIM integration differs from the plan",
			fmt.Sprintf("The update returned other values than planned for %s. The state holds the returned values; check them in NetBird and apply again.", strings.Join(changed, ", ")))
	}
}

// scimPlanChanges reports whether a planned value is known, set and differs
// from the prior state.
func scimPlanChanges(planned, prior attr.Value) bool {
	return !planned.IsUnknown() && !planned.IsNull() && !planned.Equal(prior)
}

func (r *Scim) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data ScimModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.SCIM.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting SCIM integration", err)
	}
}

func (r *Scim) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}

// IdentitySchema names the object by its ID (#209).
func (r *Scim) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = idIdentity("the SCIM integration")
}
