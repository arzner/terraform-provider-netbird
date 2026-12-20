// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int32planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &SetupKey{}
var _ resource.ResourceWithImportState = &SetupKey{}
var _ resource.ResourceWithValidateConfig = &SetupKey{}
var _ resource.ResourceWithModifyPlan = &SetupKey{}

func NewSetupKey() resource.Resource {
	return &SetupKey{}
}

// SetupKey defines the resource implementation.
type SetupKey struct {
	client *netbird.Client
}

// SetupKeyModel describes the resource data model.
type SetupKeyModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Expires             types.String `tfsdk:"expires"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
	LastUsed            types.String `tfsdk:"last_used"`
	Key                 types.String `tfsdk:"key"`
	Type                types.String `tfsdk:"type"`
	UsageLimit          types.Int32  `tfsdk:"usage_limit"`
	UsedTimes           types.Int32  `tfsdk:"used_times"`
	ExpirySeconds       types.Int32  `tfsdk:"expiry_seconds"`
	State               types.String `tfsdk:"state"`
	AutoGroups          types.List   `tfsdk:"auto_groups"`
	Ephemeral           types.Bool   `tfsdk:"ephemeral"`
	AllowExtraDnsLabels types.Bool   `tfsdk:"allow_extra_dns_labels"`
	Valid               types.Bool   `tfsdk:"valid"`
	Revoked             types.Bool   `tfsdk:"revoked"`
}

func (r *SetupKey) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_setup_key"
}

func (r *SetupKey) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and Manage Setup Keys",
		MarkdownDescription: "Create and Manage Setup Keys, see [NetBird Docs](https://docs.netbird.io/how-to/register-machines-using-setup-keys) for more information.\n\nThe plaintext `key` is stored in the state. For a key needed only during one run, such as one a provisioner registers a machine with, the `netbird_setup_key` ephemeral resource keeps it out of the plan and the state and deletes it when the run ends.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "SetupKey ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "SetupKey Name",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"expires": schema.StringAttribute{
				MarkdownDescription: "SetupKey Expiration Date",
				Computed:            true,
			},
			"expiry_seconds": schema.Int32Attribute{
				MarkdownDescription: "Expiry time in seconds (0 is unlimited). The API reports an absolute expiry date and no creation date, so this value cannot be read back and an imported key adopts whatever the configuration says. A changed value replaces the key. Left out of the configuration, a new key gets `0` and an existing one keeps the value it has, so it is not replaced; an imported key has none until the configuration sets one.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{adoptInt32OnCreate(0), expirySecondsPlanModifier{}},
			},
			"updated_at": schema.StringAttribute{
				MarkdownDescription: "Creation timestamp",
				Computed:            true,
			},
			"last_used": schema.StringAttribute{
				MarkdownDescription: "Last usage time",
				Computed:            true,
				// The server changes it on its own: unknown in an update plan (#208).
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "Plaintext setup key",
				Computed:            true,
				Sensitive:           true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Setup Key type (one-off or reusable). Left out of the configuration, a new object gets `one-off` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{adoptString("one-off"), stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("one-off", "reusable")},
			},
			"usage_limit": schema.Int32Attribute{
				MarkdownDescription: "Maximum number of times SetupKey can be used (0 for unlimited). A one-off key is always limited to 1 by the server, so leave this unset for one-off keys. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				PlanModifiers: []planmodifier.Int32{
					int32planmodifier.UseStateForUnknown(),
					int32planmodifier.RequiresReplace(),
				},
			},
			"used_times": schema.Int32Attribute{
				MarkdownDescription: "Number of times Setup Key was used",
				Computed:            true,
				// The server changes it on its own: unknown in an update plan (#208).
			},
			"state": schema.StringAttribute{
				MarkdownDescription: "Setup key state (valid or expired)",
				Computed:            true,
			},
			"auto_groups": schema.ListAttribute{
				MarkdownDescription: "List of groups to automatically assign to peers created through this setup key. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
			"ephemeral": schema.BoolAttribute{
				MarkdownDescription: "Indicate that the peer will be ephemeral or not, ephemeral peers are deleted after 10 minutes of inactivity. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
					boolplanmodifier.RequiresReplace(),
				},
			},
			"allow_extra_dns_labels": schema.BoolAttribute{
				MarkdownDescription: "Allow extra DNS labels to be added to the peer. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
					boolplanmodifier.RequiresReplace(),
				},
			},
			"valid": schema.BoolAttribute{
				MarkdownDescription: "True if setup key can be used to create more Peers",
				Computed:            true,
			},
			"revoked": schema.BoolAttribute{
				MarkdownDescription: "Set to true to revoke setup key. NetBird creates a key unrevoked, so a key created with `revoked = true` is revoked by an update in the same apply. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

// expirySecondsPlanModifier replaces the setup key when its configured lifetime
// changes, except when there is no prior value to compare against.
//
// The API has no field for the lifetime a key was created with. It reports an
// absolute expiry date and no creation date, so nothing can be measured back
// out of a read, and a key that was imported rather than created has no value
// for it in state. Reading that absence as a change is what plain
// RequiresReplace does, and it would destroy the key the user has just imported
// and hand back a different secret. The configured value is adopted instead,
// which costs one no-op update. A change between two known values still
// replaces, because the server cannot move an expiry date.
type expirySecondsPlanModifier struct{}

func (expirySecondsPlanModifier) Description(context.Context) string {
	return "Replaces the setup key when the configured expiry changes, and adopts the configured value when state has none."
}

func (m expirySecondsPlanModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (expirySecondsPlanModifier) PlanModifyInt32(ctx context.Context, req planmodifier.Int32Request, resp *planmodifier.Int32Response) {
	// Creating or destroying: there is no prior value that could have changed.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	// Imported, so never recorded: take the planned value as it stands.
	if req.StateValue.IsNull() {
		return
	}
	if !req.PlanValue.Equal(req.StateValue) {
		resp.RequiresReplace = true
	}
}

// ValidateConfig rejects a usage limit a one-off key cannot honour. The server
// pins a one-off key at a single use and ignores what the request asked for, so
// a configuration naming anything else describes a key that will never exist.
// Left alone, that surfaces at apply time as "Provider produced inconsistent
// result after apply", which does not say what to change, and it leaves the
// difference in state where it later forces the key to be recreated. A type
// left out is adopted (one-off only for a new key), so that case is checked
// by ModifyPlan on the planned type.
func (r *SetupKey) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data SetupKeyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkOneOffUsageLimit(data.Type, data.UsageLimit, &resp.Diagnostics)
}

// ModifyPlan repeats the check on the planned type, which a configuration
// leaving type out gets from the state or, for a new key, as one-off.
// Destroy is never refused.
func (r *SetupKey) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var typ types.String
	var usageLimit types.Int32
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("type"), &typ)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("usage_limit"), &usageLimit)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkOneOffUsageLimit(typ, usageLimit, &resp.Diagnostics)
}

// checkOneOffUsageLimit refuses a configured usage limit other than 1 for a
// one-off key. Null or unknown values are not known to conflict.
func checkOneOffUsageLimit(typ types.String, usageLimit types.Int32, diags *diag.Diagnostics) {
	if typ.IsNull() || typ.IsUnknown() || usageLimit.IsNull() || usageLimit.IsUnknown() {
		return
	}
	if typ.ValueString() != "one-off" || usageLimit.ValueInt32() == 1 {
		return
	}
	diags.AddAttributeError(
		path.Root("usage_limit"),
		"Invalid Attribute Combination",
		`A one-off setup key can be used once, and the server fixes its usage limit at 1 whatever the request asks for. Remove usage_limit, set it to 1, or set type to "reusable".`,
	)
}

func (r *SetupKey) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func setupKeyAPIToTerraform(ctx context.Context, setupKey *api.SetupKey, data *SetupKeyModel) diag.Diagnostics {
	var ret diag.Diagnostics
	data.Id = types.StringValue(setupKey.Id)
	data.Name = types.StringValue(setupKey.Name)
	data.Expires = types.StringValue(setupKey.Expires.Format(time.RFC3339))
	data.UpdatedAt = types.StringValue(setupKey.UpdatedAt.Format(time.RFC3339))
	data.LastUsed = types.StringValue(setupKey.LastUsed.Format(time.RFC3339))
	data.AllowExtraDnsLabels = types.BoolValue(setupKey.AllowExtraDnsLabels)
	l, diag := sortedStringList(ctx, data.AutoGroups, setupKey.AutoGroups)
	ret.Append(diag...)
	data.AutoGroups = l
	data.Ephemeral = types.BoolValue(setupKey.Ephemeral)
	data.Revoked = types.BoolValue(setupKey.Revoked)
	data.State = types.StringValue(setupKey.State)
	data.Type = types.StringValue(setupKey.Type)
	data.UsageLimit = types.Int32Value(int32(setupKey.UsageLimit))
	data.UsedTimes = types.Int32Value(int32(setupKey.UsedTimes))
	data.Valid = types.BoolValue(setupKey.Valid)
	return ret
}

func (r *SetupKey) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data SetupKeyModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	createRequest := api.CreateSetupKeyRequest{
		AllowExtraDnsLabels: data.AllowExtraDnsLabels.ValueBoolPointer(),
		AutoGroups:          stringListDefault(ctx, data.AutoGroups, []string{}),
		Ephemeral:           data.Ephemeral.ValueBoolPointer(),
		ExpiresIn:           int(data.ExpirySeconds.ValueInt32()),
		Name:                data.Name.ValueString(),
		Type:                data.Type.ValueString(),
		UsageLimit:          int(data.UsageLimit.ValueInt32()),
	}

	// The mapping below overwrites the plan with NetBird's answer.
	wantRevoked := data.Revoked.ValueBool()

	setupKey, err := r.client.SetupKeys.Create(ctx, createRequest)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating SetupKey", err)
		return
	}

	resp.Diagnostics.Append(setupKeyAPIToTerraform(ctx, &api.SetupKey{
		AllowExtraDnsLabels: setupKey.AllowExtraDnsLabels,
		AutoGroups:          setupKey.AutoGroups,
		Ephemeral:           setupKey.Ephemeral,
		Expires:             setupKey.Expires,
		Id:                  setupKey.Id,
		Key:                 setupKey.Key,
		LastUsed:            setupKey.LastUsed,
		Name:                setupKey.Name,
		Revoked:             setupKey.Revoked,
		State:               setupKey.State,
		Type:                setupKey.Type,
		UpdatedAt:           setupKey.UpdatedAt,
		UsageLimit:          setupKey.UsageLimit,
		UsedTimes:           setupKey.UsedTimes,
		Valid:               setupKey.Valid,
	}, &data)...)
	data.Key = types.StringValue(setupKey.Key)

	if resp.Diagnostics.HasError() {
		return
	}

	// NetBird ignores revoked on create, so a key configured as revoked is
	// revoked by an update right away, in the same apply.
	if wantRevoked && !setupKey.Revoked {
		resp.Diagnostics.Append(r.revokeCreated(ctx, setupKey.Id, &data)...)
		if resp.Diagnostics.HasError() {
			// The key exists; the state records it as NetBird holds it.
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
			return
		}
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// revokeCreated revokes a key just created and maps the result into data,
// keeping the key value the create returned. The update is built from a read
// of the key right before it, changing only revoked, so that a group
// assigned since the create stays. If the update fails, a read-back decides:
// revoked means the answer was lost and all is well; unrevoked, or a read
// that fails, is an error that leaves the key tainted, so the next apply
// replaces it, and data records the key as last seen.
func (r *SetupKey) revokeCreated(ctx context.Context, id string, data *SetupKeyModel) diag.Diagnostics {
	var diags diag.Diagnostics
	key := data.Key
	defer func() { data.Key = key }()
	const summary = "Setup key created but not revoked"
	const why = "NetBird ignores revoked when it creates a key, so the provider revokes it with an update right after. "
	const usable = " The key is not revoked and can be used to register peers until it is; the state records it, " +
		"and the next apply replaces it."
	current, err := r.client.SetupKeys.Get(ctx, id)
	if err != nil {
		diags.AddError(summary, why+"Reading the key for that failed: "+apiErrorDetail(err)+usable)
		return diags
	}
	diags.Append(setupKeyAPIToTerraform(ctx, current, data)...)
	groups := current.AutoGroups
	if groups == nil {
		groups = []string{}
	}
	revoked, err := r.client.SetupKeys.Update(ctx, id, api.SetupKeyRequest{AutoGroups: groups, Revoked: true})
	if err == nil {
		diags.Append(setupKeyAPIToTerraform(ctx, revoked, data)...)
		return diags
	}
	back, getErr := r.client.SetupKeys.Get(ctx, id)
	switch {
	case getErr != nil:
		diags.AddError(summary, why+"The update failed: "+apiErrorDetail(err)+" Reading the key back failed too: "+
			apiErrorDetail(getErr)+" It is not known whether the key is revoked; the state records it as not, "+
			"and the next apply replaces it.")
	case back.Revoked:
		// The update took effect; only its answer was lost.
		diags.Append(setupKeyAPIToTerraform(ctx, back, data)...)
	default:
		diags.Append(setupKeyAPIToTerraform(ctx, back, data)...)
		diags.AddError(summary, why+"The update failed: "+apiErrorDetail(err)+usable)
	}
	return diags
}

func (r *SetupKey) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data SetupKeyModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	setupKey, err := r.client.SetupKeys.Get(ctx, data.Id.ValueString())

	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting SetupKey", err)
		}
		return
	}

	resp.Diagnostics.Append(setupKeyAPIToTerraform(ctx, setupKey, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *SetupKey) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data SetupKeyModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	if guardFromRead(ctx, "setup key", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *SetupKeyModel) (diag.Diagnostics, error) {
		key, err := r.client.SetupKeys.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		return setupKeyAPIToTerraform(ctx, key, live), nil
	}) {
		return
	}

	setupKey, err := r.client.SetupKeys.Update(ctx, data.Id.ValueString(), api.SetupKeyRequest{
		AutoGroups: stringListDefault(ctx, data.AutoGroups, []string{}),
		Revoked:    data.Revoked.ValueBool(),
	})

	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Setup Key", err)
		return
	}

	resp.Diagnostics.Append(setupKeyAPIToTerraform(ctx, setupKey, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

}

func (r *SetupKey) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data SetupKeyModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.SetupKeys.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting SetupKey", err)
	}
}

func (r *SetupKey) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
