// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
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
	UsageLimit          types.Int64  `tfsdk:"usage_limit"`
	UsedTimes           types.Int64  `tfsdk:"used_times"`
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
				MarkdownDescription: "Expiry time in seconds (0 is unlimited). The API reports an absolute expiry date and no creation date, so this value cannot be read back and an imported key adopts whatever the configuration says. A changed value replaces the key. Left out of the configuration, a new key gets `0` and an existing one keeps the value it has, so it is not replaced; an imported key has none. Must not be negative. A value set for an imported key is checked against its timestamps: one the key cannot have been created with (a lifetime for a key that never expires, `0` for one that does, or a lifetime shorter than the time from its `updated_at` or `last_used`, whichever is earlier, to its expiry) replaces the key, and any other is recorded as configured, since the provider cannot verify the exact lifetime. A value known only at apply replaces an imported key, as it cannot be checked at plan time.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Int32{adoptInt32OnCreate(0), expirySecondsPlanModifier{}},
				Validators:          []validator.Int32{int32validator.AtLeast(0)},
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
			"usage_limit": schema.Int64Attribute{
				MarkdownDescription: "Maximum number of times SetupKey can be used (0 for unlimited). A one-off key is always limited to 1 by the server, so leave this unset for one-off keys. Left out of the configuration, a new object gets NetBird's value and an existing one keeps the value it has.",
				Computed:            true,
				Optional:            true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
				// NetBird keeps it as a 64-bit integer; the API client's int
				// is 32 bits wide in a 32-bit build of the provider, where a
				// value outside it would wrap (a negative limit is unlimited).
				Validators: []validator.Int64{int64validator.Between(math.MinInt, math.MaxInt)},
			},
			"used_times": schema.Int64Attribute{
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
// changes, and when a lifetime configured for a key without one in state
// contradicts the key's timestamps.
//
// The API has no field for the lifetime a key was created with. It reports an
// absolute expiry date and no creation date, so nothing can be measured back
// out of a read, and a key that was imported rather than created has no value
// for it in state. An update cannot send it either (NetBird's update takes
// only auto_groups and revoked). So a configured value for such a key is
// checked against the refreshed state: a value NetBird's key cannot have been
// created with replaces the key, and any other value is recorded as
// configured, which the provider cannot verify further. A value known only at
// apply cannot be checked, so it replaces the key, which is right whatever it
// turns out to be. A change between two known values replaces, because the
// server cannot move an expiry date.
type expirySecondsPlanModifier struct{}

func (expirySecondsPlanModifier) Description(context.Context) string {
	return "Replaces the setup key when the configured expiry changes, or when it contradicts the timestamps of a key that has none in state."
}

func (m expirySecondsPlanModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (expirySecondsPlanModifier) PlanModifyInt32(ctx context.Context, req planmodifier.Int32Request, resp *planmodifier.Int32Response) {
	// Creating or destroying: there is no prior value that could have changed.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	if !req.StateValue.IsNull() {
		if !req.PlanValue.Equal(req.StateValue) {
			resp.RequiresReplace = true
		}
		return
	}
	// Imported: nothing recorded. Left out it stays so (adoptInt32OnCreate).
	if req.PlanValue.IsNull() {
		return
	}
	if req.PlanValue.IsUnknown() {
		resp.RequiresReplace = true
		return
	}
	// The refreshed state: the plan holds last_used as unknown (#208).
	var expires, updatedAt, lastUsed types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("expires"), &expires)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("updated_at"), &updatedAt)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("last_used"), &lastUsed)...)
	if resp.Diagnostics.HasError() {
		return
	}
	existed := earliest(parseStateTime(updatedAt), parseStateTime(lastUsed))
	if expiryContradicts(parseStateTime(expires), existed, req.PlanValue.ValueInt32()) {
		resp.RequiresReplace = true
	}
}

// parseStateTime parses an RFC 3339 time from the state; zero when absent.
func parseStateTime(v types.String) time.Time {
	if v.IsNull() || v.IsUnknown() {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, v.ValueString())
	if err != nil {
		return time.Time{}
	}
	return t
}

// earliest returns the earliest non-zero time, or zero if there is none.
func earliest(times ...time.Time) time.Time {
	var first time.Time
	for _, t := range times {
		if !t.IsZero() && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

// expiryContradicts reports whether a key expiring at expires (zero: never)
// and known to exist at existed (zero: unknown) cannot have been created with
// a lifetime of seconds (0: unlimited). A key is created no later than any
// time NetBird reports it at (its updated_at, the last time a peer used it;
// the API has no creation date), so its lifetime is at least
// expires - existed. Both come from NetBird's clock, so no skew is allowed for.
func expiryContradicts(expires, existed time.Time, seconds int32) bool {
	if expires.IsZero() || seconds == 0 {
		return expires.IsZero() != (seconds == 0)
	}
	return !existed.IsZero() && time.Duration(seconds)*time.Second < expires.Sub(existed)
}

// ModifyPlan refuses a usage limit a one-off key cannot honour. The server
// pins a one-off key at a single use (and v0.85.2 refuses the request), so a
// configuration naming anything else describes a key that will never exist.
// It runs on the planned type, which a configuration leaving type out gets
// from the state or, for a new key, as one-off. It is not a ValidateConfig
// check, which would also refuse destroying the key under that configuration.
func (r *SetupKey) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var typ types.String
	var usageLimit types.Int64
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("type"), &typ)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("usage_limit"), &usageLimit)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkOneOffUsageLimit(typ, usageLimit, &resp.Diagnostics)
}

// checkOneOffUsageLimit refuses a configured usage limit other than 1 for a
// one-off key. Null or unknown values are not known to conflict.
func checkOneOffUsageLimit(typ types.String, usageLimit types.Int64, diags *diag.Diagnostics) {
	if typ.IsNull() || typ.IsUnknown() || usageLimit.IsNull() || usageLimit.IsUnknown() {
		return
	}
	if typ.ValueString() != "one-off" || usageLimit.ValueInt64() == 1 {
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
	l, diag := apiOrderStringList(ctx, data.AutoGroups, setupKey.AutoGroups)
	ret.Append(diag...)
	data.AutoGroups = l
	data.Ephemeral = types.BoolValue(setupKey.Ephemeral)
	data.Revoked = types.BoolValue(setupKey.Revoked)
	data.State = types.StringValue(setupKey.State)
	data.Type = types.StringValue(setupKey.Type)
	data.UsageLimit = types.Int64Value(int64(setupKey.UsageLimit))
	data.UsedTimes = types.Int64Value(int64(setupKey.UsedTimes))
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
		UsageLimit:          int(data.UsageLimit.ValueInt64()),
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
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, setupKeyIDLists(setupKey.AutoGroups), setupKeyIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)

	if resp.Diagnostics.HasError() {
		return
	}

	// NetBird ignores revoked on create, so a key configured as revoked is
	// revoked by an update right away, in the same apply.
	if wantRevoked && !setupKey.Revoked {
		seen, d := r.revokeCreated(ctx, setupKey.Id, &data)
		resp.Diagnostics.Append(d...)
		// The record follows the key data took last, as NetBird answered it.
		if seen != nil {
			resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, seen, setupKeyIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
		}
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
// replaces it, and data records the key as last seen. seen is the ID lists
// of that key, as NetBird answered them, for the order record, or nil when
// data kept the create's answer (the first read failed).
func (r *SetupKey) revokeCreated(ctx context.Context, id string, data *SetupKeyModel) (seen []idListOrder, diags diag.Diagnostics) {
	key := data.Key
	defer func() { data.Key = key }()
	const summary = "Setup key created but not revoked"
	const why = "NetBird ignores revoked when it creates a key, so the provider revokes it with an update right after. "
	const usable = " The key is not revoked and can be used to register peers until it is; the state records it, " +
		"and the next apply replaces it."
	current, err := r.client.SetupKeys.Get(ctx, id)
	if err != nil {
		diags.AddError(summary, why+"Reading the key for that failed: "+apiErrorDetail(err)+usable)
		return nil, diags
	}
	diags.Append(setupKeyAPIToTerraform(ctx, current, data)...)
	seen = setupKeyIDLists(current.AutoGroups)
	groups := current.AutoGroups
	if groups == nil {
		groups = []string{}
	}
	revoked, err := r.client.SetupKeys.Update(ctx, id, api.SetupKeyRequest{AutoGroups: groups, Revoked: true})
	if err == nil {
		diags.Append(setupKeyAPIToTerraform(ctx, revoked, data)...)
		return setupKeyIDLists(revoked.AutoGroups), diags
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
		seen = setupKeyIDLists(back.AutoGroups)
	default:
		diags.Append(setupKeyAPIToTerraform(ctx, back, data)...)
		seen = setupKeyIDLists(back.AutoGroups)
		diags.AddError(summary, why+"The update failed: "+apiErrorDetail(err)+usable)
	}
	return seen, diags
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

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, setupKeyIDLists(setupKey.AutoGroups), map[string]*types.List{"auto_groups": &data.AutoGroups}, req.State)...)
	resp.Diagnostics.Append(setupKeyAPIToTerraform(ctx, setupKey, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, setupKeyIDLists(setupKey.AutoGroups), setupKeyIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
}

// setupKeyIDLists are the setup key's ID lists NetBird keeps in the order
// given, at their attributes.
func setupKeyIDLists(autoGroups []string) []idListOrder {
	return []idListOrder{{path.Root("auto_groups"), autoGroups}}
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

	if guardFromRead(ctx, "netbird_setup_key", "setup key", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *SetupKeyModel) (diag.Diagnostics, error) {
		key, err := r.client.SetupKeys.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "setup key", setupKeyIDLists(key.AutoGroups), setupKeyIDLists(listIDs(ctx, live.AutoGroups)), req.State, &d) {
			return d, nil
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
	// NetBird writes a setup key on every update and answers with what it
	// stored.
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, setupKeyIDLists(setupKey.AutoGroups), setupKeyIDLists(listIDs(ctx, data.AutoGroups)), writtenState(ctx, resp.State, &data))...)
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
	importPassthrough(ctx, req, resp)
}
