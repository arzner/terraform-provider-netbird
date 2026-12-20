// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
var _ resource.Resource = &IdentityProvider{}
var _ resource.ResourceWithImportState = &IdentityProvider{}
var _ resource.ResourceWithModifyPlan = &IdentityProvider{}

func NewIdentityProvider() resource.Resource {
	return &IdentityProvider{}
}

// IdentityProvider defines the resource implementation.
type IdentityProvider struct {
	client *netbird.Client
}

// IdentityProviderModel describes the resource data model.
type IdentityProviderModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Type         types.String `tfsdk:"type"`
	ClientId     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
	// ClientSecretWo is write-only: always null in the plan and the state;
	// Create and Update read it from the configuration.
	ClientSecretWo        types.String `tfsdk:"client_secret_wo"`
	ClientSecretWoVersion types.Int64  `tfsdk:"client_secret_wo_version"`
	Issuer                types.String `tfsdk:"issuer"`
}

func (r *IdentityProvider) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_provider"
}

func (r *IdentityProvider) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage Identity Providers",
		MarkdownDescription: "Create and manage Identity Providers, see [NetBird Docs](https://docs.netbird.io/selfhosted/identity-providers) for more information.\n\n**Keeping the client secret out of the state.** `client_secret_wo` is write-only (Terraform 1.11+, OpenTofu 1.11+): Terraform sends it to NetBird but never stores it in the plan or the state, unlike `client_secret`, which is stored (sensitive only hides it from the output). Since the provider never sees the value again, it sends it on create and then only when `client_secret_wo_version` changes: changing `client_secret_wo` alone plans nothing and NetBird keeps the client secret it has. Pass the client secret in a variable declared with `ephemeral = true` (and `sensitive = true`): a variable that is only sensitive is stored in a saved plan's variables, ephemeral values are not. To move an existing resource, replace `client_secret` with `client_secret_wo` and set `client_secret_wo_version` (any number, for example 1), and remove `client_secret` from `ignore_changes` if it is listed there: the next apply updates the resource in place, sends the client secret and removes `client_secret` from the state. A plan that keeps `client_secret` in the state through `ignore_changes` while `client_secret_wo` is set is refused, since the old value would stay in the state and be sent again on the next version bump. To rotate the client secret later, change `client_secret_wo` and increase `client_secret_wo_version`. An import sets neither.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identity provider ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Human-readable name for the identity provider",
				Required:            true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Type of identity provider (adfs, authentik, entra, google, keycloak, microsoft, oidc, okta, pocketid, zitadel). A change is sent in place, and NetBird refuses to change the type of an existing provider: to change it, replace the resource (`terraform apply -replace=netbird_identity_provider.example`, with its address), which deletes the provider and creates one with a new ID. The user IDs NetBird gets through a provider include its ID, so users who signed in through the old one come back as new users.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf(identityProviderTypes...)},
			},
			"client_id": schema.StringAttribute{
				MarkdownDescription: "OAuth2 client ID",
				Required:            true,
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "OAuth2 client secret, kept in the state (marked sensitive, which only hides it from the output). Set this or `client_secret_wo`, not both; `client_secret_wo` keeps the secret out of the state. Must not be empty or blank: NetBird reads an empty secret as \"keep the one stored\".",
				Optional:            true,
				Sensitive:           true,
				Validators:          []validator.String{nonBlankString{}},
			},
			"client_secret_wo": schema.StringAttribute{
				MarkdownDescription: "OAuth2 client secret, write-only: sent to NetBird but never stored in the plan or the state (Terraform 1.11+, OpenTofu 1.11+). It is sent on create and, on update, only when `client_secret_wo_version` changes, so change the version to send a new secret. Set this or `client_secret`, not both. Must not be empty or blank.",
				Optional:            true,
				Sensitive:           true,
				WriteOnly:           true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("client_secret")),
					nonBlankString{},
				},
			},
			"client_secret_wo_version": schema.Int64Attribute{
				MarkdownDescription: "Any number that you change to send `client_secret_wo` again on the next apply; NetBird does not return the secret, so the provider cannot see when it changes. Left unchanged, an update keeps the secret NetBird has.",
				Optional:            true,
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("client_secret_wo")),
				},
			},
			"issuer": schema.StringAttribute{
				MarkdownDescription: "OIDC issuer URL",
				Required:            true,
			},
		},
	}
}

// ModifyPlan refuses a plan that keeps client_secret while client_secret_wo is set
// (refuseStoredKept).
func (r *IdentityProvider) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	refuseStoredKept(ctx, req.Config, req.Plan, path.Root("client_secret"), path.Root("client_secret_wo"), &resp.Diagnostics)
}

func (r *IdentityProvider) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func identityProviderAPIToTerraform(idp *api.IdentityProvider, data *IdentityProviderModel) {
	data.Id = types.StringPointerValue(idp.Id)
	data.Name = types.StringValue(idp.Name)
	data.Type = types.StringValue(string(idp.Type))
	data.ClientId = types.StringValue(idp.ClientId)
	data.Issuer = types.StringValue(idp.Issuer)
}

func identityProviderTerraformToAPI(_ context.Context, data IdentityProviderModel) api.IdentityProviderRequest {
	return api.IdentityProviderRequest{
		Name:         data.Name.ValueString(),
		Type:         api.IdentityProviderType(data.Type.ValueString()),
		ClientId:     data.ClientId.ValueString(),
		ClientSecret: data.ClientSecret.ValueString(),
		Issuer:       data.Issuer.ValueString(),
	}
}

func (r *IdentityProvider) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data IdentityProviderModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	idpReq := identityProviderTerraformToAPI(ctx, data)
	secret, diags := writeOnlySecret(ctx, req.Config, path.Root("client_secret_wo"), data.ClientSecret, true)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	idpReq.ClientSecret = secret.ValueString()

	idp, err := r.client.IdentityProviders.Create(withRequestSecrets(ctx, idpReq.ClientSecret), idpReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating Identity Provider", err)
		return
	}

	identityProviderAPIToTerraform(idp, &data)

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *IdentityProvider) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data IdentityProviderModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	idp, err := r.client.IdentityProviders.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error getting Identity Provider", err)
		return
	}

	identityProviderAPIToTerraform(idp, &data)

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *IdentityProvider) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data IdentityProviderModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.IsNull() || data.Id.IsUnknown() || data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	var state IdentityProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if guardFromRead(ctx, "identity provider", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *IdentityProviderModel) (diag.Diagnostics, error) {
		idp, err := r.client.IdentityProviders.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		identityProviderAPIToTerraform(idp, live)
		return nil, nil
	}) {
		return
	}

	idpReq := identityProviderTerraformToAPI(ctx, data)
	// An empty client secret keeps the one NetBird has (overlayConnectorConfig,
	// v0.84.1 and v0.85.2).
	secret, diags := writeOnlySecret(ctx, req.Config, path.Root("client_secret_wo"), data.ClientSecret,
		!data.ClientSecretWoVersion.Equal(state.ClientSecretWoVersion))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	idpReq.ClientSecret = secret.ValueString()

	idp, err := r.client.IdentityProviders.Update(withRequestSecrets(ctx, idpReq.ClientSecret), data.Id.ValueString(), idpReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Identity Provider", err)
		return
	}

	identityProviderAPIToTerraform(idp, &data)

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *IdentityProvider) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data IdentityProviderModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.IdentityProviders.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting Identity Provider", err)
	}
}

func (r *IdentityProvider) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}

// identityProviderTypes are the types the management server accepts
// (IdentityProviderType.IsValid, v0.84.1 and v0.83.2). Test_identityProviderTypes checks
// them against the server source at the pinned version.
var identityProviderTypes = []string{"adfs", "authentik", "entra", "google", "keycloak", "microsoft", "oidc", "okta", "pocketid", "zitadel"}

// IdentitySchema names the object by its ID (#209).
func (r *IdentityProvider) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = idIdentity("the identity provider")
}
