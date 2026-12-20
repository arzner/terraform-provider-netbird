// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ ephemeral.EphemeralResourceWithConfigure = &TokenEphemeral{}
var _ ephemeral.EphemeralResourceWithClose = &TokenEphemeral{}

func NewTokenEphemeral() ephemeral.EphemeralResource {
	return &TokenEphemeral{}
}

// TokenEphemeral creates a personal access token for one Terraform run: Open
// creates it, Close deletes it.
type TokenEphemeral struct {
	client *netbird.Client
}

type TokenEphemeralModel struct {
	UserID         types.String `tfsdk:"user_id"`
	Name           types.String `tfsdk:"name"`
	ExpirationDays types.Int64  `tfsdk:"expiration_days"`
	Id             types.String `tfsdk:"id"`
	Token          types.String `tfsdk:"token"`
	ExpirationDate types.String `tfsdk:"expiration_date"`
}

// tokenPrivate is what Close needs of the token Open created.
type tokenPrivate struct {
	UserID string `json:"user_id"`
	ID     string `json:"id"`
}

func (r *TokenEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_token"
}

func (r *TokenEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A personal access token that exists only during a Terraform run, so the token never reaches the state, " +
			"see [NetBird Docs](https://docs.netbird.io/how-to/access-netbird-public-api#creating-an-access-token) for more information.\n\n" +
			fmt.Sprintf(ephemeralLifecycle, "token", "the provider deletes it",
				"for a service that calls the API after the apply", "netbird_token") +
			"\n\nIf the provider cannot delete the token, the run warns with the token's ID; the token then expires after `expiration_days`.",
		Attributes: map[string]schema.Attribute{
			"user_id": schema.StringAttribute{
				MarkdownDescription: "ID of the user the token belongs to. A user whose role may create tokens can create one for itself, a regular user included. " +
					"A token for another user needs an admin or owner, and that user must be a service user of the same account.",
				Required:   true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Token name",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"expiration_days": schema.Int64Attribute{
				MarkdownDescription: "Days until NetBird expires the token (1 to 365), also when the provider could not delete it at the end of the run",
				Required:            true,
				Validators:          []validator.Int64{int64validator.Between(1, 365)},
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "Token ID",
				Computed:            true,
			},
			"token": schema.StringAttribute{
				MarkdownDescription: "Plaintext token",
				Computed:            true,
				Sensitive:           true,
			},
			"expiration_date": schema.StringAttribute{
				MarkdownDescription: "Expiry time (RFC 3339)",
				Computed:            true,
			},
		},
	}
}

func (r *TokenEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Ephemeral Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData))
		return
	}
	r.client = client
}

func (r *TokenEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data TokenEphemeralModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	private, ok := r.create(ctx, &data, &resp.Diagnostics)
	if !ok {
		return
	}
	raw, err := json.Marshal(private)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Token", "The provider could not record the token for the end of the run.") // not an API error: marshalling a struct of strings
	} else {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, ephemeralPrivateKey, raw)...)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
	}
	if resp.Diagnostics.HasError() {
		// Terraform calls Close only after a successful Open, so the token
		// would outlive the run.
		r.delete(ctx, private, &resp.Diagnostics)
	}
}

// create creates the token for a configuration and fills in its result
// attributes. A token NetBird answers for without the plaintext token is of
// no use and is deleted again; ok is set only for a usable token.
func (r *TokenEphemeral) create(ctx context.Context, data *TokenEphemeralModel, diags *diag.Diagnostics) (tokenPrivate, bool) {
	token, err := r.client.Tokens.Create(ctx, data.UserID.ValueString(), api.PersonalAccessTokenRequest{
		Name:      data.Name.ValueString(),
		ExpiresIn: int(data.ExpirationDays.ValueInt64()),
	})
	if err != nil {
		addAPIError(diags, "Error creating Token", err)
		switch {
		case createRefused(err):
		case token != nil && token.PersonalAccessToken.Id != "":
			// The token was created, but its answer could not be read.
			r.delete(ctx, tokenPrivate{UserID: data.UserID.ValueString(), ID: token.PersonalAccessToken.Id}, diags)
		default:
			mayExistWarning(diags, "Token", "token", data.Name.ValueString(), "the user's tokens", "expiration_days")
		}
		return tokenPrivate{}, false
	}
	private := tokenPrivate{UserID: data.UserID.ValueString(), ID: token.PersonalAccessToken.Id}
	if private.ID == "" {
		diags.AddError("Error creating Token", "NetBird answered without the token's ID, so the provider cannot delete it at the end of the run.")
		mayExistWarning(diags, "Token", "token", data.Name.ValueString(), "the user's tokens", "expiration_days")
		return tokenPrivate{}, false
	}
	if token.PlainToken == "" {
		diags.AddError("Error creating Token", "NetBird answered without the plaintext token.")
		r.delete(ctx, private, diags)
		return tokenPrivate{}, false
	}
	data.Id = types.StringValue(private.ID)
	data.Token = types.StringValue(token.PlainToken)
	data.ExpirationDate = types.StringValue(token.PersonalAccessToken.ExpirationDate.UTC().Format(time.RFC3339))
	return private, true
}

func (r *TokenEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	raw, diags := req.Private.GetKey(ctx, ephemeralPrivateKey)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || len(raw) == 0 {
		return
	}
	var private tokenPrivate
	if err := json.Unmarshal(raw, &private); err != nil || private.ID == "" || private.UserID == "" {
		resp.Diagnostics.AddWarning("Token not deleted",
			"The provider lost track of the token it created for this run, so it could not delete it. "+
				"List the user's tokens and delete the one with this configuration's name; it expires after expiration_days.") // not an API error: the private data the provider wrote
		return
	}
	r.delete(ctx, private, &resp.Diagnostics)
}

// delete deletes the token; one already gone counts as done. A failure is a
// warning with fixed text, the HTTP status and the token's ID, never the
// server's words, which could repeat the token: the run's work is done, and
// the token still expires on its own.
func (r *TokenEphemeral) delete(ctx context.Context, private tokenPrivate, diags *diag.Diagnostics) {
	if err := deleteError(r.client.Tokens.Delete(ctx, private.UserID, private.ID)); err != nil {
		diags.AddWarning("Token not deleted",
			fmt.Sprintf("The token %s created for this run is still valid until it expires: deleting it failed (%s). Delete it yourself.",
				private.ID, errorOutcome(err)))
	}
}
