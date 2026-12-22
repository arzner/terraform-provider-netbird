// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ ephemeral.EphemeralResourceWithConfigure = &SetupKeyEphemeral{}
var _ ephemeral.EphemeralResourceWithClose = &SetupKeyEphemeral{}

func NewSetupKeyEphemeral() ephemeral.EphemeralResource {
	return &SetupKeyEphemeral{}
}

// SetupKeyEphemeral creates a setup key for one Terraform run: Open creates
// it, Close revokes and deletes it.
type SetupKeyEphemeral struct {
	client *netbird.Client
}

type SetupKeyEphemeralModel struct {
	Name                types.String `tfsdk:"name"`
	ExpiresIn           types.Int64  `tfsdk:"expires_in"`
	UsageLimit          types.Int64  `tfsdk:"usage_limit"`
	Ephemeral           types.Bool   `tfsdk:"ephemeral"`
	AutoGroups          types.List   `tfsdk:"auto_groups"`
	AllowExtraDnsLabels types.Bool   `tfsdk:"allow_extra_dns_labels"`
	Id                  types.String `tfsdk:"id"`
	Key                 types.String `tfsdk:"key"`
	Expires             types.String `tfsdk:"expires"`
}

// setupKeyPrivate is what Close needs of the key Open created.
type setupKeyPrivate struct {
	ID string `json:"id"`
}

const ephemeralPrivateKey = "created"

// ephemeralLifecycle is the part of the documentation the ephemeral
// resources share.
const ephemeralLifecycle = "Terraform opens an ephemeral resource in every run that uses it, `plan` included, and closes it " +
	"when the run is done: each `plan` and each `apply` creates a new %[1]s, and %[2]s when the run ends. " +
	"While an argument is not known yet, for example the ID of an object the same run creates, Terraform defers opening it " +
	"until the apply, so a `plan` creates no %[1]s then. " +
	"Its values are never stored in the plan or the state. Use it where the %[1]s is needed only during the run, " +
	"such as a provider configuration, a write-only attribute or a provisioner of a resource that finishes in the same run. " +
	"For a %[1]s that has to outlive the run, for example %[3]s, use the `%[4]s` resource. " +
	"Needs Terraform 1.10+ or OpenTofu 1.11+."

func (r *SetupKeyEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_setup_key"
}

func (r *SetupKeyEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A setup key that exists only during a Terraform run, so the key never reaches the state, " +
			"see [NetBird Docs](https://docs.netbird.io/how-to/register-machines-using-setup-keys) for more information.\n\n" +
			fmt.Sprintf(ephemeralLifecycle, "setup key", "the provider revokes and deletes it",
				"for a machine that boots and registers after the apply", "netbird_setup_key") +
			"\n\nPass the key to the machine without writing it to a disk or a command line, as the example does with `local-exec`, " +
			"an environment variable and `netbird up --setup-key-file /dev/stdin` over ssh: `remote-exec` uploads its inline commands as a script, " +
			"which stays on the machine when a command fails, and a command-line argument is visible to every process on the machine." +
			"\n\nPeers registered with the key stay registered after it is deleted. " +
			"If the provider cannot revoke or delete the key, the run warns with the key's ID; the key then expires after `expires_in`.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Setup key name",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"expires_in": schema.Int64Attribute{
				MarkdownDescription: "Seconds until NetBird expires the key, also when the provider could not revoke and delete it at the end of the run",
				Required:            true,
				Validators:          []validator.Int64{int64validator.Between(1, math.MaxInt32)},
			},
			"usage_limit": schema.Int64Attribute{
				MarkdownDescription: "How many peers can register with the key (0 for unlimited). Defaults to 1.",
				Optional:            true,
				// NetBird keeps it as a 64-bit integer; the API client's int
				// is 32 bits wide in a 32-bit build of the provider.
				Validators: []validator.Int64{int64validator.Between(0, math.MaxInt)},
			},
			"ephemeral": schema.BoolAttribute{
				MarkdownDescription: "Peers registered with the key are ephemeral: NetBird removes them after they have been offline for a while. Defaults to false.",
				Optional:            true,
			},
			"auto_groups": schema.ListAttribute{
				MarkdownDescription: "IDs of the groups peers registered with the key join; NetBird refuses the All group",
				Optional:            true,
				ElementType:         types.StringType,
				Validators:          []validator.List{listvalidator.NoNullValues()},
			},
			"allow_extra_dns_labels": schema.BoolAttribute{
				MarkdownDescription: "Peers registered with the key may add extra DNS labels. Defaults to false.",
				Optional:            true,
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "Setup key ID",
				Computed:            true,
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "Plaintext setup key",
				Computed:            true,
				Sensitive:           true,
			},
			"expires": schema.StringAttribute{
				MarkdownDescription: "Expiry time (RFC 3339)",
				Computed:            true,
			},
		},
	}
}

func (r *SetupKeyEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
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

// setupKeyEphemeralRequest is the create request for a configuration. The
// key is reusable, so usage_limit alone sets how often it can be used (a
// one-off key refuses any limit but 1).
func setupKeyEphemeralRequest(ctx context.Context, data SetupKeyEphemeralModel) (api.CreateSetupKeyRequest, diag.Diagnostics) {
	var diags diag.Diagnostics
	groups := []string{}
	if !data.AutoGroups.IsNull() {
		diags.Append(data.AutoGroups.ElementsAs(ctx, &groups, false)...)
	}
	limit := int64(1)
	if !data.UsageLimit.IsNull() {
		limit = data.UsageLimit.ValueInt64()
	}
	return api.CreateSetupKeyRequest{
		Name:                data.Name.ValueString(),
		Type:                "reusable",
		ExpiresIn:           int(data.ExpiresIn.ValueInt64()),
		UsageLimit:          int(limit),
		AutoGroups:          groups,
		Ephemeral:           data.Ephemeral.ValueBoolPointer(),
		AllowExtraDnsLabels: data.AllowExtraDnsLabels.ValueBoolPointer(),
	}, diags
}

func (r *SetupKeyEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data SetupKeyEphemeralModel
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
		resp.Diagnostics.AddError("Error creating Setup Key", "The provider could not record the key for the end of the run.") // not an API error: marshalling a struct of strings
	} else {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, ephemeralPrivateKey, raw)...)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
	}
	if resp.Diagnostics.HasError() {
		// Terraform calls Close only after a successful Open, so the key
		// would outlive the run.
		r.revokeAndDelete(ctx, private, &resp.Diagnostics)
	}
}

// create creates the key for a configuration and fills in its result
// attributes. A key NetBird answers for without the plaintext key is of no
// use and is revoked and deleted again; ok is set only for a usable key.
func (r *SetupKeyEphemeral) create(ctx context.Context, data *SetupKeyEphemeralModel, diags *diag.Diagnostics) (setupKeyPrivate, bool) {
	createReq, d := setupKeyEphemeralRequest(ctx, *data)
	diags.Append(d...)
	if diags.HasError() {
		return setupKeyPrivate{}, false
	}
	key, err := r.client.SetupKeys.Create(ctx, createReq)
	if err != nil {
		addAPIError(diags, "Error creating Setup Key", err)
		switch {
		case createRefused(err):
		case key != nil && key.Id != "":
			// The key was created, but its answer could not be read.
			r.revokeAndDelete(ctx, setupKeyPrivate{ID: key.Id}, diags)
		default:
			mayExistWarning(diags, "Setup Key", "setup key", "setup keys", "expires_in")
		}
		return setupKeyPrivate{}, false
	}
	if key.Id == "" {
		diags.AddError("Error creating Setup Key", "NetBird answered without the key's ID, so the provider cannot delete it at the end of the run.")
		mayExistWarning(diags, "Setup Key", "setup key", "setup keys", "expires_in")
		return setupKeyPrivate{}, false
	}
	private := setupKeyPrivate{ID: key.Id}
	if key.Key == "" {
		diags.AddError("Error creating Setup Key", "NetBird answered without the plaintext key.")
		r.revokeAndDelete(ctx, private, diags)
		return setupKeyPrivate{}, false
	}
	data.Id = types.StringValue(key.Id)
	data.Key = types.StringValue(key.Key)
	data.Expires = types.StringValue(key.Expires.UTC().Format(time.RFC3339))
	return private, true
}

func (r *SetupKeyEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	raw, diags := req.Private.GetKey(ctx, ephemeralPrivateKey)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || len(raw) == 0 {
		return
	}
	var private setupKeyPrivate
	if err := json.Unmarshal(raw, &private); err != nil || private.ID == "" {
		resp.Diagnostics.AddWarning("Setup Key not deleted",
			"The provider lost track of the setup key it created for this run, so it could not revoke and delete it. "+
				"List the account's setup keys and delete the one with this configuration's name; it expires after expires_in.") // not an API error: the private data the provider wrote
		return
	}
	r.revokeAndDelete(ctx, private, &resp.Diagnostics)
}

// revokeAndDelete revokes the key, so it is no longer valid even if the
// delete fails, then deletes it. The revocation replaces the key's groups, so
// it sends the ones the key has now: a group deleted since the key was
// created would make NetBird refuse it. A failed read or revocation still
// tries the delete, which also makes the key unusable. A key already gone
// counts as done. A failure is a warning with fixed text, the HTTP status and
// the key's ID, never the server's words, which could repeat the key: the
// run's work is done, and the key still expires on its own.
func (r *SetupKeyEphemeral) revokeAndDelete(ctx context.Context, private setupKeyPrivate, diags *diag.Diagnostics) {
	current, revokeErr := r.client.SetupKeys.Get(ctx, private.ID)
	if revokeErr == nil {
		groups := current.AutoGroups
		if groups == nil {
			groups = []string{}
		}
		_, revokeErr = r.client.SetupKeys.Update(ctx, private.ID, api.SetupKeyRequest{AutoGroups: groups, Revoked: true})
	}
	if netbird.IsNotFound(revokeErr) {
		return
	}
	err := deleteError(r.client.SetupKeys.Delete(ctx, private.ID))
	if err == nil {
		return
	}
	if revokeErr == nil {
		diags.AddWarning("Setup Key revoked but not deleted",
			fmt.Sprintf("The setup key %s created for this run is revoked, so no peer can register with it, but deleting it failed (%s). Delete it yourself.",
				private.ID, errorOutcome(err)))
		return
	}
	diags.AddWarning("Setup Key not revoked or deleted",
		fmt.Sprintf("The setup key %s created for this run is still valid until it expires: revoking it failed (%s), and deleting it failed (%s). Delete it yourself.",
			private.ID, errorOutcome(revokeErr), errorOutcome(err)))
}
