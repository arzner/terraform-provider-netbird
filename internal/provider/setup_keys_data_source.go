// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSourceWithConfigValidators = &SetupKeysDataSource{}

// NewSetupKeysDataSource returns the netbird_setup_keys data source.
func NewSetupKeysDataSource() datasource.DataSource {
	return &SetupKeysDataSource{}
}

// SetupKeysDataSource lists the setup keys matching its filters.
type SetupKeysDataSource struct {
	client *netbird.Client
}

// SetupKeysModel describes the netbird_setup_keys data model.
type SetupKeysModel struct {
	Name      types.String              `tfsdk:"name"`
	Type      types.String              `tfsdk:"type"`
	Revoked   types.Bool                `tfsdk:"revoked"`
	Ids       types.List                `tfsdk:"ids"`
	SetupKeys []SetupKeyDataSourceModel `tfsdk:"setup_keys"`
}

func (d *SetupKeysDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_setup_keys"
}

func (d *SetupKeysDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData))
		return
	}
	d.client = client
}

func (d *SetupKeysDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the setup keys matching all the given filters (at least one). Unlike `netbird_setup_key`, matching nothing is not an error. Each key has the attributes of `netbird_setup_key`; the key value itself is not among them, as NetBird returns it only when the key is created. See [NetBird Docs](https://docs.netbird.io/how-to/register-machines-using-setup-keys) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return setup keys with this name",
				Optional:            true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Only return setup keys of this type (`one-off` or `reusable`)",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("one-off", "reusable")},
			},
			"revoked": schema.BoolAttribute{
				MarkdownDescription: "Only return revoked (`true`) or unrevoked (`false`) setup keys",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching setup keys, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"setup_keys": schema.ListNestedAttribute{
				MarkdownDescription: "Matching setup keys, sorted by ID, each as `netbird_setup_key` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewSetupKeyDataSource())},
			},
		},
	}
}

// ConfigValidators refuses a block without any filter at plan time: it would
// return every setup key of the account.
func (d *SetupKeysDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("type"), path.MatchRoot("revoked"))}
}

func (d *SetupKeysDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data SetupKeysModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name, data.Type, data.Revoked) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, type, revoked)")
		return
	}
	objects, err := d.client.SetupKeys.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing SetupKeys", err)
		return
	}
	var d2 diag.Diagnostics
	data.SetupKeys, data.Ids, d2 = pluralItems(ctx, objects,
		func(o *api.SetupKey) bool {
			return matchName(o.Name, data.Name) >= 0 && matchString(o.Type, data.Type) >= 0 && matchBool(o.Revoked, data.Revoked) >= 0
		},
		func(o *api.SetupKey) string { return o.Id },
		func(ctx context.Context, o *api.SetupKey, m *SetupKeyDataSourceModel) diag.Diagnostics {
			return setupKeyDataSourceAPIToTerraform(ctx, o, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
