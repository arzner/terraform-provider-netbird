// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"strings"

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

var _ datasource.DataSourceWithConfigValidators = &PostureChecksDataSource{}

// NewPostureChecksDataSource returns the netbird_posture_checks data source.
func NewPostureChecksDataSource() datasource.DataSource {
	return &PostureChecksDataSource{}
}

// PostureChecksDataSource lists the posture checks matching its filters.
type PostureChecksDataSource struct {
	client *netbird.Client
}

// PostureChecksModel describes the netbird_posture_checks data model.
type PostureChecksModel struct {
	Name          types.String        `tfsdk:"name"`
	Check         types.String        `tfsdk:"check"`
	Ids           types.List          `tfsdk:"ids"`
	PostureChecks []PostureCheckModel `tfsdk:"posture_checks"`
}

func (d *PostureChecksDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_posture_checks"
}

func (d *PostureChecksDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *PostureChecksDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the posture checks matching all the given filters (at least one). Unlike `netbird_posture_check`, matching nothing is not an error. NetBird refuses a new posture check with the name of another but lets an update rename one to it, so `name` can match several; `check` lists every posture check with a kind of check, such as all those that check the location. Each has the attributes of `netbird_posture_check`. See [NetBird Docs](https://docs.netbird.io/how-to/manage-posture-checks) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return posture checks with this name",
				Optional:            true,
			},
			"check": schema.StringAttribute{
				MarkdownDescription: "Only return posture checks with this kind of check, named as the block of `netbird_posture_check` (" + strings.Join(postureCheckKinds, ", ") + ")",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf(postureCheckKinds...)},
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching posture checks, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"posture_checks": schema.ListNestedAttribute{
				MarkdownDescription: "Matching posture checks, sorted by ID, each as `netbird_posture_check` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewPostureCheckDataSource())},
			},
		},
	}
}

// ConfigValidators refuses a block without any filter at plan time: it would
// return every posture check of the account.
func (d *PostureChecksDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("check"))}
}

// postureCheckKinds are the kinds of check a posture check can hold, by the
// name of the block of netbird_posture_check.
var postureCheckKinds = []string{
	"certificate_check", "geo_location_check", "netbird_version_check", "os_version_check",
	"peer_network_range_check", "process_check",
}

// hasPostureCheck reports whether checks holds the kind of check named; a
// null or unknown kind matches any.
func hasPostureCheck(checks api.Checks, kind types.String) bool {
	if kind.IsNull() || kind.IsUnknown() {
		return true
	}
	switch kind.ValueString() {
	case "certificate_check":
		return checks.CertificateCheck != nil
	case "geo_location_check":
		return checks.GeoLocationCheck != nil
	case "netbird_version_check":
		return checks.NbVersionCheck != nil
	case "os_version_check":
		return checks.OsVersionCheck != nil
	case "peer_network_range_check":
		return checks.PeerNetworkRangeCheck != nil
	case "process_check":
		return checks.ProcessCheck != nil
	}
	return false
}

func (d *PostureChecksDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data PostureChecksModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name, data.Check) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, check)")
		return
	}
	objects, err := d.client.PostureChecks.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing PostureChecks", err)
		return
	}
	var d2 diag.Diagnostics
	data.PostureChecks, data.Ids, d2 = pluralItems(ctx, objects,
		func(o *api.PostureCheck) bool {
			return matchName(o.Name, data.Name) >= 0 && hasPostureCheck(o.Checks, data.Check)
		},
		func(o *api.PostureCheck) string { return o.Id },
		func(ctx context.Context, o *api.PostureCheck, m *PostureCheckModel) diag.Diagnostics {
			return postureCheckAPIToTerraformOrdered(ctx, o, m, sortedList)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
