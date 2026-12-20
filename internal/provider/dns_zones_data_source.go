// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSourceWithConfigValidators = &DNSZonesDataSource{}

// NewDNSZonesDataSource returns the netbird_dns_zones data source.
func NewDNSZonesDataSource() datasource.DataSource {
	return &DNSZonesDataSource{}
}

// DNSZonesDataSource lists the DNS zones matching its filters.
type DNSZonesDataSource struct {
	client *netbird.Client
}

// DNSZonesModel describes the netbird_dns_zones data model.
type DNSZonesModel struct {
	Name   types.String   `tfsdk:"name"`
	Domain types.String   `tfsdk:"domain"`
	Ids    types.List     `tfsdk:"ids"`
	Zones  []DNSZoneModel `tfsdk:"zones"`
}

func (d *DNSZonesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_zones"
}

func (d *DNSZonesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *DNSZonesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "List the DNS zones matching all the given filters (at least one). Unlike `netbird_dns_zone`, matching nothing is not an error. Each zone has the attributes of `netbird_dns_zone`. See [NetBird Docs](https://docs.netbird.io/how-to/manage-dns-in-your-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Only return DNS zones with this name",
				Optional:            true,
			},
			"domain": schema.StringAttribute{
				MarkdownDescription: "Only return DNS zones of this domain, compared case-sensitively in Unicode normal form C as names are",
				Optional:            true,
			},
			"ids": schema.ListAttribute{
				MarkdownDescription: "IDs of the matching DNS zones, sorted",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"zones": schema.ListNestedAttribute{
				MarkdownDescription: "Matching DNS zones, sorted by ID, each as `netbird_dns_zone` reads it",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: itemAttributes(NewDNSZoneDataSource())},
			},
		},
	}
}

// ConfigValidators refuses a block without any filter at plan time: it would
// return every DNS zone of the account.
func (d *DNSZonesDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.AtLeastOneOf(path.MatchRoot("name"), path.MatchRoot("domain"))}
}

// dnsZoneMatches reports whether zone matches the filters of data. The
// domain compares in NFC, as names do, since NetBird keeps the spelling it
// was given; it stays case-sensitive, and NetBird does not apply IDNA or
// drop a trailing dot either.
func dnsZoneMatches(zone *api.Zone, data DNSZonesModel) bool {
	return matchName(zone.Name, data.Name) >= 0 && matchName(zone.Domain, data.Domain) >= 0
}

func (d *DNSZonesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data DNSZonesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if knownCount(data.Name, data.Domain) == 0 {
		resp.Diagnostics.AddError("No selector", "Must add at least one of (name, domain)")
		return
	}
	objects, err := d.client.DNSZones.ListZones(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing DNS Zones", err)
		return
	}
	var d2 diag.Diagnostics
	data.Zones, data.Ids, d2 = pluralItems(ctx, objects,
		func(o *api.Zone) bool { return dnsZoneMatches(o, data) },
		func(o *api.Zone) string { return o.Id },
		func(ctx context.Context, o *api.Zone, m *DNSZoneModel) diag.Diagnostics {
			return dnsZoneAPIToTerraform(ctx, o, m)
		})
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
