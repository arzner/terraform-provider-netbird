// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"math"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &DNSRecord{}
var _ resource.ResourceWithImportState = &DNSRecord{}

func NewDNSRecord() resource.Resource {
	return &DNSRecord{}
}

// DNSRecord defines the resource implementation.
type DNSRecord struct {
	client *netbird.Client
}

// DNSRecordModel describes the resource data model.
type DNSRecordModel struct {
	Id      types.String `tfsdk:"id"`
	ZoneId  types.String `tfsdk:"zone_id"`
	Name    types.String `tfsdk:"name"`
	Type    types.String `tfsdk:"type"`
	Content types.String `tfsdk:"content"`
	Ttl     types.Int64  `tfsdk:"ttl"`
}

func (r *DNSRecord) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_record"
}

func (r *DNSRecord) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage DNS records within DNS zones",
		MarkdownDescription: "Create and manage DNS records within DNS zones. See [NetBird Docs](https://docs.netbird.io/manage/dns/custom-zones) for more information.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "DNS Record ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"zone_id": schema.StringAttribute{
				MarkdownDescription: "DNS Zone ID that this record belongs to",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "DNS record name as a full FQDN (e.g., 'www.example.com' or 'example.com' for root domain). Short names like 'www' or '@' are not supported",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "DNS record type (A, AAAA, or CNAME)",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf("A", "AAAA", "CNAME"),
				},
			},
			"content": schema.StringAttribute{
				MarkdownDescription: "DNS record content (IP address for A/AAAA, domain for CNAME)",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"ttl": schema.Int64Attribute{
				MarkdownDescription: "Time to live in seconds, 0 to 2147483647. Resolvers cap a larger TTL at 2147483647 (RFC 8767), and a 32-bit NetBird server or peer cannot take one; NetBird's own check refuses only a negative TTL.",
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(300),
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				// The server refuses only a negative TTL (records/record.go,
				// v0.84.1 and v0.83.2). Above 2^31-1, which resolvers cap a TTL
				// at (RFC 8767), a 32-bit server refuses the request and a 32-bit
				// peer drops the record.
				Validators: []validator.Int64{int64validator.Between(0, maxDNSRecordTTL)},
			},
		},
	}
}

// maxDNSRecordTTL is the largest TTL resolvers honour (RFC 8767), which every
// server and peer build holds in its int.
const maxDNSRecordTTL = math.MaxInt32

func (r *DNSRecord) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func dnsRecordAPIToTerraform(record *api.DNSRecord, zoneId string, data *DNSRecordModel) {
	data.Id = types.StringValue(record.Id)
	data.ZoneId = types.StringValue(zoneId)
	data.Name = types.StringValue(record.Name)
	data.Type = types.StringValue(string(record.Type))
	data.Content = types.StringValue(record.Content)
	data.Ttl = types.Int64Value(int64(record.Ttl))
}

func (r *DNSRecord) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data DNSRecordModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	recordReq := api.PostApiDnsZonesZoneIdRecordsJSONRequestBody{
		Name:    data.Name.ValueString(),
		Type:    api.DNSRecordType(data.Type.ValueString()),
		Content: data.Content.ValueString(),
		Ttl:     int(data.Ttl.ValueInt64()),
	}

	record, err := r.client.DNSZones.CreateRecord(ctx, data.ZoneId.ValueString(), recordReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating DNS record", err)
		return
	}

	dnsRecordAPIToTerraform(record, data.ZoneId.ValueString(), &data)

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *DNSRecord) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data DNSRecordModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	record, err := r.client.DNSZones.GetRecord(ctx, data.ZoneId.ValueString(), data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting DNS Record", err)
		}
		return
	}

	dnsRecordAPIToTerraform(record, data.ZoneId.ValueString(), &data)

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *DNSRecord) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data DNSRecordModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	if guardFromRead(ctx, "DNS record", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *DNSRecordModel) (diag.Diagnostics, error) {
		record, err := r.client.DNSZones.GetRecord(ctx, live.ZoneId.ValueString(), live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		dnsRecordAPIToTerraform(record, live.ZoneId.ValueString(), live)
		return nil, nil
	}) {
		return
	}

	recordReq := api.PutApiDnsZonesZoneIdRecordsRecordIdJSONRequestBody{
		Name:    data.Name.ValueString(),
		Type:    api.DNSRecordType(data.Type.ValueString()),
		Content: data.Content.ValueString(),
		Ttl:     int(data.Ttl.ValueInt64()),
	}

	record, err := r.client.DNSZones.UpdateRecord(ctx, data.ZoneId.ValueString(), data.Id.ValueString(), recordReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating DNS Record", err)
		return
	}

	dnsRecordAPIToTerraform(record, data.ZoneId.ValueString(), &data)

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *DNSRecord) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data DNSRecordModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DNSZones.DeleteRecord(ctx, data.ZoneId.ValueString(), data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting DNS Record", err)
	}
}

func (r *DNSRecord) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// zone_id/record_id; zone_id:record_id is deprecated (#209).
	importComposite(ctx, req, resp, "zone_id", "zone_id/record_id", ":")
}

// IdentitySchema names the object by its ID, within its parent's (#209).
func (r *DNSRecord) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identitySchema(identityPart{"zone_id", "the DNS zone that holds the record"}, identityPart{"id", "the DNS record"})
}
