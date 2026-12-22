// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &DNSSettings{}

// No ResourceWithImportState: the account's DNS settings have no identifier to
// import by. The schema is a single disabled_management_groups list, with no id
// attribute, so the passthrough this used to declare could only ever fail.

func NewDNSSettings() resource.Resource {
	return &DNSSettings{}
}

// DNSSettings defines the resource implementation.
type DNSSettings struct {
	client *netbird.Client
}

// DNSSettingsModel describes the resource data model.
type DNSSettingsModel struct {
	DisabledManagementGroups types.List `tfsdk:"disabled_management_groups"`
}

func (r *DNSSettings) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_settings"
}

func (r *DNSSettings) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage Account DNS Settings (Only one of this resource should be used per provider). Destroying the resource only removes it from the state: the settings on the server stay as they are.",
		Description:         "Manage Account DNS Settings",

		Attributes: map[string]schema.Attribute{
			"disabled_management_groups": schema.ListAttribute{
				MarkdownDescription: "Groups whose DNS management is disabled",
				Required:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
		},
	}
}

func (r *DNSSettings) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// dnsSettingsDataSourceAPIToTerraform is dnsSettingsAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func dnsSettingsDataSourceAPIToTerraform(ctx context.Context, v *api.DNSSettings, data *DNSSettingsModel) diag.Diagnostics {
	ret := dnsSettingsAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.DisabledManagementGroups: types.ListNull(types.StringType),
	})...)
	return ret
}

func dnsSettingsAPIToTerraform(ctx context.Context, dnsSettings *api.DNSSettings, data *DNSSettingsModel) diag.Diagnostics {
	var ret diag.Diagnostics
	l, diag := apiOrderStringList(ctx, data.DisabledManagementGroups, dnsSettings.DisabledManagementGroups)
	ret.Append(diag...)
	data.DisabledManagementGroups = l
	return ret
}

func (r *DNSSettings) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data DNSSettingsModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	dnsSettings, err := r.client.DNS.GetSettings(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting DNSSettings", err)
		return
	}

	updateRequest := api.PutApiDnsSettingsJSONRequestBody{
		DisabledManagementGroups: stringListDefault(ctx, data.DisabledManagementGroups, dnsSettings.DisabledManagementGroups),
	}

	dnsSettings, err = r.client.DNS.UpdateSettings(ctx, updateRequest)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating DNSSettings", err)
		return
	}

	resp.Diagnostics.Append(dnsSettingsAPIToTerraform(ctx, dnsSettings, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, dnsSettingsIDLists(dnsSettings), dnsSettingsPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *DNSSettings) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data DNSSettingsModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	dnsSettings, err := r.client.DNS.GetSettings(ctx)

	if err != nil {
		addAPIError(&resp.Diagnostics, "Error getting DNSSettings", err)
		return
	}

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, dnsSettingsIDLists(dnsSettings), map[string]*types.List{"disabled_management_groups": &data.DisabledManagementGroups}, req.State)...)
	resp.Diagnostics.Append(dnsSettingsAPIToTerraform(ctx, dnsSettings, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, dnsSettingsIDLists(dnsSettings), dnsSettingsPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *DNSSettings) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data DNSSettingsModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	if guardFromRead(ctx, "netbird_dns_settings", "DNS settings", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *DNSSettingsModel) (diag.Diagnostics, error) {
		settings, err := r.client.DNS.GetSettings(ctx)
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "DNS settings", dnsSettingsIDLists(settings), dnsSettingsPriorIDLists(ctx, live), req.State, &d) {
			return d, nil
		}
		return dnsSettingsAPIToTerraform(ctx, settings, live), nil
	}) {
		return
	}

	dnsSettings, err := r.client.DNS.UpdateSettings(ctx, api.PutApiDnsSettingsJSONRequestBody{
		DisabledManagementGroups: stringListDefault(ctx, data.DisabledManagementGroups, []string{}),
	})

	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating DNSSettings", err)
		return
	}

	resp.Diagnostics.Append(dnsSettingsAPIToTerraform(ctx, dnsSettings, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, dnsSettingsIDLists(dnsSettings), dnsSettingsPriorIDLists(ctx, &data), writtenState(ctx, resp.State, &data))...)
}

func (r *DNSSettings) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// Do nothing
}

// dnsSettingsIDLists are the DNS settings' ID lists NetBird keeps in the
// order given, at their attributes.
func dnsSettingsIDLists(s *api.DNSSettings) []idListOrder {
	return []idListOrder{{path.Root("disabled_management_groups"), s.DisabledManagementGroups}}
}

// dnsSettingsPriorIDLists are those lists as the state holds them.
func dnsSettingsPriorIDLists(ctx context.Context, m *DNSSettingsModel) []idListOrder {
	return []idListOrder{{path.Root("disabled_management_groups"), listIDs(ctx, m.DisabledManagementGroups)}}
}
