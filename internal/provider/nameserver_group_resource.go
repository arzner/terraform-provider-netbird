// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int32default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	nbdomain "github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &NameserverGroup{}
var _ resource.ResourceWithImportState = &NameserverGroup{}
var _ resource.ResourceWithModifyPlan = &NameserverGroup{}

// nameserverTypes are the nameserver types NetBird v0.85.2 supports
// (dns.ToNameServerType, which ParseNameServerURL calls with the type in
// lower case, so in any case). The final plan is checked against them
// (ModifyPlan).
var nameserverTypes = acceptedStrings{values: []string{"udp"}, foldCase: true}

// nameserverTypeSent is the type as the request sends it: in lower case, as
// NetBird stores and answers it.
func nameserverTypeSent(t string) string { return strings.ToLower(t) }

func NewNameserverGroup() resource.Resource {
	return &NameserverGroup{}
}

// NameserverGroup defines the resource implementation.
type NameserverGroup struct {
	client *netbird.Client
}

// NameserverGroupModel describes the resource data model.
type NameserverGroupModel struct {
	Id                   types.String `tfsdk:"id"`
	Name                 types.String `tfsdk:"name"`
	Description          types.String `tfsdk:"description"`
	Groups               types.List   `tfsdk:"groups"`
	Domains              types.List   `tfsdk:"domains"`
	Nameservers          types.List   `tfsdk:"nameservers"`
	Enabled              types.Bool   `tfsdk:"enabled"`
	Primary              types.Bool   `tfsdk:"primary"`
	SearchDomainsEnabled types.Bool   `tfsdk:"search_domains_enabled"`
}

func (r *NameserverGroup) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_nameserver_group"
}

func (r *NameserverGroup) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Create and manage Nameserver Groups, see [NetBird Docs](https://docs.netbird.io/how-to/manage-dns-in-your-network#managing-nameserver-groups) for more information.",
		Description:         "Create and manage Nameserver Groups",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "NameserverGroup ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of nameserver group",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 40)},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the nameserver group. Left out of the configuration, a new object gets `\"\"` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{adoptString("")},
			},
			"groups": schema.ListAttribute{
				MarkdownDescription: "Distribution group IDs that defines group of peers that will use this nameserver group",
				ElementType:         types.StringType,
				Required:            true,
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtLeast(1), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
			},
			"domains": schema.ListAttribute{
				MarkdownDescription: "Match domain list. It should be empty only if primary is true. Left out of the configuration, a new object gets `[]` and an existing one keeps the value it has.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{adoptEmptyStringList()},
				Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.ValueStringsAre(nameserverDomain{})},
			},
			"nameservers": schema.ListNestedAttribute{
				MarkdownDescription: "Nameserver list, with at least one nameserver. More than three nameservers require NetBird 0.86 or newer; an older management server refuses them on apply.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"ip": schema.StringAttribute{
							MarkdownDescription: "Nameserver IP",
							Required:            true,
						},
						"ns_type": schema.StringAttribute{
							MarkdownDescription: "Nameserver Type: `udp`, the only type NetBird supports, in any case (`UDP` is sent as `udp`, and the state keeps the configured spelling). Left out of the configuration, it is `udp`, also on an update. The final plan, after `ignore_changes`, is checked, so a type left to the state keeps working: a plan with another type may warn, and the apply stops before writing such a nameserver group; it never fails the plan, so a replacement or a destroy is not blocked by it. For a `-replace` or `replace_triggered_by`, Terraform may show only the diagnostics of the update it plans first, and a replacement whose new nameserver group has another type destroys the current one before the create is refused. Set `lifecycle { create_before_destroy = true }` on a nameserver group whose configuration relies on `ignore_changes`: the current one then stays when the create is refused. NetBird refuses two nameserver groups with one name, so with it a replacement also needs a new `name`.",
							Optional:            true,
							Computed:            true,
							Default:             stringdefault.StaticString("udp"),
						},
						"port": schema.Int32Attribute{
							MarkdownDescription: "Nameserver Port. Left out of the configuration, it is `53`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             int32default.StaticInt32(53),
						},
					},
				},
				Required:   true,
				Validators: []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtLeast(1)},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Nameserver group status. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"primary": schema.BoolAttribute{
				MarkdownDescription: "Defines if a nameserver group is primary that resolves all domains. It should be true only if domains list is empty. Left out of the configuration, it follows `domains`: true when `domains` is empty.",
				Optional:            true,
				Computed:            true,
			},
			"search_domains_enabled": schema.BoolAttribute{
				MarkdownDescription: "Search domain status for match domains. It should be true only if domains list is not empty. Left out of the configuration, a new object gets `false` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
		},
	}
}

func (r *NameserverGroup) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// nameserverGroupDataSourceAPIToTerraform is nameserverGroupAPIToTerraform for the data
// sources, which keep the lists the resource reads in the server's order
// sorted (keepSorted).
func nameserverGroupDataSourceAPIToTerraform(ctx context.Context, v *api.NameserverGroup, data *NameserverGroupModel) diag.Diagnostics {
	ret := nameserverGroupAPIToTerraform(ctx, v, data)
	ret.Append(keepSorted(ctx, map[*types.List]types.List{
		&data.Groups:  types.ListNull(types.StringType),
		&data.Domains: types.ListNull(types.StringType),
	})...)
	return ret
}

func nameserverGroupAPIToTerraform(ctx context.Context, nameserverGroup *api.NameserverGroup, data *NameserverGroupModel) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(nameserverGroup.Id)
	data.Name = types.StringValue(nameserverGroup.Name)
	data.Description = types.StringValue(nameserverGroup.Description)
	data.Enabled = types.BoolValue(nameserverGroup.Enabled)
	data.SearchDomainsEnabled = types.BoolValue(nameserverGroup.SearchDomainsEnabled)
	data.Primary = types.BoolValue(nameserverGroup.Primary)
	data.Groups, d = apiOrderStringList(ctx, data.Groups, nameserverGroup.Groups)
	ret.Append(d...)
	data.Domains, d = apiOrderStringList(ctx, data.Domains, nameserverGroup.Domains)
	ret.Append(d...)
	// The type as planned or stored where it names the server's in another
	// case: NetBird reads the type regardless of case and answers "udp".
	var priorTypes []types.String
	if !data.Nameservers.IsNull() && !data.Nameservers.IsUnknown() {
		for _, e := range data.Nameservers.Elements() {
			t := types.StringNull()
			if o, ok := e.(types.Object); ok && !o.IsNull() && !o.IsUnknown() {
				if v, ok := o.Attributes()["ns_type"].(types.String); ok {
					t = v
				}
			}
			priorTypes = append(priorTypes, t)
		}
	}
	nameservers := make([]struct {
		IP     types.String `tfsdk:"ip"`
		NSType types.String `tfsdk:"ns_type"`
		Port   types.Int32  `tfsdk:"port"`
	}, len(nameserverGroup.Nameservers))
	for i, j := range nameserverGroup.Nameservers {
		nsType := types.StringValue(string(j.NsType))
		if i < len(priorTypes) && !priorTypes[i].IsNull() && !priorTypes[i].IsUnknown() && strings.EqualFold(priorTypes[i].ValueString(), string(j.NsType)) {
			nsType = priorTypes[i]
		}
		nameservers[i] = struct {
			IP     types.String "tfsdk:\"ip\""
			NSType types.String "tfsdk:\"ns_type\""
			Port   types.Int32  "tfsdk:\"port\""
		}{
			IP:     types.StringValue(j.Ip),
			NSType: nsType,
			Port:   types.Int32Value(int32(j.Port)),
		}
	}
	data.Nameservers, d = types.ListValueFrom(ctx, types.ObjectType{
		AttrTypes: map[string]attr.Type{"ip": types.StringType, "ns_type": types.StringType, "port": types.Int32Type},
	}, nameservers)
	ret.Append(d...)
	return ret
}

func nameserverGroupTerraformToAPI(ctx context.Context, data *NameserverGroupModel) (api.NameserverGroupRequest, diag.Diagnostics) {
	var ret diag.Diagnostics
	nameserverGroupReq := api.NameserverGroupRequest{
		Name:                 data.Name.ValueString(),
		Description:          data.Description.ValueString(),
		Domains:              stringListDefault(ctx, data.Domains, []string{}),
		Enabled:              boolDefault(data.Enabled, true),
		Groups:               stringListDefault(ctx, data.Groups, []string{}),
		Primary:              boolDefault(data.Primary, len(data.Domains.Elements()) == 0),
		SearchDomainsEnabled: boolDefault(data.SearchDomainsEnabled, false),
		Nameservers:          make([]api.Nameserver, len(data.Nameservers.Elements())),
	}

	if nameserverGroupReq.SearchDomainsEnabled && nameserverGroupReq.Primary {
		ret.AddError("Invalid Value", "search_domains_enabled and primary cannot be both true")
		return nameserverGroupReq, ret
	}

	if len(nameserverGroupReq.Domains) != 0 && nameserverGroupReq.Primary {
		ret.AddError("Invalid Value", "nameserver group primary status is true and domains are not empty, you should set either primary or domain")
		return nameserverGroupReq, ret
	}

	if len(nameserverGroupReq.Domains) == 0 && !nameserverGroupReq.Primary {
		ret.AddError("Invalid Value", "nameserver group primary status is false and domains are empty, it should be primary or have at least one domain")
		return nameserverGroupReq, ret
	}

	for i, j := range data.Nameservers.Elements() {
		jObj, ok := j.(types.Object)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Nameservers[%d] expected to be types.Object, found %T", i, j))
			return nameserverGroupReq, ret
		}
		jIP, ok := jObj.Attributes()["ip"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Nameservers[%d].ip expected to be types.String, found %T", i, jObj.Attributes()["ip"]))
			return nameserverGroupReq, ret
		}
		jPort, ok := jObj.Attributes()["port"].(types.Int32)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Nameservers[%d].port expected to be types.Int32, found %T", i, jObj.Attributes()["port"]))
			return nameserverGroupReq, ret
		}
		jNSType, ok := jObj.Attributes()["ns_type"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.Nameservers[%d].ns_type expected to be types.String, found %T", i, jObj.Attributes()["ns_type"]))
			return nameserverGroupReq, ret
		}
		nameserverGroupReq.Nameservers[i] = api.Nameserver{
			Ip:     jIP.ValueString(),
			NsType: api.NameserverNsType(nameserverTypeSent(jNSType.ValueString())),
			Port:   int(jPort.ValueInt32()),
		}
	}

	return nameserverGroupReq, ret
}

// nameserverLimitRefusal is the whole message NetBird before v0.86.0 refuses a
// group of more than three nameservers with (validateNSList in
// management/server/nameserver.go). It reads as if two were refused as well,
// and does not say that a newer release takes more.
const nameserverLimitRefusal = "the list of nameservers should be 1 or 3, got %d"

// addNameserverGroupError is addAPIError for a write of a group with count
// nameservers: it explains the older servers' refusal of more than three. Another
// message can quote this one, as the refusal of a duplicate name does with the
// name.
func addNameserverGroupError(diags *diag.Diagnostics, summary string, err error, count int) {
	var refusal *netbird.APIError
	if count <= 3 || !errors.As(err, &refusal) || refusal.Message != fmt.Sprintf(nameserverLimitRefusal, count) {
		addAPIError(diags, summary, err)
		return
	}
	diags.AddAttributeError(path.Root("nameservers"), summary, fmt.Sprintf("%s\n\n"+
		"NetBird before 0.86 accepts at most three nameservers in a group, and this one has %d. "+
		"Configure three or fewer, or upgrade the management server.", apiErrorDetail(err), count))
}

func (r *NameserverGroup) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data NameserverGroupModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about these (ModifyPlan); nothing is created.
	if resp.Diagnostics.Append(nameserverGroupPlanProblems(data)...); resp.Diagnostics.HasError() {
		return
	}

	nameserverGroupReq, d := nameserverGroupTerraformToAPI(ctx, &data)
	resp.Diagnostics = append(resp.Diagnostics, d...)
	if resp.Diagnostics.HasError() {
		return
	}

	nameserverGroup, err := r.client.DNS.CreateNameserverGroup(ctx, nameserverGroupReq)
	if err != nil {
		addNameserverGroupError(&resp.Diagnostics, "Error creating nameserverGroup", err, len(nameserverGroupReq.Nameservers))
		return
	}

	resp.Diagnostics.Append(nameserverGroupAPIToTerraform(ctx, nameserverGroup, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, nameserverGroupIDLists(nameserverGroup), nameserverGroupPriorIDLists(ctx, &data))...)
}

func (r *NameserverGroup) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data NameserverGroupModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	nameserverGroup, err := r.client.DNS.GetNameserverGroup(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting NameserverGroup", err)
		}
		return
	}

	resp.Diagnostics.Append(readInNetBirdOrder(ctx, req.Private, nameserverGroupIDLists(nameserverGroup), map[string]*types.List{"groups": &data.Groups, "domains": &data.Domains})...)
	resp.Diagnostics.Append(nameserverGroupAPIToTerraform(ctx, nameserverGroup, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, nameserverGroupIDLists(nameserverGroup), nameserverGroupPriorIDLists(ctx, &data))...)
}

func (r *NameserverGroup) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data NameserverGroupModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	// The plan only warned about these (ModifyPlan); an in-place update
	// stops before reading or writing anything.
	if resp.Diagnostics.Append(nameserverGroupPlanProblems(data)...); resp.Diagnostics.HasError() {
		return
	}

	if guardFromRead(ctx, "netbird_nameserver_group", "nameserver group", req, &resp.Diagnostics, changedAfterPlanOptions{}, func(live *NameserverGroupModel) (diag.Diagnostics, error) {
		group, err := r.client.DNS.GetNameserverGroup(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, req.Private, "nameserver group", nameserverGroupIDLists(group), nameserverGroupPriorIDLists(ctx, live), &d) {
			return d, nil
		}
		return nameserverGroupAPIToTerraform(ctx, group, live), nil
	}) {
		return
	}

	nameserverGroupReq, d := nameserverGroupTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	nameserverGroup, err := r.client.DNS.UpdateNameserverGroup(ctx, data.Id.ValueString(), nameserverGroupReq)
	if err != nil {
		addNameserverGroupError(&resp.Diagnostics, "Error updating NameserverGroup", err, len(nameserverGroupReq.Nameservers))
		return
	}

	resp.Diagnostics.Append(nameserverGroupAPIToTerraform(ctx, nameserverGroup, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(saveIDListOrder(ctx, resp.Private, nameserverGroupIDLists(nameserverGroup), nameserverGroupPriorIDLists(ctx, &data))...)
}

func (r *NameserverGroup) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data NameserverGroupModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DNS.DeleteNameserverGroup(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting NameserverGroup", err)
	}
}

func (r *NameserverGroup) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}

// nameserverDomain checks a match domain the way the management server does
// (v0.83, v0.82: validateDomain in management/server/nameserver.go): no
// wildcard, an optional trailing dot, and otherwise the server's own domain
// validation, so single-label domains such as "lan" are accepted.
type nameserverDomain struct{}

func (nameserverDomain) Description(context.Context) string {
	return "must be a domain name without a wildcard"
}

func (v nameserverDomain) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (nameserverDomain) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if problem := nameserverDomainProblem(req.ConfigValue.ValueString()); problem != "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid domain name", problem)
	}
}

// The OpenAPI spec gives a match domain a maxLength of 255, but the server
// limits only its labels (validateDomain in management/server/nameserver.go
// and domainRegex, v0.84.1 and v0.83.2), so neither does this: a
// configuration the server takes is not refused here.
// nameserverDomainProblem returns why the server refuses a match domain, or "".
func nameserverDomainProblem(d string) string {
	if strings.HasPrefix(d, "*.") {
		return "Wildcards are not allowed in nameserver match domains."
	}
	if _, err := nbdomain.ValidateDomains([]string{strings.TrimSuffix(d, ".")}); err != nil {
		return fmt.Sprintf("%q is not a valid domain: %s.", d, err) // not an API error: parsing a configured domain
	}
	return ""
}

// nameserverGroupIDLists are the nameserver group's ID lists NetBird keeps
// in the order given, at their attributes.
func nameserverGroupIDLists(g *api.NameserverGroup) []idListOrder {
	return []idListOrder{{path.Root("groups"), g.Groups}, {path.Root("domains"), g.Domains}}
}

// nameserverGroupPriorIDLists are those lists as the state holds them.
func nameserverGroupPriorIDLists(ctx context.Context, m *NameserverGroupModel) []idListOrder {
	return []idListOrder{{path.Root("groups"), listIDs(ctx, m.Groups)}, {path.Root("domains"), listIDs(ctx, m.Domains)}}
}

// ModifyPlan may warn at plan time about a nameserver type NetBird refuses,
// and Create and Update refuse it before any API call. It checks the final
// plan, after ignore_changes, which is what the request sends, so a type
// left to the state keeps working. The plan never fails on it: Terraform
// plans a -replace or replace_triggered_by first as an update, and the
// provider cannot tell that from a real one. So such a replacement may show
// no warning, and, unless create_before_destroy is set, destroys the
// current group before Create refuses the new one. A destroy is not
// checked, and a value known only at apply passes; NetBird remains the
// backstop.
func (r *NameserverGroup) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var data NameserverGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, d := range nameserverGroupPlanProblems(data) {
		detail := d.Detail() + " The apply stops before writing a nameserver group NetBird would refuse."
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			resp.Diagnostics.AddAttributeWarning(wp.Path(), d.Summary(), detail)
		} else {
			resp.Diagnostics.AddWarning(d.Summary(), detail)
		}
	}
}

// nameserverGroupPlanProblems lists what NetBird refuses in a planned
// nameserver group: a nameserver type other than nameserverTypes. The
// message does not repeat the value.
func nameserverGroupPlanProblems(data NameserverGroupModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if data.Nameservers.IsNull() || data.Nameservers.IsUnknown() {
		return diags
	}
	for i, e := range data.Nameservers.Elements() {
		o, ok := e.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		t, ok := o.Attributes()["ns_type"].(types.String)
		if !ok || t.IsNull() || t.IsUnknown() || nameserverTypes.accepts(t.ValueString()) {
			continue
		}
		diags.AddAttributeError(path.Root("nameservers").AtListIndex(i).AtName("ns_type"), "Unsupported nameserver type",
			fmt.Sprintf("NetBird supports only the nameserver types %q, in any case, and refuses the nameserver group with another.", nameserverTypes.values))
	}
	return diags
}
