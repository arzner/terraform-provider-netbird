// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ resource.Resource = &AgentNetworkProvider{}
var _ resource.ResourceWithImportState = &AgentNetworkProvider{}

func NewAgentNetworkProvider() resource.Resource {
	return &AgentNetworkProvider{}
}

type AgentNetworkProvider struct {
	client *netbird.AgentNetworkAPI
}

type AgentNetworkProviderModel struct {
	Id                   types.String `tfsdk:"id"`
	ProviderId           types.String `tfsdk:"provider_id"`
	Name                 types.String `tfsdk:"name"`
	UpstreamUrl          types.String `tfsdk:"upstream_url"`
	ApiKey               types.String `tfsdk:"api_key"`
	Enabled              types.Bool   `tfsdk:"enabled"`
	SkipTlsVerification  types.Bool   `tfsdk:"skip_tls_verification"`
	IdentityHeaderUserId types.String `tfsdk:"identity_header_user_id"`
	IdentityHeaderGroups types.String `tfsdk:"identity_header_groups"`
	MetadataDisabled     types.Bool   `tfsdk:"metadata_disabled"`
	ExtraValues          types.Map    `tfsdk:"extra_values"`
	Models               types.List   `tfsdk:"models"`
}

type AgentNetworkProviderModelItem struct {
	Id                 types.String  `tfsdk:"id"`
	InputPer1k         types.Float64 `tfsdk:"input_per_1k"`
	OutputPer1k        types.Float64 `tfsdk:"output_per_1k"`
	CachedInputPer1k   types.Float64 `tfsdk:"cached_input_per_1k"`
	CacheReadPer1k     types.Float64 `tfsdk:"cache_read_per_1k"`
	CacheCreationPer1k types.Float64 `tfsdk:"cache_creation_per_1k"`
}

func (AgentNetworkProviderModelItem) TFType() types.ObjectType {
	return types.ObjectType{AttrTypes: map[string]attr.Type{
		"id":                    types.StringType,
		"input_per_1k":          types.Float64Type,
		"output_per_1k":         types.Float64Type,
		"cached_input_per_1k":   types.Float64Type,
		"cache_read_per_1k":     types.Float64Type,
		"cache_creation_per_1k": types.Float64Type,
	}}
}

func (r *AgentNetworkProvider) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_network_provider"
}

func (r *AgentNetworkProvider) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage Agent Network providers (upstream AI API endpoints), see [NetBird Docs](https://docs.netbird.io/api/resources/agent-network) for more information.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Provider ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			// Updated in place: the API accepts a new catalog id on PUT (validated
			// against the catalog) and preserves the provider's identity and
			// session keys. Forcing a replace here would make the destroy hit the
			// server's "provider is in use by N policies" guard whenever a policy
			// still references the provider.
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "Catalog identifier for the upstream AI provider (e.g. `openai_api`, `anthropic_api`, `custom`)",
				Required:            true,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Display name shown in the dashboard",
				Required:            true,
			},
			"upstream_url": schema.StringAttribute{
				MarkdownDescription: "Full upstream URL (with scheme) that NetBird forwards traffic to",
				Required:            true,
			},
			"api_key": schema.StringAttribute{
				MarkdownDescription: "Upstream provider API key. Sealed at rest; never returned in responses. Required on create; omit on update to keep the existing key.",
				Required:            true,
				Sensitive:           true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the provider is enabled",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"skip_tls_verification": schema.BoolAttribute{
				MarkdownDescription: "Skip upstream TLS certificate verification (for self-hosted gateways with private certificates)",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"identity_header_user_id": schema.StringAttribute{
				MarkdownDescription: "Wire header name the proxy stamps with the caller's display identity",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"identity_header_groups": schema.StringAttribute{
				MarkdownDescription: "Wire header name the proxy stamps with the caller's NetBird groups as a comma-separated list",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"metadata_disabled": schema.BoolAttribute{
				MarkdownDescription: "Suppress identity-metadata injection for this provider (e.g. the AWS Bedrock request-metadata header). Omit to leave the stored value unchanged.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"extra_values": schema.MapAttribute{
				MarkdownDescription: "Catalog-specific extra header values (e.g. `x-portkey-config` for Portkey gateways). Omit to leave the stored values unchanged. NetBird trims values and drops empty ones, so a value must not be empty or start or end with whitespace. `{}` clears them; NetBird stores no map then, and the provider keeps `{}` as configured (an import reads null).",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				PlanModifiers:       []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
				Validators:          []validator.Map{mapvalidator.NoNullValues(), extraValuesStoredAsWritten{}},
			},
			"models": schema.ListNestedAttribute{
				MarkdownDescription: "Models exposed through this endpoint with per-1k token prices. Empty means all catalog models at catalog prices. Each `id` may appear once. Order matters: NetBird prices a model by the first entry whose id matches after it strips provider-specific parts (a Bedrock ARN, geography prefix or version suffix, a Vertex `@version`), so list the entry that should win first. The list is kept and read in the order given. Earlier provider versions sorted it in the state: after upgrading, a plan that reorders `models` changes which entry wins; to keep the current pricing, list `models` in the order NetBird holds them, or leave `models` out, before applying.",
				Optional:            true,
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "Model identifier (e.g. `gpt-4o-mini`)",
							Required:            true,
						},
						"input_per_1k": schema.Float64Attribute{
							MarkdownDescription: "Cost per 1k input tokens in USD",
							Required:            true,
						},
						"output_per_1k": schema.Float64Attribute{
							MarkdownDescription: "Cost per 1k output tokens in USD",
							Required:            true,
						},
						// The three cache rates are plain Optional (no Computed,
						// no plan modifier): an unset rate stays null, so the
						// request omits it and the server inherits NetBird's
						// default rate for the model instead of treating it as 0
						// (no discount).
						"cached_input_per_1k": schema.Float64Attribute{
							MarkdownDescription: "OpenAI-shape cache rate — cost per 1k cached prompt tokens (a subset of input tokens), in USD. Omitted means inherit NetBird's default rate for this model when one exists; 0 means no discount (cached tokens bill at input_per_1k).",
							Optional:            true,
						},
						"cache_read_per_1k": schema.Float64Attribute{
							MarkdownDescription: "Anthropic-shape cache rate — cost per 1k cache-read tokens (additive to input tokens), in USD. Omitted means inherit NetBird's default rate for this model when one exists; 0 means cache reads bill at input_per_1k.",
							Optional:            true,
						},
						"cache_creation_per_1k": schema.Float64Attribute{
							MarkdownDescription: "Anthropic-shape cache rate — cost per 1k cache-creation tokens (additive to input tokens), in USD. Omitted means inherit NetBird's default rate for this model when one exists; 0 means cache writes bill at input_per_1k.",
							Optional:            true,
						},
					},
				},
				// Left out of the configuration, models keep what the server
				// has: planned from the state, and sent as read before the
				// update (Update).
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Validators:    []validator.List{listvalidator.NoNullValues(), uniqueModelIDs{}},
			},
		},
	}
}

func (r *AgentNetworkProvider) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T.", req.ProviderData))
		return
	}
	r.client = client.AgentNetwork
}

func agentNetworkProviderAPIToTerraform(ctx context.Context, p *api.AgentNetworkProvider, data *AgentNetworkProviderModel) diag.Diagnostics {
	var ret diag.Diagnostics
	data.Id = types.StringValue(p.Id)
	data.ProviderId = types.StringValue(p.ProviderId)
	data.Name = types.StringValue(p.Name)
	data.UpstreamUrl = types.StringValue(p.UpstreamUrl)
	data.Enabled = types.BoolValue(p.Enabled)
	data.SkipTlsVerification = types.BoolValue(p.SkipTlsVerification)
	data.IdentityHeaderUserId = types.StringValue(p.IdentityHeaderUserId)
	data.IdentityHeaderGroups = types.StringValue(p.IdentityHeaderGroups)
	data.MetadataDisabled = types.BoolValue(p.MetadataDisabled)

	switch {
	case p.ExtraValues != nil && len(*p.ExtraValues) > 0:
		ret.Append(checkNFCKeys("extra_values", *p.ExtraValues)...)
		m, d := types.MapValueFrom(ctx, types.StringType, *p.ExtraValues)
		ret.Append(d...)
		data.ExtraValues = m
	case !data.ExtraValues.IsNull() && !data.ExtraValues.IsUnknown() && len(data.ExtraValues.Elements()) == 0:
		// NetBird stores an empty map as absent: a planned or stored {}
		// stays {}, as for a rule's authorized_groups and a target's
		// custom_headers.
		data.ExtraValues = types.MapValueMust(types.StringType, map[string]attr.Value{})
	default:
		data.ExtraValues = types.MapNull(types.StringType)
	}

	modelObjs := make([]AgentNetworkProviderModelItem, 0, len(p.Models))
	for _, m := range p.Models {
		modelObjs = append(modelObjs, AgentNetworkProviderModelItem{
			Id:                 types.StringValue(m.Id),
			InputPer1k:         types.Float64Value(m.InputPer1k),
			OutputPer1k:        types.Float64Value(m.OutputPer1k),
			CachedInputPer1k:   types.Float64PointerValue(m.CachedInputPer1k),
			CacheReadPer1k:     types.Float64PointerValue(m.CacheReadPer1k),
			CacheCreationPer1k: types.Float64PointerValue(m.CacheCreationPer1k),
		})
	}
	list, d := types.ListValueFrom(ctx, AgentNetworkProviderModelItem{}.TFType(), modelObjs)
	ret.Append(d...)
	// In the server's order, which NetBird keeps as sent and uses: the
	// first model per id, and per pricing key, wins.
	data.Models = list
	return ret
}

// modelRatePtr maps a per-model cache rate to the API pointer value. The
// framework's ValueFloat64Pointer answers unknown with a pointer to 0, which
// the server reads as "no discount"; an unknown rate is not one the operator
// set, so it must go on the wire absent, as null.
func modelRatePtr(v types.Float64) *float64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return v.ValueFloat64Pointer()
}

func agentNetworkProviderTerraformToRequest(ctx context.Context, data *AgentNetworkProviderModel) (api.AgentNetworkProviderRequest, diag.Diagnostics) {
	var ret diag.Diagnostics
	req := api.AgentNetworkProviderRequest{
		ProviderId:          data.ProviderId.ValueString(),
		Name:                data.Name.ValueString(),
		UpstreamUrl:         data.UpstreamUrl.ValueString(),
		Enabled:             data.Enabled.ValueBoolPointer(),
		SkipTlsVerification: data.SkipTlsVerification.ValueBoolPointer(),
	}
	if !data.ApiKey.IsNull() && !data.ApiKey.IsUnknown() {
		req.ApiKey = data.ApiKey.ValueStringPointer()
	}
	if !data.IdentityHeaderUserId.IsNull() && !data.IdentityHeaderUserId.IsUnknown() {
		req.IdentityHeaderUserId = data.IdentityHeaderUserId.ValueStringPointer()
	}
	if !data.IdentityHeaderGroups.IsNull() && !data.IdentityHeaderGroups.IsUnknown() {
		req.IdentityHeaderGroups = data.IdentityHeaderGroups.ValueStringPointer()
	}
	// The server rebuilds the provider row from the request on update, carrying
	// over only the API key and session keys. Anything omitted here is reset, so
	// these must be sent whenever their value is known (UseStateForUnknown makes
	// the prior value known on update) or they would be silently wiped.
	if !data.MetadataDisabled.IsNull() && !data.MetadataDisabled.IsUnknown() {
		req.MetadataDisabled = data.MetadataDisabled.ValueBoolPointer()
	}
	if !data.ExtraValues.IsNull() && !data.ExtraValues.IsUnknown() {
		extra := make(map[string]string, len(data.ExtraValues.Elements()))
		ret.Append(data.ExtraValues.ElementsAs(ctx, &extra, false)...)
		if !ret.HasError() {
			req.ExtraValues = &extra
		}
	}
	if !data.Models.IsNull() && !data.Models.IsUnknown() {
		var elems []AgentNetworkProviderModelItem
		ret.Append(data.Models.ElementsAs(ctx, &elems, false)...)
		if !ret.HasError() {
			models := make([]api.AgentNetworkProviderModel, 0, len(elems))
			for _, e := range elems {
				models = append(models, api.AgentNetworkProviderModel{
					Id:                 e.Id.ValueString(),
					InputPer1k:         e.InputPer1k.ValueFloat64(),
					OutputPer1k:        e.OutputPer1k.ValueFloat64(),
					CachedInputPer1k:   modelRatePtr(e.CachedInputPer1k),
					CacheReadPer1k:     modelRatePtr(e.CacheReadPer1k),
					CacheCreationPer1k: modelRatePtr(e.CacheCreationPer1k),
				})
			}
			req.Models = &models
		}
	}
	return req, ret
}

func (r *AgentNetworkProvider) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AgentNetworkProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	apiReq, d := agentNetworkProviderTerraformToRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.CreateProvider(ctx, apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating Agent Network Provider", err)
		return
	}
	r.warnIfAccountUnbootstrapped(ctx, &resp.Diagnostics)
	resp.Diagnostics.Append(agentNetworkProviderAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// warnIfAccountUnbootstrapped flags the silent dead end where providers exist but
// the account has no Agent Network gateway, so there is no endpoint for agents to
// call. Creating a provider no longer bootstraps one, so without this the
// misconfiguration is invisible until an agent has nowhere to connect.
func (r *AgentNetworkProvider) warnIfAccountUnbootstrapped(ctx context.Context, diags *diag.Diagnostics) {
	settings, err := r.client.GetSettings(ctx)
	if err != nil && !netbird.IsNotFound(err) {
		// The check itself failed — this is advisory only and must never
		// fail the apply.
		return
	}
	// Current servers answer the unbootstrapped state with the defaults and
	// an empty endpoint; older ones with a null body, which the client
	// translates to not-found.
	if err == nil && settings.Endpoint != "" {
		return
	}
	diags.AddWarning(
		"Agent Network account not bootstrapped",
		"This provider was created but the account has no Agent Network gateway, so there is no endpoint for "+
			"agents to call. Add a netbird_agent_network_settings resource with `proxy_address` set, to allocate an "+
			"endpoint beneath a shared proxy cluster, or `endpoint` set, to claim a hostname served by a dedicated "+
			"proxy; the `netbird_reverse_proxy_clusters` data source lists cluster addresses.",
	)
}

func (r *AgentNetworkProvider) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AgentNetworkProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.GetProvider(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error reading Agent Network Provider", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkProviderAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentNetworkProvider) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AgentNetworkProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var liveModels []api.AgentNetworkProviderModel
	if guardFromRead(ctx, "Agent Network provider", req, &resp.Diagnostics, changedAfterPlanOptions{ordered: []string{"models"}}, func(live *AgentNetworkProviderModel) (diag.Diagnostics, error) {
		p, err := r.client.GetProvider(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		liveModels = p.Models
		return agentNetworkProviderAPIToTerraform(ctx, p, live), nil
	}) {
		return
	}
	apiReq, d := agentNetworkProviderTerraformToRequest(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	// NetBird reads an omitted models list as empty. Left out of the
	// configuration, models keep what the server has, as read just now: the
	// plan took them from the state, and the guard compared every element
	// with it, by index.
	var configured types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("models"), &configured)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if configured.IsNull() {
		apiReq.Models = &liveModels
	}
	p, err := r.client.UpdateProvider(ctx, data.Id.ValueString(), apiReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating Agent Network Provider", err)
		return
	}
	resp.Diagnostics.Append(agentNetworkProviderAPIToTerraform(ctx, p, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentNetworkProvider) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AgentNetworkProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteProvider(ctx, data.Id.ValueString()); err != nil && !netbird.IsNotFound(err) {
		addAPIError(&resp.Diagnostics, "Error deleting Agent Network Provider", err)
	}
}

func (r *AgentNetworkProvider) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// extraValuesStoredAsWritten refuses an extra value NetBird would not store as
// written: it trims every value and drops one that is empty after trimming
// (Provider.FromAPIRequest, v0.85.2 and v0.84.1), so the value read back
// would contradict the plan.
type extraValuesStoredAsWritten struct{}

func (extraValuesStoredAsWritten) Description(context.Context) string {
	return "each value is not empty and has no leading or trailing whitespace"
}

func (v extraValuesStoredAsWritten) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (extraValuesStoredAsWritten) ValidateMap(_ context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	for k, e := range req.ConfigValue.Elements() {
		s, ok := e.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() || s.ValueString() != "" && strings.TrimSpace(s.ValueString()) == s.ValueString() {
			continue
		}
		resp.Diagnostics.AddAttributeError(req.Path.AtMapKey(k), "Extra value not stored as written",
			"NetBird trims extra_values and drops a value that is empty after trimming, so this value would not be "+
				"stored as written. Remove the leading or trailing whitespace, or leave the key out.")
	}
}
