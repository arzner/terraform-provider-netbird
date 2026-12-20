package provider

import (
	"context"
	"fmt"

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

var _ resource.Resource = &ReverseProxyDomain{}
var _ resource.ResourceWithImportState = &ReverseProxyDomain{}

// NewReverseProxyDomain creates a new reverse proxy domain resource.
func NewReverseProxyDomain() resource.Resource {
	return &ReverseProxyDomain{}
}

// ReverseProxyDomain defines the resource implementation.
type ReverseProxyDomain struct {
	client *netbird.Client
}

// ReverseProxyDomainModel describes the resource data model.
type ReverseProxyDomainModel struct {
	Id            types.String `tfsdk:"id"`
	Domain        types.String `tfsdk:"domain"`
	TargetCluster types.String `tfsdk:"target_cluster"`
	Type          types.String `tfsdk:"type"`
	Validated     types.Bool   `tfsdk:"validated"`

	RequireSubdomain    types.Bool `tfsdk:"require_subdomain"`
	SupportsCrowdsec    types.Bool `tfsdk:"supports_crowdsec"`
	SupportsCustomPorts types.Bool `tfsdk:"supports_custom_ports"`
	SupportsPrivate     types.Bool `tfsdk:"supports_private"`
}

func (r *ReverseProxyDomain) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_reverse_proxy_domain"
}

func (r *ReverseProxyDomain) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Create and manage custom reverse proxy domains",
		MarkdownDescription: "Create and manage custom reverse proxy domains for the NetBird reverse proxy.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Domain ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"domain": schema.StringAttribute{
				MarkdownDescription: "Domain name",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"target_cluster": schema.StringAttribute{
				MarkdownDescription: "The proxy cluster this domain should be validated against",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Type of reverse proxy domain (free, custom)",
				Computed:            true,
			},
			"validated": schema.BoolAttribute{
				MarkdownDescription: "Whether the domain has been validated",
				Computed:            true,
			},
			// The capabilities have no UseStateForUnknown: they follow the
			// proxies connected to the cluster, not this domain.
			"require_subdomain":     schema.BoolAttribute{MarkdownDescription: reverseProxyDomainRequireSubdomain, Computed: true},
			"supports_crowdsec":     schema.BoolAttribute{MarkdownDescription: reverseProxyDomainSupportsCrowdsec, Computed: true},
			"supports_custom_ports": schema.BoolAttribute{MarkdownDescription: reverseProxyDomainSupportsCustomPorts, Computed: true},
			"supports_private":      schema.BoolAttribute{MarkdownDescription: reverseProxyDomainSupportsPrivate, Computed: true},
		},
	}
}

func (r *ReverseProxyDomain) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// The capabilities NetBird reports for the proxy cluster behind a domain, the
// same on the resource and the data source.
const (
	reverseProxyDomainUnreported       = " Null while no proxy connected to the cluster has reported it."
	reverseProxyDomainRequireSubdomain = "Whether the proxy cluster requires a subdomain label in front of this domain, so that the domain cannot be used bare. " +
		"NetBird reports it for free domains only; a custom domain, the only kind the `netbird_reverse_proxy_domain` resource manages, can always be used bare and reads null." +
		reverseProxyDomainUnreported
	reverseProxyDomainSupportsCrowdsec    = "Whether every proxy connected to the cluster has CrowdSec configured." + reverseProxyDomainUnreported
	reverseProxyDomainSupportsCustomPorts = "Whether the proxy cluster can bind arbitrary TCP and UDP ports." + reverseProxyDomainUnreported
	reverseProxyDomainSupportsPrivate     = "Whether at least one active proxy of the cluster runs in private mode and can serve private (NetBird-only) services, such as a proxy embedded in a NetBird client or one started in private mode." +
		reverseProxyDomainUnreported
)

func reverseProxyDomainAPIToTerraform(domain *api.ReverseProxyDomain, data *ReverseProxyDomainModel) {
	data.Id = types.StringValue(domain.Id)
	data.Domain = types.StringValue(domain.Domain)
	data.TargetCluster = types.StringPointerValue(domain.TargetCluster)
	data.Type = types.StringValue(string(domain.Type))
	data.Validated = types.BoolValue(domain.Validated)
	data.RequireSubdomain = types.BoolPointerValue(domain.RequireSubdomain)
	data.SupportsCrowdsec = types.BoolPointerValue(domain.SupportsCrowdsec)
	data.SupportsCustomPorts = types.BoolPointerValue(domain.SupportsCustomPorts)
	data.SupportsPrivate = types.BoolPointerValue(domain.SupportsPrivate)
}

// findReverseProxyDomain returns the domain with the given ID, or nil. The API
// has no single-get endpoint for domains, and only the listing reports the
// capabilities of the cluster behind one.
func findReverseProxyDomain(ctx context.Context, client *netbird.Client, id string) (*api.ReverseProxyDomain, error) {
	domains, err := client.ReverseProxyDomains.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range domains {
		if d.Id == id {
			return &d, nil
		}
	}
	return nil, nil //nolint:nilnil // not found is a nil domain, not an error
}

func (r *ReverseProxyDomain) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ReverseProxyDomainModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	domainReq := api.ReverseProxyDomainRequest{
		Domain:        data.Domain.ValueString(),
		TargetCluster: data.TargetCluster.ValueString(),
	}

	domain, err := r.client.ReverseProxyDomains.Create(ctx, domainReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating reverse proxy domain", err)
		return
	}

	// The answer to the create leaves out the cluster's capabilities.
	listed, err := findReverseProxyDomain(ctx, r.client, domain.Id)
	switch {
	case err != nil:
		resp.Diagnostics.AddWarning("Reverse proxy domain capabilities not read",
			"The domain was created, but listing it to read the capabilities of its proxy cluster failed ("+errorSummary(err)+"), so they are null until the next refresh.")
	case listed != nil:
		domain = listed
	}

	reverseProxyDomainAPIToTerraform(domain, &data)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *ReverseProxyDomain) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data ReverseProxyDomainModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	domain, err := findReverseProxyDomain(ctx, r.client, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing reverse proxy domains", err)
		return
	}
	if domain == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	reverseProxyDomainAPIToTerraform(domain, &data)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	resp.Diagnostics.Append(syncIdentity(ctx, resp.State, resp.Identity)...)
}

func (r *ReverseProxyDomain) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Update not supported", "Reverse proxy domains cannot be updated in-place. Changes to domain or target_cluster require replacement.")
}

func (r *ReverseProxyDomain) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data ReverseProxyDomainModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.ReverseProxyDomains.Delete(ctx, data.Id.ValueString()); err != nil {
		if netbird.IsNotFound(err) {
			return
		}
		addAPIError(&resp.Diagnostics, "Error deleting reverse proxy domain", err)
	}
}

func (r *ReverseProxyDomain) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}

// IdentitySchema names the object by its ID (#209).
func (r *ReverseProxyDomain) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = idIdentity("the reverse proxy domain")
}
