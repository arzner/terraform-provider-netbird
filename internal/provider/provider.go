// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Ensure NetBirdProvider satisfies various provider interfaces.
var _ provider.Provider = &NetBirdProvider{}
var _ provider.ProviderWithFunctions = &NetBirdProvider{}
var _ provider.ProviderWithEphemeralResources = &NetBirdProvider{}

type NetBirdProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// NetBirdProviderModel describes the provider data model.
type NetBirdProviderModel struct {
	ManagementURL types.String `tfsdk:"management_url"`
	Token         types.String `tfsdk:"token"`
	TenantAccount types.String `tfsdk:"tenant_account"`
	AccountID     types.String `tfsdk:"account_id"`
}

func (p *NetBirdProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "netbird"
	resp.Version = p.version
}

// Schema provider schema.
func (p *NetBirdProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "When it is configured, the provider asks the Management API for the token's account " +
			"(`GET /api/accounts`) and stops with an error if the server rejects the token as invalid, expired or " +
			"revoked, before any resource reads or deletes. NetBird answers every request of a revoked token with " +
			"404, which a refresh or destroy would otherwise take as objects deleted outside Terraform. A token " +
			"the server accepts but denies reading the account (HTTP 403) passes unless `account_id` is set. " +
			"While `management_url`, `token` or `tenant_account` is unknown during planning, for example " +
			"when the same configuration creates the server, the provider sends no request at all: the check " +
			"is skipped, and a data source read, refresh or import that needs the API fails until the value " +
			"is known, while resources it only creates are planned as usual. A Terraform that supports " +
			"deferred actions defers all of them instead.",
		Attributes: map[string]schema.Attribute{
			"management_url": schema.StringAttribute{
				MarkdownDescription: "NetBird Management API URL, can be also set through NB_MANAGEMENT_URL Environment Variable, value defined in Terraform files takes precedence",
				Optional:            true,
			},
			"token": schema.StringAttribute{
				MarkdownDescription: "Admin PAT for NetBird Management Server, can be also set through NB_PAT Environment Variable, value defined in Terraform files takes precedence",
				Optional:            true,
				Sensitive:           true,
			},
			"tenant_account": schema.StringAttribute{
				MarkdownDescription: "Account ID to impersonate, can be also set through NB_ACCOUNT Environment Variable, value defined in Terraform files takes precedence",
				Optional:            true,
			},
			"account_id": schema.StringAttribute{
				MarkdownDescription: "ID of the account the provider must manage. When set, the provider stops with an " +
					"error unless the Management API reports this account for the token, which catches a token of " +
					"another account, server or environment. The request carries `tenant_account` like every other; " +
					"a server that does not honour impersonation reports the token's own account. The token must be " +
					"allowed to read the account. Can be also set through the NB_ACCOUNT_ID " +
					"environment variable; the value in the provider block takes precedence.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
		},
	}
}

func (p *NetBirdProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data NetBirdProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	managementURL := "https://api.netbird.io"
	if !data.ManagementURL.IsNull() {
		managementURL = data.ManagementURL.ValueString()
	} else if v, ok := os.LookupEnv("NB_MANAGEMENT_URL"); ok {
		managementURL = v
	}
	token := data.Token.ValueString()
	if data.Token.IsNull() {
		if v, ok := os.LookupEnv("NB_PAT"); ok {
			token = v
		} else {
			resp.Diagnostics.AddError("Missing required argument", `The argument "token" is required, but was not set.`)
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// An unknown value is known only at apply; the fallback endpoint, token or
	// account would send the token to another server or act on another account.
	if data.ManagementURL.IsUnknown() || data.Token.IsUnknown() || data.TenantAccount.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &provider.Deferred{Reason: provider.DeferredReasonProviderConfigUnknown}
			return
		}
		client := netbird.NewWithOptions(netbird.WithHttpClient(unknownConfigClient{}))
		resp.DataSourceData = client
		resp.ResourceData = client
		return
	}
	client := netbird.NewWithOptions(
		netbird.WithManagementURL(managementURL),
		netbird.WithPAT(token),
		netbird.WithHttpClient(newBoundedClient()),
		netbird.WithUserAgent(fmt.Sprintf("terraform-provider-netbird/%s Terraform/%s", p.version, req.TerraformVersion)))
	if !data.TenantAccount.IsNull() {
		client = client.Impersonate(data.TenantAccount.ValueString())
	} else if v, ok := os.LookupEnv("NB_ACCOUNT"); ok {
		client = client.Impersonate(v)
	}
	resp.Diagnostics.Append(checkToken(ctx, client, managementURL, expectedAccountID(data.AccountID))...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.DataSourceData = client
	resp.ResourceData = client
}

// expectedAccountID is the account the configuration names, or empty when the
// value is not set or not known yet.
func expectedAccountID(configured types.String) string {
	if configured.IsUnknown() {
		return ""
	}
	if !configured.IsNull() {
		return configured.ValueString()
	}
	return os.Getenv("NB_ACCOUNT_ID")
}

func (p *NetBirdProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewAccountSettings,
		NewDNSSettings,
		NewDNSZone,
		NewDNSRecord,
		NewGroup,
		NewIdentityProvider,
		NewNameserverGroup,
		NewNetwork,
		NewNetworkResource,
		NewNetworkRouter,
		NewPeer,
		NewPolicy,
		NewPostureCheck,
		NewRoute,
		NewScim,
		NewSetupKey,
		NewReverseProxyDomain,
		NewReverseProxyService,
		NewToken,
		NewUser,
		NewAgentNetworkProvider,
		NewAgentNetworkPolicy,
		NewAgentNetworkGuardrail,
		NewAgentNetworkSettings,
	}
}

func (p *NetBirdProvider) EphemeralResources(ctx context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{}
}

func (p *NetBirdProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewAccountSettingsDataSource,
		NewDNSSettingsDataSource,
		NewDNSZoneDataSource,
		NewDNSRecordDataSource,
		NewGroupDataSource,
		NewGroupsDataSource,
		NewIdentityProviderDataSource,
		NewNameserverGroupDataSource,
		NewNetworkDataSource,
		NewNetworkResourceDataSource,
		NewNetworkRouterDataSource,
		NewPeerDataSource,
		NewPeersDataSource,
		NewPolicyDataSource,
		NewPostureCheckDataSource,
		NewRouteDataSource,
		NewScimDataSource,
		NewSetupKeyDataSource,
		NewReverseProxyClustersDataSource,
		NewReverseProxyDomainDataSource,
		NewReverseProxyServiceDataSource,
		NewTokenDataSource,
		NewUserDataSource,
		NewUsersDataSource,
		NewAgentNetworkProviderDataSource,
		NewAgentNetworkPolicyDataSource,
		NewAgentNetworkGuardrailDataSource,
	}
}

func (p *NetBirdProvider) Functions(ctx context.Context) []func() function.Function {
	return []func() function.Function{}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &NetBirdProvider{
			version: version,
		}
	}
}
