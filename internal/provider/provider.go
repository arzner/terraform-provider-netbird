// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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
	ManagementURL  types.String `tfsdk:"management_url"`
	Token          types.String `tfsdk:"token"`
	TenantAccount  types.String `tfsdk:"tenant_account"`
	AccountID      types.String `tfsdk:"account_id"`
	RequestTimeout types.Int64  `tfsdk:"request_timeout"`
	MaxRetries     types.Int64  `tfsdk:"max_retries"`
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
			"request_timeout": schema.Int64Attribute{
				MarkdownDescription: "Seconds each attempt of a Management API request may take, from " +
					"connecting to reading the whole response; an attempt that runs out of time fails or is " +
					"retried like a connection error. Defaults to 30. Can be also set through the " +
					"NB_REQUEST_TIMEOUT environment variable; the value in the provider block takes precedence.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(1, maxRequestTimeoutSeconds)},
			},
			"max_retries": schema.Int64Attribute{
				MarkdownDescription: "How many times the provider retries a failed Management API request " +
					"that reads or deletes (GET, HEAD, DELETE): after an answer 429, 502, 503 or 504, a " +
					"connection error, or an attempt that exceeded `request_timeout`. A DELETE that finds the " +
					"object gone on a retry counts as done. Requests that create or change something (POST, PUT " +
					"and PATCH) are attempted once by the client: they are never retried, Go's HTTP transport " +
					"cannot resend them, and redirects of them are not followed; their failure is reported. The " +
					"wait doubles from 1 up to 15 seconds, or follows a `Retry-After` header; an answer that " +
					"asks to wait more than a minute is returned at once. Defaults to 4; 0 turns the " +
					"provider's retries off (Go's HTTP/2 transport may still resend a GET the server reports it " +
					"did not process). Can be also set through the NB_MAX_RETRIES environment variable; the " +
					"value in the provider block takes precedence.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(0, maxMaxRetries)},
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
	requestTimeout := intSetting(data.RequestTimeout, "NB_REQUEST_TIMEOUT", int64(defaultRequestTimeout/time.Second), 1, maxRequestTimeoutSeconds, &resp.Diagnostics)
	maxRetries := intSetting(data.MaxRetries, "NB_MAX_RETRIES", defaultMaxRetries, 0, maxMaxRetries, &resp.Diagnostics)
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
		netbird.WithHttpClient(newAPIClient(time.Duration(requestTimeout)*time.Second, int(maxRetries))),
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

// The upper bounds only refuse values that are surely mistakes: a day per
// attempt, or retries whose backoff alone takes hours.
const (
	maxRequestTimeoutSeconds = 24 * 60 * 60
	maxMaxRetries            = 100
)

// intSetting resolves a whole-number provider setting: the provider block,
// then the environment variable, then the default. An unknown value counts
// as unset; it changes how requests are sent, not where or as whom.
func intSetting(configured types.Int64, envVar string, def, minimum, maximum int64, diags *diag.Diagnostics) int64 {
	if !configured.IsNull() && !configured.IsUnknown() {
		return configured.ValueInt64()
	}
	v, ok := os.LookupEnv(envVar)
	if !ok || v == "" {
		return def
	}
	// The error does not quote the value: a token put into the wrong variable
	// would end up in Terraform's output.
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < minimum || n > maximum {
		diags.AddError("Invalid environment variable",
			fmt.Sprintf("%s must be a whole number from %d to %d.", envVar, minimum, maximum))
		return def
	}
	return n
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
