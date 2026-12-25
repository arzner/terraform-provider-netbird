// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/list"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"golang.org/x/net/http/httpguts"
)

// Ensure NetBirdProvider satisfies various provider interfaces.
var _ provider.Provider = &NetBirdProvider{}
var _ provider.ProviderWithFunctions = &NetBirdProvider{}
var _ provider.ProviderWithEphemeralResources = &NetBirdProvider{}
var _ provider.ProviderWithListResources = &NetBirdProvider{}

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

	BearerToken        types.String `tfsdk:"bearer_token"`
	CACertificate      types.String `tfsdk:"ca_certificate"`
	InsecureSkipVerify types.Bool   `tfsdk:"insecure_skip_verify"`
	Headers            types.Map    `tfsdk:"headers"`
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
			"While `management_url`, `token`, `bearer_token`, `tenant_account`, `headers`, `ca_certificate` or " +
			"`insecure_skip_verify` is unknown during planning, for example " +
			"when the same configuration creates the server, the provider sends no request at all: the check " +
			"is skipped, and a data source read, refresh or import that needs the API fails until the value " +
			"is known, while resources it only creates are planned as usual. A Terraform that supports " +
			"deferred actions defers all of them instead.\n\n" +
			"An in-place update reads the object before it writes and stops, writing nothing, when a setting " +
			"the plan keeps changed on the server after the plan was made (\"... changed after the plan\"; run " +
			"plan again). The NetBird API has no conditional updates, so a change made while an apply is " +
			"writing, after that read, is not detected.\n\n" +
			"**IDs outside Unicode normal form C.** Terraform keeps every string in Unicode normal form C " +
			"(NFC), while NetBird keeps IDs as they come. The IDs NetBird makes itself are ASCII, but a regular " +
			"user's ID is the identity provider's user-ID claim, and an integration group's ID comes from the " +
			"integration. An ID in another form would reach the state altered, and could then refer to no " +
			"object or to another one, so the provider stops with an error (\"ID not in Unicode normal form " +
			"C\") naming the attribute that holds it, does not show the ID, and keeps nothing of the result: a " +
			"refused create leaves the object in NetBird and out of the state, a refused update or refresh " +
			"leaves the state as it was. A read of a list stops only for the objects it returns, not for the " +
			"others it skips. Have the identity provider issue IDs in NFC. To stop managing such an object, " +
			"remove it from the state (`terraform state rm`) and clean it up in NetBird by hand. A destroy is not " +
			"safe in general: a state from before this check may hold the object's ID normalized, and even an " +
			"ASCII ID there may be the normalized form of another (a Kelvin sign becomes the letter K), naming " +
			"another object. Use `terraform destroy` only after checking in NetBird that the object's ID is, " +
			"byte for byte, the one in the state.",
		Attributes: map[string]schema.Attribute{
			"management_url": schema.StringAttribute{
				MarkdownDescription: "NetBird Management API URL, can be also set through NB_MANAGEMENT_URL Environment Variable, value defined in Terraform files takes precedence",
				Optional:            true,
			},
			"token": schema.StringAttribute{
				MarkdownDescription: "Admin PAT for NetBird Management Server, can be also set through NB_PAT Environment Variable, value defined in Terraform files takes precedence. Either this or `bearer_token` is required.",
				Optional:            true,
				Sensitive:           true,
			},
			"bearer_token": schema.StringAttribute{
				MarkdownDescription: "An access token (JWT) from the identity provider NetBird is set up with, sent as " +
					"`Authorization: Bearer`, instead of a personal access token in `token`. NetBird accepts it " +
					"until it expires, and the provider does not renew it, so it suits short runs, such as a CI " +
					"job that gets a token first. Can be also set through the NB_BEARER_TOKEN environment " +
					"variable. Only one of `token` and `bearer_token` can be set; one set in the provider block " +
					"wins over either environment variable, and with neither in the block, setting both " +
					"NB_PAT and NB_BEARER_TOKEN is an error.",
				Optional:   true,
				Sensitive:  true,
				Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRoot("token"))},
			},
			"ca_certificate": schema.StringAttribute{
				MarkdownDescription: "PEM-encoded CA certificates the Management API's certificate may chain to, " +
					"in addition to the system's trusted ones, for a server behind a private CA; for a file, " +
					"use `file(\"ca.pem\")`. Can be also set through the NB_CA_CERTIFICATE environment " +
					"variable (the PEM text, not a path); the value in the provider block takes precedence.",
				Optional:   true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"insecure_skip_verify": schema.BoolAttribute{
				MarkdownDescription: "**Unsafe.** Accept any certificate from the Management API, so that " +
					"anyone on the network path can read and change the requests, including the token. Only " +
					"for a test server; for a private CA use `ca_certificate`. The provider warns on every run " +
					"while it is on. While it is on, the provider connects to the Management API directly and " +
					"ignores HTTP_PROXY, HTTPS_PROXY and NO_PROXY, so that no proxy's certificate goes " +
					"unchecked too. Cannot be `true` while a CA is set through `ca_certificate` or " +
					"NB_CA_CERTIFICATE. " +
					"Can be also set through the NB_INSECURE_SKIP_VERIFY environment variable (`true` or " +
					"`false`); the value in the provider block takes precedence.",
				Optional: true,
			},
			"headers": schema.MapAttribute{
				MarkdownDescription: "Extra HTTP headers sent with every request to the Management API, such " +
					"as the credentials of an authenticating reverse proxy in front of it. Sensitive: Terraform " +
					"hides them in its output, and the provider neither logs them nor repeats them in an error, " +
					"but like every sensitive value they are stored in plain text in a saved plan file, and " +
					"Go's HTTP/2 debug logging (GODEBUG=http2debug=2) or a capture of the provider protocol " +
					"(TF_LOG_SDK_PROTO_DATA_DIR) records them. The provider follows no redirect away from the " +
					"Management API's scheme, host and port. Headers the provider sets itself or that control " +
					"the connection are refused: `Authorization` (use `token` or `bearer_token`), " +
					"`Proxy-Authorization` and `Proxy-Authenticate` (put a forward proxy's credentials into its " +
					"URL in HTTPS_PROXY), `Accept`, `Accept-Encoding`, `Content-Type`, `Content-Length`, `Host`, " +
					"`User-Agent`, and the hop-by-hop headers.",
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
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
	// An unknown value is known only at apply; the fallback endpoint, token,
	// account, headers or trust would send the credential to another server,
	// act on another account, or check the server otherwise.
	if data.ManagementURL.IsUnknown() || data.Token.IsUnknown() || data.BearerToken.IsUnknown() ||
		data.TenantAccount.IsUnknown() || data.Headers.IsUnknown() || hasUnknownElement(data.Headers) ||
		data.CACertificate.IsUnknown() || data.InsecureSkipVerify.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &provider.Deferred{Reason: provider.DeferredReasonProviderConfigUnknown}
			return
		}
		pd := &providerData{client: netbird.NewWithOptions(netbird.WithHttpClient(unknownConfigClient{}))}
		resp.DataSourceData = pd
		resp.ResourceData = pd
		resp.EphemeralResourceData = pd
		resp.ListResourceData = pd
		return
	}
	auth, secret := credential(data, &resp.Diagnostics)
	requestTimeout := intSetting(data.RequestTimeout, "NB_REQUEST_TIMEOUT", int64(defaultRequestTimeout/time.Second), 1, maxRequestTimeoutSeconds, &resp.Diagnostics)
	maxRetries := intSetting(data.MaxRetries, "NB_MAX_RETRIES", defaultMaxRetries, 0, maxMaxRetries, &resp.Diagnostics)
	conn := connection{
		caPEM:    stringSetting(data.CACertificate, "NB_CA_CERTIFICATE"),
		insecure: boolSetting(data.InsecureSkipVerify, "NB_INSECURE_SKIP_VERIFY", &resp.Diagnostics),
		headers:  requestHeaders(ctx, data.Headers, &resp.Diagnostics),
	}
	conn.secrets = secretValues(secret, managementURL, conn.headers)
	if conn.caPEM != "" && conn.insecure {
		resp.Diagnostics.AddError("Conflicting TLS settings",
			"insecure_skip_verify (or NB_INSECURE_SKIP_VERIFY) turns off the certificate check that "+
				"ca_certificate (or NB_CA_CERTIFICATE) configures; set one of them.")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if conn.insecure {
		resp.Diagnostics.AddWarning("TLS certificate verification is off",
			"insecure_skip_verify (or NB_INSECURE_SKIP_VERIFY) makes the provider accept any certificate from "+
				"the Management API, so anyone on the network path can read and change its requests, the "+
				"credential included. Use ca_certificate for a server behind a private CA.")
	}
	httpClient, err := newAPIClient(time.Duration(requestTimeout)*time.Second, int(maxRetries), conn)
	if err != nil {
		resp.Diagnostics.AddError("Invalid TLS settings", err.Error()) // not an API error: the provider's own TLS setup
		return
	}
	client := netbird.NewWithOptions(
		netbird.WithManagementURL(managementURL),
		auth,
		netbird.WithHttpClient(httpClient),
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
	// Only once the token is known to be good.
	pd := &providerData{client: client, redactor: redactor{secrets: conn.secrets}}
	resp.DataSourceData = pd
	resp.ResourceData = pd
	resp.EphemeralResourceData = pd
	resp.ListResourceData = pd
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

// credential picks the personal access token or the bearer token: one set
// in the provider block, else the one of NB_PAT and NB_BEARER_TOKEN that is
// set. An empty environment variable counts as unset. It also returns the
// value, which no error message may repeat.
func credential(data NetBirdProviderModel, diags *diag.Diagnostics) (func(*netbird.Client), string) {
	switch {
	case !data.Token.IsNull() && !data.BearerToken.IsNull():
		// The schema refuses this; a configuration is validated first.
		diags.AddError("Conflicting credentials", "Only one of token and bearer_token can be set.")
		return nil, ""
	case !data.Token.IsNull() && data.Token.ValueString() == "":
		diags.AddAttributeError(path.Root("token"), "Empty credential", "token is set but empty.")
		return nil, ""
	case !data.BearerToken.IsNull() && data.BearerToken.ValueString() == "":
		diags.AddAttributeError(path.Root("bearer_token"), "Empty credential", "bearer_token is set but empty.")
		return nil, ""
	case !data.Token.IsNull():
		return netbird.WithPAT(data.Token.ValueString()), data.Token.ValueString()
	case !data.BearerToken.IsNull():
		return netbird.WithBearerToken(data.BearerToken.ValueString()), data.BearerToken.ValueString()
	}
	pat, bearer := os.Getenv("NB_PAT"), os.Getenv("NB_BEARER_TOKEN")
	switch {
	case pat != "" && bearer != "":
		diags.AddError("Conflicting credentials",
			"Both NB_PAT and NB_BEARER_TOKEN are set; unset one, or set token or bearer_token in the provider block.")
	case pat != "":
		return netbird.WithPAT(pat), pat
	case bearer != "":
		return netbird.WithBearerToken(bearer), bearer
	default:
		diags.AddError("Missing credential",
			"Set token (or NB_PAT) to a personal access token, or bearer_token (or NB_BEARER_TOKEN) to an access token.")
	}
	return nil, ""
}

// secretValues are the configured values an error message must not repeat:
// the credential, the header values, and a password in management_url.
func secretValues(credential, managementURL string, headers http.Header) []string {
	secrets := []string{credential}
	for _, values := range headers {
		secrets = append(secrets, values...)
	}
	if u, err := url.Parse(managementURL); err == nil {
		if p, ok := u.User.Password(); ok {
			secrets = append(secrets, p)
		}
	}
	return secrets
}

// stringSetting is the provider block's value, else the environment
// variable's.
func stringSetting(configured types.String, envVar string) string {
	if !configured.IsNull() {
		return configured.ValueString()
	}
	return os.Getenv(envVar)
}

// boolSetting is the provider block's value, else the environment
// variable's, else false.
func boolSetting(configured types.Bool, envVar string, diags *diag.Diagnostics) bool {
	if !configured.IsNull() {
		return configured.ValueBool()
	}
	v := os.Getenv(envVar)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		// Not quoted, like intSetting.
		diags.AddError("Invalid environment variable", envVar+" must be true or false.")
	}
	return b
}

// reservedHeaders are the headers the headers attribute may not set: the
// client sets them, Go's transport manages them (an explicit Accept-Encoding
// turns off its transparent decompression), or (Proxy-Authorization,
// Proxy-Authenticate) Go would send them to the Management API rather than
// to a forward proxy.
var reservedHeaders = []string{
	"Accept", "Accept-Encoding", "Authorization", "Connection", "Content-Length", "Content-Type", "Host",
	"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "User-Agent",
}

// requestHeaders checks the configured headers and returns them in canonical
// form. The diagnostics name a header but never quote a value.
func requestHeaders(ctx context.Context, configured types.Map, diags *diag.Diagnostics) http.Header {
	if configured.IsNull() {
		return nil
	}
	var values map[string]string
	diags.Append(configured.ElementsAs(ctx, &values, false)...)
	headers := http.Header{}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case !httpguts.ValidHeaderFieldName(name):
			// Not quoted: a pasted "Name: value" would show the value.
			diags.AddAttributeError(path.Root("headers"), "Invalid header name",
				"A key of headers is not a valid HTTP header name: it is empty or holds a space, a colon or "+
					"another character a header name cannot have. A key is the name alone, without a value.")
		case slices.Contains(reservedHeaders, canonical):
			diags.AddAttributeError(path.Root("headers"), "Header not allowed",
				fmt.Sprintf("The provider sets %s itself or leaves it to the HTTP transport.", canonical))
		case len(headers.Values(canonical)) > 0:
			diags.AddAttributeError(path.Root("headers"), "Duplicate header",
				fmt.Sprintf("%s is set more than once, in different letter case.", canonical))
		case !httpguts.ValidHeaderFieldValue(values[name]):
			diags.AddAttributeError(path.Root("headers"), "Invalid header value",
				fmt.Sprintf("The value of %s holds a character HTTP does not allow, such as a line break.", canonical))
		default:
			headers.Set(canonical, values[name])
		}
	}
	return headers
}

// hasUnknownElement reports whether a known map holds a value not known yet.
func hasUnknownElement(m types.Map) bool {
	if m.IsNull() || m.IsUnknown() {
		return false
	}
	for _, v := range m.Elements() {
		if v.IsUnknown() {
			return true
		}
	}
	return false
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
		NewExitNode,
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
		NewReverseProxyToken,
		NewToken,
		NewUser,
		NewUserInvite,
		NewAgentNetworkProvider,
		NewAgentNetworkPolicy,
		NewAgentNetworkBudgetRule,
		NewAgentNetworkGuardrail,
		NewAgentNetworkSettings,
	}
}

func (p *NetBirdProvider) EphemeralResources(ctx context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{
		NewSetupKeyEphemeral,
		NewTokenEphemeral,
	}
}

// ListResources returns the list resources (#210), Terraform 1.14 and later.
func (p *NetBirdProvider) ListResources(ctx context.Context) []func() list.ListResource {
	return []func() list.ListResource{
		NewGroupListResource,
		NewPeerListResource,
		NewPolicyListResource,
		NewSetupKeyListResource,
		NewUserListResource,
	}
}

func (p *NetBirdProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewAccountSettingsDataSource,
		NewDNSSettingsDataSource,
		NewDNSZoneDataSource,
		NewDNSZonesDataSource,
		NewDNSRecordDataSource,
		NewExitNodeDataSource,
		NewGroupDataSource,
		NewGroupsDataSource,
		NewIdentityProviderDataSource,
		NewNameserverGroupDataSource,
		NewNameserverGroupsDataSource,
		NewNetworkDataSource,
		NewNetworksDataSource,
		NewNetworkResourceDataSource,
		NewNetworkResourcesDataSource,
		NewNetworkRouterDataSource,
		NewPeerDataSource,
		NewPeersDataSource,
		NewPolicyDataSource,
		NewPoliciesDataSource,
		NewPostureCheckDataSource,
		NewPostureChecksDataSource,
		NewRouteDataSource,
		NewRoutesDataSource,
		NewScimDataSource,
		NewSetupKeyDataSource,
		NewSetupKeysDataSource,
		NewReverseProxyClustersDataSource,
		NewReverseProxyDomainDataSource,
		NewReverseProxyServiceDataSource,
		NewTokenDataSource,
		NewUserDataSource,
		NewUsersDataSource,
		NewAgentNetworkProviderDataSource,
		NewAgentNetworkPolicyDataSource,
		NewAgentNetworkBudgetRuleDataSource,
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
