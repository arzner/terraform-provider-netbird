package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// NewReverseProxyService creates a new reverse proxy service resource.
func NewReverseProxyService() resource.Resource {
	return &ReverseProxyService{}
}

// ReverseProxyService defines the resource implementation.
type ReverseProxyService struct {
	client *netbird.Client
}

// ReverseProxyServiceModel describes the resource data model.
type ReverseProxyServiceModel struct {
	Id                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Domain             types.String `tfsdk:"domain"`
	Mode               types.String `tfsdk:"mode"`
	ListenPort         types.Int64  `tfsdk:"listen_port"`
	PortAutoAssigned   types.Bool   `tfsdk:"port_auto_assigned"`
	Enabled            types.Bool   `tfsdk:"enabled"`
	PassHostHeader     types.Bool   `tfsdk:"pass_host_header"`
	RewriteRedirects   types.Bool   `tfsdk:"rewrite_redirects"`
	ProxyCluster       types.String `tfsdk:"proxy_cluster"`
	Private            types.Bool   `tfsdk:"private"`
	AccessGroups       types.List   `tfsdk:"access_groups"`
	Targets            types.List   `tfsdk:"targets"`
	Auth               types.Object `tfsdk:"auth"`
	AccessRestrictions types.Object `tfsdk:"access_restrictions"`
	Meta               types.Object `tfsdk:"meta"`
	Terminated         types.Bool   `tfsdk:"terminated"`
}

// ReverseProxyServiceTargetModel describes a service target.
type ReverseProxyServiceTargetModel struct {
	TargetId     types.String `tfsdk:"target_id"`
	TargetType   types.String `tfsdk:"target_type"`
	Host         types.String `tfsdk:"host"`
	Port         types.Int64  `tfsdk:"port"`
	Protocol     types.String `tfsdk:"protocol"`
	Path         types.String `tfsdk:"path"`
	Enabled      types.Bool   `tfsdk:"enabled"`
	AccessAction types.String `tfsdk:"access_action"`
	Options      types.Object `tfsdk:"options"`
}

// TFType returns the Terraform object type for service targets.
func (m ReverseProxyServiceTargetModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"target_id":     types.StringType,
			"target_type":   types.StringType,
			"host":          types.StringType,
			"port":          types.Int64Type,
			"protocol":      types.StringType,
			"path":          types.StringType,
			"enabled":       types.BoolType,
			"access_action": types.StringType,
			"options":       ReverseProxyTargetOptionsModel{}.TFType(),
		},
	}
}

// ReverseProxyTargetOptionsModel describes per-target options.
type ReverseProxyTargetOptionsModel struct {
	SkipTLSVerify      types.Bool   `tfsdk:"skip_tls_verify"`
	RequestTimeout     types.String `tfsdk:"request_timeout"`
	PathRewrite        types.String `tfsdk:"path_rewrite"`
	CustomHeaders      types.Map    `tfsdk:"custom_headers"`
	ProxyProtocol      types.Bool   `tfsdk:"proxy_protocol"`
	SessionIdleTimeout types.String `tfsdk:"session_idle_timeout"`
	DirectUpstream     types.Bool   `tfsdk:"direct_upstream"`
}

// TFType returns the Terraform object type for target options.
func (m ReverseProxyTargetOptionsModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"skip_tls_verify": types.BoolType,
			"request_timeout": types.StringType,
			"path_rewrite":    types.StringType,
			"custom_headers": types.MapType{
				ElemType: types.StringType,
			},
			"proxy_protocol":       types.BoolType,
			"session_idle_timeout": types.StringType,
			"direct_upstream":      types.BoolType,
		},
	}
}

// ReverseProxyServiceAuthModel describes the auth config.
type ReverseProxyServiceAuthModel struct {
	PasswordAuth types.Object `tfsdk:"password_auth"`
	PinAuth      types.Object `tfsdk:"pin_auth"`
	BearerAuth   types.Object `tfsdk:"bearer_auth"`
	LinkAuth     types.Object `tfsdk:"link_auth"`
	HeaderAuths  types.List   `tfsdk:"header_auths"`
}

// TFType returns the Terraform object type for service auth.
func (m ReverseProxyServiceAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"password_auth": ReverseProxyPasswordAuthModel{}.TFType(),
			"pin_auth":      ReverseProxyPinAuthModel{}.TFType(),
			"bearer_auth":   ReverseProxyBearerAuthModel{}.TFType(),
			"link_auth":     ReverseProxyLinkAuthModel{}.TFType(),
			"header_auths":  types.ListType{ElemType: ReverseProxyHeaderAuthModel{}.TFType()},
		},
	}
}

// ReverseProxyPasswordAuthModel describes password auth config.
type ReverseProxyPasswordAuthModel struct {
	Enabled           types.Bool   `tfsdk:"enabled"`
	Password          types.String `tfsdk:"password"`
	PasswordWo        types.String `tfsdk:"password_wo"`
	PasswordWoVersion types.Int64  `tfsdk:"password_wo_version"`
}

// TFType returns the Terraform object type for password auth.
func (m ReverseProxyPasswordAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"enabled":             types.BoolType,
			"password":            types.StringType,
			"password_wo":         types.StringType,
			"password_wo_version": types.Int64Type,
		},
	}
}

// ReverseProxyPinAuthModel describes PIN auth config.
type ReverseProxyPinAuthModel struct {
	Enabled      types.Bool   `tfsdk:"enabled"`
	Pin          types.String `tfsdk:"pin"`
	PinWo        types.String `tfsdk:"pin_wo"`
	PinWoVersion types.Int64  `tfsdk:"pin_wo_version"`
}

// TFType returns the Terraform object type for PIN auth.
func (m ReverseProxyPinAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"enabled":        types.BoolType,
			"pin":            types.StringType,
			"pin_wo":         types.StringType,
			"pin_wo_version": types.Int64Type,
		},
	}
}

// ReverseProxyBearerAuthModel describes bearer auth config.
type ReverseProxyBearerAuthModel struct {
	Enabled            types.Bool `tfsdk:"enabled"`
	DistributionGroups types.List `tfsdk:"distribution_groups"`
}

// TFType returns the Terraform object type for bearer auth.
func (m ReverseProxyBearerAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"enabled": types.BoolType,
			"distribution_groups": types.ListType{
				ElemType: types.StringType,
			},
		},
	}
}

// ReverseProxyLinkAuthModel describes link auth config.
type ReverseProxyLinkAuthModel struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

// TFType returns the Terraform object type for link auth.
func (m ReverseProxyLinkAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"enabled": types.BoolType,
		},
	}
}

// ReverseProxyHeaderAuthModel describes header auth config.
type ReverseProxyHeaderAuthModel struct {
	Enabled        types.Bool   `tfsdk:"enabled"`
	Header         types.String `tfsdk:"header"`
	Value          types.String `tfsdk:"value"`
	ValueWo        types.String `tfsdk:"value_wo"`
	ValueWoVersion types.Int64  `tfsdk:"value_wo_version"`
}

// TFType returns the Terraform object type for header auth.
func (m ReverseProxyHeaderAuthModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"enabled":          types.BoolType,
			"header":           types.StringType,
			"value":            types.StringType,
			"value_wo":         types.StringType,
			"value_wo_version": types.Int64Type,
		},
	}
}

// ReverseProxyAccessRestrictionsModel describes access restrictions.
type ReverseProxyAccessRestrictionsModel struct {
	AllowedCidrs     types.List   `tfsdk:"allowed_cidrs"`
	BlockedCidrs     types.List   `tfsdk:"blocked_cidrs"`
	AllowedCountries types.List   `tfsdk:"allowed_countries"`
	BlockedCountries types.List   `tfsdk:"blocked_countries"`
	CrowdsecMode     types.String `tfsdk:"crowdsec_mode"`
}

// TFType returns the Terraform object type for access restrictions.
func (m ReverseProxyAccessRestrictionsModel) TFType() types.ObjectType {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"allowed_cidrs":     types.ListType{ElemType: types.StringType},
			"blocked_cidrs":     types.ListType{ElemType: types.StringType},
			"allowed_countries": types.ListType{ElemType: types.StringType},
			"blocked_countries": types.ListType{ElemType: types.StringType},
			"crowdsec_mode":     types.StringType,
		},
	}
}

func (r *ReverseProxyService) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_reverse_proxy_service"
}

func (r *ReverseProxyService) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Create and manage Reverse Proxy Services",
		MarkdownDescription: "Create and manage Reverse Proxy Services for the NetBird reverse proxy.\n\n" +
			"**Secrets.** NetBird never returns a password, PIN or header auth value, so the provider cannot know which one it holds. Every " +
			"create and every update sends the configured secret of each enabled password or PIN method and header auth: its stored " +
			"`password`, `pin` or `value`, or its write-only `password_wo`, `pin_wo` or `value_wo`. A secret rotated outside Terraform is " +
			"therefore reverted by the next update of the service; until then no plan shows it. An enabled method or header " +
			"auth needs a secret in the configuration (\"Secret required\"), and a stored secret must not be empty. A disabled one carries none " +
			"(NetBird would store it in plaintext). Header auths are matched with the configuration's by header name, as NetBird matches them.\n\n" +
			"**Keeping the secrets out of the state.** The write-only attributes (Terraform 1.11+, OpenTofu 1.11+) are sent to NetBird but " +
			"never stored in the plan or the state, unlike `password`, `pin` and `value`, which are stored (sensitive only hides them from the " +
			"output). Each needs its `*_wo_version` (any number, for example 1), and a version needs its write-only value. Since Terraform " +
			"cannot see a changed write-only value, changing it alone plans nothing: change its version to plan the update that sends it. Any " +
			"other update sends it too. Pass the secrets in variables declared with `ephemeral = true` (and `sensitive = true`): a variable that " +
			"is only sensitive is stored in a saved plan's variables. To move an existing service, replace the stored attribute with its " +
			"write-only one and set the version, and remove the stored attribute from `ignore_changes` if it is listed there: the next apply " +
			"updates the service in place, sends the secret and removes the stored one from the state. An update that would keep a stored " +
			"secret in the state through `ignore_changes` while its write-only variant is set stops before writing anything.\n\n" +
			"`ignore_changes` on individual `header_auths` fields (such as `auth.header_auths[0].header` or a `value_wo_version`) is not " +
			"supported: ignore `auth.header_auths` as a whole or not at all. The update stops before writing anything when the planned list is " +
			"neither the configuration's nor the state's unchanged, since a value could be sent under another header auth's name. Ignored as a " +
			"whole, the state's list is kept: each header auth sends its stored value from the state, or the write-only value of the " +
			"configuration's header auth of the same name. v0.2.0 restored stored values by position on refresh, so a state it wrote or " +
			"refreshed may pair a value with another header auth's name. So every create and update records in the private state, for each " +
			"header auth with a stored value (enabled or disabled), its name and a SHA-256 hash of the value, and an update that would keep " +
			"a stored value the configuration does not set for that name stops before writing anything unless it is the value recorded " +
			"for that name (\"Header auth value not confirmed\"); one apply without `ignore_changes` on `auth.header_auths` sends the " +
			"configured values. Header auth names that repeat (without regard to letter case) are refused, since NetBird keeps only the last " +
			"nonempty value of a name; an update also stops when they repeat on the server, also when they differ only in Unicode form. " +
			"Terraform keeps header auth names in Unicode normal form C (NFC), while NetBird keeps the bytes it was given: a disabled header " +
			"auth's name is sent as NetBird answered it, so a name set outside Terraform in another form keeps its bytes, and an update " +
			"stops with \"Header name not representable\" when two names on the server share the NFC form of a planned one; an enabled " +
			"header auth sends its planned name. Refresh matches NetBird's header auths with the state's by the NFC form of the name.\n\n" +
			"An update stops before writing anything when the service changed on the server after the plan in a compared field. A method " +
			"or header auth enabled outside Terraform with nothing else changed is what the plan applies already: the update goes ahead and " +
			"replaces the secret set outside with the configured one. The checks that depend on the state run before an update is sent " +
			"rather than at plan, since a `-replace` first plans an update that it never applies. An import sets no secret and no version.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Service ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Service name, at most 255 bytes.",
				Required:            true,
				// Service.Validate (v0.85.2) refuses a longer one.
				Validators: []validator.String{stringvalidator.LengthBetween(1, 255)},
			},
			"domain": schema.StringAttribute{
				MarkdownDescription: "Domain for the service",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "Service mode: \"http\" for L7 reverse proxy, \"tcp\"/\"udp\"/\"tls\" for L4 passthrough. Left out, a new service is HTTP and an existing one keeps its mode. The server does not change the mode of a service: a change is a plan warning and the update stops before writing; replace the service instead (`-replace`). On an existing service whose configured mode equals the stored one, a host or access action problem of a target that another mode would not have is a plan warning, since `ignore_changes` may keep the stored mode on the first plan of a `-replace`; the apply of an in-place update then stops before sending the update. A private service is HTTP only, so `private = true` set on a new service, or on one that is not private yet, rules out another mode: no such warning comes from the mode, and a mode not known at plan time is checked as HTTP. On a service that is private already, `ignore_changes` may keep `private = true` for a public replacement, and the warnings apply. Problems that depend on a target value the current target has (see `access_action` and `host`) are still warnings. Otherwise, a mode not known at plan time (taken from another resource, for example) defers the target checks that depend on it to apply, as long as one mode accepts the known settings (if none does, the plan fails), so a replacement can delete the current service before the new one is refused. `lifecycle { create_before_destroy = true }` avoids that, but only when the new service has another domain, since NetBird refuses a domain that the current service still holds; a TCP or UDP service in the current service's mode and on its cluster also needs another listen port (TLS services share a port by domain).",
				Optional:            true,
				Computed:            true,
				Validators:          []validator.String{stringvalidator.OneOf("http", "tcp", "udp", "tls")},
				// Sent on every update: a request without a mode is validated
				// as HTTP, which an L4 service refuses. A null stored mode
				// (state from before the attribute) stays unknown, and the
				// update takes the live one.
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseNonNullStateForUnknown()},
			},
			"listen_port": schema.Int64Attribute{
				MarkdownDescription: "Port the proxy listens on (L4/TLS only). Set to 0 on a new TCP or UDP service for auto-assignment: the state keeps 0, `port_auto_assigned` is true, and the data source shows the assigned port. On an existing service, 0 keeps its current port and assignment, and configuring the assigned port itself pins it with the next update (after an import the state already holds that number, so the port alone plans no change there). A cluster without custom ports refuses a nonzero TCP or UDP port on create, so a pinned port cannot be recreated there by a replacement. On NetBird v0.84.1 and v0.83.2 the proxy keeps listening on a TCP service's old port after a change (#127). A TLS service needs a nonzero port. Left out, an existing service keeps its port.",
				Optional:            true,
				Computed:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 65535)},
			},
			"port_auto_assigned": schema.BoolAttribute{
				MarkdownDescription: "Whether the listen port was auto-assigned by the server",
				Computed:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the service is enabled. Left out of the configuration, a new object gets `true` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(true)},
			},
			"pass_host_header": schema.BoolAttribute{
				MarkdownDescription: "When true, the original client Host header is passed through to the backend. Left out of the configuration, a new object gets `false` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
			"rewrite_redirects": schema.BoolAttribute{
				MarkdownDescription: "When true, Location headers in backend responses are rewritten to replace the backend address with the public-facing domain. Left out of the configuration, a new object gets `false` and an existing one keeps the value it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{adoptBool(false)},
			},
			"proxy_cluster": schema.StringAttribute{
				MarkdownDescription: "The proxy cluster handling this service (derived from domain)",
				Computed:            true,
			},
			"private": schema.BoolAttribute{
				MarkdownDescription: "When true, the service is reachable only over the NetBird tunnel: peers authenticate by their tunnel identity and the server generates an access policy from `access_groups` to the cluster's proxy peers. The proxy then skips the service's other authentication (SSO, password, PIN, header auth), even where `auth` still enables it. CIDR access restrictions still apply, matched against the peer's NetBird address; country restrictions do not. Peers reach it only through a proxy of the cluster that has private access enabled (`NB_PROXY_PRIVATE=true` or `--private`, off by default); the server accepts the setting without one. Requires `mode = \"http\"`, at least one access group, no bearer auth and no target with the `bypass` access action, including one a target keeps from the server while its `access_action` is left out. Left out, a new service is public and an existing one keeps its setting. On an existing private service, `private = true` may be kept by `ignore_changes` on the first plan of a `-replace` whose new service is public, so what only a private service refuses is a plan warning there; the replacement's create plan checks its own `private`, and an in-place update stops before sending the update.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
			},
			"access_groups": schema.ListAttribute{
				MarkdownDescription: "Group IDs whose peers may reach the private service over the tunnel. Required when `private` is true; ignored otherwise. A proxy reuses a peer's granted access for up to five minutes by default (`NB_PROXY_TUNNEL_CACHE_TTL`), so removing a group, or turning a public service private, can take that long to stop new requests from a peer the proxy already admitted and that another policy still lets reach the proxy; responses already in progress are not cut off. IDs are not checked for existence: when a service turns private with the groups left out, it keeps the IDs it has, and an ID of a deleted group grants nothing.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseNonNullStateForUnknown()},
				Validators: []validator.List{
					listvalidator.NoNullValues(),
					listvalidator.ValueStringsAre(notBlank{}),
				},
			},
			"targets": schema.ListNestedAttribute{
				MarkdownDescription: "List of target backends for this service, at least one. " +
					"A target that is a whole object not known yet, such as `targets = [var.target]` during `terraform validate` " +
					"or with an object output of a resource in the same plan, fails validation with " +
					"\"Missing Configuration for Required Attribute\" for each required target attribute " +
					"([terraform-plugin-framework#1346](https://github.com/hashicorp/terraform-plugin-framework/issues/1346)). " +
					"Set the target attribute by attribute (`targets = [{ target_id = var.target.target_id, ... }]`), " +
					"which always works. Passing a list as a whole (`targets = var.targets`) only helps while the list itself " +
					"is unknown: a known list with a target that is an unknown object, such as a module input " +
					"`[terraform_data.src.output]`, fails the same way at plan.",
				Required: true,
				// The server refuses no targets and a blank target ID in every
				// mode. A destroy-before-create replacement deletes the service
				// and then creates it from the configuration as written, whatever
				// ignore_changes says.
				Validators: []validator.List{listvalidator.SizeAtLeast(1), listvalidator.NoNullValues()},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"target_id": schema.StringAttribute{
							MarkdownDescription: "Target ID, not empty: the peer ID, the network resource ID, or for a `cluster` target the proxy cluster's address. NetBird does not check that the cluster exists, and it does not dial `target_id`: a cluster target's destination is `host` and `port`.",
							Required:            true,
							Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"target_type": schema.StringAttribute{
							MarkdownDescription: "Target type: `peer`, `host`, `domain`, `subnet` or `cluster`. A `cluster` target points at a proxy cluster: `target_id` is the cluster's address, `options.direct_upstream` must be true, and NetBird serves it only on a cluster whose every proxy runs in private mode. On an HTTP service a cluster target needs a `host`, which the direct upstream rules apply to; TCP, UDP and TLS services check none.",
							Required:            true,
							Validators:          []validator.String{stringvalidator.OneOf("peer", "host", "domain", "subnet", "cluster")},
						},
						"host": schema.StringAttribute{
							MarkdownDescription: "Backend host of a `subnet` or `cluster` target. A subnet target needs one, and so does a cluster target of an HTTP service; a cluster target of a TCP, UDP or TLS service may leave it empty. Left out on an existing target, the host stays as stored for the current target with the same `target_type` and `target_id`, wherever either is in the list, provided no other current or configured target shares that `target_type` and `target_id`; where several do, nothing tells them apart, and leaving it out stops an in-place update before it writes (the plan warns, as it may be the first plan of a replacement, whose new service keeps nothing). On any other target a left-out host is planned `\"\"`. An `ignore_changes` on `targets[N].host` keeps hosts by index instead: Terraform passes the kept host as if configured, so a target moved to another index takes the host stored there, and the check for shared `target_type` and `target_id` does not apply. For a `peer`, `host` or `domain` target NetBird uses the address it looks up (the peer's NetBird IP, the network resource's address or domain), in every mode and also with `direct_upstream`; the configuration cannot set one there, and the state shows the address NetBird uses. An unusable host is refused at plan. On an existing service the problem is a warning when it depends on a `target_type`, `host` or `options.direct_upstream` value that the current target at the same index has: `-replace` and `replace_triggered_by` plan against the current service first, with the values `ignore_changes` keeps, and check the new service's own targets afterwards. The apply of an in-place update then stops before sending the update.",
							Optional:            true,
							Computed:            true,
						},
						"port": schema.Int64Attribute{
							MarkdownDescription: "Backend port for this target (0 for scheme default)",
							Required:            true,
							Validators:          []validator.Int64{int64validator.Between(0, 65535)},
						},
						"protocol": schema.StringAttribute{
							MarkdownDescription: "Protocol to use when connecting to the backend (http, https for HTTP mode; tcp, udp for L4 mode)",
							Required:            true,
							Validators:          []validator.String{stringvalidator.OneOf("http", "https", "tcp", "udp")},
						},
						"path": schema.StringAttribute{
							MarkdownDescription: "URL path prefix for this target. Left out, no path is sent and the server uses \"/\"; the plan shows null, also for a target that has another path now.",
							Optional:            true,
							Computed:            true,
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Whether this target is enabled. Left out of the configuration, it is `true`, also on an update.",
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(true),
						},
						"access_action": schema.StringAttribute{
							MarkdownDescription: "Access action once this target's path prefix is selected (HTTP services only): `inherit` applies the service's authentication, `bypass` skips it (not allowed for private services), `block` denies access. Left out, the server keeps the current action of the target at this path (`inherit` for a new one). While a current target has `bypass` or `block`, an update that sets no action on any target must keep that target's path, and if two current targets share a path, every target of the update must set its action. The plan warns about both, since it cannot tell an update from a replacement, and an in-place update stops before writing anything. `bypass` and `block` are refused for TCP, UDP and TLS services, need a canonical path prefix, and need each enabled target on its own path. On an existing service such a problem is a plan warning when it depends on an `access_action` or `path` value that the current target at the same index has: `-replace` and `replace_triggered_by` plan against the current service first, with the values `ignore_changes` keeps, and check the new service's own targets afterwards. The apply of an in-place update then stops before sending the update. Once any enabled target has `bypass` or `block`, the proxy checks request paths strictly for the whole service, also for targets that inherit: a request whose path has `//`, `\\`, `;`, dot segments, control characters or an escaped `/`, `\\`, `.` or `%` gets HTTP 400.",
							Optional:            true,
							Computed:            true,
							Validators:          []validator.String{stringvalidator.OneOf("inherit", "bypass", "block")},
						},
						"options": schema.SingleNestedAttribute{
							MarkdownDescription: "Per-target options. Left out of the configuration, the target has none: each option takes NetBird's behaviour described with it.",
							Optional:            true,
							Attributes: map[string]schema.Attribute{
								"skip_tls_verify": schema.BoolAttribute{
									MarkdownDescription: "Skip TLS certificate verification for this backend (HTTPS targets only). Left out of the configuration, the certificate is verified.",
									Optional:            true,
								},
								"request_timeout": schema.StringAttribute{
									MarkdownDescription: "Per-target response timeout as a Go duration string (e.g. \"30s\", \"2m\"), not negative. Left out of the configuration, NetBird's default timeout applies.",
									Optional:            true,
									Validators:          []validator.String{nonNegativeDuration{}},
								},
								"path_rewrite": schema.StringAttribute{
									MarkdownDescription: "Controls how the request path is rewritten before forwarding. Default strips the matched prefix. \"preserve\" keeps the full original path. (HTTP only). Left out of the configuration, the matched prefix is stripped.",
									Optional:            true,
									Validators:          []validator.String{stringvalidator.OneOf("preserve")},
								},
								"custom_headers": schema.MapAttribute{
									MarkdownDescription: "Extra headers sent to the backend (HTTP only). Marked sensitive since values commonly carry credentials, e.g. an `Authorization` header. NetBird takes at most 16, with valid HTTP header names of up to 128 characters, values of up to 4096 bytes without line breaks, and no two names that differ only in case. It refuses `Host` (use `pass_host_header`), hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) and the headers the proxy sets (`Content-Length`, `Content-Type`, `Cookie`, `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Forwarded-Proto`, `X-Real-IP`). The plan refuses them too, in every mode. Left out of the configuration, no extra headers are sent.",
									Optional:            true,
									ElementType:         types.StringType,
									Sensitive:           true,
									Validators:          []validator.Map{mapvalidator.NoNullValues(), customHeadersValidator{}},
								},
								"proxy_protocol": schema.BoolAttribute{
									MarkdownDescription: "Send PROXY Protocol v2 header to this backend (TCP/TLS only). Left out of the configuration, no PROXY header is sent.",
									Optional:            true,
								},
								"session_idle_timeout": schema.StringAttribute{
									MarkdownDescription: "Idle timeout before a UDP session is reaped, as a Go duration string (e.g. \"30s\", \"2m\"), not negative. Maximum 10m. (UDP only). Left out of the configuration, NetBird's default idle timeout applies.",
									Optional:            true,
									Validators:          []validator.String{nonNegativeDuration{}},
								},
								"direct_upstream": schema.BoolAttribute{
									MarkdownDescription: "Dial this target through the proxy host's own network stack instead of its embedded NetBird client, for upstreams reachable without WireGuard (public APIs, LAN services). The server refuses a loopback, multicast or link-local IP address as the host (except for a TCP, UDP or TLS service: there a subnet target only needs a host, and a cluster target is not checked), and a proxy started with `NB_PROXY_DIRECT_UPSTREAM_BLOCK_PRIVATE` refuses, when it connects, addresses in a fixed list of special-use ranges (private, CGNAT, loopback, link-local, unique local, documentation, multicast and similar); any other address is dialled, publicly reachable or not. Needs a proxy cluster whose every active proxy runs in private mode (`private` on the service does not satisfy it). Applies to HTTP services only: for TCP, UDP and TLS services NetBird stores the flag but does not pass it to the proxy, and the plan warns (not for a cluster target, where NetBird requires the flag in every mode although the proxy does not use it there either). Defaults to false. Left out of the configuration, it is `false`, also on an update.",
									Optional:            true,
									// The server omits false; reading it as false wherever
									// options exist keeps an import or a refresh in line with
									// a configuration that writes false or leaves it out.
									Computed: true,
									Default:  booldefault.StaticBool(false),
								},
							},
						},
					},
				},
			},
			"auth": schema.SingleNestedAttribute{
				MarkdownDescription: "Authentication configuration",
				Required:            true,
				Attributes: map[string]schema.Attribute{
					"password_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Password authentication. Left out of the configuration, password authentication is off.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Required: true,
							},
							"password": schema.StringAttribute{
								MarkdownDescription: "The API does not return it, so an import and the data source read null. Sent on every create and update while the method is enabled, so a password " +
									"changed outside Terraform is reverted by the next update. Must not be empty. Stored in the state; to keep it out, set `password_wo` instead. Left out, `password_wo` supplies the secret: an enabled method needs one of the two (\"Secret required\"), a disabled one sends none.",
								Optional:   true,
								Sensitive:  true,
								Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("password_wo")), stringvalidator.LengthAtLeast(1)},
							},
							"password_wo": schema.StringAttribute{
								MarkdownDescription: "Password, write-only: sent to NetBird but never stored in the plan or the state (Terraform 1.11+, OpenTofu 1.11+). Requires `password_wo_version`. " +
									"Sent on every create and update while the method is enabled; changing it alone plans nothing, so change `password_wo_version` to send a new one. Set " +
									"this or `password`, not both. Must not be empty or blank. Left out, `password` supplies the secret.",
								Optional:  true,
								Sensitive: true,
								WriteOnly: true,
								Validators: []validator.String{
									nonBlankString{},
									stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("password_wo_version")),
								},
							},
							"password_wo_version": schema.Int64Attribute{
								MarkdownDescription: "The version of `password_wo`, required with it: change it to plan an update, which sends `password_wo`. It only plans the update; every update sends " +
									"the configured secret. Left out, `password_wo` must be left out too.",
								Optional:   true,
								Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRelative().AtParent().AtName("password_wo"))},
							},
						},
					},
					"pin_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "PIN authentication. Left out of the configuration, PIN authentication is off.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Required: true,
							},
							"pin": schema.StringAttribute{
								MarkdownDescription: "The API does not return it, so an import and the data source read null. Sent on every create and update while the method is enabled, so a PIN changed " +
									"outside Terraform is reverted by the next update. Must not be empty. Stored in the state; to keep it out, set `pin_wo` instead. Left out, `pin_wo` supplies the secret: an enabled method needs one of the two (\"Secret required\"), a disabled one sends none.",
								Optional:   true,
								Sensitive:  true,
								Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("pin_wo")), stringvalidator.LengthAtLeast(1)},
							},
							"pin_wo": schema.StringAttribute{
								MarkdownDescription: "PIN, write-only: sent to NetBird but never stored in the plan or the state (Terraform 1.11+, OpenTofu 1.11+). Requires `pin_wo_version`. Sent on " +
									"every create and update while the method is enabled; changing it alone plans nothing, so change `pin_wo_version` to send a new one. Set this or " +
									"`pin`, not both. Must not be empty or blank. Left out, `pin` supplies the secret.",
								Optional:  true,
								Sensitive: true,
								WriteOnly: true,
								Validators: []validator.String{
									nonBlankString{},
									stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("pin_wo_version")),
								},
							},
							"pin_wo_version": schema.Int64Attribute{
								MarkdownDescription: "The version of `pin_wo`, required with it: change it to plan an update, which sends `pin_wo`. It only plans the update; every update sends the " +
									"configured secret. Left out, `pin_wo` must be left out too.",
								Optional:   true,
								Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRelative().AtParent().AtName("pin_wo"))},
							},
						},
					},
					"bearer_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Bearer token authentication. Left out of the configuration, bearer token authentication is off.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Required: true,
							},
							"distribution_groups": schema.ListAttribute{
								MarkdownDescription: "List of group IDs that can use bearer auth. Left out of the configuration, the list is empty.",
								Optional:            true,
								ElementType:         types.StringType,
								Validators:          []validator.List{listvalidator.NoNullValues()},
							},
						},
					},
					"link_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Link authentication. Left out of the configuration, link authentication is off.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Required: true,
							},
						},
					},
					"header_auths": schema.ListNestedAttribute{
						MarkdownDescription: "Static header-value authentication rules. Left out of the configuration, there are none.",
						Optional:            true,
						Validators:          []validator.List{listvalidator.NoNullValues()},
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"enabled": schema.BoolAttribute{
									Required: true,
								},
								"header": schema.StringAttribute{
									MarkdownDescription: "HTTP header name to check",
									Required:            true,
								},
								"value": schema.StringAttribute{
									MarkdownDescription: "Expected header value, sent on every create and update while the header auth is enabled. Must not be empty. Stored in the state; to keep it out, set " +
										"`value_wo` instead. Set this or `value_wo`: left out, `value_wo` supplies the value.",
									Optional:   true,
									Sensitive:  true,
									Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
								},
								"value_wo": schema.StringAttribute{
									MarkdownDescription: "Expected header value, write-only: sent to NetBird but never stored in the plan or the state (Terraform 1.11+, OpenTofu 1.11+). Requires " +
										"`value_wo_version`. Sent on every create and update while the header auth is enabled; changing it alone plans nothing, so change `value_wo_version` " +
										"to send a new one. Set this or `value`, not both. Must not be empty or blank. Left out, `value` supplies the value.",
									Optional:  true,
									Sensitive: true,
									WriteOnly: true,
									Validators: []validator.String{
										stringvalidator.ExactlyOneOf(path.MatchRelative().AtParent().AtName("value")),
										nonBlankString{},
										stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("value_wo_version")),
									},
								},
								"value_wo_version": schema.Int64Attribute{
									MarkdownDescription: "The version of `value_wo`, required with it: change it to plan an update, which sends `value_wo`. It only plans the update; every update sends the " +
										"configured value. Left out, `value_wo` must be left out too.",
									Optional:   true,
									Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRelative().AtParent().AtName("value_wo"))},
								},
							},
						},
					},
				},
			},
			"meta": schema.SingleNestedAttribute{
				MarkdownDescription: "What NetBird reports about the service that stays as it is. The service's `status` and " +
					"`certificate_issued_at` are on the data source only: NetBird answers a create with `pending`, and the proxy " +
					"reports the actual status right after, so the resource would hold a status that is out of date after every apply.",
				Computed: true,
				// A state from before the attribute holds null, which an update
				// planned without a refresh must not promise.
				PlanModifiers: []planmodifier.Object{objectplanmodifier.UseNonNullStateForUnknown()},
				Attributes: map[string]schema.Attribute{
					"created_at": schema.StringAttribute{
						MarkdownDescription: "When the service was created (RFC 3339). NetBird keeps it on every update.",
						Computed:            true,
					},
				},
			},
			"terminated": schema.BoolAttribute{
				MarkdownDescription: "Whether NetBird terminated the service (for a breach of its terms of service). A terminated service " +
					"cannot be updated and reads as disabled.",
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
			},
			"access_restrictions": schema.SingleNestedAttribute{
				MarkdownDescription: "Connection-level access restrictions based on IP or geography. Left out of the configuration, the service has none.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"allowed_cidrs": schema.ListAttribute{
						MarkdownDescription: "CIDR allowlist. Left out of the configuration, the list is empty.",
						Optional:            true,
						ElementType:         types.StringType,
						Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtMost(200), listvalidator.ValueStringsAre(maskedPrefix{})},
					},
					"blocked_cidrs": schema.ListAttribute{
						MarkdownDescription: "CIDR blocklist. Left out of the configuration, the list is empty.",
						Optional:            true,
						ElementType:         types.StringType,
						Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtMost(200), listvalidator.ValueStringsAre(maskedPrefix{})},
					},
					"allowed_countries": schema.ListAttribute{
						MarkdownDescription: "ISO 3166-1 alpha-2 country codes to allow, in upper case (NetBird stores them so). Left out of the configuration, the list is empty.",
						Optional:            true,
						ElementType:         types.StringType,
						Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtMost(50), listvalidator.ValueStringsAre(countryCode{})},
					},
					"blocked_countries": schema.ListAttribute{
						MarkdownDescription: "ISO 3166-1 alpha-2 country codes to block, in upper case (NetBird stores them so). Left out of the configuration, the list is empty.",
						Optional:            true,
						ElementType:         types.StringType,
						Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtMost(50), listvalidator.ValueStringsAre(countryCode{})},
					},
					"crowdsec_mode": schema.StringAttribute{
						MarkdownDescription: "CrowdSec IP reputation mode: `off`, `enforce` or `observe`. The server accepts each mode whether or not the cluster supports CrowdSec: with `enforce`, a proxy without a ready CrowdSec checker denies every request from outside the tunnel, while `observe` lets them through. Requests over the NetBird tunnel, including all access to a private service, are not checked against CrowdSec. Left out, the server treats it as `off`.",
						Optional:            true,
						Validators:          []validator.String{stringvalidator.OneOf("off", "enforce", "observe")},
					},
				},
			},
		},
	}
}

func (r *ReverseProxyService) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func targetOptionsAPIToTerraform(ctx context.Context, opts *api.ServiceTargetOptions) (types.Object, diag.Diagnostics) {
	if opts == nil {
		return types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes), nil
	}

	// If all fields are at zero/nil, treat as no options set.
	if opts.SkipTlsVerify == nil && opts.RequestTimeout == nil && opts.PathRewrite == nil &&
		opts.CustomHeaders == nil && opts.SessionIdleTimeout == nil &&
		(opts.ProxyProtocol == nil || !*opts.ProxyProtocol) &&
		(opts.DirectUpstream == nil || !*opts.DirectUpstream) {
		return types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes), nil
	}

	// Treat proxy_protocol=false the same as nil so it doesn't appear in
	// state when the user never configured it.
	var proxyProtocol *bool
	if opts.ProxyProtocol != nil && *opts.ProxyProtocol {
		proxyProtocol = opts.ProxyProtocol
	}

	// direct_upstream=false is the server default and not reported; the
	// attribute defaults to false, so read it as false.
	directUpstream := opts.DirectUpstream != nil && *opts.DirectUpstream

	model := ReverseProxyTargetOptionsModel{
		SkipTLSVerify:  types.BoolPointerValue(opts.SkipTlsVerify),
		RequestTimeout: types.StringPointerValue(opts.RequestTimeout),
		ProxyProtocol:  types.BoolPointerValue(proxyProtocol),
		DirectUpstream: types.BoolValue(directUpstream),
	}

	if opts.PathRewrite != nil {
		model.PathRewrite = types.StringValue(string(*opts.PathRewrite))
	} else {
		model.PathRewrite = types.StringNull()
	}

	if opts.SessionIdleTimeout != nil {
		model.SessionIdleTimeout = types.StringValue(*opts.SessionIdleTimeout)
	} else {
		model.SessionIdleTimeout = types.StringNull()
	}

	var d diag.Diagnostics
	if opts.CustomHeaders != nil {
		model.CustomHeaders, d = types.MapValueFrom(ctx, types.StringType, *opts.CustomHeaders)
	} else {
		model.CustomHeaders = types.MapNull(types.StringType)
	}

	obj, objD := types.ObjectValueFrom(ctx, ReverseProxyTargetOptionsModel{}.TFType().AttrTypes, model)
	d.Append(objD...)
	return obj, d
}

func targetOptionsTerraformToAPI(ctx context.Context, opts types.Object) (*api.ServiceTargetOptions, diag.Diagnostics) {
	if opts.IsNull() || opts.IsUnknown() {
		return nil, nil
	}

	var ret diag.Diagnostics
	attrs := opts.Attributes()
	result := &api.ServiceTargetOptions{}
	hasValue := false

	if v, ok := attrs["skip_tls_verify"].(types.Bool); ok && !v.IsNull() && !v.IsUnknown() {
		b := v.ValueBool()
		result.SkipTlsVerify = &b
		hasValue = true
	}
	if v, ok := attrs["request_timeout"].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
		s := v.ValueString()
		result.RequestTimeout = &s
		hasValue = true
	}
	if v, ok := attrs["path_rewrite"].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
		pr := api.ServiceTargetOptionsPathRewrite(v.ValueString())
		result.PathRewrite = &pr
		hasValue = true
	}
	if v, ok := attrs["custom_headers"].(types.Map); ok && !v.IsNull() && !v.IsUnknown() {
		var headers map[string]string
		ret.Append(v.ElementsAs(ctx, &headers, false)...)
		result.CustomHeaders = &headers
		hasValue = true
	}
	if v, ok := attrs["proxy_protocol"].(types.Bool); ok && !v.IsNull() && !v.IsUnknown() {
		b := v.ValueBool()
		result.ProxyProtocol = &b
		hasValue = true
	}
	if v, ok := attrs["session_idle_timeout"].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
		s := v.ValueString()
		result.SessionIdleTimeout = &s
		hasValue = true
	}
	if v, ok := attrs["direct_upstream"].(types.Bool); ok && !v.IsNull() && !v.IsUnknown() {
		b := v.ValueBool()
		result.DirectUpstream = &b
		hasValue = true
	}

	if !hasValue {
		return nil, ret
	}
	return result, ret
}

// reverseProxyServiceAPIToTerraform maps a service as the resource reads it.
// NetBird stores the access restriction lists in the order it was given, also
// a reorder only, and returns them in that order, so they are read in that
// order exactly (#243): an index names the entry NetBird holds there, which
// ignore_changes on that index keeps, and a reorder on the server is a change.
func reverseProxyServiceAPIToTerraform(ctx context.Context, svc *api.Service, data *ReverseProxyServiceModel) diag.Diagnostics {
	return reverseProxyServiceAPIToTerraformOrdered(ctx, svc, data, serverOrderList)
}

// reverseProxyServiceAPIToTerraformOrdered is reverseProxyServiceAPIToTerraform
// with the access restriction lists ordered against their prior value by
// order: serverOrderList for the resource, sortedList for the data source.
func reverseProxyServiceAPIToTerraformOrdered(ctx context.Context, svc *api.Service, data *ReverseProxyServiceModel, order func(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics)) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics

	data.Id = types.StringValue(svc.Id)
	data.Name = types.StringValue(svc.Name)
	data.Domain = types.StringValue(svc.Domain)
	data.Enabled = types.BoolValue(svc.Enabled)

	// An unset mode is HTTP; the server reports it as "" (nil is handled
	// the same way, defensively).
	data.Mode = types.StringValue("http")
	if svc.Mode != nil && *svc.Mode != "" {
		data.Mode = types.StringValue(string(*svc.Mode))
	}

	switch {
	case svc.ListenPort == nil:
		data.ListenPort = types.Int64Null()
	case data.ListenPort.Equal(types.Int64Value(0)):
		// A configured 0 asks for auto-assignment: the server assigns a
		// port on create and keeps the current one on an update, so the
		// state keeps the 0 and port_auto_assigned reports the assignment.
	default:
		data.ListenPort = types.Int64Value(int64(*svc.ListenPort))
	}

	if svc.PortAutoAssigned != nil {
		data.PortAutoAssigned = types.BoolValue(*svc.PortAutoAssigned)
	} else {
		data.PortAutoAssigned = types.BoolValue(false)
	}

	if svc.PassHostHeader != nil {
		data.PassHostHeader = types.BoolValue(*svc.PassHostHeader)
	} else {
		data.PassHostHeader = types.BoolValue(false)
	}

	if svc.RewriteRedirects != nil {
		data.RewriteRedirects = types.BoolValue(*svc.RewriteRedirects)
	} else {
		data.RewriteRedirects = types.BoolValue(false)
	}

	data.ProxyCluster = types.StringPointerValue(svc.ProxyCluster)
	data.Private = types.BoolValue(svc.Private != nil && *svc.Private)
	if svc.AccessGroups == nil {
		// The server omits an empty list; an empty list is the one form for
		// no groups, so an import reads what an apply of [] stored.
		data.AccessGroups = types.ListValueMust(types.StringType, []attr.Value{})
	} else {
		// NetBird keeps the list as sent (a JSON column, v0.85.2 and v0.84.1),
		// so an import reads the configured order.
		accessGroups, agDiags := apiOrderStringListPointer(ctx, data.AccessGroups, svc.AccessGroups)
		ret.Append(agDiags...)
		data.AccessGroups = accessGroups
	}

	meta, d := serviceMetaAPIToTerraform(svc.Meta)
	ret.Append(d...)
	data.Meta = meta
	data.Terminated = types.BoolPointerValue(svc.Terminated)

	// No targets read as an empty list, not null, so an answer without
	// them is compared with the request rather than taken as unset.
	targets := make([]ReverseProxyServiceTargetModel, 0, len(svc.Targets))
	for _, t := range svc.Targets {
		opts, optsDiags := targetOptionsAPIToTerraform(ctx, t.Options)
		ret.Append(optsDiags...)

		target := ReverseProxyServiceTargetModel{
			TargetId:   types.StringValue(t.TargetId),
			TargetType: types.StringValue(string(t.TargetType)),
			Port:       types.Int64Value(int64(t.Port)),
			Protocol:   types.StringValue(string(t.Protocol)),
			Enabled:    types.BoolValue(t.Enabled),
			Host:       types.StringPointerValue(t.Host),
			Path:       types.StringPointerValue(t.Path),
			Options:    opts,
		}
		if t.AccessAction != nil {
			target.AccessAction = types.StringValue(string(*t.AccessAction))
		} else {
			target.AccessAction = types.StringNull()
		}
		targets = append(targets, target)
	}
	data.Targets, d = types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), targets)
	ret.Append(d...)

	authModel := ReverseProxyServiceAuthModel{}

	if svc.Auth.PasswordAuth != nil {
		authModel.PasswordAuth, d = types.ObjectValueFrom(ctx, ReverseProxyPasswordAuthModel{}.TFType().AttrTypes, ReverseProxyPasswordAuthModel{
			Enabled:  types.BoolValue(svc.Auth.PasswordAuth.Enabled),
			Password: redactedSecretAPIToTerraform(svc.Auth.PasswordAuth.Password),
		})
		ret.Append(d...)
	} else {
		authModel.PasswordAuth = types.ObjectNull(ReverseProxyPasswordAuthModel{}.TFType().AttrTypes)
	}

	if svc.Auth.PinAuth != nil {
		authModel.PinAuth, d = types.ObjectValueFrom(ctx, ReverseProxyPinAuthModel{}.TFType().AttrTypes, ReverseProxyPinAuthModel{
			Enabled: types.BoolValue(svc.Auth.PinAuth.Enabled),
			Pin:     redactedSecretAPIToTerraform(svc.Auth.PinAuth.Pin),
		})
		ret.Append(d...)
	} else {
		authModel.PinAuth = types.ObjectNull(ReverseProxyPinAuthModel{}.TFType().AttrTypes)
	}

	if svc.Auth.BearerAuth != nil {
		bearerModel := ReverseProxyBearerAuthModel{
			Enabled: types.BoolValue(svc.Auth.BearerAuth.Enabled),
		}
		if svc.Auth.BearerAuth.DistributionGroups != nil {
			bearerModel.DistributionGroups, d = apiOrderStringList(ctx, objectListAttr(data.Auth, "bearer_auth", "distribution_groups"), *svc.Auth.BearerAuth.DistributionGroups)
			ret.Append(d...)
		} else {
			// NetBird stores no empty list and reads [] back as null (the
			// auth's JSON with omitempty, v0.85.2): a configured [] stays.
			bearerModel.DistributionGroups = emptyOrNull(objectListAttr(data.Auth, "bearer_auth", "distribution_groups"))
		}
		authModel.BearerAuth, d = types.ObjectValueFrom(ctx, ReverseProxyBearerAuthModel{}.TFType().AttrTypes, bearerModel)
		ret.Append(d...)
	} else {
		authModel.BearerAuth = types.ObjectNull(ReverseProxyBearerAuthModel{}.TFType().AttrTypes)
	}

	if svc.Auth.LinkAuth != nil {
		authModel.LinkAuth, d = types.ObjectValueFrom(ctx, ReverseProxyLinkAuthModel{}.TFType().AttrTypes, ReverseProxyLinkAuthModel{
			Enabled: types.BoolValue(svc.Auth.LinkAuth.Enabled),
		})
		ret.Append(d...)
	} else {
		authModel.LinkAuth = types.ObjectNull(ReverseProxyLinkAuthModel{}.TFType().AttrTypes)
	}

	if svc.Auth.HeaderAuths != nil && len(*svc.Auth.HeaderAuths) > 0 {
		var headerAuthModels []ReverseProxyHeaderAuthModel
		for _, h := range *svc.Auth.HeaderAuths {
			headerAuthModels = append(headerAuthModels, ReverseProxyHeaderAuthModel{
				Enabled: types.BoolValue(h.Enabled),
				Header:  types.StringValue(h.Header),
				Value:   types.StringValue(h.Value),
			})
		}
		authModel.HeaderAuths, d = types.ListValueFrom(ctx, ReverseProxyHeaderAuthModel{}.TFType(), headerAuthModels)
		ret.Append(d...)
	} else {
		// NetBird answers without header auths when there are none
		// (Service.ToAPIResponse, v0.85.2): a configured [] stays.
		authModel.HeaderAuths = types.ListNull(ReverseProxyHeaderAuthModel{}.TFType())
		if !data.Auth.IsNull() && !data.Auth.IsUnknown() {
			if prior, ok := data.Auth.Attributes()["header_auths"].(types.List); ok && !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
				authModel.HeaderAuths = prior
			}
		}
	}

	data.Auth, d = types.ObjectValueFrom(ctx, ReverseProxyServiceAuthModel{}.TFType().AttrTypes, authModel)
	ret.Append(d...)

	if svc.AccessRestrictions != nil {
		arModel := ReverseProxyAccessRestrictionsModel{}
		if svc.AccessRestrictions.AllowedCidrs != nil {
			arModel.AllowedCidrs, d = types.ListValueFrom(ctx, types.StringType, *svc.AccessRestrictions.AllowedCidrs)
			ret.Append(d...)
			arModel.AllowedCidrs, d = order(ctx, objectListAttr(data.AccessRestrictions, "allowed_cidrs"), arModel.AllowedCidrs)
			ret.Append(d...)
		} else {
			arModel.AllowedCidrs = emptyOrNull(objectListAttr(data.AccessRestrictions, "allowed_cidrs"))
		}
		if svc.AccessRestrictions.BlockedCidrs != nil {
			arModel.BlockedCidrs, d = types.ListValueFrom(ctx, types.StringType, *svc.AccessRestrictions.BlockedCidrs)
			ret.Append(d...)
			arModel.BlockedCidrs, d = order(ctx, objectListAttr(data.AccessRestrictions, "blocked_cidrs"), arModel.BlockedCidrs)
			ret.Append(d...)
		} else {
			arModel.BlockedCidrs = emptyOrNull(objectListAttr(data.AccessRestrictions, "blocked_cidrs"))
		}
		if svc.AccessRestrictions.AllowedCountries != nil {
			arModel.AllowedCountries, d = types.ListValueFrom(ctx, types.StringType, *svc.AccessRestrictions.AllowedCountries)
			ret.Append(d...)
			arModel.AllowedCountries, d = order(ctx, objectListAttr(data.AccessRestrictions, "allowed_countries"), arModel.AllowedCountries)
			ret.Append(d...)
		} else {
			arModel.AllowedCountries = emptyOrNull(objectListAttr(data.AccessRestrictions, "allowed_countries"))
		}
		if svc.AccessRestrictions.BlockedCountries != nil {
			arModel.BlockedCountries, d = types.ListValueFrom(ctx, types.StringType, *svc.AccessRestrictions.BlockedCountries)
			ret.Append(d...)
			arModel.BlockedCountries, d = order(ctx, objectListAttr(data.AccessRestrictions, "blocked_countries"), arModel.BlockedCountries)
			ret.Append(d...)
		} else {
			arModel.BlockedCountries = emptyOrNull(objectListAttr(data.AccessRestrictions, "blocked_countries"))
		}
		if svc.AccessRestrictions.CrowdsecMode != nil {
			arModel.CrowdsecMode = types.StringValue(string(*svc.AccessRestrictions.CrowdsecMode))
		} else {
			arModel.CrowdsecMode = types.StringNull()
		}
		data.AccessRestrictions, d = types.ObjectValueFrom(ctx, ReverseProxyAccessRestrictionsModel{}.TFType().AttrTypes, arModel)
		ret.Append(d...)
	} else if !holdsNothing(data.AccessRestrictions) {
		// The server reports no restrictions object when none is set; a
		// planned or stored object that sets nothing means the same.
		data.AccessRestrictions = types.ObjectNull(ReverseProxyAccessRestrictionsModel{}.TFType().AttrTypes)
	}

	return ret
}

// redactedSecretAPIToTerraform maps the blank the API returns for a secret to
// null, so an import matches a configuration that omits the secret; read as
// "", the import planned an update to null. A prior value is put back by
// preserveAuthSecrets; a "" stored by an earlier version of the provider
// plans one update to the configured secret (an empty one is refused at
// plan), which sends it.
func redactedSecretAPIToTerraform(secret string) types.String {
	if secret == "" {
		return types.StringNull()
	}
	return types.StringValue(secret)
}

// preserveAuthSecrets copies sensitive auth fields (password, pin, header auth
// values) and the versions of their write-only variants from prior
// state/plan into the current model, since the API never returns them. A header value is required in the configuration and stays a
// blank string when there is no prior value.
// It also preserves the structure of optional auth blocks (like link_auth) that the API
// may not return when disabled, ensuring state matches plan.
func preserveAuthSecrets(priorAuth, currentAuth types.Object) (types.Object, diag.Diagnostics) {
	var ret diag.Diagnostics

	if priorAuth.IsNull() || priorAuth.IsUnknown() || currentAuth.IsNull() || currentAuth.IsUnknown() {
		return currentAuth, ret
	}

	priorAttrs := priorAuth.Attributes()
	currentAttrs := currentAuth.Attributes()

	// Preserve password_auth sensitive field from plan/prior state.
	if priorPw, ok := priorAttrs["password_auth"].(types.Object); ok && !priorPw.IsNull() {
		if curPw, ok := currentAttrs["password_auth"].(types.Object); ok && !curPw.IsNull() {
			priorPwAttrs := priorPw.Attributes()
			curPwAttrs := curPw.Attributes()
			// Always use prior password value — API redacts it on read.
			if pw, ok := priorPwAttrs["password"]; ok {
				curPwAttrs["password"] = pw
				curPwAttrs["password_wo_version"] = priorPwAttrs["password_wo_version"]
				obj, d := types.ObjectValue(ReverseProxyPasswordAuthModel{}.TFType().AttrTypes, curPwAttrs)
				ret.Append(d...)
				currentAttrs["password_auth"] = obj
			}
		}
	}

	// Preserve pin_auth sensitive field from plan/prior state.
	if priorPin, ok := priorAttrs["pin_auth"].(types.Object); ok && !priorPin.IsNull() {
		if curPin, ok := currentAttrs["pin_auth"].(types.Object); ok && !curPin.IsNull() {
			priorPinAttrs := priorPin.Attributes()
			curPinAttrs := curPin.Attributes()
			// Always use prior pin value — API redacts it on read.
			if pin, ok := priorPinAttrs["pin"]; ok {
				curPinAttrs["pin"] = pin
				curPinAttrs["pin_wo_version"] = priorPinAttrs["pin_wo_version"]
				obj, d := types.ObjectValue(ReverseProxyPinAuthModel{}.TFType().AttrTypes, curPinAttrs)
				ret.Append(d...)
				currentAttrs["pin_auth"] = obj
			}
		}
	}

	// Preserve link_auth from plan/prior when API returns null.
	if priorLink, ok := priorAttrs["link_auth"].(types.Object); ok && !priorLink.IsNull() {
		if curLink, ok := currentAttrs["link_auth"].(types.Object); ok && curLink.IsNull() {
			currentAttrs["link_auth"] = priorLink
		}
	}

	// A header_auths = [] stays [] when NetBird returns none, as planned.
	if priorHeaders, ok := priorAttrs["header_auths"].(types.List); ok {
		if curHeaders, ok := currentAttrs["header_auths"].(types.List); ok && curHeaders.IsNull() {
			currentAttrs["header_auths"] = emptyListAsPrior(priorHeaders, ReverseProxyHeaderAuthModel{}.TFType())
		}
	}

	// Preserve header_auths sensitive values from plan/prior state.
	if priorHeaders, ok := priorAttrs["header_auths"].(types.List); ok && !priorHeaders.IsNull() {
		if curHeaders, ok := currentAttrs["header_auths"].(types.List); ok && !curHeaders.IsNull() {
			var priorModels, curModels []ReverseProxyHeaderAuthModel
			ret.Append(priorHeaders.ElementsAs(context.Background(), &priorModels, false)...)
			ret.Append(curHeaders.ElementsAs(context.Background(), &curModels, false)...)
			// Restore the redacted values and the versions by header name
			// (headerKey: canonical, in NFC), as NetBird keeps the values: the server may list
			// the header auths in another order than the state. A name that
			// repeats, in the state or on the server, gets nothing: which
			// entry is which cannot be told, and the next apply has to
			// supply the secrets.
			byName := map[string]ReverseProxyHeaderAuthModel{}
			ambiguous := map[string]bool{}
			for _, list := range [][]ReverseProxyHeaderAuthModel{priorModels, curModels} {
				for _, name := range repeatedHeaderNames(list) {
					ambiguous[name] = true
				}
			}
			for _, h := range priorModels {
				if !h.Header.IsNull() && !h.Header.IsUnknown() {
					byName[headerKey(h.Header.ValueString())] = h
				}
			}
			for i := range curModels {
				name := headerKey(curModels[i].Header.ValueString())
				p, ok := byName[name]
				if !ok || ambiguous[name] {
					continue
				}
				curModels[i].Value = p.Value
				curModels[i].ValueWoVersion = p.ValueWoVersion
			}
			newList, d := types.ListValueFrom(context.Background(), ReverseProxyHeaderAuthModel{}.TFType(), curModels)
			ret.Append(d...)
			currentAttrs["header_auths"] = newList
		}
	}

	result, d := types.ObjectValue(ReverseProxyServiceAuthModel{}.TFType().AttrTypes, currentAttrs)
	ret.Append(d...)
	return result, ret
}

// preserveTargetPlanValues is the read of targets against the stored ones:
// in NetBird's order, with a stored value (path spelling, options) kept on
// the target it belongs to, paired by identity, so it cannot land on the
// wrong target.
func preserveTargetPlanValues(ctx context.Context, planTargets, apiTargets types.List) (types.List, diag.Diagnostics) {
	var ret diag.Diagnostics

	if planTargets.IsNull() || planTargets.IsUnknown() || apiTargets.IsNull() || apiTargets.IsUnknown() {
		return apiTargets, ret
	}

	var planModels, apiModels []ReverseProxyServiceTargetModel
	ret.Append(planTargets.ElementsAs(ctx, &planModels, false)...)
	ret.Append(apiTargets.ElementsAs(ctx, &apiModels, false)...)
	if ret.HasError() {
		return apiTargets, ret
	}

	// The targets stay in NetBird's order, so a reorder made outside
	// Terraform shows in the plan (#221). NetBird loads them without an
	// ORDER BY, but each write deletes and inserts a service's targets in
	// the order sent, and a GET answers in that order. Stored values are
	// kept by identity, never by index: a target whose endpoint occurs once
	// on each side pairs with that stored target (onlyPairs), changed or
	// not. Any other target pairs with the first stored target left that
	// means what it has (sameTarget: options by meaning, "2m" as "2m0s"),
	// and keeps that one's spelling (#137); targets that share an endpoint
	// mean the same then, so whichever pairs, the state means what the
	// server holds. A target that means what no stored one says keeps the
	// server's values, so no other target's value lands on it.
	pairs := onlyPairs(planModels, apiModels)
	taken := make(map[int]bool, len(pairs))
	for _, j := range pairs {
		taken[j] = true
	}
	for i := range apiModels {
		if _, paired := pairs[i]; paired {
			continue
		}
		for j := range planModels {
			if !taken[j] && sameTarget(planModels[j], apiModels[i]) {
				pairs[i], taken[j] = j, true
				break
			}
		}
	}
	ret.Append(copyTargetValues(planModels, apiModels, pairs)...)

	result, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), apiModels)
	ret.Append(d...)
	return result, ret
}

// appliedTargetValues is the create or update response's targets with the
// planned values kept. NetBird v0.84.1 answers with the service it was sent,
// targets in request order (service.targetsFromAPI, Service.ToAPIResponse;
// Manager.CreateService and UpdateService return the request's service), so
// each target is checked against the one sent at its position. A position
// that holds another endpoint means that no longer holds: the targets are
// returned as the server reports them, with an error rather than a guess.
// A planned value is kept only where the planned endpoint is fully known.
func appliedTargetValues(ctx context.Context, planTargets types.List, sent []api.ServiceTarget, apiTargets types.List) (types.List, diag.Diagnostics) {
	var ret diag.Diagnostics

	if planTargets.IsNull() || planTargets.IsUnknown() || apiTargets.IsNull() || apiTargets.IsUnknown() {
		return apiTargets, ret
	}

	var planModels, apiModels []ReverseProxyServiceTargetModel
	ret.Append(planTargets.ElementsAs(ctx, &planModels, false)...)
	ret.Append(apiTargets.ElementsAs(ctx, &apiModels, false)...)
	if ret.HasError() {
		return apiTargets, ret
	}

	if len(sent) != len(apiModels) || len(planModels) != len(apiModels) {
		ret.AddAttributeError(path.Root("targets"), "Unexpected targets in the server's answer",
			fmt.Sprintf("The request sent %d targets and the server answered with %d.", len(sent), len(apiModels)))
		return apiTargets, ret
	}
	pairs := make(map[int]int, len(apiModels))
	for i := range apiModels {
		got, _ := endpointOf(apiModels[i])
		if got != sentEndpoint(sent[i]) {
			ret.AddAttributeError(path.Root("targets").AtListIndex(i), "Unexpected targets in the server's answer",
				fmt.Sprintf("The server answered with another target at position %d than the request sent, so the "+
					"answer cannot be matched with the configuration. Run terraform refresh and plan again.", i))
			return apiTargets, ret
		}
		if _, known := endpointOf(planModels[i]); known {
			pairs[i] = i
		}
	}
	ret.Append(copyTargetValues(planModels, apiModels, pairs)...)

	result, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), apiModels)
	ret.Append(d...)
	return result, ret
}

// sentTargets is the request's targets.
func sentTargets(req api.ServiceRequest) []api.ServiceTarget {
	if req.Targets == nil {
		return nil
	}
	return *req.Targets
}

// sentEndpoint is the endpoint of a target as the request carried it.
func sentEndpoint(t api.ServiceTarget) targetEndpoint {
	e := targetEndpoint{id: t.TargetId, targetType: string(t.TargetType), protocol: string(t.Protocol), port: int64(t.Port)}
	if t.Path != nil {
		e.path, e.pathSet = *t.Path, true
	}
	return e
}

// copyTargetValues keeps planned or stored values on the API targets of pairs
// (API index to planned index), where the server reports them another way.
func copyTargetValues(planModels, apiModels []ReverseProxyServiceTargetModel, pairs map[int]int) diag.Diagnostics {
	var ret diag.Diagnostics
	for i, j := range pairs {
		planModel, apiModel := planModels[j], apiModels[i]
		// The host is the server's: for a peer, host or domain target the
		// address it looked up and the proxy uses, which the configuration
		// cannot set (lookedUpHostProblems).
		// The planned spelling of the path, where it routes the same.
		if !planModel.Path.IsNull() && !planModel.Path.IsUnknown() && routePath(planModel.Path) == routePath(apiModel.Path) {
			apiModels[i].Path = planModel.Path
		}
		if !planModel.Options.IsNull() && !planModel.Options.IsUnknown() {
			options, d := reconcileOptions(planModel.Options, apiModel.Options)
			ret.Append(d...)
			apiModels[i].Options = options
		}
	}
	return ret
}

// routePath is the path a target routes as: the server's "/" for a target
// without one. An explicit "" is a path of its own to the proxy.
func routePath(p types.String) string {
	if p.IsNull() {
		return "/"
	}
	return p.ValueString()
}

// targetEndpoint is what tells a target apart without the values an outside
// change can touch: its backend, port, protocol and path as stored, a
// left-out path apart from "/".
type targetEndpoint struct {
	id, targetType, protocol string
	port                     int64
	path                     string
	pathSet                  bool
}

// endpointOf returns a target's endpoint, or false while a part is unknown.
func endpointOf(t ReverseProxyServiceTargetModel) (targetEndpoint, bool) {
	for _, v := range []attr.Value{t.TargetId, t.TargetType, t.Protocol, t.Port, t.Path} {
		if v.IsUnknown() {
			return targetEndpoint{}, false
		}
	}
	return targetEndpoint{
		id: t.TargetId.ValueString(), targetType: t.TargetType.ValueString(), protocol: t.Protocol.ValueString(),
		port: t.Port.ValueInt64(), path: t.Path.ValueString(), pathSet: !t.Path.IsNull(),
	}, true
}

// onlyPairs pairs an API target with a planned one (API index to planned
// index) where their endpoint is fully known and occurs exactly once on each
// side. Every other target stays unpaired and keeps the server's values; a
// planned endpoint not fully known could be any of them, so it pairs none.
func onlyPairs(planned, live []ReverseProxyServiceTargetModel) map[int]int {
	plannedBy := make(map[targetEndpoint][]int, len(planned))
	for j, p := range planned {
		e, ok := endpointOf(p)
		if !ok {
			return map[int]int{}
		}
		plannedBy[e] = append(plannedBy[e], j)
	}
	liveBy := make(map[targetEndpoint][]int, len(live))
	for i, l := range live {
		if e, ok := endpointOf(l); ok {
			liveBy[e] = append(liveBy[e], i)
		}
	}
	out := map[int]int{}
	for e, js := range plannedBy {
		if is := liveBy[e]; len(js) == 1 && len(is) == 1 {
			out[is[0]] = js[0]
		}
	}
	return out
}

// sameTarget reports whether an API target is the planned one: every field
// the plan knows means what the server has. A host the server looks up and
// a value the plan does not know yet are not compared. The path is compared
// as spelled, so a left-out path and "/" keep their own spelling.
func sameTarget(p, l ReverseProxyServiceTargetModel) bool {
	known := func(v attr.Value) bool { return !v.IsNull() && !v.IsUnknown() }
	if !p.TargetId.Equal(l.TargetId) || !p.TargetType.Equal(l.TargetType) || !p.Port.Equal(l.Port) || !p.Protocol.Equal(l.Protocol) {
		return false
	}
	if !p.Path.IsUnknown() && !p.Path.Equal(l.Path) {
		return false
	}
	if known(p.Enabled) && !p.Enabled.Equal(l.Enabled) {
		return false
	}
	if known(p.AccessAction) && !p.AccessAction.Equal(l.AccessAction) {
		return false
	}
	if known(p.Host) && !serverResolvesHost(l.TargetType.ValueString()) && !p.Host.Equal(l.Host) {
		return false
	}
	switch {
	case p.Options.IsUnknown():
		return true
	case p.Options.IsNull():
		return l.Options.IsNull()
	}
	return sameOptions(p.Options, l.Options)
}

// serverResolvesHost reports whether NetBird replaces a target's host with
// the address it looks up for the target (v0.83: peer, host and domain).
func serverResolvesHost(targetType string) bool {
	switch targetType {
	case "peer", "host", "domain":
		return true
	}
	return false
}

// sameOptions reports whether the server's options mean what the planned
// ones say, as the read would keep them.
func sameOptions(planned, live types.Object) bool {
	if planned.IsNull() || planned.IsUnknown() {
		return true
	}
	kept, d := reconcileOptions(planned, live)
	if d.HasError() || kept.IsNull() {
		return false
	}
	// Compared by meaning rather than spelling: the read writes the server's
	// false over the null that state from before direct_upstream holds.
	keptAttrs := kept.Attributes()
	for name, v := range planned.Attributes() {
		if !sameOption(name, v, keptAttrs[name]) {
			return false
		}
	}
	return true
}

// reconcileOptions keeps the planned spelling of each target option where it
// means what the server has (the server drops defaults and writes durations
// its own way, "2m" as "2m0s") and takes the server's value where it does not,
// so a change made outside Terraform, or a target paired with the wrong
// planned one, shows in the next plan.
func reconcileOptions(planned, live types.Object) (types.Object, diag.Diagnostics) {
	var liveAttrs map[string]attr.Value
	if !live.IsNull() && !live.IsUnknown() {
		liveAttrs = live.Attributes()
	}
	attrs := planned.Attributes()
	if liveAttrs == nil {
		// The server reports no options: keep the planned object only if it
		// sets nothing but defaults, otherwise the change shows as null.
		for name, plannedValue := range attrs {
			if !sameOption(name, plannedValue, nullOf(plannedValue)) {
				return types.ObjectNull(planned.AttributeTypes(context.Background())), nil
			}
		}
		return planned, nil
	}
	for name, plannedValue := range attrs {
		liveValue, ok := liveAttrs[name]
		if !ok {
			liveValue = nullOf(plannedValue)
		}
		if !sameOption(name, plannedValue, liveValue) {
			attrs[name] = liveValue
		} else if name == "direct_upstream" && plannedValue.IsNull() && !liveValue.IsNull() {
			// State written before the attribute existed holds null; the
			// attribute now defaults to false, so keep the server's false
			// rather than plan null -> false after a refresh.
			attrs[name] = liveValue
		}
	}
	return types.ObjectValue(planned.AttributeTypes(context.Background()), attrs)
}

// durationOptions are the target options the server writes as Go durations.
var durationOptions = map[string]bool{"request_timeout": true, "session_idle_timeout": true}

// sameOption reports whether a planned option value means the server's one.
func sameOption(name string, planned, live attr.Value) bool {
	if planned.IsUnknown() {
		return false
	}
	switch p := planned.(type) {
	case types.Bool:
		l, _ := live.(types.Bool)
		return p.ValueBool() == l.ValueBool() // null reads as false
	case types.String:
		l, _ := live.(types.String)
		if pd, err := time.ParseDuration(p.ValueString()); err == nil && durationOptions[name] {
			ld, lerr := time.ParseDuration(l.ValueString())
			return (lerr == nil && pd == ld) || (pd == 0 && l.IsNull())
		}
		return p.ValueString() == l.ValueString() // null reads as ""
	case types.Map:
		l, _ := live.(types.Map)
		return (len(p.Elements()) == 0 && len(l.Elements()) == 0) || p.Equal(l)
	}
	return planned.Equal(live)
}

// nullOf returns a null value of the same type.
func nullOf(v attr.Value) attr.Value {
	switch v.(type) {
	case types.Bool:
		return types.BoolNull()
	case types.String:
		return types.StringNull()
	case types.Map:
		return types.MapNull(types.StringType)
	}
	return v
}

func reverseProxyServiceTerraformToAPI(ctx context.Context, data *ReverseProxyServiceModel) (api.ServiceRequest, diag.Diagnostics) {
	var ret diag.Diagnostics

	req := api.ServiceRequest{
		Name:    data.Name.ValueString(),
		Domain:  data.Domain.ValueString(),
		Enabled: data.Enabled.ValueBool(),
	}

	if !data.Mode.IsNull() && !data.Mode.IsUnknown() {
		// A stored "" (an older read) is HTTP, which the request enum names.
		v := api.ServiceRequestMode(normalMode(data.Mode))
		req.Mode = &v
	}

	if !data.ListenPort.IsNull() && !data.ListenPort.IsUnknown() {
		v := int(data.ListenPort.ValueInt64())
		req.ListenPort = &v
	}

	if !data.PassHostHeader.IsNull() && !data.PassHostHeader.IsUnknown() {
		v := data.PassHostHeader.ValueBool()
		req.PassHostHeader = &v
	}
	if !data.Private.IsNull() && !data.Private.IsUnknown() {
		v := data.Private.ValueBool()
		req.Private = &v
	}
	if !data.AccessGroups.IsNull() && !data.AccessGroups.IsUnknown() {
		groups := []string{}
		ret.Append(data.AccessGroups.ElementsAs(ctx, &groups, false)...)
		req.AccessGroups = &groups
	}
	if !data.RewriteRedirects.IsNull() && !data.RewriteRedirects.IsUnknown() {
		v := data.RewriteRedirects.ValueBool()
		req.RewriteRedirects = &v
	}

	var targetModels []ReverseProxyServiceTargetModel
	ret.Append(data.Targets.ElementsAs(ctx, &targetModels, false)...)
	if ret.HasError() {
		return req, ret
	}

	targets := make([]api.ServiceTarget, 0, len(targetModels))
	for _, t := range targetModels {
		target := api.ServiceTarget{
			TargetId:   t.TargetId.ValueString(),
			TargetType: api.ServiceTargetTargetType(t.TargetType.ValueString()),
			Port:       int(t.Port.ValueInt64()),
			Protocol:   api.ServiceTargetProtocol(t.Protocol.ValueString()),
			Enabled:    t.Enabled.ValueBool(),
		}
		// NetBird replaces the host of a peer, host or domain target with the
		// address it looks up, so one held in state (read back, or kept from
		// an earlier version) is not sent.
		if !t.Host.IsNull() && !t.Host.IsUnknown() && !serverResolvesHost(t.TargetType.ValueString()) {
			v := t.Host.ValueString()
			target.Host = &v
		}
		if !t.Path.IsNull() && !t.Path.IsUnknown() {
			v := t.Path.ValueString()
			target.Path = &v
		}
		// Left out (unknown in the plan), the server keeps the action the target
		// at this path has now.
		if !t.AccessAction.IsNull() && !t.AccessAction.IsUnknown() {
			v := api.ServiceTargetAccessAction(t.AccessAction.ValueString())
			target.AccessAction = &v
		}

		opts, d := targetOptionsTerraformToAPI(ctx, t.Options)
		ret.Append(d...)
		target.Options = opts

		targets = append(targets, target)
	}
	req.Targets = &targets

	authAttrs := data.Auth.Attributes()
	req.Auth = &api.ServiceAuthConfig{}

	authCfg := &api.ServiceAuthConfig{}

	if v, ok := authAttrs["password_auth"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
		pwAttrs := v.Attributes()
		enabled, _ := pwAttrs["enabled"].(types.Bool)
		password, _ := pwAttrs["password"].(types.String)
		authCfg.PasswordAuth = &api.PasswordAuthConfig{
			Enabled:  enabled.ValueBool(),
			Password: password.ValueString(),
		}
	}

	if v, ok := authAttrs["pin_auth"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
		pinAttrs := v.Attributes()
		enabled, _ := pinAttrs["enabled"].(types.Bool)
		pin, _ := pinAttrs["pin"].(types.String)
		authCfg.PinAuth = &api.PINAuthConfig{
			Enabled: enabled.ValueBool(),
			Pin:     pin.ValueString(),
		}
	}

	if v, ok := authAttrs["bearer_auth"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
		bearerAttrs := v.Attributes()
		enabled, _ := bearerAttrs["enabled"].(types.Bool)
		bearerAuth := &api.BearerAuthConfig{
			Enabled: enabled.ValueBool(),
		}
		if groupsList, ok := bearerAttrs["distribution_groups"].(types.List); ok && !groupsList.IsNull() && !groupsList.IsUnknown() {
			var groups []string
			ret.Append(groupsList.ElementsAs(ctx, &groups, false)...)
			bearerAuth.DistributionGroups = &groups
		}
		authCfg.BearerAuth = bearerAuth
	}

	if v, ok := authAttrs["link_auth"].(types.Object); ok && !v.IsNull() && !v.IsUnknown() {
		linkAttrs := v.Attributes()
		enabled, _ := linkAttrs["enabled"].(types.Bool)
		authCfg.LinkAuth = &api.LinkAuthConfig{
			Enabled: enabled.ValueBool(),
		}
	}

	if v, ok := authAttrs["header_auths"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
		var headerAuthModels []ReverseProxyHeaderAuthModel
		ret.Append(v.ElementsAs(ctx, &headerAuthModels, false)...)
		var headerAuths []api.HeaderAuthConfig
		for _, h := range headerAuthModels {
			headerAuths = append(headerAuths, api.HeaderAuthConfig{
				Enabled: h.Enabled.ValueBool(),
				Header:  h.Header.ValueString(),
				Value:   h.Value.ValueString(),
			})
		}
		authCfg.HeaderAuths = &headerAuths
	}

	req.Auth = authCfg

	if !data.AccessRestrictions.IsNull() && !data.AccessRestrictions.IsUnknown() {
		arAttrs := data.AccessRestrictions.Attributes()
		ar := &api.AccessRestrictions{}
		hasAR := false
		if v, ok := arAttrs["allowed_cidrs"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var cidrs []string
			ret.Append(v.ElementsAs(ctx, &cidrs, false)...)
			ar.AllowedCidrs = &cidrs
			hasAR = true
		}
		if v, ok := arAttrs["blocked_cidrs"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var cidrs []string
			ret.Append(v.ElementsAs(ctx, &cidrs, false)...)
			ar.BlockedCidrs = &cidrs
			hasAR = true
		}
		if v, ok := arAttrs["allowed_countries"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var countries []string
			ret.Append(v.ElementsAs(ctx, &countries, false)...)
			ar.AllowedCountries = &countries
			hasAR = true
		}
		if v, ok := arAttrs["blocked_countries"].(types.List); ok && !v.IsNull() && !v.IsUnknown() {
			var countries []string
			ret.Append(v.ElementsAs(ctx, &countries, false)...)
			ar.BlockedCountries = &countries
			hasAR = true
		}
		if v, ok := arAttrs["crowdsec_mode"].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
			mode := api.AccessRestrictionsCrowdsecMode(v.ValueString())
			ar.CrowdsecMode = &mode
			hasAR = true
		}
		if hasAR {
			req.AccessRestrictions = ar
		}
	}

	return req, ret
}

// Create creates a new reverse proxy service.
func (r *ReverseProxyService) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ReverseProxyServiceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, nil, reverseProxyServiceDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	serviceReq, d := reverseProxyServiceTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A target_type known only at apply may be peer, host or domain while
	// the plan holds a host: NetBird answers with the looked-up address,
	// which would contradict the plan.
	if d := lookedUpHostProblems(data.Targets); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	var configAuth types.Object
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("auth"), &configAuth)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(reverseProxyWriteOnlySecrets(ctx, configAuth, data.Auth, types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes), nil, nil, &serviceReq)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(requestHeaderAuthProblems(serviceReq)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if d := unknownKeptHosts(data.Targets); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	svc, err := r.client.ReverseProxyServices.Create(withReverseProxyRequestSecrets(ctx, serviceReq), serviceReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating reverse proxy service", err)
		return
	}
	resp.Diagnostics.Append(recordHeaderValuesSent(ctx, data.Auth, resp.Private)...)

	// Save plan values to preserve fields the API may override
	planAuth := data.Auth
	planTargets := data.Targets

	resp.Diagnostics.Append(reverseProxyServiceAPIToTerraform(ctx, svc, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	auth, authDiags := preserveAuthSecrets(planAuth, data.Auth)
	resp.Diagnostics.Append(authDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.Auth = auth

	// An answer that cannot be matched with the plan still holds the
	// server's targets: state takes them with the error, so a created
	// service is kept (tainted) rather than lost and an update shows what
	// the server holds.
	targets, targetDiags := appliedTargetValues(ctx, planTargets, sentTargets(serviceReq), data.Targets)
	resp.Diagnostics.Append(targetDiags...)
	data.Targets = targets

	// The create answers with created_at as NetBird holds it in memory;
	// stored, it keeps the precision of the database (microseconds on
	// PostgreSQL). Read it back, so the next refresh does not change it and
	// an update planned before that refresh holds the stored value.
	stored, err := r.client.ReverseProxyServices.Get(ctx, svc.Id)
	if err != nil {
		resp.Diagnostics.AddWarning("Could not read the service back",
			"The service was created and is saved with what NetBird answered; the next refresh reads meta.created_at "+
				"again, and records the service for the next update.\n\n"+apiErrorDetail(err))
		stored = nil
	} else {
		meta, d := serviceMetaAPIToTerraform(stored.Meta)
		resp.Diagnostics.Append(d...)
		data.Meta = meta
	}

	resp.Diagnostics.Append(recordWritten(ctx, resp.Private, serviceReq, svc, stored, reverseProxyServiceStateIDLists(ctx, &data))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Read refreshes the Terraform state with the latest data from the API.
func (r *ReverseProxyService) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data ReverseProxyServiceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	svc, err := r.client.ReverseProxyServices.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Error getting reverse proxy service", err)
		return
	}

	resp.Diagnostics.Append(readServiceListsInNetBirdOrder(ctx, req.Private, svc, &data)...)
	resp.Diagnostics.Append(readServiceOnto(ctx, svc, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(saveServiceRead(ctx, resp.Private, svc, reverseProxyServiceStateIDLists(ctx, &data))...)
	resp.Diagnostics.Append(notNFCWarnings(ctx, data)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// readServiceOnto maps svc onto data, which holds the prior state, as a
// refresh does: the server's values, with the auth secrets NetBird does not
// return kept, and the targets in NetBird's order with each one's stored
// spelling kept by identity (preserveTargetPlanValues). Read and the
// changed-after-plan guard of Update use it alike.
func readServiceOnto(ctx context.Context, svc *api.Service, data *ReverseProxyServiceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	priorAuth, priorTargets := data.Auth, data.Targets
	diags.Append(reverseProxyServiceAPIToTerraform(ctx, svc, data)...)
	if diags.HasError() {
		return diags
	}
	auth, d := preserveAuthSecrets(priorAuth, data.Auth)
	diags.Append(d...)
	if diags.HasError() {
		return diags
	}
	data.Auth = auth
	targets, d := preserveTargetPlanValues(ctx, priorTargets, data.Targets)
	diags.Append(d...)
	data.Targets = targets
	return diags
}

// Update modifies an existing reverse proxy service.
func (r *ReverseProxyService) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, req.Private, resp)
}

// update is Update with the private state it reads the record from
// (serviceReadKey), which a test provides as it cannot build the
// framework's.
func (r *ReverseProxyService) update(ctx context.Context, req resource.UpdateRequest, private privateGetter, resp *resource.UpdateResponse) {
	var data ReverseProxyServiceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about this (ModifyPlan); nothing is written.
	if resp.Diagnostics.Append(duplicatesIntroduced(ctx, req.Plan, req.State, reverseProxyServiceDuplicateLists)...); resp.Diagnostics.HasError() {
		return
	}

	serviceReq, d := reverseProxyServiceTerraformToAPI(ctx, &data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	var prior ReverseProxyServiceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A host the plan could not adopt from targets that share target_type
	// and target_id, left unknown: the plan only warned, as it may have
	// been the first plan of a replacement; this is an in-place update, so
	// it stops here.
	if _, _, ambiguous, d := adoptOmittedHosts(ctx, withUnknownHostsOmitted(ctx, data.Targets), prior.Targets, false); d.HasError() || ambiguous.HasError() {
		resp.Diagnostics.Append(d...)
		resp.Diagnostics.Append(ambiguous...)
		return
	}
	live, err := r.client.ReverseProxyServices.Get(ctx, data.Id.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error reading reverse proxy service", err)
		return
	}
	// Against the live mode: a state from before the attribute holds none.
	liveMode := types.StringValue("http")
	if live.Mode != nil && *live.Mode != "" {
		liveMode = types.StringValue(string(*live.Mode))
	}
	if d := modeChangeProblem(liveMode, data.Mode); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	if serviceReq.Mode == nil && live.Mode != nil && *live.Mode != "" {
		// A mode the plan does not know is the live one, and the warnings the
		// plan could not give for it are given now.
		mode := api.ServiceRequestMode(*live.Mode)
		serviceReq.Mode = &mode
		if *live.Mode != "http" {
			// The planned targets, which the request carries.
			resp.Diagnostics.Append(directUpstreamWarnings(data.Targets, string(*live.Mode))...)
		}
	}
	var configPort types.Int64
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("listen_port"), &configPort)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !configPort.Equal(data.ListenPort) && serviceReq.ListenPort != nil && live.PortAutoAssigned != nil && *live.PortAutoAssigned &&
		live.ListenPort != nil && *serviceReq.ListenPort == *live.ListenPort && liveMode.ValueString() != "tls" {
		// The current auto-assigned port, carried by the plan while the
		// configuration does not ask for that port (left out after an
		// import, or another value under ignore_changes): the server keeps
		// the assignment flag only for 0, which keeps the port. The port
		// itself configured is sent as it is and pins it.
		zero := 0
		serviceReq.ListenPort = &zero
	}
	if serviceReq.ListenPort == nil && liveMode.ValueString() == "tls" && live.ListenPort != nil {
		// The server requires listen_port on every TLS request; a left-out
		// one is the current port.
		port := *live.ListenPort
		serviceReq.ListenPort = &port
	}
	if liveMode.ValueString() == "tls" && serviceReq.ListenPort != nil && *serviceReq.ListenPort == 0 {
		resp.Diagnostics.AddAttributeError(path.Root("listen_port"), "TLS needs a listen port",
			"A TLS service needs a nonzero listen_port, which the server validates before keeping the current one. Nothing was changed.")
		return
	}
	if liveMode.ValueString() == "http" && data.Enabled.ValueBool() {
		// The proxy drops an HTTP service with a tcp or udp target: refuse
		// it before the write, also when the plan could not check it. A
		// service disabled by this update is removed from the proxy, which
		// does not read its targets; an already disabled one that changes
		// is sent to the proxy, which reports the target as an error but
		// serves nothing, so it is not refused either.
		if d := httpTargetProtocolProblems(data.Targets, "http"); d.HasError() {
			resp.Diagnostics.Append(d...)
			return
		}
	}
	if liveMode.ValueString() != "http" {
		// The server turns every L4 target on: refuse a disabled one before
		// the write, also when the plan could not check it (no stored mode).
		if d := l4DisabledTargetProblems(data.Targets); d.HasError() {
			resp.Diagnostics.Append(d...)
			return
		}
	}
	// The hosts the request carries, with every value known. The plan only
	// warns about a host that depends on a value the current target has too
	// (it may be the first plan of a -replace), and cannot check one known
	// only at apply; the server is not asked, since it quotes a refused host
	// in its answer and its log, and takes any host for a cluster target of
	// an L4 service.
	if d := requestHostProblems(serviceReq, liveMode.ValueString()); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	// The headers it sends, which ignore_changes on one key may merge from
	// stored and configured ones; the plan checks the configured map only.
	if d := requestHeaderProblems(serviceReq); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	// A host the plan holds for a peer, host or domain target (kept by
	// ignore_changes) has to be the one NetBird looks up for it, or the
	// answer contradicts the plan after the write.
	if d := r.keptHostProblems(ctx, data.Targets, live); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	keepLiveUnknownAccess(&serviceReq, data, live)
	// Everything a private service cannot have, whatever the plan warned
	// about (ignore_changes = [private] makes these warnings there). Only a
	// list the configuration leaves out keeps a blank ID of an already
	// private service, as the plan does.
	var configGroups types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("access_groups"), &configGroups)...)
	if resp.Diagnostics.HasError() {
		return
	}
	blankKept := configGroups.IsNull() && live.Private != nil && *live.Private
	if err := privateRequestProblem(serviceReq, blankKept); err != nil {
		addAPIError(&resp.Diagnostics, "Private service not usable", err)
		return
	}
	resp.Diagnostics.Append(requestActionProblems(ctx, serviceReq, live)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var configAuth types.Object
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("auth"), &configAuth)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var priorAuth types.Object
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("auth"), &priorAuth)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(reverseProxyWriteOnlySecrets(ctx, configAuth, data.Auth, priorAuth, live, headerValuesSent(ctx, private), &serviceReq)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The update replaces the whole service, so a setting changed on the
	// server since the plan (a closed service, a revoked group, a target's
	// action) would be overwritten without the plan saying so. Stop instead
	// and let a new plan show the change (serviceChangedAfterPlan), against
	// the request as it is sent.
	read, d := serviceReadOf(ctx, private)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if read == nil {
		resp.Diagnostics.AddError("Reverse proxy service not recorded",
			"The state holds no record of the service as NetBird last returned it, which a state written by an "+
				"older provider version lacks, so the update cannot check whether the service changed after the "+
				"plan. Nothing was changed. Run plan again with refresh (without -refresh=false): the refresh "+
				"records the service.")
		return
	}
	// The state holds header names in NFC; NetBird keeps the bytes it was
	// given, so a name it answered is sent as it answered it.
	plannedNames, d := answeredHeaderNames(read, &serviceReq)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(requestHeaderAuthProblems(serviceReq)...)
	if resp.Diagnostics.HasError() {
		return
	}
	changed, applied, err := serviceChangedAfterPlan(read, serviceReq, live)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Provider error", providerError("cannot compare the live service with the plan"))
		return
	}
	if len(changed) > 0 {
		lines := make([]string, len(changed))
		for i, c := range changed {
			lines[i] = "- " + c
		}
		resp.Diagnostics.AddError(changedAfterPlanSummary("reverse proxy service"), changedAfterPlanText("reverse proxy service", lines))
		return
	}
	// A service another client changed to exactly what the request writes
	// is updated as planned (#205), whatever its lists' record says: the
	// write then changes nothing.
	//
	// A state an older provider version wrote or refreshed (before #254, or
	// after it, which leaves the record of the lists as it was) can hold the
	// service while the record of the order of its group lists is missing,
	// of another state order, or of another NetBird order than the record
	// of the service. Such a refresh kept the state's order of the same
	// elements, so the record of the service can hold NetBird's order while
	// the state, and an ignored index in the plan, hold another one: for a
	// list without a record that agrees with both, compare NetBird's order
	// with the state by position, and ask for a refresh when they differ.
	var priorAccess types.List
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("access_groups"), &priorAccess)...)
	priorLists := reverseProxyServicePriorIDLists(ctx, priorAccess, priorAuth)
	record, d := serviceListOrder(ctx, private, read, priorLists)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() ||
		(!applied && idListsChangedAfterRecord(record, "reverse proxy service", reverseProxyServiceIDLists(live), priorLists, &resp.Diagnostics)) {
		return
	}

	if d := unknownKeptHosts(data.Targets); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	}
	svc, err := r.client.ReverseProxyServices.Update(withReverseProxyRequestSecrets(ctx, serviceReq), data.Id.ValueString(), serviceReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating reverse proxy service", err)
		return
	}
	resp.Diagnostics.Append(recordHeaderValuesSent(ctx, data.Auth, resp.Private)...)

	// Save plan values to preserve fields the API may override
	planAuth := data.Auth
	planTargets := data.Targets
	planMode := data.Mode

	// The state keeps the planned header names, not the bytes the request
	// sent for them, so the answer is matched with the plan row by row.
	resp.Diagnostics.Append(reverseProxyServiceAPIToTerraform(ctx, restorePlannedHeaderNames(svc, plannedNames), &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	auth, authDiags := preserveAuthSecrets(planAuth, data.Auth)
	resp.Diagnostics.Append(authDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.Auth = auth

	// An answer that cannot be matched with the plan still holds the
	// server's targets: state takes them with the error, so a created
	// service is kept (tainted) rather than lost and an update shows what
	// the server holds.
	targets, targetDiags := appliedTargetValues(ctx, planTargets, sentTargets(serviceReq), data.Targets)
	resp.Diagnostics.Append(targetDiags...)
	data.Targets = targets
	// A stored "" (an older read) that ignore_changes keeps in the plan is
	// sent and stored as HTTP; the state keeps the planned "".
	if planMode.Equal(types.StringValue("")) && data.Mode.Equal(types.StringValue("http")) {
		data.Mode = planMode
	}

	resp.Diagnostics.Append(r.recordServiceRead(ctx, resp.Private, data.Id.ValueString(), serviceReq, svc, reverseProxyServiceStateIDLists(ctx, &data))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// recordServiceRead reads the service back after an update and records it
// (recordWritten): the answer to the write is the request's service, not
// the stored one, which the next update without a refresh compares with.
func (r *ReverseProxyService) recordServiceRead(ctx context.Context, private privateSetter, id string, sent api.ServiceRequest, written *api.Service, state []idListOrder) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var diags diag.Diagnostics
	stored, err := r.client.ReverseProxyServices.Get(ctx, id)
	if err != nil {
		diags.AddWarning("Could not read the service back",
			"The service was written, but could not be read back to record it; the next update needs a plan "+
				"with refresh.\n\n"+apiErrorDetail(err))
		stored = nil
	}
	diags.Append(recordWritten(ctx, private, sent, written, stored, state)...)
	return diags
}

// recordWritten records stored, the service as a GET answered it after a
// write, only when it is what the write stores: sent, the request written,
// as answeredAs puts it, with what NetBird kept or assigned (an omitted port
// or access_action) taken from written, NetBird's answer to the write.
// Anything else is a change made by someone else between the write and the
// read, which the record must not take for the provider's: it warns and
// removes the record, and the next update needs a plan with refresh, which
// shows the change. Without stored (a read back that failed) it removes the
// record. state is the group lists as the state the write leaves holds them
// (saveServiceRead).
func recordWritten(ctx context.Context, private privateSetter, sent api.ServiceRequest, written, stored *api.Service, state []idListOrder) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	if stored == nil || written == nil {
		return saveServiceRead(ctx, private, nil, nil)
	}
	var diags diag.Diagnostics
	now, err := comparedService(stored)
	var want, kept map[string]any
	if err == nil {
		want, err = comparedService(sent)
	}
	if err == nil {
		kept, err = comparedService(written)
	}
	if err != nil {
		addAPIError(&diags, "Provider error", providerError("cannot compare the service read back with the request"))
		return append(diags, saveServiceRead(ctx, private, nil, nil)...)
	}
	answeredAs(want, kept, true)
	var changed []string
	readChanges("", want, now, &changed)
	if len(changed) > 0 {
		lines := make([]string, len(changed))
		for i, c := range changed {
			lines[i] = "- " + c
		}
		diags.AddWarning("Reverse proxy service changed while it was written",
			"NetBird answered the read after the write with a service that differs from what the provider wrote, at:\n"+
				strings.Join(lines, "\n")+"\n\nSomeone else may have changed it in the meantime, so it is not "+
				"recorded: the next update needs a plan with refresh, which shows the change.")
		stored = nil
	}
	return append(diags, saveServiceRead(ctx, private, stored, state)...)
}

// Delete removes a reverse proxy service.
func (r *ReverseProxyService) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data ReverseProxyServiceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := deleteError(r.client.ReverseProxyServices.Delete(ctx, data.Id.ValueString())); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting reverse proxy service", err)
	}
}

// ImportState imports an existing reverse proxy service into Terraform state.
func (r *ReverseProxyService) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

var (
	_ resource.Resource                   = &ReverseProxyService{}
	_ resource.ResourceWithImportState    = &ReverseProxyService{}
	_ resource.ResourceWithValidateConfig = &ReverseProxyService{}
	_ resource.ResourceWithModifyPlan     = &ReverseProxyService{}
)

// ValidateConfig checks the private-service contract the server enforces
// (HTTP mode, at least one access group, no bearer auth) on the configured
// values; ModifyPlan checks the values a service keeps from its state and
// the target access actions.
func (r *ReverseProxyService) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data ReverseProxyServiceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(headerAuthProblems(data.Auth)...)
	resp.Diagnostics.Append(headerAuthRepeatProblems(ctx, data.Auth)...)
	resp.Diagnostics.Append(methodSecretMissing(data.Auth)...)
	resp.Diagnostics.Append(lookedUpHostProblems(data.Targets)...)
	resp.Diagnostics.Append(clusterDirectUpstreamProblems(data.Targets)...)
	private := !data.Private.IsUnknown() && data.Private.ValueBool()
	// The target checks run in ModifyPlan on the planned targets, which are
	// what the request sends: with ignore_changes they can differ from the
	// configuration.
	if !private {
		return
	}
	// A left-out list may be adopted from an existing service; ModifyPlan
	// refuses it for a new one.
	resp.Diagnostics.Append(privateServiceProblems(data.Mode, data.AccessGroups, data.Auth, true)...)
}

// ModifyPlan refuses what the server would reject when the configuration
// alone does not show it: a private service that is new without access
// groups, or whose groups, mode, auth or target access actions come from
// state or the plan, and target access actions the server keeps from the
// service's current targets. Access settings absent from state (written
// before they existed, planned without a refresh) stay unknown on a real
// update through UseNonNullStateForUnknown, and the update sends their live
// values.
// reverseProxyServiceDuplicateLists are the lists of a service
// duplicatesIntroduced checks (#254).
var reverseProxyServiceDuplicateLists = []duplicateList{
	{at: path.Root("access_groups")},
	{at: path.Root("auth").AtName("bearer_auth").AtName("distribution_groups")},
}

func (r *ReverseProxyService) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	resp.Diagnostics.Append(warnDuplicatesIntroduced(ctx, req.Plan, priorState(req.State), reverseProxyServiceDuplicateLists)...)
	create := req.State.Raw.IsNull()
	var plan, config, state ReverseProxyServiceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if create && config.Private.IsNull() {
		// The server creates a service public unless told otherwise; show
		// that in the plan rather than "known after apply".
		plan.Private = types.BoolValue(false)
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("private"), plan.Private)...)
	}
	// A left-out mode on an existing service is the current one, and so is a
	// configured one that ignore_changes replaces with it, but a -replace
	// plans against this service first and creates one with its own mode.
	var stored types.String
	var storedPrivate types.Bool
	if !create {
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("mode"), &stored)...)
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("private"), &storedPrivate)...)
	}
	// A private = true the current service has too may be one that
	// ignore_changes keeps on this plan only, the first plan of a -replace
	// whose new service is public; its create plan checks the private it
	// has.
	keptPrivate := !create && config.Private.Equal(types.BoolValue(true)) && storedPrivate.Equal(types.BoolValue(true))
	storedMode := !create && (config.Mode.IsNull() || config.Mode.Equal(stored))
	if !plan.Mode.IsNull() && !plan.Mode.IsUnknown() && normalMode(plan.Mode) != "http" {
		// Also on a plan without changes, which is where an imported value
		// would otherwise pass for one that works.
		d := directUpstreamWarnings(config.Targets, plan.Mode.ValueString())
		if storedMode {
			d = currentModeOnly(d, nil)
		}
		resp.Diagnostics.Append(d...)
	}
	// writes is false when the plan differs from state only by values not
	// known yet: the service may not be written at all, and what it holds
	// was accepted by the server, so the target checks wait for the final
	// plan.
	writes := true
	if !create {
		if req.Plan.Raw.Equal(req.State.Raw) {
			// Nothing is written, so values the server already holds are
			// not this plan's problem.
			return
		}
		writes = !onlyUnknownDifferences(req.Plan.Raw, req.State.Raw)
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if !create && config.Mode.IsNull() && plan.Mode.Equal(types.StringValue("")) {
		// A stored "" (an older read) is HTTP, which an update sends; while
		// the plan may not write at all, it stays unknown.
		plan.Mode = types.StringUnknown()
		if writes {
			plan.Mode = types.StringValue("http")
		}
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("mode"), plan.Mode)...)
	}
	if !create {
		resp.Diagnostics.Append(inPlaceOnly(modeChangeProblem(state.Mode, config.Mode))...)
	}
	// The mode the server will hold: a left-out mode on an existing service
	// is planned from state and sent, so it keeps its own; a new one is
	// HTTP.
	mode := plan.Mode
	switch {
	case config.Mode.IsNull() && create:
		mode = types.StringValue("http")
	case config.Mode.IsNull():
		mode = state.Mode
	}
	modeKnown := ""
	if !mode.IsNull() && !mode.IsUnknown() {
		modeKnown = normalMode(mode)
	}
	// A private service is HTTP only (validatePrivateRequirements, v0.85.2):
	// with private configured true, a mode not known yet is HTTP for every
	// check of the mode, and a replacement cannot have an L4 mode. Otherwise
	// a problem only the unknown or kept mode would show passes both plans of
	// a -replace, whose create then fails after the current service is
	// deleted. The configured value: a replacement that leaves private out is
	// public, whatever the current service is, and one that may be kept
	// says nothing about the new service.
	configPrivate := !config.Private.IsUnknown() && config.Private.ValueBool() && !keptPrivate
	if modeKnown == "" && configPrivate {
		modeKnown = "http"
	}
	// On a plan against the current service with its stored mode, the mode
	// a -replace creates the new service with: HTTP when the configuration
	// leaves the mode out, and when ignore_changes shows the stored mode
	// here, the configured one, which this plan cannot see. A -replace plans
	// against this service first and only then plans the new one, so
	// problems only the stored mode has are warnings here; the create plan
	// and, for an in-place update, Update or the server refuse them before
	// anything is written. All L4 modes check targets alike, so "tcp" stands
	// for each of them.
	otherMode := ""
	switch {
	case !storedMode || modeKnown == "":
	case modeKnown != "http":
		otherMode = "http"
	case !config.Mode.IsNull() && !configPrivate:
		otherMode = "tcp"
	}
	// A host the configuration leaves out on a target whose host NetBird
	// keeps (subnet, cluster): the current target's when it is the same
	// target, none otherwise. The checks below see the planned host.
	if adopted, hosts, ambiguous, d := adoptOmittedHosts(ctx, config.Targets, state.Targets, create); d.HasError() {
		resp.Diagnostics.Append(d...)
		return
	} else if len(hosts) > 0 {
		// A replacement plans against the current targets first, with the
		// values ignore_changes keeps, and its new service keeps nothing.
		resp.Diagnostics.Append(inPlaceOnly(ambiguous)...)
		config.Targets = adopted
		resp.Diagnostics.Append(planHosts(ctx, hosts, resp)...)
		// What follows plans from these targets (planOmittedPaths).
		resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("targets"), &plan.Targets)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	checks := modeChecks{
		config:  config,
		create:  create,
		enabled: !plan.Enabled.IsUnknown() && plan.Enabled.ValueBool(),
		private: !plan.Private.IsUnknown() && plan.Private.ValueBool(),
		groups:  plan.AccessGroups,
		auth:    plan.Auth,
		// Blank IDs are refused in a configured list and when a service
		// turns private; an already-private service keeps a list that
		// still works through its other IDs.
		checkBlank: create || !config.AccessGroups.IsNull() || !state.Private.ValueBool(),
	}
	if modeKnown != "" && modeKnown != "http" && (create || normalMode(state.Mode) == modeKnown) {
		// The server turns every L4 target on (validateL4Target, v0.83.2
		// and v0.82.1), so a disabled one would be written enabled. With
		// the mode changing, the update stops anyway and a replacement's
		// create plan checks its own targets.
		// A plan against the current service may be a -replace, whose new
		// service has the configured mode (ignore_changes shows the stored
		// one here): a warning then, and the update refuses it.
		if d := checks.l4Disabled(modeKnown); !create {
			for _, e := range d {
				if wp, ok := e.(diag.DiagnosticWithPath); ok {
					resp.Diagnostics.AddAttributeWarning(wp.Path(), e.Summary(), e.Detail()+
						" An in-place update stops before changing anything, and a replacement with an L4 mode refuses it too. Disabling the service instead does not keep a replacement off the proxy, which NetBird serves on create whatever enabled says.")
				}
			}
		} else {
			resp.Diagnostics.Append(d...)
		}
	}
	// Ports and other settings the server refuses for the mode (validateHTTPMode,
	// validateTCPUDPMode, validateTLSMode and their target checks, v0.84.1 and
	// v0.83.2). Refusing a known one here also keeps a -replace from deleting
	// the current service before the create fails; one known only at apply is
	// checked by the server.
	// On a plan against the current service these are warnings: it may be a
	// -replace, whose create plan checks the new service's own mode, and the
	// server refuses such an update before writing.
	{
		d := checks.listenPort(modeKnown)
		d.Append(checks.settings(modeKnown)...)
		if !create {
			for _, e := range d {
				if wp, ok := e.(diag.DiagnosticWithPath); ok {
					resp.Diagnostics.AddAttributeWarning(wp.Path(), e.Summary(), e.Detail()+
						" An in-place update stops before changing anything; a replacement checks the new service's settings against its mode at its create plan.")
				}
			}
		} else {
			resp.Diagnostics.Append(d...)
		}
	}
	private := !plan.Private.IsUnknown() && plan.Private.ValueBool()
	var existing []ReverseProxyServiceTargetModel
	if !create && !state.Targets.IsNull() && !state.Targets.IsUnknown() {
		resp.Diagnostics.Append(state.Targets.ElementsAs(ctx, &existing, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	// A left-out path is "/" only on a write; otherwise it may be kept.
	actions := targetActions(plan.Targets, config.Targets, existing, writes)
	checks.actions = actions
	if !create && writes {
		resp.Diagnostics.Append(inPlaceOnly(actions.keptProblems())...)
	}
	var targetPrivacy, targetProblems diag.Diagnostics
	if writes {
		resp.Diagnostics.Append(planOmittedPaths(ctx, config.Targets, plan.Targets, resp)...)
		var updateOnly diag.Diagnostics
		targetPrivacy, targetProblems, updateOnly = checks.targetActions(modeKnown)
		resp.Diagnostics.Append(inPlaceOnly(updateOnly)...)
		hostProblems := checks.hosts(modeKnown)
		if otherMode != "" {
			// Checked against the stored mode, which a replacement may not
			// have: a problem the other mode has too stays an error, the
			// others are warnings.
			hostProblems = currentModeOnly(hostProblems, checks.hosts(otherMode))
		}
		if otherMode == "http" {
			// An L4 mode refuses every access action but inherit, which
			// HTTP takes. An HTTP access action problem needs an action
			// other than inherit, which every L4 mode refuses as well, so
			// another mode never takes it; only a kept value can (below).
			_, httpTargetProblems, _ := checks.targetActions("http")
			targetProblems = currentModeOnly(targetProblems, httpTargetProblems)
		}
		if !create {
			// A value the current target has too may be one ignore_changes
			// keeps on this plan only, when it is the first plan of a
			// -replace: a problem that every mode the new service may have
			// finds whatever stands in its place stays an error, the others
			// are warnings, and the update refuses them before it sends its
			// request.
			apart := []diag.Diagnostics{targetHostProblems(config.Targets, modeKnown, existing)}
			if otherMode != "" {
				apart = append(apart, targetHostProblems(config.Targets, otherMode, existing))
			}
			hostProblems = storedTargetOnly(hostProblems, "a target_type, host or direct_upstream", apart...)
			plannedApart, configuredApart, d := withoutStoredActions(ctx, plan.Targets, config.Targets, existing)
			resp.Diagnostics.Append(d...)
			if resp.Diagnostics.HasError() {
				return
			}
			privacyApart, problemsApart, _ := targetActions(plannedApart, configuredApart, existing, writes).problems(private, modeKnown)
			targetProblems = storedTargetOnly(targetProblems, "an access_action or path", problemsApart)
			targetPrivacy = storedTargetOnly(targetPrivacy, "an access_action or path", privacyApart)
		}
		resp.Diagnostics.Append(hostProblems...)
		// On a plan against the current service a warning: a -replace
		// plans against it first with targets ignore_changes may keep, and
		// the update refuses the write. A disabled service is not served,
		// and one known only at apply is checked by the update.
		{
			d := checks.protocol(modeKnown)
			if create {
				resp.Diagnostics.Append(d...)
			}
			for _, e := range d {
				if wp, ok := e.(diag.DiagnosticWithPath); ok && !create {
					resp.Diagnostics.AddAttributeWarning(wp.Path(), e.Summary(), e.Detail()+
						" An in-place update stops before changing anything; a replacement checks the new service's mode and targets at its create plan.")
				}
			}
		}
		if create && modeKnown == "" {
			resp.Diagnostics.Append(noModeAccepts(checks)...)
		}
		if !create {
			resp.Diagnostics.Append(hostKeptFromAnotherTarget(config.Targets, existing)...)
		}
	}
	if !private {
		resp.Diagnostics.Append(targetProblems...)
		return
	}
	resp.Diagnostics.Append(targetProblems...)
	if create && config.AccessGroups.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("access_groups"), "Access groups required",
			"A new service with private = true needs at least one group in access_groups.")
		return
	}
	if !create && !config.Mode.IsNull() && !config.Mode.Equal(state.Mode) {
		// A configured mode change (or one not known yet) fails in place
		// (#77) and is planned anew against an empty state when the service
		// is replaced, so the values kept from this state say nothing about
		// the new service.
		resp.Diagnostics.Append(privateFromConfigOnly(targetPrivacy, keptPrivate)...)
		return
	}
	// A configuration error stops at ValidateConfig, so this reports only
	// problems with values kept from state.
	problems := checks.privateService(modeKnown)
	if otherMode != "" {
		// The new service of a -replace may have another mode: an HTTP one
		// can be private.
		problems = currentModeOnly(problems, checks.privateService(otherMode))
	}
	problems.Append(targetPrivacy...)
	problems = privateFromConfigOnly(problems, keptPrivate)
	// The hint covers errors that come from the service being private, not
	// the ones that public would leave in place.
	if config.Private.IsNull() && problems.HasError() {
		problems.AddAttributeError(path.Root("private"), "Service is private from its state",
			"private is left out, so the service stays private and the errors above apply. Set private = false to make it "+
				"public; that is also needed for -replace, which plans against the existing service first.")
	}
	resp.Diagnostics.Append(problems...)
}

// modeChecks are the plan checks whose result depends on the service's
// mode, for the configured values. The plan runs each for the mode it knows,
// and noModeAccepts runs all of them for every mode when it knows none, so
// both see the same rules.
type modeChecks struct {
	config  ReverseProxyServiceModel
	create  bool
	enabled bool // the service is known enabled
	private bool // the service is known private
	// groups and auth are the planned values the private checks read, and
	// checkBlank whether they refuse a blank group ID.
	groups     types.List
	auth       types.Object
	checkBlank bool
	actions    targetAccessActions
}

// listenPort refuses a listen_port the mode does not take (validateHTTPMode,
// validateTLSMode). Left out, an existing TLS service sends its current port.
func (c modeChecks) listenPort(mode string) diag.Diagnostics {
	var d diag.Diagnostics
	port := c.config.ListenPort
	switch {
	case port.IsUnknown():
	case mode == "tls" && (port.IsNull() && c.create || port.Equal(types.Int64Value(0))):
		d.AddAttributeError(path.Root("listen_port"), "TLS needs a listen port",
			"A TLS service needs a nonzero listen_port; NetBird does not assign one.")
	case mode == "http" && !port.IsNull() && port.ValueInt64() != 0:
		d.AddAttributeError(path.Root("listen_port"), "HTTP services have no listen port",
			"NetBird refuses listen_port on an HTTP service; leave it out or set it to 0.")
	}
	return d
}

func (c modeChecks) settings(mode string) diag.Diagnostics {
	return modeSettingProblems(c.config.Auth, c.config.Targets, mode)
}

func (c modeChecks) l4Disabled(mode string) diag.Diagnostics {
	if mode == "" || mode == "http" {
		return nil
	}
	return l4DisabledTargetProblems(c.config.Targets)
}

// protocol is only checked for an enabled service: the proxy does not read
// the targets of a disabled one.
func (c modeChecks) protocol(mode string) diag.Diagnostics {
	if !c.enabled {
		return nil
	}
	return httpTargetProtocolProblems(c.config.Targets, mode)
}

func (c modeChecks) hosts(mode string) diag.Diagnostics {
	return targetHostProblems(c.config.Targets, mode, nil)
}

func (c modeChecks) targetActions(mode string) (privacy, diags, updateOnly diag.Diagnostics) {
	return c.actions.problems(c.private, mode)
}

// privateService is the private-service contract for the mode; "" is not
// known.
func (c modeChecks) privateService(mode string) diag.Diagnostics {
	if !c.private {
		return nil
	}
	m := types.StringUnknown()
	if mode != "" {
		m = types.StringValue(mode)
	}
	return privateServiceProblems(m, c.groups, c.auth, c.checkBlank)
}

// all is every mode-dependent check for a new service in mode. The private
// contract is not among them: a service known private is planned as HTTP,
// so noModeAccepts never sees one.
func (c modeChecks) all(mode string) diag.Diagnostics {
	var d diag.Diagnostics
	d.Append(c.listenPort(mode)...)
	d.Append(c.settings(mode)...)
	d.Append(c.l4Disabled(mode)...)
	d.Append(c.protocol(mode)...)
	d.Append(c.hosts(mode)...)
	privacy, problems, _ := c.targetActions(mode)
	d.Append(privacy...)
	d.Append(problems...)
	return d
}

// plannedModes are the modes a service can have.
var plannedModes = []string{"http", "tcp", "udp", "tls"}

// noModeAccepts refuses a new service whose mode is not known at plan time
// when every mode refuses its known settings (modeChecks.all). The
// mode-dependent checks wait for the mode otherwise, so the create would
// fail whatever the mode turns out to be, and for a replacement only after
// the current service is deleted. While one mode accepts them they are left
// to apply. A private service is planned as HTTP and does not get here.
func noModeAccepts(c modeChecks) diag.Diagnostics {
	var diags diag.Diagnostics
	var refused []string
	for _, mode := range plannedModes {
		d := c.all(mode)
		if !d.HasError() {
			return diags
		}
		var found []string
		for _, e := range d.Errors() {
			at := ""
			if wp, ok := e.(diag.DiagnosticWithPath); ok {
				at = " (" + wp.Path().String() + ")"
			}
			if item := e.Summary() + at; !slices.Contains(found, item) {
				found = append(found, item)
			}
		}
		refused = append(refused, fmt.Sprintf("%s: %s", mode, strings.Join(found, "; ")))
	}
	diags.AddAttributeError(path.Root("mode"), "No mode accepts this service",
		"mode is not known at plan time, and every mode refuses the known settings, so the create would fail whatever "+
			"the mode turns out to be; a replacement would delete the current service first.\n\n"+strings.Join(refused, "\n"))
	return diags
}

// Limits and names of validateCustomHeaders (v0.85.2).
const (
	maxCustomHeaders       = 16
	maxCustomHeaderNameLen = 128
	maxCustomHeaderValLen  = 4096
)

var (
	customHeaderNameRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
	// Connection-level headers the proxy strips, and headers it sets itself.
	refusedCustomHeaders = map[string]string{
		"Connection": "hop-by-hop", "Keep-Alive": "hop-by-hop", "Proxy-Authenticate": "hop-by-hop",
		"Proxy-Authorization": "hop-by-hop", "Proxy-Connection": "hop-by-hop", "Te": "hop-by-hop",
		"Trailer": "hop-by-hop", "Transfer-Encoding": "hop-by-hop", "Upgrade": "hop-by-hop",
		"Content-Length": "managed by the proxy", "Content-Type": "managed by the proxy", "Cookie": "managed by the proxy",
		"Forwarded": "managed by the proxy", "X-Forwarded-For": "managed by the proxy", "X-Forwarded-Host": "managed by the proxy",
		"X-Forwarded-Port": "managed by the proxy", "X-Forwarded-Proto": "managed by the proxy", "X-Real-Ip": "managed by the proxy",
		"Host": "set by the proxy; use pass_host_header",
	}
)

// customHeadersProblem returns why NetBird refuses headers, or "". A value
// not known yet is only checked once known.
func customHeadersProblem(headers types.Map) string {
	elements := headers.Elements()
	if len(elements) > maxCustomHeaders {
		return fmt.Sprintf("there are %d, more than %d", len(elements), maxCustomHeaders)
	}
	names := slices.Sorted(maps.Keys(elements))
	seen := map[string]bool{}
	for _, name := range names {
		canonical := http.CanonicalHeaderKey(name)
		value, _ := elements[name].(types.String)
		switch {
		case !customHeaderNameRe.MatchString(name):
			return "a name is not a valid HTTP header name"
		case len(name) > maxCustomHeaderNameLen:
			return fmt.Sprintf("a name is longer than %d characters", maxCustomHeaderNameLen)
		case !value.IsUnknown() && len(value.ValueString()) > maxCustomHeaderValLen:
			return fmt.Sprintf("a value is longer than %d bytes", maxCustomHeaderValLen)
		case !value.IsUnknown() && strings.ContainsAny(value.ValueString(), "\r\n"):
			return "a value contains a line break"
		case seen[canonical]:
			return "two names differ only in case"
		}
		seen[canonical] = true
		if why, refused := refusedCustomHeaders[canonical]; refused {
			return fmt.Sprintf("a header is %s", why)
		}
	}
	return ""
}

// privateFromConfigOnly turns errors that private = true causes into
// warnings when private may be kept by ignore_changes (kept): a -replace plans
// against the current service first, and its new service may be public; its
// create plan checks the private it has, and an in-place update is refused
// before it writes (Update checks the access groups and the access actions,
// the server the mode and bearer auth before it stores anything).
func privateFromConfigOnly(errs diag.Diagnostics, kept bool) diag.Diagnostics {
	if !kept {
		return errs
	}
	var out diag.Diagnostics
	for _, d := range errs {
		if d.Severity() != diag.SeverityError {
			out.Append(d)
			continue
		}
		detail := d.Detail() + " The service is private through a private = true that the current service has too, which" +
			" ignore_changes may keep on this plan only. An in-place update stops before changing anything; a replacement" +
			" checks the new service's own private at its create plan."
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			out.AddAttributeWarning(wp.Path(), d.Summary(), detail)
		} else {
			out.AddWarning(d.Summary(), detail)
		}
	}
	return out
}

// emptyOrNull keeps a prior empty list where the server omits the list: an
// empty list and an absent one mean the same to it.
func emptyOrNull(prior types.List) types.List {
	if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
		return prior
	}
	return types.ListNull(types.StringType)
}

// holdsNothing reports whether a known object sets no attribute: each is
// null or an empty list.
func holdsNothing(obj types.Object) bool {
	if obj.IsNull() || obj.IsUnknown() {
		return false
	}
	for _, v := range obj.Attributes() {
		if l, ok := v.(types.List); ok && !l.IsUnknown() && len(l.Elements()) == 0 {
			continue
		}
		if !v.IsNull() {
			return false
		}
	}
	return true
}

// planOmittedPaths plans path = null for a target whose path the
// configuration leaves out. On a create or an update the path is not sent
// and the server stores none, which it reads as "/"; "known after apply"
// would hide that a target kept at another path (after an import) moves to
// "/", together with its access action.
func planOmittedPaths(ctx context.Context, configured, planned types.List, resp *resource.ModifyPlanResponse) diag.Diagnostics {
	var diags diag.Diagnostics
	if configured.IsNull() || configured.IsUnknown() || planned.IsNull() || planned.IsUnknown() {
		return diags
	}
	cfg, plan := configured.Elements(), planned.Elements()
	if len(cfg) != len(plan) {
		return diags
	}
	elements := make([]attr.Value, len(plan))
	changed := false
	for i, e := range cfg {
		elements[i] = plan[i]
		c, ok := e.(types.Object)
		p, pok := plan[i].(types.Object)
		if !ok || !pok || c.IsNull() || c.IsUnknown() || p.IsNull() || p.IsUnknown() {
			continue
		}
		if cp, ok := c.Attributes()["path"].(types.String); !ok || !cp.IsNull() {
			continue
		}
		attrs := p.Attributes()
		if pp, ok := attrs["path"].(types.String); !ok || !pp.IsUnknown() {
			continue
		}
		attrs["path"] = types.StringNull()
		obj, d := types.ObjectValue(p.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		elements[i], changed = obj, true
	}
	if !changed || diags.HasError() {
		return diags
	}
	// One write for the whole list: each SetAttribute rebuilds the plan.
	list, d := types.ListValue(planned.ElementType(ctx), elements)
	diags.Append(d...)
	if !diags.HasError() {
		diags.Append(resp.Plan.SetAttribute(ctx, path.Root("targets"), list)...)
	}
	return diags
}

// plannedAction is what the server will hold for a configured target.
type plannedAction struct {
	action    string // "" when not known at plan time
	kept      bool   // left out and taken from the current target at its path
	path      string // effective path ("/" when left out)
	pathKnown bool
	enabled   int // 1 enabled, 0 disabled, -1 not known
}

// targetAccessActions is what the server will do with the configured
// targets' access actions on a create (existing nil) or an update.
type targetAccessActions struct {
	targets []plannedAction
	// removed lists the paths whose current non-inherit action the update
	// drops while no target sets an action; duplicate is a path that has
	// several current targets while some planned target leaves its action
	// out. The server refuses both.
	removed      []int  // current target indexes
	duplicate    [2]int // current target indexes sharing a path, valid when hasDuplicate
	hasDuplicate bool
}

// targetActions follows the server (v0.83, v0.82:
// preserveTargetAccessActions): when the current service has a non-inherit
// action and not every target sets one, a target that leaves its action out
// takes the action of the first current target at its path, and each current
// path is taken at most once, in target order. The targets are followed in
// order up to the first one whose path is not known at plan time, since that
// one could take any current path; actions after it stay unknown.
//
// omittedPathIsRoot says whether a left-out path is "/": on a create or an
// update it is (nothing is sent and the server uses "/"), but without a plan
// it may stand for a path kept unchanged from state.
func targetActions(planned, configured types.List, existing []ReverseProxyServiceTargetModel, omittedPathIsRoot bool) targetAccessActions {
	var out targetAccessActions
	if planned.IsNull() || planned.IsUnknown() {
		return out
	}
	elements := planned.Elements()
	// The configuration tells a left-out value from one not known yet, as
	// long as it lines up with the plan (ignore_changes can keep targets the
	// configuration no longer lists).
	var cfg []attr.Value
	if !configured.IsNull() && !configured.IsUnknown() && len(configured.Elements()) == len(elements) {
		cfg = configured.Elements()
	}
	leftOut := func(i int, name string) bool {
		if cfg == nil {
			return false
		}
		c, ok := cfg[i].(types.Object)
		if !ok || c.IsNull() || c.IsUnknown() {
			return false
		}
		v, ok := c.Attributes()[name].(types.String)
		return ok && v.IsNull()
	}
	out.targets = make([]plannedAction, len(elements))
	omitted := make([]bool, len(elements))
	// With no targets the server still checks for dropped controlled paths.
	allProvided, provided := len(elements) > 0, false
	for i, e := range elements {
		t := &out.targets[i]
		t.enabled = -1
		obj, ok := e.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			provided = true // may set one
			continue
		}
		attrs := obj.Attributes()
		p, _ := attrs["path"].(types.String)
		switch {
		case !p.IsNull() && !p.IsUnknown():
			t.path, t.pathKnown = targetLocation(p), true
		case omittedPathIsRoot && (p.IsNull() || leftOut(i, "path")):
			// Not sent: the server uses "/".
			t.path, t.pathKnown = "/", true
		}
		if en, ok := attrs["enabled"].(types.Bool); ok && !en.IsUnknown() {
			t.enabled = 1 // left out, the schema default is true
			if !en.IsNull() && !en.ValueBool() {
				t.enabled = 0
			}
		}
		a, _ := attrs["access_action"].(types.String)
		switch {
		case a.IsNull() || (a.IsUnknown() && leftOut(i, "access_action")):
			omitted[i], allProvided = true, false
		case a.IsUnknown():
			provided = true
		default:
			provided = true
			t.action = a.ValueString()
		}
	}
	controlled := false
	for _, t := range existing {
		if v := t.AccessAction.ValueString(); v != "" && v != "inherit" {
			controlled = true
		}
	}
	if !controlled || allProvided {
		for i := range out.targets {
			if omitted[i] {
				out.targets[i].action = "inherit"
			}
		}
		return out
	}
	byPath := map[string]int{}
	for j, t := range existing {
		loc := targetLocation(t.Path)
		if first, dup := byPath[loc]; dup && !out.hasDuplicate {
			out.duplicate, out.hasDuplicate = [2]int{first, j}, true
		}
		byPath[loc] = j
	}
	if out.hasDuplicate {
		// The server stops before taking any action.
		return out
	}
	for i := range out.targets {
		t := &out.targets[i]
		if !t.pathKnown {
			return out
		}
		if omitted[i] {
			t.action = "inherit"
			if j, ok := byPath[t.path]; ok && existing[j].AccessAction.ValueString() != "" {
				t.action, t.kept = existing[j].AccessAction.ValueString(), true
			}
		}
		delete(byPath, t.path)
	}
	if !provided {
		for _, j := range byPath {
			if action := existing[j].AccessAction.ValueString(); action != "" && action != "inherit" {
				out.removed = append(out.removed, j)
			}
		}
		slices.Sort(out.removed)
	}
	return out
}

// keptProblems reports the updates the server refuses while keeping
// left-out actions.
func (a targetAccessActions) keptProblems() diag.Diagnostics {
	var diags diag.Diagnostics
	// Paths are not repeated in diagnostics: a mistaken value may carry
	// something secret, and Terraform cannot redact diagnostic text.
	if a.hasDuplicate {
		diags.AddAttributeError(path.Root("targets"), "Access action needed on every target",
			fmt.Sprintf("Current targets %d and %d share a path and a target has an access_action other than "+
				"\"inherit\", so the server keeps left-out actions only when every target sets access_action. Set "+
				"access_action on every target.", a.duplicate[0], a.duplicate[1]))
	}
	for _, j := range a.removed {
		diags.AddAttributeError(path.Root("targets"), "Access action needed when a controlled path goes",
			fmt.Sprintf("Current target %d has an access_action other than \"inherit\" on the server, and this update "+
				"removes or moves its path while no target sets access_action, which the server refuses. Set "+
				"access_action on at least one target (\"inherit\" keeps the default).", j))
	}
	return diags
}

// problems reports actions the server refuses for this service (v0.83,
// v0.82: validateL4Target, validateTargetAccessAction, validateHTTPTargets):
// a non-inherit action outside HTTP mode, bypass on a private service, a
// non-inherit action on a path that is not a canonical absolute prefix, and
// two enabled targets on one path once any enabled target has a non-inherit
// action. mode is "" when not known.
//
// A configured bypass on a private service comes back as privacy, the only
// error the service being private causes; errors that rest on an action the
// server keeps from a current target come back as updateOnly.
func (a targetAccessActions) problems(private bool, mode string) (privacy, diags, updateOnly diag.Diagnostics) {
	// strict is set by an action the request carries or defaults to;
	// keptStrict by one the server only keeps on an update.
	strict, keptStrict := false, false
	for i, t := range a.targets {
		if t.action == "" || t.action == "inherit" {
			continue
		}
		if t.enabled == 1 {
			if t.kept {
				keptStrict = true
			} else {
				strict = true
			}
		}
		at := path.Root("targets").AtListIndex(i).AtName("access_action")
		switch {
		case mode != "" && mode != "http":
			d := diag.NewAttributeErrorDiagnostic(at, "Access action needs HTTP",
				fmt.Sprintf("access_action %q is only supported for HTTP services; mode is %q. Leave it out or set \"inherit\".",
					t.action, mode))
			if t.kept {
				// Kept from the current HTTP target: a new service starts
				// at inherit.
				updateOnly.Append(d)
			} else {
				diags.Append(d)
			}
			continue
		case private && t.action == "bypass" && t.kept:
			updateOnly.AddAttributeError(at, "Bypass not allowed on a private service",
				"The current target at this path has access_action = \"bypass\" on the server, and this target keeps it "+
					"while access_action is left out, but a private service cannot have it. Set access_action = \"inherit\" or \"block\".")
		case private && t.action == "bypass":
			privacy.AddAttributeError(at, "Bypass not allowed on a private service",
				"private = true cannot be combined with access_action = \"bypass\" on a target; use \"inherit\" or \"block\".")
		}
		if t.pathKnown {
			if problem := accessActionPathProblem(t.path); problem != "" {
				diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("path"), "Path not usable with an access action",
					fmt.Sprintf("access_action %q needs a canonical path prefix: %s.", t.action, problem))
			}
		}
	}
	if (!strict && !keptStrict) || (mode != "" && mode != "http") {
		return privacy, diags, updateOnly
	}
	seen := map[string]int{}
	for i, t := range a.targets {
		if t.enabled != 1 || !t.pathKnown {
			continue
		}
		if first, dup := seen[t.path]; dup {
			d := diag.NewAttributeErrorDiagnostic(path.Root("targets").AtListIndex(i).AtName("path"), "Duplicate target path",
				fmt.Sprintf("Targets %d and %d are both enabled at one path, which the server refuses once a target has an "+
					"access_action other than \"inherit\". Give each enabled target its own path.", first, i))
			if strict {
				diags.Append(d)
			} else {
				updateOnly.Append(d)
			}
			continue
		}
		seen[t.path] = i
	}
	return privacy, diags, updateOnly
}

// requestActionProblems refuses, before the update is sent, the access
// actions of the request that the server refuses, also when it keeps
// left-out actions from the live targets. The plan only warned about those
// that rest on a kept action, or on an action, path or mode the current
// service has too, since it could not tell an update from a replacement;
// the server would quote the path in its answer.
func requestActionProblems(ctx context.Context, req api.ServiceRequest, live *api.Service) diag.Diagnostics {
	var diags diag.Diagnostics
	// The server decides from the targets the request carries.
	targetType := ReverseProxyServiceTargetModel{}.TFType()
	var sent []attr.Value
	if req.Targets != nil {
		for _, t := range *req.Targets {
			attrs := map[string]attr.Value{}
			for n, at := range targetType.AttrTypes {
				attrs[n] = nullOf(at.ValueType(ctx))
			}
			attrs["options"] = types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes)
			attrs["path"] = types.StringPointerValue(t.Path)
			attrs["enabled"] = types.BoolValue(t.Enabled)
			if t.AccessAction != nil {
				attrs["access_action"] = types.StringValue(string(*t.AccessAction))
			}
			obj, d := types.ObjectValue(targetType.AttrTypes, attrs)
			diags.Append(d...)
			sent = append(sent, obj)
		}
	}
	requested, d := types.ListValue(targetType, sent)
	diags.Append(d...)
	var current ReverseProxyServiceModel
	diags.Append(reverseProxyServiceAPIToTerraform(ctx, live, &current)...)
	if diags.HasError() {
		return diags
	}
	var existing []ReverseProxyServiceTargetModel
	if !current.Targets.IsNull() && !current.Targets.IsUnknown() {
		diags.Append(current.Targets.ElementsAs(ctx, &existing, false)...)
	}
	if diags.HasError() {
		return diags
	}
	mode := "http"
	if req.Mode != nil {
		mode = string(*req.Mode)
	} else if live.Mode != nil {
		mode = string(*live.Mode)
	}
	actions := targetActions(requested, requested, existing, true)
	diags.Append(actions.keptProblems()...)
	privacy, problems, updateOnly := actions.problems(req.Private != nil && *req.Private, mode)
	diags.Append(privacy...)
	diags.Append(problems...)
	diags.Append(updateOnly...)
	return diags
}

// modeChangeProblem refuses a known mode other than the stored one:
// validateProtocolChange (v0.83.2, v0.82.1) allows no change but between an
// unset mode and HTTP, and the read reports unset as HTTP.
func modeChangeProblem(stored, planned types.String) diag.Diagnostics {
	var d diag.Diagnostics
	if stored.IsNull() || stored.IsUnknown() || planned.IsNull() || planned.IsUnknown() || normalMode(stored) == normalMode(planned) {
		return d
	}
	d.AddAttributeError(path.Root("mode"), "Mode cannot be changed",
		fmt.Sprintf("NetBird does not change the mode of a service (%q to %q). Keep the current mode, or replace the service (-replace, or a new netbird_reverse_proxy_service).", stored.ValueString(), planned.ValueString()))
	return d
}

// l4DisabledTargetProblems refuses a target configured enabled = false on
// an L4 service.
func l4DisabledTargetProblems(targets types.List) diag.Diagnostics {
	var d diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() {
		return d
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		if enabled, ok := obj.Attributes()["enabled"].(types.Bool); ok && enabled.Equal(types.BoolValue(false)) {
			d.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("enabled"), "L4 targets are always enabled",
				"NetBird keeps the target of a TCP, UDP or TLS service enabled, and the service needs exactly one target: keep it and leave enabled out or set it to true.")
		}
	}
	return d
}

// modeSettingProblems refuses configured auth and target settings the server
// refuses for the mode (v0.84.1, v0.83.2: validateHTTPTarget,
// validateTCPUDPMode, validateTLSMode, validateL4Target), which the old mode
// of a replaced service may have accepted. mode is "" when not known; unknown
// values are not checked. Values are not repeated in diagnostics, since a
// mistaken one may carry a secret.
func modeSettingProblems(auth types.Object, targets types.List, mode string) diag.Diagnostics {
	var diags diag.Diagnostics
	if mode == "" {
		return diags
	}
	l4 := mode != "http"
	if l4 && !auth.IsNull() && !auth.IsUnknown() {
		// isAuthEnabled: link auth does not count.
		for _, method := range []string{"password_auth", "pin_auth", "bearer_auth"} {
			if obj, ok := auth.Attributes()[method].(types.Object); ok && knownTrue(obj, "enabled") {
				diags.AddAttributeError(path.Root("auth").AtName(method).AtName("enabled"), "Auth needs HTTP",
					fmt.Sprintf("NetBird refuses %s on a %q service; authentication applies to HTTP services only. Disable it or leave it out.", method, mode))
			}
		}
		if headers, ok := auth.Attributes()["header_auths"].(types.List); ok && !headers.IsNull() && !headers.IsUnknown() {
			for i, e := range headers.Elements() {
				if obj, ok := e.(types.Object); ok && knownTrue(obj, "enabled") {
					diags.AddAttributeError(path.Root("auth").AtName("header_auths").AtListIndex(i).AtName("enabled"), "Auth needs HTTP",
						fmt.Sprintf("NetBird refuses header_auths on a %q service; authentication applies to HTTP services only. Disable it or leave it out.", mode))
				}
			}
		}
	}
	if targets.IsNull() || targets.IsUnknown() {
		return diags
	}
	if n := len(targets.Elements()); l4 && n != 1 {
		diags.AddAttributeError(path.Root("targets"), "L4 services take one target",
			fmt.Sprintf("A %q service needs exactly one target; the configuration has %d.", mode, n))
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		at := path.Root("targets").AtListIndex(i)
		attrs := obj.Attributes()
		if l4 {
			if port, ok := attrs["port"].(types.Int64); ok && port.Equal(types.Int64Value(0)) {
				diags.AddAttributeError(at.AtName("port"), "L4 targets need a port",
					fmt.Sprintf("NetBird refuses target port 0 on a %q service; only an HTTP service reads it as the scheme default.", mode))
			}
			if p, ok := attrs["path"].(types.String); ok && !p.IsNull() && !p.IsUnknown() && p.ValueString() != "" && p.ValueString() != "/" {
				diags.AddAttributeError(at.AtName("path"), "Target path needs HTTP",
					fmt.Sprintf("NetBird refuses a target path other than \"/\" on a %q service. Leave it out.", mode))
			}
		}
		opts, ok := attrs["options"].(types.Object)
		if !ok || opts.IsNull() || opts.IsUnknown() {
			continue
		}
		if (mode == "http" || mode == "udp") && knownTrue(opts, "proxy_protocol") {
			diags.AddAttributeError(at.AtName("options").AtName("proxy_protocol"), "PROXY protocol needs TCP or TLS",
				fmt.Sprintf("NetBird refuses proxy_protocol = true on a %q service; it applies to TCP and TLS services only. Leave it out or set it to false.", mode))
		}
		if !l4 {
			continue
		}
		optAttrs := opts.Attributes()
		var refused []string
		if knownTrue(opts, "skip_tls_verify") {
			refused = append(refused, "skip_tls_verify")
		}
		if v, ok := optAttrs["path_rewrite"].(types.String); ok && !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
			refused = append(refused, "path_rewrite")
		}
		if v, ok := optAttrs["custom_headers"].(types.Map); ok && !v.IsNull() && !v.IsUnknown() && len(v.Elements()) > 0 {
			refused = append(refused, "custom_headers")
		}
		for _, name := range refused {
			diags.AddAttributeError(at.AtName("options").AtName(name), "Target option needs HTTP",
				fmt.Sprintf("NetBird refuses %s on a %q service; it applies to HTTP services only. Leave it out.", name, mode))
		}
	}
	return diags
}

// knownTrue reports whether the object is known and its attribute name is a
// known true.
func knownTrue(obj types.Object, name string) bool {
	if obj.IsNull() || obj.IsUnknown() {
		return false
	}
	v, ok := obj.Attributes()[name].(types.Bool)
	return ok && v.Equal(types.BoolValue(true))
}

// normalMode is a known mode with unset read as HTTP, as the server does.
func normalMode(v types.String) string {
	if v.ValueString() == "" {
		return "http"
	}
	return v.ValueString()
}

// inPlaceOnly turns errors that only an in-place update meets into
// warnings: the plan cannot tell an update from a replacement (-replace
// plans against the current service first), and a new service keeps
// nothing. Update refuses the same cases before writing.
func inPlaceOnly(errs diag.Diagnostics) diag.Diagnostics {
	var out diag.Diagnostics
	for _, d := range errs {
		detail := d.Detail() + " An in-place update stops before changing anything; a replacement is not affected."
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			out.AddAttributeWarning(wp.Path(), d.Summary(), detail)
		} else {
			out.AddWarning(d.Summary(), detail)
		}
	}
	return out
}

// currentModeOnly turns diagnostics found against the current service's mode
// into warnings: an in-place update keeps that mode, but the new service of a
// -replace may have another one (HTTP when the configuration leaves the mode
// out, the configured one when ignore_changes shows the stored one here) and
// is checked at its own create plan. asHTTP is the same check against an HTTP
// service: a diagnostic in both is kept as it is. Problems only the HTTP
// check finds are left to the replacement's create plan, whose targets
// can differ from this plan's (ignore_changes), and to the server.
func currentModeOnly(diags, asHTTP diag.Diagnostics) diag.Diagnostics {
	var out diag.Diagnostics
	for _, d := range diags {
		if asHTTP.Contains(d) {
			// The HTTP service a replacement creates fails too.
			out.Append(d)
			continue
		}
		detail := d.Detail() + " This applies to an in-place update, which keeps the current service's mode"
		if d.Severity() == diag.SeverityError {
			detail += " and is refused before changing anything"
		}
		detail += "; a replacement checks the new service against its own mode at its create plan, and one with mode left out is an HTTP service."
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			out.AddAttributeWarning(wp.Path(), d.Summary(), detail)
		} else {
			out.AddWarning(d.Summary(), detail)
		}
	}
	return out
}

// storedTargetOnly turns target errors of a plan against the current
// service into warnings unless every one of apart has an error at the same
// attribute too. Each of apart is the same check without the values the
// current targets have as well (values names them), for a mode the new
// service may have. Such a value may be one that ignore_changes keeps on
// this plan only: a -replace plans against the current service first and
// then plans the new one from the configuration as written, where the error
// is raised if it still applies. An in-place update would send the value, so
// Update runs the whole check on its request and stops before the write.
func storedTargetOnly(diags diag.Diagnostics, values string, apart ...diag.Diagnostics) diag.Diagnostics {
	failing := map[string]int{}
	for _, a := range apart {
		seen := map[string]bool{}
		for _, d := range a {
			if wp, ok := d.(diag.DiagnosticWithPath); ok && d.Severity() == diag.SeverityError && !seen[wp.Path().String()] {
				seen[wp.Path().String()] = true
				failing[wp.Path().String()]++
			}
		}
	}
	var out diag.Diagnostics
	for _, d := range diags {
		wp, ok := d.(diag.DiagnosticWithPath)
		if !ok || d.Severity() != diag.SeverityError || failing[wp.Path().String()] == len(apart) {
			out.Append(d)
			continue
		}
		out.AddAttributeWarning(wp.Path(), d.Summary(), d.Detail()+
			" The problem depends on "+values+" that the current target has too, which ignore_changes"+
			" may keep on this plan only. An in-place update stops at apply before sending the update; a replacement checks the new"+
			" service's targets at its create plan.")
	}
	return out
}

// withoutStoredActions returns the planned and configured targets with every
// access_action and path that equals the one of the current target at the
// same index made unknown, which ignore_changes may have put there. Equal
// also when both are null; a value not known yet equals none.
func withoutStoredActions(ctx context.Context, planned, configured types.List, existing []ReverseProxyServiceTargetModel) (types.List, types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	if planned.IsNull() || planned.IsUnknown() || configured.IsNull() || configured.IsUnknown() ||
		len(planned.Elements()) != len(configured.Elements()) {
		return planned, configured, diags
	}
	plan, cfg := slices.Clone(planned.Elements()), slices.Clone(configured.Elements())
	for i := range cfg {
		if i >= len(existing) {
			break
		}
		c, ok := cfg[i].(types.Object)
		p, pok := plan[i].(types.Object)
		if !ok || !pok || c.IsNull() || c.IsUnknown() || p.IsNull() || p.IsUnknown() {
			continue
		}
		cAttrs, pAttrs := c.Attributes(), p.Attributes()
		stored := map[string]types.String{"access_action": existing[i].AccessAction, "path": existing[i].Path}
		for name, value := range stored {
			if v, ok := cAttrs[name].(types.String); ok && !v.IsUnknown() && v.Equal(value) {
				cAttrs[name], pAttrs[name] = types.StringUnknown(), types.StringUnknown()
			}
		}
		var d diag.Diagnostics
		cfg[i], d = types.ObjectValue(c.AttributeTypes(ctx), cAttrs)
		diags.Append(d...)
		plan[i], d = types.ObjectValue(p.AttributeTypes(ctx), pAttrs)
		diags.Append(d...)
	}
	plannedApart, d := types.ListValue(planned.ElementType(ctx), plan)
	diags.Append(d...)
	configuredApart, d := types.ListValue(configured.ElementType(ctx), cfg)
	diags.Append(d...)
	return plannedApart, configuredApart, diags
}

// accessActionPathProblem returns why a path cannot carry a non-inherit
// action (v0.83, v0.82: validateAccessActionPath), or "".
func accessActionPathProblem(p string) string {
	if p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		return "it must start with /"
	}
	if !utf8.ValidString(p) || strings.ContainsAny(p, "%\\?#;") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return "it must not contain %, \\, ?, #, ; or control characters"
	}
	segments := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, segment := range segments {
		if segment == "." || segment == ".." || (segment == "" && i != len(segments)-1) {
			return "it must not contain empty, . or .. segments"
		}
	}
	return ""
}

// targetHostProblems refuses a configured host the server rejects for the
// service's mode and the target's type (v0.83, v0.82:
// validateDirectUpstreamHost, validateSubnetTarget, validateL4Target). A
// left-out host is not sent, so it counts as empty. Checks that depend on a
// value not known at plan time wait for it; mode "" means not known, and
// then only the rules both modes share are checked. The
// host itself is not repeated in the diagnostic, since a mistaken value may
// carry credentials.
//
// With stored, the service's current targets, a target_type, host or
// direct_upstream equal to the one of the current target at the same index
// counts as not known: what is left fails whatever value stands there.
func targetHostProblems(configured types.List, mode string, stored []ReverseProxyServiceTargetModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if configured.IsNull() || configured.IsUnknown() {
		return diags
	}
	for i, e := range configured.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		host, _ := attrs["host"].(types.String)
		if targetType.IsNull() || host.IsUnknown() {
			continue
		}
		direct := 0
		if opts, ok := attrs["options"].(types.Object); ok {
			direct = directUpstreamOf(opts)
		}
		// A target_type the configuration leaves unknown: a peer, host or
		// domain target takes no host (lookedUpHostProblems, #51), so a host
		// set here works only for a subnet target, or a cluster target
		// where direct_upstream may be set; one of them has to take it.
		takesHost := targetType.IsUnknown() && !host.IsNull()
		if takesHost {
			targetType = types.StringValue("subnet")
		}
		if i < len(stored) {
			// Equal also when both are null, which ignore_changes keeps
			// like any other value; a value not known yet equals none.
			if targetType.Equal(stored[i].TargetType) {
				targetType = types.StringUnknown()
			}
			if host.Equal(stored[i].Host) {
				continue
			}
			if direct == directUpstreamOf(stored[i].Options) {
				direct = -1
			}
		}
		problem := ""
		switch {
		case !targetType.IsUnknown():
			problem = hostProblem(mode, targetType.ValueString(), host.ValueString(), direct)
			if takesHost && problem != "" && direct != 0 && hostProblem(mode, "cluster", host.ValueString(), direct) == "" {
				problem = ""
			}
		case mode == "http" && direct == 1:
			// Every target type of an HTTP service checks a direct
			// upstream host the same way, apart from an empty one.
			problem = directHostProblem(strings.TrimSpace(host.ValueString()), direct)
		}
		if problem != "" {
			diags.Append(hostNotUsable(i, problem))
		}
	}
	return diags
}

// hostNotUsable is the diagnostic for the host of target i. It names the
// reason and never the host, which a mistaken value may carry credentials
// in.
func hostNotUsable(i int, problem string) diag.Diagnostic {
	return diag.NewAttributeErrorDiagnostic(path.Root("targets").AtListIndex(i).AtName("host"), "Host not usable",
		fmt.Sprintf("This target's host is refused: %s.", problem))
}

// requestHostProblems is the host check on the targets an update request
// carries, for the service's live mode. Nothing is unknown here: a host the
// request leaves out is empty to the server. A cluster target without
// direct_upstream is refused too: NetBird refuses it quoting the host.
func requestHostProblems(req api.ServiceRequest, mode string) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, t := range sentTargets(req) {
		host := ""
		if t.Host != nil {
			host = *t.Host
		}
		direct := 0
		if t.Options != nil && t.Options.DirectUpstream != nil && *t.Options.DirectUpstream {
			direct = 1
		}
		if problem := hostProblem(mode, string(t.TargetType), host, direct); problem != "" {
			diags.Append(hostNotUsable(i, problem))
		}
		if t.TargetType == "cluster" && direct != 1 {
			diags.Append(clusterNeedsDirectUpstream(i))
		}
	}
	return diags
}

// directUpstreamOf reads direct_upstream from a target's options: 1 when
// set, 0 when not (left out counts as false, the server's default), -1 when
// not known.
func directUpstreamOf(opts types.Object) int {
	if opts.IsUnknown() {
		return -1
	}
	if opts.IsNull() {
		return 0
	}
	v, ok := opts.Attributes()["direct_upstream"].(types.Bool)
	switch {
	case ok && v.IsUnknown():
		return -1
	case ok && v.ValueBool():
		return 1
	}
	return 0
}

// httpTargetProtocolProblems refuses an enabled target of an HTTP service
// whose protocol is not http or https. The server stores it with a tcp:// or
// udp:// URL (v0.84.1, v0.83.2: service.go, the HTTP target URL), which the
// proxy refuses, dropping the whole service (proxy/server.go: "invalid HTTP
// target URL").
func httpTargetProtocolProblems(configured types.List, mode string) diag.Diagnostics {
	var diags diag.Diagnostics
	if mode != "http" || configured.IsNull() || configured.IsUnknown() {
		return diags
	}
	for i, e := range configured.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		// Left out it is enabled (the default); one known only at apply
		// is checked then, by the update or the server's answer.
		if enabled, ok := attrs["enabled"].(types.Bool); ok && (enabled.IsUnknown() || !enabled.IsNull() && !enabled.ValueBool()) {
			continue
		}
		protocol, ok := attrs["protocol"].(types.String)
		if !ok || protocol.IsNull() || protocol.IsUnknown() {
			continue
		}
		if p := protocol.ValueString(); p != "http" && p != "https" {
			diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("protocol"), "HTTP targets need http or https",
				fmt.Sprintf("An HTTP service forwards to http or https targets; NetBird stores protocol %q but the proxy refuses the "+
					"service. Use http or https; an L4 mode needs a new service, as NetBird does not change the mode of an existing one.", p))
		}
	}
	return diags
}

// hostProblem returns why the server refuses host for a target, or "".
// direct is 1 with direct_upstream, 0 without, -1 when not known.
func hostProblem(mode, targetType, host string, direct int) string {
	trimmed := strings.TrimSpace(host)
	if targetType == "cluster" {
		// validateClusterTarget on an HTTP service: a host, checked as a
		// direct upstream (the target needs direct_upstream anyway);
		// validateL4Target checks none (v0.85.2, v0.84.1, v0.83.2).
		switch {
		case mode != "http":
			return ""
		case trimmed == "":
			return "a cluster target needs a host"
		}
		return directHostProblem(trimmed, 1)
	}
	if targetType != "subnet" {
		return directHostProblem(trimmed, direct) // the same in every mode
	}
	if mode != "http" {
		// L4 (or not known yet: an empty host fails in every mode).
		if host == "" {
			return "a subnet target needs a host"
		}
		return ""
	}
	if trimmed == "" {
		return "a subnet target needs a host"
	}
	if problem := hostSyntaxProblem(trimmed); problem != "" {
		return problem
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]"))
	switch {
	case err != nil:
		return ""
	case ip.Zone() != "":
		return "IPv6 zones are refused"
	case direct == 1 && (ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast()):
		return "with direct_upstream, loopback, multicast and link-local addresses are refused"
	}
	return ""
}

// directHostProblem checks a peer, host or domain target's host, which the
// server validates only with direct_upstream; an empty one is replaced by
// the looked-up address.
func directHostProblem(trimmed string, direct int) string {
	if direct != 1 || trimmed == "" {
		return ""
	}
	if problem := hostSyntaxProblem(trimmed); problem != "" {
		return problem
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]"))
	if err == nil && (ip.Zone() != "" || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast()) {
		return "with direct_upstream, loopback, multicast, link-local and zoned addresses are refused"
	}
	return ""
}

// hostSyntaxProblem returns the server's syntax objection to a trimmed host.
func hostSyntaxProblem(trimmed string) string {
	if strings.ContainsAny(trimmed, " \t/") {
		return "it contains a space, tab or slash"
	}
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return "it includes a port (set port instead)"
	}
	return ""
}

// onlyUnknownDifferences reports whether every known value of plan equals
// the one in state, so the plan changes nothing unless a value not known yet
// turns out different.
func onlyUnknownDifferences(plan, state tftypes.Value) bool {
	if !plan.IsKnown() {
		return true
	}
	if plan.IsNull() || state.IsNull() || !state.IsKnown() || !plan.Type().Equal(state.Type()) {
		return plan.Equal(state)
	}
	switch plan.Type().(type) {
	case tftypes.Object, tftypes.Map:
		var p, s map[string]tftypes.Value
		if plan.As(&p) != nil || state.As(&s) != nil || len(p) != len(s) {
			return false
		}
		for k, v := range p {
			if sv, ok := s[k]; !ok || !onlyUnknownDifferences(v, sv) {
				return false
			}
		}
		return true
	case tftypes.List, tftypes.Tuple:
		var p, s []tftypes.Value
		if plan.As(&p) != nil || state.As(&s) != nil || len(p) != len(s) {
			return false
		}
		for i := range p {
			if !onlyUnknownDifferences(p[i], s[i]) {
				return false
			}
		}
		return true
	}
	return plan.Equal(state)
}

// directUpstreamWarnings flags direct_upstream on an L4 service: NetBird
// (v0.83, v0.82) stores it but does not pass it to the proxy for TCP, UDP
// and TLS services, so the target is still dialled through the embedded
// client. A cluster target is left out: NetBird requires the flag there in
// every mode (validateTargetReferences), so the warning could not be acted
// on; so is a target whose type is not known yet, which may be a cluster.
func directUpstreamWarnings(configured types.List, mode string) diag.Diagnostics {
	var diags diag.Diagnostics
	if configured.IsNull() || configured.IsUnknown() {
		return diags
	}
	for i, e := range configured.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		if tt, ok := obj.Attributes()["target_type"].(types.String); ok && (tt.IsUnknown() || tt.ValueString() == "cluster") {
			continue
		}
		opts, ok := obj.Attributes()["options"].(types.Object)
		if !ok || opts.IsNull() || opts.IsUnknown() {
			continue
		}
		if v, ok := opts.Attributes()["direct_upstream"].(types.Bool); ok && !v.IsUnknown() && v.ValueBool() {
			diags.AddAttributeWarning(path.Root("targets").AtListIndex(i).AtName("options").AtName("direct_upstream"),
				"direct_upstream has no effect in this mode",
				fmt.Sprintf("NetBird stores direct_upstream for a %q service but does not pass it to the proxy, which dials "+
					"the target through its embedded NetBird client as before. It takes effect for HTTP services only.", mode))
		}
	}
	return diags
}

// targetLocation is the server's reading of a target path: left out is "/".
func targetLocation(p types.String) string {
	if p.IsNull() || p.ValueString() == "" {
		return "/"
	}
	return p.ValueString()
}

// privateRequestProblem checks the private service an update would send,
// once the live values of unknown settings are merged in: the plan could not
// see those, and only warns about what a private = true that ignore_changes
// may keep causes. blankKept lets a blank group ID through, for a list the
// configuration leaves out of a service that is private already.
func privateRequestProblem(req api.ServiceRequest, blankKept bool) error {
	if req.Private == nil || !*req.Private {
		return nil
	}
	// validatePrivateRequirements (v0.85.2) refuses these before it stores
	// anything; the update does not send them either.
	if req.Mode != nil && *req.Mode != "" && *req.Mode != "http" {
		return providerErrorf("the service would be private in mode %q, and private services are HTTP only. Nothing was changed", string(*req.Mode))
	}
	if req.Auth != nil && req.Auth.BearerAuth != nil && req.Auth.BearerAuth.Enabled {
		return providerError("the service would be private with bearer auth (SSO) enabled, which NetBird-only access excludes. Nothing was changed")
	}
	// The server omits an empty list, so nil from a live read means none.
	if req.AccessGroups == nil || len(*req.AccessGroups) == 0 {
		return providerErrorf("the service would be private with no access groups. Nothing was changed; set access_groups")
	}
	for _, id := range *req.AccessGroups {
		if !blankKept && strings.TrimSpace(id) == "" {
			return providerErrorf("the service's access groups on the server include the blank ID %q, which no peer matches. Nothing was changed; set access_groups", id)
		}
	}
	return nil
}

// notBlank refuses a string that is empty or only whitespace.
type notBlank struct{}

func (notBlank) Description(context.Context) string         { return "must not be blank" }
func (notBlank) MarkdownDescription(context.Context) string { return "must not be blank" }

func (notBlank) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if strings.TrimSpace(req.ConfigValue.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Blank group ID",
			fmt.Sprintf("%s must not be blank, got %q.", req.Path, req.ConfigValue.ValueString()))
	}
}

// keepLiveUnknownAccess sends the live value of an access setting the plan
// leaves unknown, so the whole-service update does not drop it.
func keepLiveUnknownAccess(req *api.ServiceRequest, plan ReverseProxyServiceModel, live *api.Service) {
	if plan.Private.IsUnknown() {
		v := live.Private != nil && *live.Private
		req.Private = &v
	}
	if plan.AccessGroups.IsUnknown() {
		req.AccessGroups = live.AccessGroups
	}
}

// privateServiceProblems returns the errors the server would give for a
// private service with these values; unknown values are not checked.
func privateServiceProblems(mode types.String, groups types.List, auth types.Object, checkBlank bool) diag.Diagnostics {
	var diags diag.Diagnostics
	if !mode.IsNull() && !mode.IsUnknown() && mode.ValueString() != "http" {
		diags.AddAttributeError(path.Root("mode"), "Private services are HTTP only",
			fmt.Sprintf("private = true requires mode = \"http\", got %q. An existing service keeps its mode when mode is "+
				"left out, and the server does not change the mode of an existing service.", mode.ValueString()))
	}
	if !groups.IsNull() && !groups.IsUnknown() {
		if len(groups.Elements()) == 0 {
			diags.AddAttributeError(path.Root("access_groups"), "Access groups required",
				"private = true requires at least one group in access_groups.")
		}
		for i, v := range groups.Elements() {
			if !checkBlank {
				break
			}
			if id, ok := v.(types.String); ok && !id.IsNull() && !id.IsUnknown() && strings.TrimSpace(id.ValueString()) == "" {
				diags.AddAttributeError(path.Root("access_groups").AtListIndex(i), "Blank group ID",
					fmt.Sprintf("private = true needs real group IDs in access_groups, got %q; no peer would match it.", id.ValueString()))
			}
		}
	}
	if auth.IsNull() || auth.IsUnknown() {
		return diags
	}
	bearer, ok := auth.Attributes()["bearer_auth"].(types.Object)
	if !ok || bearer.IsNull() || bearer.IsUnknown() {
		return diags
	}
	if enabled, ok := bearer.Attributes()["enabled"].(types.Bool); ok && !enabled.IsUnknown() && enabled.ValueBool() {
		diags.AddAttributeError(path.Root("auth").AtName("bearer_auth"), "Bearer auth not allowed",
			"private = true is NetBird-only access and cannot be combined with bearer auth (SSO).")
	}
	return diags
}

func sortedCopy(v []string) []string {
	c := slices.Clone(v)
	slices.Sort(c)
	if c == nil {
		return []string{}
	}
	return c
}

func sameStrings(a, b []string) bool {
	return slices.Equal(sortedCopy(a), sortedCopy(b))
}

// serviceMetaAttrTypes are the attributes of the resource's meta.
var serviceMetaAttrTypes = map[string]attr.Type{"created_at": types.StringType}

// serviceMetaAPIToTerraform maps the part of the service's meta that stays as
// it is: created_at, which NetBird sets on create and keeps
// (preserveServiceMetadata, v0.85.2 and v0.84.1).
func serviceMetaAPIToTerraform(meta api.ServiceMeta) (types.Object, diag.Diagnostics) {
	return types.ObjectValue(serviceMetaAttrTypes, map[string]attr.Value{
		"created_at": types.StringValue(meta.CreatedAt.UTC().Format(time.RFC3339Nano)),
	})
}

// reverseProxyRequestSecrets are the user-supplied secrets a service request
// carries: the auth credentials (password, pin, header auth values) and the
// targets' custom header values (see withRequestSecrets).
func reverseProxyRequestSecrets(req api.ServiceRequest) (credentials, values []string) {
	if a := req.Auth; a != nil {
		if a.PasswordAuth != nil {
			credentials = append(credentials, a.PasswordAuth.Password)
		}
		if a.PinAuth != nil {
			credentials = append(credentials, a.PinAuth.Pin)
		}
		if a.HeaderAuths != nil {
			for _, h := range *a.HeaderAuths {
				credentials = append(credentials, h.Value)
			}
		}
	}
	if req.Targets != nil {
		for _, t := range *req.Targets {
			if t.Options != nil && t.Options.CustomHeaders != nil {
				for _, v := range *t.Options.CustomHeaders {
					values = append(values, v)
				}
			}
		}
	}
	empty := func(s string) bool { return s == "" }
	return slices.DeleteFunc(credentials, empty), slices.DeleteFunc(values, empty)
}

// withReverseProxyRequestSecrets marks the secrets a service request
// carries: its auth secrets as credentials, its custom header values as
// ordinary secrets.
func withReverseProxyRequestSecrets(ctx context.Context, req api.ServiceRequest) context.Context {
	credentials, values := reverseProxyRequestSecrets(req)
	return withRequestCredentials(withRequestSecrets(ctx, values...), credentials...)
}

// adoptOmittedHosts plans the host of each target whose type keeps a
// configured host (subnet, cluster) and whose configuration leaves it out.
//   - The current target's host when it is the same target: the one with the
//     same target_type and target_id at any position, a pair that occurs once
//     among the current targets and once in the configuration, so a target
//     moved in the list keeps its host (#221). An update then does not send
//     an empty host, which NetBird would store.
//   - With the pair repeated on either side, an update refuses the omission:
//     several targets of one cluster or subnet share it, nothing tells which
//     is which, and taking a host by position would move a backend to another
//     path.
//   - "" for any other target, as NetBird answers for no host: a host never
//     moves to another target.
//   - Unknown while a target_type or target_id not known yet may still make
//     it the same target; the final plan decides.
//
// A peer, host or domain target's host is the address NetBird looks up (#51)
// and stays as planned; an explicit host, "" included, is the configuration's.
// It returns the configured targets with those hosts in, and the hosts by
// index.
//
// ambiguous holds the "Host needed" errors of repeated pairs, at the target's
// index only; those targets plan the host unknown. They depend on the
// current targets, which a replacement does not keep, so the plan passes
// them on as in-place-only warnings and Update refuses them before writing.
func adoptOmittedHosts(ctx context.Context, configured, stored types.List, create bool) (adopted types.List, hosts map[int]types.String, ambiguous, diags diag.Diagnostics) {
	hosts = map[int]types.String{}
	if configured.IsNull() || configured.IsUnknown() {
		return configured, hosts, ambiguous, diags
	}
	var current []ReverseProxyServiceTargetModel
	if !create && !stored.IsNull() && !stored.IsUnknown() {
		diags.Append(stored.ElementsAs(ctx, &current, false)...)
		if diags.HasError() {
			return configured, hosts, ambiguous, diags
		}
	}
	// A target by type and ID, as NetBird compares IDs: by their bytes, the
	// configuration's in NFC as Terraform passes them (sameText).
	keyOf := func(targetType, targetID types.String) (string, bool) {
		if targetType.IsNull() || targetType.IsUnknown() || targetID.IsNull() || targetID.IsUnknown() {
			return "", false
		}
		return targetType.ValueString() + "\x00" + norm.NFC.String(targetID.ValueString()), true
	}
	priorCount, configCount := map[string]int{}, map[string]int{}
	currentByKey := map[string]*ReverseProxyServiceTargetModel{}
	for i, c := range current {
		if k, ok := keyOf(c.TargetType, c.TargetId); ok {
			priorCount[k]++
			currentByKey[k] = &current[i]
		}
	}
	elements := slices.Clone(configured.Elements())
	type pair struct{ targetType, targetID types.String }
	pairs := make([]pair, len(elements))
	for i, e := range elements {
		attrs := map[string]attr.Value{}
		if o, ok := e.(types.Object); ok && !o.IsNull() && !o.IsUnknown() {
			attrs = o.Attributes()
		}
		targetType, _ := attrs["target_type"].(types.String)
		targetID, _ := attrs["target_id"].(types.String)
		pairs[i] = pair{targetType, targetID}
		if k, ok := keyOf(targetType, targetID); ok {
			configCount[k]++
		}
	}
	// mayMatch reports whether two values may turn out equal: one is not
	// known yet, or both read the same.
	mayMatch := func(a, b types.String) bool {
		return a.IsUnknown() || b.IsUnknown() || sameText(a.ValueString(), b.ValueString())
	}
	// mayBeCurrent reports whether a configured pair not all known yet may
	// turn out to be a current target's. Only a subnet or cluster target
	// gets here, so the current one keeps its host too.
	mayBeCurrent := func(targetType, targetID types.String) bool {
		for _, c := range current {
			if mayMatch(targetType, c.TargetType) && mayMatch(targetID, c.TargetId) {
				return true
			}
		}
		return false
	}
	// mayRepeat reports whether the pair of target i, not all known yet
	// on one side or the other, may still repeat once known: another
	// configured target may share it, or a current pair shared by several.
	mayRepeat := func(i int) bool {
		for j, other := range pairs {
			if j == i || other.targetType.IsNull() || other.targetID.IsNull() {
				continue
			}
			if mayMatch(pairs[i].targetType, other.targetType) && mayMatch(pairs[i].targetID, other.targetID) {
				if _, known := keyOf(pairs[i].targetType, pairs[i].targetID); !known {
					return true
				}
				if _, known := keyOf(other.targetType, other.targetID); !known {
					return true
				}
			}
		}
		if _, known := keyOf(pairs[i].targetType, pairs[i].targetID); known {
			return false
		}
		for _, c := range current {
			if k, ok := keyOf(c.TargetType, c.TargetId); ok && priorCount[k] > 1 && mayMatch(pairs[i].targetType, c.TargetType) &&
				mayMatch(pairs[i].targetID, c.TargetId) {
				return true
			}
		}
		return false
	}
	for i, e := range elements {
		o, ok := e.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		attrs := o.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		targetID, _ := attrs["target_id"].(types.String)
		host, _ := attrs["host"].(types.String)
		if !host.IsNull() || targetType.IsNull() || !targetType.IsUnknown() && serverResolvesHost(targetType.ValueString()) {
			continue
		}
		planned := types.StringValue("")
		key, known := keyOf(targetType, targetID)
		switch {
		case targetType.IsUnknown():
			// Any type: a looked-up host is not known yet either.
			planned = types.StringUnknown()
		case !known:
			// A target_id not known yet may be any current target's of
			// this type.
			if !create && (mayBeCurrent(targetType, targetID) || mayRepeat(i)) {
				planned = types.StringUnknown()
			}
		case !create && (priorCount[key] > 1 || configCount[key] > 1):
			ambiguous.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("host"), "Host needed",
				"Several targets share this target's target_type and target_id, so nothing tells which current target it "+
					"is, and its host cannot be kept from the current service. Set host on each target that shares "+
					"them.")
			planned = types.StringUnknown()
		case !create && mayRepeat(i):
			// Another target's pair not known yet may repeat this one's:
			// the final plan decides.
			planned = types.StringUnknown()
		case currentByKey[key] != nil:
			// The current target with this pair, at any index (#221).
			if prior := currentByKey[key]; !prior.Host.IsNull() && !prior.Host.IsUnknown() {
				planned = prior.Host
			}
		}
		hosts[i] = planned
		attrs["host"] = planned
		obj, d := types.ObjectValue(o.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		elements[i] = obj
	}
	if diags.HasError() || len(hosts) == 0 {
		return configured, hosts, ambiguous, diags
	}
	list, d := types.ListValue(configured.ElementType(ctx), elements)
	diags.Append(d...)
	return list, hosts, ambiguous, diags
}

// planHosts writes hosts into the planned targets, by index, in one write.
func planHosts(ctx context.Context, hosts map[int]types.String, resp *resource.ModifyPlanResponse) diag.Diagnostics {
	var diags diag.Diagnostics
	var planned types.List
	diags.Append(resp.Plan.GetAttribute(ctx, path.Root("targets"), &planned)...)
	if diags.HasError() || planned.IsNull() || planned.IsUnknown() {
		return diags
	}
	elements := slices.Clone(planned.Elements())
	for i, host := range hosts {
		if i >= len(elements) {
			continue
		}
		o, ok := elements[i].(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		attrs := o.Attributes()
		attrs["host"] = host
		obj, d := types.ObjectValue(o.AttributeTypes(ctx), attrs)
		diags.Append(d...)
		elements[i] = obj
	}
	list, d := types.ListValue(planned.ElementType(ctx), elements)
	diags.Append(d...)
	if !diags.HasError() {
		diags.Append(resp.Plan.SetAttribute(ctx, path.Root("targets"), list)...)
	}
	return diags
}

// The changed-after-plan guard of netbird_reverse_proxy_service.
//
// An update replaces the whole service, so a change made on the server after
// the plan would be overwritten without the plan showing it. The guard is
// strict and compares NetBird's own API objects, never the resource's
// models, which keep stored spellings and 0 for an auto-assigned port. Before the PUT the live service, projected as
// comparedService, must be either:
//   - the service as recorded when the plan's state was written (by a
//     refresh, a create or an update: serviceReadKey), exactly: every field
//     byte by byte and every list in NetBird's order; or
//   - the request the update is about to send, projected the same way and
//     put in the shape NetBird stores it in (answeredAs): the update is then
//     already done. A field the request leaves out, or sends
//     in another spelling than NetBird answers with (2m for 2m0s, a default
//     NetBird leaves out), does not match, which refuses: a safe refusal in a
//     rare case.
//
// Anything else refuses the update, with the field paths named and never
// their values. A state without a record (written by an older provider
// version, applied with -refresh=false) refuses with a request to plan
// again with refresh, which records the service.
//
// Never compared (comparedService): the secret values NetBird answers with
// "" (a password, a PIN, a header auth's value), and what the server
// computes and the update does not send: id, meta, proxy_cluster,
// terminated, and the host of a peer, host or domain target (the address
// NetBird looks up, #51).

// serviceReadKey is the private state key of the service as NetBird last
// answered a GET for it (comparedService), recorded by Read, and by Create
// and Update when the read back is what the write stores (recordWritten):
// the service the next plan is made from. Terraform keeps every
// string of a state in NFC and 0 for an auto-assigned port, so the state
// alone cannot stand for it.
const serviceReadKey = "service_read"

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// comparedService is v, a service or a service request, as the guard
// compares it: its JSON without what the guard never compares.
func comparedService(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	for _, k := range []string{"id", "meta", "proxy_cluster", "terminated"} {
		delete(out, k)
	}
	if auth, ok := out["auth"].(map[string]any); ok {
		if pw, ok := auth["password_auth"].(map[string]any); ok {
			delete(pw, "password")
		}
		if pin, ok := auth["pin_auth"].(map[string]any); ok {
			delete(pin, "pin")
		}
		if headers, ok := auth["header_auths"].([]any); ok {
			for _, h := range headers {
				if h, ok := h.(map[string]any); ok {
					delete(h, "value")
				}
			}
		}
	}
	if targets, ok := out["targets"].([]any); ok {
		for _, t := range targets {
			if t, ok := t.(map[string]any); ok {
				if typ, _ := t["target_type"].(string); serverResolvesHost(typ) {
					delete(t, "host")
				}
			}
		}
	}
	return out, nil
}

// saveServiceRead records svc, as a GET answered it, in the private state,
// with the order of its group lists bound to state, those lists as the state
// written with it holds them (saveIDListOrder); without svc (a read back that
// failed) it removes the record, and the next update without a refresh
// refuses until one records it again.
func saveServiceRead(ctx context.Context, private privateSetter, svc *api.Service, state []idListOrder) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	var raw []byte
	if svc != nil {
		compared, err := comparedService(svc)
		if err == nil {
			raw, err = json.Marshal(compared)
		}
		if err != nil {
			var diags diag.Diagnostics
			addAPIError(&diags, "Provider error", providerError("cannot record the service in the private state"))
			return diags
		}
	}
	diags := private.SetKey(ctx, serviceReadKey, raw)
	// The order of the group lists, for the read (readInNetBirdOrder, #254);
	// the update compares the whole service with the record above.
	var lists []idListOrder
	if svc != nil {
		lists = reverseProxyServiceIDLists(svc)
	}
	return append(diags, saveIDListOrder(ctx, private, lists, state)...)
}

// reverseProxyServiceIDLists are the service's group lists NetBird keeps in
// the order given, at their attributes (#254).
func reverseProxyServiceIDLists(svc *api.Service) []idListOrder {
	var distribution []string
	if svc.Auth.BearerAuth != nil {
		distribution = idsOf(svc.Auth.BearerAuth.DistributionGroups)
	}
	return []idListOrder{
		{path.Root("access_groups"), idsOf(svc.AccessGroups)},
		{path.Root("auth").AtName("bearer_auth").AtName("distribution_groups"), distribution},
	}
}

// reverseProxyServiceStateIDLists are reverseProxyServiceIDLists as m
// holds them.
func reverseProxyServiceStateIDLists(ctx context.Context, m *ReverseProxyServiceModel) []idListOrder {
	return reverseProxyServicePriorIDLists(ctx, m.AccessGroups, m.Auth)
}

// serviceListOrder is the record of the order of the service's group lists
// (idListOrderFor, bound to prior, the lists the state holds), where an
// entry whose recorded order is not
// the one the record of the service, read, holds is not bound: an older
// provider version that kept the state's order refreshes the record of the
// service, not that of the lists, and such a record describes an earlier
// NetBird order. Without a record of the service, no entry is bound.
func serviceListOrder(ctx context.Context, private privateGetter, read map[string]any, prior []idListOrder) (map[string]idListMark, diag.Diagnostics) {
	record, diags := idListOrderFor(ctx, private, prior)
	inRead := map[string]string{}
	for _, l := range serviceReadIDLists(read) {
		inRead[l.at.String()] = idListDigest(l.ids)
	}
	for at, m := range record {
		if digest, ok := inRead[at]; read == nil || !ok || digest != m.netbird {
			m.bound = false
			record[at] = m
		}
	}
	return record, diags
}

// serviceReadIDLists are reverseProxyServiceIDLists of read, the service as
// the private state records it (comparedService); a list it does not hold is
// empty.
func serviceReadIDLists(read map[string]any) []idListOrder {
	ids := func(names ...string) []string {
		var v any = read
		for _, n := range names {
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[n]
		}
		items, _ := v.([]any)
		out := make([]string, 0, len(items))
		for _, item := range items {
			s, _ := item.(string)
			out = append(out, s)
		}
		return out
	}
	return []idListOrder{
		{path.Root("access_groups"), ids("access_groups")},
		{path.Root("auth").AtName("bearer_auth").AtName("distribution_groups"), ids("auth", "bearer_auth", "distribution_groups")},
	}
}

// reverseProxyServicePriorIDLists are reverseProxyServiceIDLists as the
// state holds them.
func reverseProxyServicePriorIDLists(ctx context.Context, access types.List, auth types.Object) []idListOrder {
	return []idListOrder{
		{path.Root("access_groups"), listIDs(ctx, access)},
		{path.Root("auth").AtName("bearer_auth").AtName("distribution_groups"), listIDs(ctx, objectListAttr(auth, "bearer_auth", "distribution_groups"))},
	}
}

// readServiceListsInNetBirdOrder is readInNetBirdOrder for the service: it
// clears the prior value of each group list the record does not back, the
// bearer auth's distribution groups inside auth included, so the mapping
// takes NetBird's order.
func readServiceListsInNetBirdOrder(ctx context.Context, private privateGetter, svc *api.Service, data *ReverseProxyServiceModel) diag.Diagnostics {
	read, diags := serviceReadOf(ctx, private)
	record, d := serviceListOrder(ctx, private, read, reverseProxyServiceStateIDLists(ctx, data))
	diags.Append(d...)
	inOrder := idListsOutsideRecord(record, reverseProxyServiceIDLists(svc))
	if inOrder["access_groups"] {
		data.AccessGroups = types.ListNull(types.StringType)
	}
	if inOrder["auth.bearer_auth.distribution_groups"] {
		auth, d := withNestedListNull(ctx, data.Auth, "bearer_auth", "distribution_groups")
		diags.Append(d...)
		data.Auth = auth
	}
	return diags
}

// withNestedListNull is obj with the list at the attribute path names set
// to null; obj as it is when a step is null, unknown or not an object.
func withNestedListNull(ctx context.Context, obj types.Object, names ...string) (types.Object, diag.Diagnostics) {
	if obj.IsNull() || obj.IsUnknown() || len(names) == 0 {
		return obj, nil
	}
	attrs := maps.Clone(obj.Attributes())
	v, ok := attrs[names[0]]
	if !ok {
		return obj, nil
	}
	var diags diag.Diagnostics
	if len(names) == 1 {
		l, ok := v.(types.List)
		if !ok {
			return obj, nil
		}
		attrs[names[0]] = types.ListNull(l.ElementType(ctx))
	} else {
		inner, ok := v.(types.Object)
		if !ok {
			return obj, nil
		}
		inner, d := withNestedListNull(ctx, inner, names[1:]...)
		diags.Append(d...)
		attrs[names[0]] = inner
	}
	out, d := types.ObjectValue(obj.AttributeTypes(ctx), attrs)
	diags.Append(d...)
	return out, diags
}

// serviceReadOf is the service the private state records, nil when it holds
// none or one it cannot read.
func serviceReadOf(ctx context.Context, private privateGetter) (map[string]any, diag.Diagnostics) {
	if isNilPrivate(private) {
		return nil, nil
	}
	raw, diags := private.GetKey(ctx, serviceReadKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, diags
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var read map[string]any
	if err := dec.Decode(&read); err != nil {
		return nil, diags
	}
	return read, diags
}

// serviceChangedAfterPlan lists the compared fields of the live service that
// differ from the recorded one, nil when there are none or the live service
// already is what req, the request about to be sent, writes, which applied
// reports.
func serviceChangedAfterPlan(read map[string]any, req api.ServiceRequest, live *api.Service) (changed []string, applied bool, err error) {
	now, err := comparedService(live)
	if err != nil {
		return nil, false, err
	}
	readChanges("", read, now, &changed)
	if len(changed) == 0 {
		return nil, false, nil
	}
	sent, err := comparedService(req)
	if err != nil {
		return nil, false, err
	}
	// A port left out or 0 keeps the current port and its assignment, which
	// the record holds; an omitted access_action is not filled in, so it
	// never counts as applied, and values are compared as sent.
	answeredAs(sent, map[string]any{"listen_port": read["listen_port"], "port_auto_assigned": read["port_auto_assigned"]}, false)
	var rest []string
	readChanges("", sent, now, &rest)
	if len(rest) == 0 {
		return nil, true, nil
	}
	return changed, false, nil
}

// answeredAs puts sent, a request projected as comparedService, in the shape
// NetBird v0.85.2 stores it in and answers a GET with, line by line after:
//   - the handler (manager/api.go createService, updateService):
//     Service.FromAPIRequest with targetsFromAPI, targetOptionsFromAPI,
//     authFromAPI and restrictionsFromAPI, then Service.Validate (the mode
//     defaults to http, an L4 target is always enabled,
//     normalizeCountryList upper-cases the countries);
//   - the manager (manager/manager.go): preserveTargetAccessActions and
//     preserveListenPort on an update, ensureL4Port on both;
//   - the store, which keeps the auth and the access restrictions as JSON
//     with omitempty lists, so an empty bearer distribution_groups is read
//     back as null;
//   - Service.ToAPIResponse with targetOptionsToAPI and restrictionsToAPI
//     (service/service.go).
//
// What NetBird keeps or assigns comes from kept, a projected service: the
// listen port and its assignment when sent leaves the port out or sends 0,
// and the access_action of a target that leaves it out (by index). A value
// kept does not hold is left out, so it does not match.
//
// respell writes the values NetBird parses in the spelling it stores them in
// (a duration as time.Duration.String, a country in upper case); without it
// they stay as sent, so a value in another spelling does not match.
func answeredAs(sent, kept map[string]any, respell bool) {
	str := func(v any) string { s, _ := v.(string); return s }
	list := func(v any) []any { l, _ := v.([]any); return l }
	boolean := func(v any) bool { b, _ := v.(bool); return b }

	// FromAPIRequest: a nil mode, pass_host_header, rewrite_redirects or
	// private keeps the zero value; Validate defaults the mode to http.
	if str(sent["mode"]) == "" {
		sent["mode"] = "http"
	}
	mode := str(sent["mode"])
	for _, k := range []string{"pass_host_header", "rewrite_redirects", "private"} {
		sent[k] = boolean(sent[k])
	}
	// ToAPIResponse: access_groups only when there are any.
	if len(list(sent["access_groups"])) == 0 {
		delete(sent, "access_groups")
	}

	// ensureL4Port and preserveListenPort: a port sent is stored as it is
	// and not auto-assigned; without one the current or an assigned port.
	if p, ok := sent["listen_port"].(json.Number); ok && p.String() != "0" {
		sent["port_auto_assigned"] = false
	} else {
		sent["listen_port"], sent["port_auto_assigned"] = kept["listen_port"], kept["port_auto_assigned"]
	}

	// authFromAPI and ToAPIResponse: auth is always an object; link_auth is
	// not stored; password and PIN answer with enabled only (the secrets are
	// not compared); a bearer with its groups only when there are any (null
	// otherwise, read back from the store); header auths only when there are
	// any, with enabled and header.
	in, _ := sent["auth"].(map[string]any)
	auth := map[string]any{}
	for _, k := range []string{"password_auth", "pin_auth"} {
		if a, ok := in[k].(map[string]any); ok {
			auth[k] = map[string]any{"enabled": boolean(a["enabled"])}
		}
	}
	if b, ok := in["bearer_auth"].(map[string]any); ok {
		bearer := map[string]any{"enabled": boolean(b["enabled"])}
		if groups := list(b["distribution_groups"]); len(groups) > 0 {
			bearer["distribution_groups"] = groups
		}
		auth["bearer_auth"] = bearer
	}
	if headers := list(in["header_auths"]); len(headers) > 0 {
		out := make([]any, 0, len(headers))
		for _, h := range headers {
			h, _ := h.(map[string]any)
			out = append(out, map[string]any{"enabled": boolean(h["enabled"]), "header": str(h["header"])})
		}
		auth["header_auths"] = out
	}
	sent["auth"] = auth

	// restrictionsFromAPI and restrictionsToAPI: only the lists that hold
	// entries and a mode that is set, and nothing when none is.
	if r, ok := sent["access_restrictions"].(map[string]any); ok {
		out := map[string]any{}
		for _, k := range []string{"allowed_cidrs", "blocked_cidrs", "allowed_countries", "blocked_countries"} {
			entries := list(r[k])
			if len(entries) == 0 {
				continue
			}
			if respell && strings.HasSuffix(k, "_countries") {
				upper := make([]any, len(entries))
				for i, e := range entries {
					upper[i] = strings.ToUpper(str(e))
				}
				entries = upper
			}
			out[k] = entries
		}
		if m := str(r["crowdsec_mode"]); m != "" {
			out["crowdsec_mode"] = m
		}
		if len(out) > 0 {
			sent["access_restrictions"] = out
		} else {
			delete(sent, "access_restrictions")
		}
	}

	keptTargets := list(kept["targets"])
	targets := list(sent["targets"])
	for i, t := range targets {
		in, _ := t.(map[string]any)
		target := map[string]any{
			"port":        in["port"],
			"protocol":    str(in["protocol"]),
			"target_id":   str(in["target_id"]),
			"target_type": str(in["target_type"]),
			// validateL4Target: an L4 target is always enabled.
			"enabled": boolean(in["enabled"]) || mode == "tcp" || mode == "udp" || mode == "tls",
		}
		if p, ok := in["path"]; ok {
			target["path"] = p
		}
		// comparedService leaves out the host NetBird looks up; any other
		// host is stored as sent, "" when there is none.
		if !serverResolvesHost(str(in["target_type"])) {
			target["host"] = str(in["host"])
		}
		// targetsFromAPI and preserveTargetAccessActions: an action sent is
		// stored; one left out is what NetBird keeps.
		if a, ok := in["access_action"]; ok {
			target["access_action"] = a
		} else if i < len(keptTargets) {
			if k, ok := keptTargets[i].(map[string]any)["access_action"]; ok {
				target["access_action"] = k
			}
		}
		// targetOptionsToAPI, with proxy_protocol from ToAPIResponse: only
		// the options set, always as an object.
		o, _ := in["options"].(map[string]any)
		opts := map[string]any{}
		for _, k := range []string{"skip_tls_verify", "direct_upstream", "proxy_protocol"} {
			if boolean(o[k]) {
				opts[k] = true
			}
		}
		for _, k := range []string{"request_timeout", "session_idle_timeout"} {
			v := str(o[k])
			d, err := time.ParseDuration(v)
			switch {
			case v == "" || (err == nil && d == 0):
			case respell && err == nil:
				opts[k] = d.String()
			default:
				opts[k] = v
			}
		}
		if v := str(o["path_rewrite"]); v != "" {
			opts["path_rewrite"] = v
		}
		if h, ok := o["custom_headers"].(map[string]any); ok && len(h) > 0 {
			opts["custom_headers"] = h
		}
		target["options"] = opts
		targets[i] = target
	}
}

// readChanges adds the paths at which was and now differ: maps by key, lists
// by index in their order. Custom headers compare as a whole, so that no
// header name is shown.
func readChanges(p string, was, now any, changed *[]string) {
	at := func(name string) string {
		if p == "" {
			return name
		}
		return p + "." + name
	}
	switch w := was.(type) {
	case map[string]any:
		n, ok := now.(map[string]any)
		if !ok || strings.HasSuffix(p, "custom_headers") {
			if !reflect.DeepEqual(was, now) {
				*changed = append(*changed, p)
			}
			return
		}
		for _, k := range unionKeys(w, n) {
			readChanges(at(k), w[k], n[k], changed)
		}
	case []any:
		n, ok := now.([]any)
		if !ok || len(n) != len(w) {
			*changed = append(*changed, p)
			return
		}
		for i := range w {
			readChanges(fmt.Sprintf("%s[%d]", p, i), w[i], n[i], changed)
		}
	default:
		if !reflect.DeepEqual(was, now) {
			*changed = append(*changed, p)
		}
	}
}

// unionKeys are the keys of the maps, sorted.
func unionKeys[V any](maps ...map[string]V) []string {
	var keys []string
	for _, m := range maps {
		for k := range m {
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

// notNFCWarnings warns about each value of data, as NetBird returned it, that
// NetBird uses by its bytes and holds in another Unicode form than NFC: the
// domain, a target's path and host, and its custom headers.
func notNFCWarnings(ctx context.Context, data ReverseProxyServiceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	warn := func(p path.Path, values ...string) {
		for _, s := range values {
			if norm.NFC.String(s) != s {
				diags.AddAttributeWarning(p, "Value not in Unicode normal form C",
					"NetBird holds this value in another Unicode form than NFC (normal form C), and uses it by its "+
						"bytes. Terraform keeps every string in NFC, so the state shows it in NFC, and the next update "+
						"of this service writes it in NFC. Set it in NFC in NetBird, or let the next update do so.")
				return
			}
		}
	}
	warn(path.Root("domain"), data.Domain.ValueString())
	var targets []ReverseProxyServiceTargetModel
	if !data.Targets.IsNull() && !data.Targets.IsUnknown() {
		diags.Append(data.Targets.ElementsAs(ctx, &targets, false)...)
	}
	for i, t := range targets {
		at := path.Root("targets").AtListIndex(i)
		warn(at.AtName("path"), t.Path.ValueString())
		warn(at.AtName("host"), t.Host.ValueString())
		var opts ReverseProxyTargetOptionsModel
		if t.Options.IsNull() || t.Options.IsUnknown() || t.Options.As(ctx, &opts, basetypes.ObjectAsOptions{}).HasError() {
			continue
		}
		var headers []string
		for k, v := range opts.CustomHeaders.Elements() {
			if s, ok := v.(types.String); ok {
				headers = append(headers, k, s.ValueString())
			}
		}
		warn(at.AtName("options").AtName("custom_headers"), headers...)
	}
	return diags
}

// unknownKeptHosts refuses, before a write, a target whose host NetBird keeps
// (subnet, cluster) while the plan holds it unknown: the request would leave
// it out and NetBird would store none. The final plan decides every such
// host once target_type and target_id are known (adoptOmittedHosts), so this
// only catches one still not known then.
func unknownKeptHosts(targets types.List) diag.Diagnostics {
	var diags diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() {
		return diags
	}
	for i, e := range targets.Elements() {
		o, ok := e.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		attrs := o.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		host, _ := attrs["host"].(types.String)
		if host.IsUnknown() && !targetType.IsUnknown() && !serverResolvesHost(targetType.ValueString()) {
			diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("host"), "Host not known",
				"This target keeps its configured host, but the plan did not know it, so the request would leave it out and "+
					"NetBird would store none. Nothing was changed. Set host, or plan again now that the target_type is known.")
		}
	}
	return diags
}

// withUnknownHostsOmitted is the planned targets with each host the final
// plan leaves unknown as left out: those are the hosts the plan could not
// adopt. A known planned host, configured or kept by ignore_changes, is the
// target's own and never ambiguous.
func withUnknownHostsOmitted(ctx context.Context, planned types.List) types.List {
	if planned.IsNull() || planned.IsUnknown() {
		return planned
	}
	elements := slices.Clone(planned.Elements())
	for i, e := range elements {
		o, ok := e.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		attrs := o.Attributes()
		if host, _ := attrs["host"].(types.String); !host.IsUnknown() {
			continue
		}
		attrs["host"] = types.StringNull()
		if obj, d := types.ObjectValue(o.AttributeTypes(ctx), attrs); !d.HasError() {
			elements[i] = obj
		}
	}
	list, d := types.ListValue(planned.ElementType(ctx), elements)
	if d.HasError() {
		return planned
	}
	return list
}

// isNilPrivate reports whether a request or response carries no private
// state, as when a test calls the resource directly.
func isNilPrivate(private any) bool {
	v := reflect.ValueOf(private)
	return !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil()
}
