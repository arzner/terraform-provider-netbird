package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

var _ datasource.DataSource = &ReverseProxyServiceDataSource{}

// NewReverseProxyServiceDataSource creates a new reverse proxy service data source.
func NewReverseProxyServiceDataSource() datasource.DataSource {
	return &ReverseProxyServiceDataSource{}
}

// ReverseProxyServiceDataSource defines the data source implementation.
type ReverseProxyServiceDataSource struct {
	client *netbird.Client
}

// ReverseProxyServiceDataSourceModel describes the data source model.
type ReverseProxyServiceDataSourceModel struct {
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

func (d *ReverseProxyServiceDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_reverse_proxy_service"
}

func (d *ReverseProxyServiceDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Look up a reverse proxy service by ID, name, or domain.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Service ID",
				Optional:            true,
				Computed:            true,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Service name",
				Optional:            true,
				Computed:            true,
			},
			"domain": schema.StringAttribute{
				MarkdownDescription: "Domain for the service",
				Optional:            true,
				Computed:            true,
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "Service mode: \"http\" for L7 reverse proxy, \"tcp\"/\"udp\"/\"tls\" for L4 passthrough",
				Computed:            true,
			},
			"listen_port": schema.Int64Attribute{
				MarkdownDescription: "Port the proxy listens on (L4/TLS only)",
				Computed:            true,
			},
			"port_auto_assigned": schema.BoolAttribute{
				MarkdownDescription: "Whether the listen port was auto-assigned by the server",
				Computed:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the service is enabled",
				Computed:            true,
			},
			"pass_host_header": schema.BoolAttribute{
				MarkdownDescription: "When true, the original client Host header is passed through to the backend",
				Computed:            true,
			},
			"rewrite_redirects": schema.BoolAttribute{
				MarkdownDescription: "When true, Location headers in backend responses are rewritten to replace the backend address with the public-facing domain",
				Computed:            true,
			},
			"proxy_cluster": schema.StringAttribute{
				MarkdownDescription: "The proxy cluster handling this service",
				Computed:            true,
			},
			"private": schema.BoolAttribute{
				MarkdownDescription: "Whether the service is reachable only over the NetBird tunnel",
				Computed:            true,
			},
			"access_groups": schema.ListAttribute{
				MarkdownDescription: "Group IDs whose peers may reach the private service",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"targets": schema.ListNestedAttribute{
				MarkdownDescription: "List of target backends for this service",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"target_id": schema.StringAttribute{
							MarkdownDescription: "Target ID: the peer ID, the network resource ID, or for a `cluster` target the proxy cluster's address (not dialled: the destination is `host` and `port`)",
							Computed:            true,
						},
						"target_type": schema.StringAttribute{
							MarkdownDescription: "Target type: `peer`, `host`, `domain`, `subnet` or `cluster` (a proxy cluster, `target_id` its address)",
							Computed:            true,
						},
						"host": schema.StringAttribute{
							MarkdownDescription: "Backend host: the configured one of a `subnet` or `cluster` target, and for a `peer`, `host` or `domain` target the address NetBird looks up and uses (the peer's NetBird IP, the network resource's address or domain).",
							Computed:            true,
						},
						"port": schema.Int64Attribute{
							MarkdownDescription: "Backend port for this target",
							Computed:            true,
						},
						"protocol": schema.StringAttribute{
							MarkdownDescription: "Protocol to use when connecting to the backend (http, https for HTTP mode; tcp, udp for L4 mode)",
							Computed:            true,
						},
						"path": schema.StringAttribute{
							MarkdownDescription: "URL path prefix for this target",
							Computed:            true,
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Whether this target is enabled",
							Computed:            true,
						},
						"access_action": schema.StringAttribute{
							MarkdownDescription: "Access action once this target's path prefix is selected: inherit, bypass or block",
							Computed:            true,
						},
						"options": schema.SingleNestedAttribute{
							MarkdownDescription: "Per-target options",
							Computed:            true,
							Attributes: map[string]schema.Attribute{
								"skip_tls_verify": schema.BoolAttribute{
									MarkdownDescription: "Skip TLS certificate verification for this backend (HTTPS targets only)",
									Computed:            true,
								},
								"request_timeout": schema.StringAttribute{
									MarkdownDescription: "Per-target response timeout as a Go duration string",
									Computed:            true,
								},
								"path_rewrite": schema.StringAttribute{
									MarkdownDescription: "Controls how the request path is rewritten before forwarding (HTTP only)",
									Computed:            true,
								},
								"custom_headers": schema.MapAttribute{
									MarkdownDescription: "Extra headers sent to the backend (HTTP only). Marked sensitive since values commonly carry credentials, e.g. an `Authorization` header.",
									Computed:            true,
									ElementType:         types.StringType,
									Sensitive:           true,
								},
								"proxy_protocol": schema.BoolAttribute{
									MarkdownDescription: "Send PROXY Protocol v2 header to this backend (TCP/TLS only)",
									Computed:            true,
								},
								"session_idle_timeout": schema.StringAttribute{
									MarkdownDescription: "Idle timeout before a UDP session is reaped (UDP only)",
									Computed:            true,
								},
								"direct_upstream": schema.BoolAttribute{
									MarkdownDescription: "Whether the target is set to be dialed through the proxy host's network instead of its embedded NetBird client (honoured for HTTP services only: NetBird stores it but does not apply it for TCP, UDP and TLS services, including cluster targets, which must set it in every mode)",
									Computed:            true,
								},
							},
						},
					},
				},
			},
			"auth": schema.SingleNestedAttribute{
				MarkdownDescription: "Authentication configuration",
				Computed:            true,
				Attributes: map[string]schema.Attribute{
					"password_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Password authentication",
						Computed:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Computed: true,
							},
							"password": schema.StringAttribute{
								MarkdownDescription: "Always null: the API does not return it. Whether the method is on is in `enabled`.",
								Computed:            true,
								Sensitive:           true,
							},
						},
					},
					"pin_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "PIN authentication",
						Computed:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Computed: true,
							},
							"pin": schema.StringAttribute{
								MarkdownDescription: "Always null: the API does not return it. Whether the method is on is in `enabled`.",
								Computed:            true,
								Sensitive:           true,
							},
						},
					},
					"bearer_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Bearer token authentication",
						Computed:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Computed: true,
							},
							"distribution_groups": schema.ListAttribute{
								MarkdownDescription: "List of group IDs that can use bearer auth",
								Computed:            true,
								ElementType:         types.StringType,
							},
						},
					},
					"link_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Link authentication",
						Computed:            true,
						Attributes: map[string]schema.Attribute{
							"enabled": schema.BoolAttribute{
								Computed: true,
							},
						},
					},
					"header_auths": schema.ListNestedAttribute{
						MarkdownDescription: "Static header-value authentication rules",
						Computed:            true,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"enabled": schema.BoolAttribute{
									Computed: true,
								},
								"header": schema.StringAttribute{
									MarkdownDescription: "HTTP header name to check",
									Computed:            true,
								},
								"value": schema.StringAttribute{
									MarkdownDescription: "Expected header value",
									Computed:            true,
									Sensitive:           true,
								},
							},
						},
					},
				},
			},
			"meta": schema.SingleNestedAttribute{
				MarkdownDescription: "What NetBird reports about the service.",
				Computed:            true,
				Attributes: map[string]schema.Attribute{
					"created_at": schema.StringAttribute{
						MarkdownDescription: "When the service was created (RFC 3339).",
						Computed:            true,
					},
					"certificate_issued_at": schema.StringAttribute{
						MarkdownDescription: "When the proxy's certificate for the domain was issued (RFC 3339); null until it is.",
						Computed:            true,
					},
					"status": schema.StringAttribute{
						MarkdownDescription: "The service's status as the proxy reports it: `pending`, `active`, `certificate_pending`, " +
							"`certificate_failed`, `tunnel_not_created` or `error`.",
						Computed: true,
					},
				},
			},
			"terminated": schema.BoolAttribute{
				MarkdownDescription: "Whether NetBird terminated the service (for a breach of its terms of service).",
				Computed:            true,
			},
			"access_restrictions": schema.SingleNestedAttribute{
				MarkdownDescription: "Connection-level access restrictions based on IP or geography",
				Computed:            true,
				Attributes: map[string]schema.Attribute{
					"allowed_cidrs": schema.ListAttribute{
						MarkdownDescription: "CIDR allowlist",
						Computed:            true,
						ElementType:         types.StringType,
					},
					"blocked_cidrs": schema.ListAttribute{
						MarkdownDescription: "CIDR blocklist",
						Computed:            true,
						ElementType:         types.StringType,
					},
					"allowed_countries": schema.ListAttribute{
						MarkdownDescription: "ISO 3166-1 alpha-2 country codes to allow",
						Computed:            true,
						ElementType:         types.StringType,
					},
					"blocked_countries": schema.ListAttribute{
						MarkdownDescription: "ISO 3166-1 alpha-2 country codes to block",
						Computed:            true,
						ElementType:         types.StringType,
					},
					"crowdsec_mode": schema.StringAttribute{
						MarkdownDescription: "CrowdSec IP reputation mode: off, enforce or observe",
						Computed:            true,
					},
				},
			},
		},
	}
}

func (d *ReverseProxyServiceDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	d.client = client
}

func (d *ReverseProxyServiceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data ReverseProxyServiceDataSourceModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if knownCount(data.Id, data.Name, data.Domain) == 0 {
		resp.Diagnostics.AddError("Missing filter", "At least one filter attribute must be specified (id, name, or domain).")
		return
	}

	services, err := d.client.ReverseProxyServices.List(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error listing reverse proxy services", err)
		return
	}

	var match *ReverseProxyServiceModel
	var matched api.Service
	for _, svc := range services {
		score := matchString(svc.Id, data.Id) +
			matchString(svc.Name, data.Name) +
			matchString(svc.Domain, data.Domain)

		if score > 0 {
			if match != nil {
				resp.Diagnostics.AddError("Multiple matches", "More than one reverse proxy service matched the given filters. Please refine your query.")
				return
			}
			var m ReverseProxyServiceModel
			// The access restriction lists sorted: a data source has no
			// prior order to keep, and an index keeps its meaning sorted.
			resp.Diagnostics.Append(reverseProxyServiceAPIToTerraformOrdered(ctx, &svc, &m, sortedList)...)
			if resp.Diagnostics.HasError() {
				return
			}
			match = &m
			matched = svc
		}
	}

	if match == nil {
		resp.Diagnostics.AddError("Not found", "No reverse proxy service matched the given filters.")
		return
	}

	result := ReverseProxyServiceDataSourceModel{
		Id:                 match.Id,
		Name:               match.Name,
		Domain:             match.Domain,
		Mode:               match.Mode,
		ListenPort:         match.ListenPort,
		PortAutoAssigned:   match.PortAutoAssigned,
		Enabled:            match.Enabled,
		PassHostHeader:     match.PassHostHeader,
		RewriteRedirects:   match.RewriteRedirects,
		ProxyCluster:       match.ProxyCluster,
		Private:            match.Private,
		AccessGroups:       match.AccessGroups,
		Targets:            match.Targets,
		AccessRestrictions: match.AccessRestrictions,
		Terminated:         match.Terminated,
	}
	// The resource's auth has write-only attributes the data source lacks.
	auth, authDiags := withoutWriteOnlyAttrs(match.Auth)
	resp.Diagnostics.Append(authDiags...)
	if obj, ok := auth.(types.Object); ok {
		result.Auth = obj
	}
	// The full meta, read now: status and certificate_issued_at change as
	// the proxy reports, so the resource leaves them out.
	meta, metaDiags := serviceMetaDataSourceAPIToTerraform(matched.Meta)
	resp.Diagnostics.Append(metaDiags...)
	result.Meta = meta
	// The resource keeps the server's order; a data source has no prior
	// order to keep, and an index into the list keeps its meaning sorted.
	resp.Diagnostics.Append(keepSorted(ctx, map[*types.List]types.List{&result.AccessGroups: types.ListNull(types.StringType)})...)
	var sortDiags diag.Diagnostics
	result.Auth, sortDiags = keepSortedIn(ctx, result.Auth, "bearer_auth", "distribution_groups")
	resp.Diagnostics.Append(sortDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &result)...)
}

// serviceMetaDataSourceAPIToTerraform maps the service's whole meta;
// certificate_issued_at is null until the certificate is issued.
func serviceMetaDataSourceAPIToTerraform(meta api.ServiceMeta) (types.Object, diag.Diagnostics) {
	issued := types.StringNull()
	if meta.CertificateIssuedAt != nil {
		issued = types.StringValue(meta.CertificateIssuedAt.UTC().Format(time.RFC3339Nano))
	}
	return types.ObjectValue(map[string]attr.Type{
		"created_at":            types.StringType,
		"certificate_issued_at": types.StringType,
		"status":                types.StringType,
	}, map[string]attr.Value{
		"created_at":            types.StringValue(meta.CreatedAt.UTC().Format(time.RFC3339Nano)),
		"certificate_issued_at": issued,
		"status":                types.StringValue(string(meta.Status)),
	})
}
