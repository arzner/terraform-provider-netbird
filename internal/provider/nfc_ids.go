// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"golang.org/x/text/unicode/norm"
)

// NewProtocol6Server serves the provider and refuses a result whose IDs are
// not in Unicode normal form C (NFC). Terraform keeps every string in NFC,
// so an ID in another form would be stored as another ID: one that refers to
// no object, or to the object whose ID it happens to spell. NetBird keeps IDs
// as they come; most it makes itself (xid, uuid, always ASCII), but a
// regular user's ID is the identity provider's user-ID claim and an
// integration group's ID comes from the integration (#117).
//
// The check is made once, on what a resource, data source or ephemeral
// resource hands to Terraform (see nfcIDServer), not per resource and not on
// every answer of the API: a list the provider filters may hold objects that
// never reach the state. Which attributes hold IDs is declared in
// idAttributes.
func NewProtocol6Server(p func() provider.Provider) func() tfprotov6.ProviderServer {
	return func() tfprotov6.ProviderServer {
		return &nfcIDServer{ProviderServer: providerserver.NewProtocol6(p())()}
	}
}

// nfcIDServer is the framework's server with the IDs of every result it
// returns checked: the state of a resource read, created, updated or
// imported, of a data source read, and an ephemeral resource's result. A
// plan holds what the configuration and the state hold, which are NFC
// already. A result it refuses never reaches Terraform (see refuse).
type nfcIDServer struct {
	tfprotov6.ProviderServer

	mu      sync.Mutex
	schemas map[string]tftypes.Type // by kind and type name, once read whole
}

// errNoSchema is the failure to learn a type to check a result against. The
// result is refused: one that cannot be checked is not let through.
var errNoSchema = errors.New("the provider could not read its own schema to check the IDs of the result")

// typeOf returns the schema type of a resource, data source or ephemeral
// resource. The schemas are read until a read succeeds, then kept.
func (s *nfcIDServer) typeOf(ctx context.Context, kind, typeName string) (tftypes.Type, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.schemas == nil {
		resp, err := s.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
		if err != nil || resp == nil {
			return nil, errNoSchema
		}
		for _, d := range resp.Diagnostics {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				return nil, errNoSchema
			}
		}
		schemas := map[string]tftypes.Type{}
		for name, sch := range resp.ResourceSchemas {
			schemas["resource "+name] = sch.ValueType()
		}
		for name, sch := range resp.DataSourceSchemas {
			schemas["data source "+name] = sch.ValueType()
		}
		for name, sch := range resp.EphemeralResourceSchemas {
			schemas["ephemeral resource "+name] = sch.ValueType()
		}
		identities, err := s.GetResourceIdentitySchemas(ctx, &tfprotov6.GetResourceIdentitySchemasRequest{})
		if err != nil || identities == nil {
			return nil, errNoSchema
		}
		for _, d := range identities.Diagnostics {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				return nil, errNoSchema
			}
		}
		for name, sch := range identities.IdentitySchemas {
			schemas["resource identity "+name] = sch.ValueType()
		}
		s.schemas = schemas
	}
	typ, ok := s.schemas[kind+" "+typeName]
	if !ok {
		return nil, fmt.Errorf("%w: the %s %s is not in it", errNoSchema, kind, typeName)
	}
	return typ, nil
}

// check returns the diagnostics of a result, none when its IDs are all in
// NFC or it is null. A result that cannot be checked is refused too.
func (s *nfcIDServer) check(ctx context.Context, kind, typeName string, result *tfprotov6.DynamicValue, created bool) []*tfprotov6.Diagnostic {
	if result == nil {
		return nil
	}
	typ, err := s.typeOf(ctx, kind, typeName)
	if err != nil {
		return []*tfprotov6.Diagnostic{uncheckedResult(kind, typeName, "the provider could not read its schema")}
	}
	value, err := result.Unmarshal(typ)
	if err != nil {
		// The decoder's error is not shown: it can quote a map key, an ID.
		return []*tfprotov6.Diagnostic{uncheckedResult(kind, typeName, "the result does not decode against its schema")}
	}
	if value.IsNull() {
		return nil
	}
	var out []*tfprotov6.Diagnostic
	for _, path := range nonNFCIDs(registryName(kind, typeName), value) {
		out = append(out, nonNFCDiagnostic(kind, typeName, path, created))
	}
	return out
}

// registryName is the name a result's paths start with in idAttributes: the
// type name, and for a resource identity the type name with "#identity".
func registryName(kind, typeName string) string {
	if kind == "resource identity" {
		return typeName + "#identity"
	}
	return typeName
}

// identityData is the value of an identity, if any.
func identityData(identity *tfprotov6.ResourceIdentityData) *tfprotov6.DynamicValue {
	if identity == nil {
		return nil
	}
	return identity.IdentityData
}

// isNull reports whether a state is absent or null, as the prior state of a
// create is.
func isNull(state *tfprotov6.DynamicValue, typ tftypes.Type) bool {
	if state == nil {
		return true
	}
	v, err := state.Unmarshal(typ)
	return err == nil && v.IsNull()
}

func (s *nfcIDServer) ReadResource(ctx context.Context, req *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	resp, err := s.ProviderServer.ReadResource(ctx, req)
	if err == nil && resp != nil {
		diags := s.check(ctx, "resource", req.TypeName, resp.NewState, false)
		diags = append(diags, s.check(ctx, "resource identity", req.TypeName, identityData(resp.NewIdentity), false)...)
		if len(diags) > 0 {
			// Nothing new reaches the state: it keeps what it held.
			resp.NewState, resp.NewIdentity = req.CurrentState, req.CurrentIdentity
			resp.Diagnostics = append(resp.Diagnostics, diags...)
		}
	}
	return resp, err
}

func (s *nfcIDServer) ApplyResourceChange(ctx context.Context, req *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	resp, err := s.ProviderServer.ApplyResourceChange(ctx, req)
	if err != nil || resp == nil {
		return resp, err
	}
	typ, _ := s.typeOf(ctx, "resource", req.TypeName)
	// Without a type, a prior state that is there cannot be read; only one
	// that is absent is known to be a create.
	created := req.PriorState == nil || typ != nil && isNull(req.PriorState, typ)
	diags := s.check(ctx, "resource", req.TypeName, resp.NewState, created)
	diags = append(diags, s.check(ctx, "resource identity", req.TypeName, identityData(resp.NewIdentity), created)...)
	if len(diags) > 0 {
		// Terraform keeps the state of a failed apply: a created object would
		// be kept under its altered ID, tainted, and its replacement would
		// delete whatever that ID names. So a create leaves no state (the
		// object is left for the user to remove in NetBird), and an update
		// leaves the state it had.
		// The request's prior state is null for a create, or absent: it is
		// handed back as it came, never encoded anew (the type may be unknown).
		resp.NewState = req.PriorState
		// The identity goes with the state: none for a create, the planned
		// one (the prior identity) for an update.
		resp.NewIdentity = nil
		if !created {
			resp.NewIdentity = req.PlannedIdentity
		}
		resp.Diagnostics = append(resp.Diagnostics, diags...)
	}
	return resp, err
}

func (s *nfcIDServer) ImportResourceState(ctx context.Context, req *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	resp, err := s.ProviderServer.ImportResourceState(ctx, req)
	if err == nil && resp != nil {
		var diags []*tfprotov6.Diagnostic
		for _, imported := range resp.ImportedResources {
			diags = append(diags, s.check(ctx, "resource", imported.TypeName, imported.State, false)...)
			diags = append(diags, s.check(ctx, "resource identity", imported.TypeName, identityData(imported.Identity), false)...)
		}
		if len(diags) > 0 {
			resp.ImportedResources = nil
			resp.Diagnostics = append(resp.Diagnostics, diags...)
		}
	}
	return resp, err
}

func (s *nfcIDServer) ReadDataSource(ctx context.Context, req *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	resp, err := s.ProviderServer.ReadDataSource(ctx, req)
	if err == nil && resp != nil {
		if diags := s.check(ctx, "data source", req.TypeName, resp.State, false); len(diags) > 0 {
			resp.State = nil
			resp.Diagnostics = append(resp.Diagnostics, diags...)
		}
	}
	return resp, err
}

func (s *nfcIDServer) OpenEphemeralResource(ctx context.Context, req *tfprotov6.OpenEphemeralResourceRequest) (*tfprotov6.OpenEphemeralResourceResponse, error) {
	resp, err := s.ProviderServer.OpenEphemeralResource(ctx, req)
	if err == nil && resp != nil {
		if diags := s.check(ctx, "ephemeral resource", req.TypeName, resp.Result, false); len(diags) > 0 {
			// Terraform calls Close only after a successful Open, so the
			// refused Open closes what it opened itself, such as a
			// credential it created.
			closed, closeErr := s.CloseEphemeralResource(ctx, &tfprotov6.CloseEphemeralResourceRequest{
				TypeName: req.TypeName,
				Private:  resp.Private,
			})
			if closeErr == nil && closed != nil {
				diags = append(diags, closed.Diagnostics...)
			} else if closeErr != nil {
				diags = append(diags, &tfprotov6.Diagnostic{
					Severity: tfprotov6.DiagnosticSeverityWarning,
					Summary:  "Ephemeral resource not closed",
					Detail: fmt.Sprintf("The provider could not close the %s it opened for this run. "+
						"Check for what it may have created and delete it.", req.TypeName),
				})
			}
			resp.Result = nil
			resp.Private = nil
			resp.RenewAt = time.Time{}
			resp.Diagnostics = append(resp.Diagnostics, diags...)
		}
	}
	return resp, err
}

// uncheckedResult refuses a result whose IDs could not be checked. reason is
// one of a few fixed texts, never an error's: what failed to decode can hold
// an ID.
func uncheckedResult(kind, typeName, reason string) *tfprotov6.Diagnostic {
	return &tfprotov6.Diagnostic{
		Severity: tfprotov6.DiagnosticSeverityError,
		Summary:  "Result not checked",
		Detail: fmt.Sprintf("The provider could not check the IDs of the %s %s (%s), so it does not hand the result "+
			"to Terraform. Please report this issue to the provider developers.", kind, typeName, reason),
	}
}

// nonNFCDiagnostic refuses an ID not in NFC, without showing it: it can come
// from an identity provider.
func nonNFCDiagnostic(kind, typeName string, path *tftypes.AttributePath, created bool) *tfprotov6.Diagnostic {
	detail := fmt.Sprintf("NetBird returned an ID in %s of the %s %s that is not in Unicode normal form C (NFC). "+
		"Terraform keeps every string in NFC, so it would store another ID, which can refer to no object or to "+
		"another one. The ID is not shown: it can come from an identity provider. Make the identity provider "+
		"issue IDs in NFC. See the provider documentation (IDs outside Unicode normal form C).",
		attributePathText(path), kind, typeName)
	if created {
		detail += " The object was created in NetBird but is not kept in the state: remove it in NetBird."
	}
	return &tfprotov6.Diagnostic{
		Severity:  tfprotov6.DiagnosticSeverityError,
		Summary:   "ID not in Unicode normal form C",
		Attribute: path,
		Detail:    detail,
	}
}

// idDeclaration says where an attribute holds IDs.
type idDeclaration int

const (
	idValues idDeclaration = iota + 1 // the string, or each element of a list or set
	idKeys                            // the keys of a map; its values are no IDs
)

// nonNFCIDs returns the path of every declared ID in a value that is not in
// NFC, each cut before a map key or a set element (see idPath).
func nonNFCIDs(typeName string, value tftypes.Value) []*tftypes.AttributePath {
	var out []*tftypes.AttributePath
	seen := map[string]bool{}
	_ = tftypes.Walk(value, func(path *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		id, at, ok := idAt(typeName, path, v)
		if !ok || norm.NFC.IsNormalString(id) {
			return true, nil
		}
		if key := at.String(); !seen[key] {
			seen[key] = true
			out = append(out, at)
		}
		return true, nil
	})
	return out
}

// schemaPath is the declaration key of a path: the type name and the
// attribute and block names on the way, without indexes or keys.
func schemaPath(typeName string, steps []tftypes.AttributePathStep) string {
	parts := []string{typeName}
	for _, step := range steps {
		if name, ok := step.(tftypes.AttributeName); ok {
			parts = append(parts, string(name))
		}
	}
	return strings.Join(parts, ".")
}

// idAt returns the ID a step of the walk reaches, if any, and the path to
// report it at. The attribute it belongs to is the last attribute on the
// path; idAttributes says whether it holds IDs and where.
func idAt(typeName string, path *tftypes.AttributePath, v tftypes.Value) (string, *tftypes.AttributePath, bool) {
	steps := path.Steps()
	last := -1
	for i, step := range steps {
		if _, ok := step.(tftypes.AttributeName); ok {
			last = i
		}
	}
	if last < 0 {
		return "", nil, false
	}
	decl := idAttributes[schemaPath(typeName, steps[:last+1])]
	report := idPath(steps)
	switch decl {
	case idKeys:
		// A key is checked once, at the map element itself.
		if len(steps) == last+2 {
			if key, ok := steps[last+1].(tftypes.ElementKeyString); ok {
				return string(key), report, true
			}
		}
		return "", nil, false
	case idValues:
		var s string
		if !v.Type().Is(tftypes.String) || !v.IsKnown() || v.IsNull() || v.As(&s) != nil {
			return "", nil, false
		}
		return s, report, true
	}
	return "", nil, false
}

// idPath is a path without what spells an ID: it stops before the first map
// key or set element, whose steps hold the value itself.
func idPath(steps []tftypes.AttributePathStep) *tftypes.AttributePath {
	var kept []tftypes.AttributePathStep
	for _, step := range steps {
		switch step.(type) {
		case tftypes.ElementKeyString, tftypes.ElementKeyValue:
			return tftypes.NewAttributePathWithSteps(kept)
		}
		kept = append(kept, step)
	}
	return tftypes.NewAttributePathWithSteps(kept)
}

// attributePathText writes a path the way a configuration names it, for
// example rule[0].sources.
func attributePathText(path *tftypes.AttributePath) string {
	var b strings.Builder
	for _, step := range path.Steps() {
		switch s := step.(type) {
		case tftypes.AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(string(s))
		case tftypes.ElementKeyInt:
			fmt.Fprintf(&b, "[%d]", int64(s))
		}
	}
	return b.String()
}

// idAttributes declares the attributes that hold NetBird IDs, by schema
// path (type name, then block and attribute names), for resources, data
// sources and ephemeral resources alike: idValues for a string, or each
// element of a list or set; idKeys for the keys of a map.
var idAttributes = map[string]idDeclaration{
	// Every attribute of a resource identity is an ID (#209).
	"netbird_account_settings#identity.id":                               idValues,
	"netbird_agent_network_budget_rule#identity.id":                      idValues,
	"netbird_agent_network_guardrail#identity.id":                        idValues,
	"netbird_agent_network_policy#identity.id":                           idValues,
	"netbird_agent_network_provider#identity.id":                         idValues,
	"netbird_dns_zone#identity.id":                                       idValues,
	"netbird_group#identity.id":                                          idValues,
	"netbird_identity_provider#identity.id":                              idValues,
	"netbird_nameserver_group#identity.id":                               idValues,
	"netbird_network#identity.id":                                        idValues,
	"netbird_peer#identity.id":                                           idValues,
	"netbird_policy#identity.id":                                         idValues,
	"netbird_posture_check#identity.id":                                  idValues,
	"netbird_reverse_proxy_domain#identity.id":                           idValues,
	"netbird_reverse_proxy_token#identity.id":                            idValues,
	"netbird_route#identity.id":                                          idValues,
	"netbird_scim#identity.id":                                           idValues,
	"netbird_setup_key#identity.id":                                      idValues,
	"netbird_user_invite#identity.id":                                    idValues,
	"netbird_user#identity.id":                                           idValues,
	"netbird_dns_record#identity.id":                                     idValues,
	"netbird_dns_record#identity.zone_id":                                idValues,
	"netbird_network_resource#identity.id":                               idValues,
	"netbird_network_resource#identity.network_id":                       idValues,
	"netbird_network_router#identity.id":                                 idValues,
	"netbird_network_router#identity.network_id":                         idValues,
	"netbird_token#identity.id":                                          idValues,
	"netbird_token#identity.user_id":                                     idValues,
	"netbird_users.users.idp_id":                                         idValues,
	"netbird_user.idp_id":                                                idValues,
	"netbird_scim.connector_id":                                          idValues,
	"netbird_policies.policies.rule.destination_resource.id":             idValues,
	"netbird_policies.policies.rule.source_resource.id":                  idValues,
	"netbird_policy.rule.destination_resource.id":                        idValues,
	"netbird_policy.rule.source_resource.id":                             idValues,
	"netbird_account_settings.id":                                        idValues,
	"netbird_account_settings.ipv6_enabled_groups":                       idValues,
	"netbird_account_settings.network_traffic_logs_groups":               idValues,
	"netbird_account_settings.peer_expose_groups":                        idValues,
	"netbird_agent_network_budget_rule.id":                               idValues,
	"netbird_agent_network_budget_rule.target_groups":                    idValues,
	"netbird_agent_network_budget_rule.target_users":                     idValues,
	"netbird_agent_network_guardrail.id":                                 idValues,
	"netbird_agent_network_guardrail.model_allowlist.models":             idValues,
	"netbird_agent_network_policy.destination_provider_ids":              idValues,
	"netbird_agent_network_policy.guardrail_ids":                         idValues,
	"netbird_agent_network_policy.id":                                    idValues,
	"netbird_agent_network_policy.source_groups":                         idValues,
	"netbird_agent_network_provider.id":                                  idValues,
	"netbird_agent_network_provider.models.id":                           idValues,
	"netbird_agent_network_provider.provider_id":                         idValues,
	"netbird_dns_record.id":                                              idValues,
	"netbird_dns_record.zone_id":                                         idValues,
	"netbird_dns_settings.disabled_management_groups":                    idValues,
	"netbird_dns_zone.distribution_groups":                               idValues,
	"netbird_dns_zone.id":                                                idValues,
	"netbird_dns_zones.ids":                                              idValues,
	"netbird_dns_zones.zones.distribution_groups":                        idValues,
	"netbird_dns_zones.zones.id":                                         idValues,
	"netbird_group.id":                                                   idValues,
	"netbird_group.peers":                                                idValues,
	"netbird_group.resources":                                            idValues,
	"netbird_groups.groups.id":                                           idValues,
	"netbird_groups.groups.peers":                                        idValues,
	"netbird_groups.groups.resources":                                    idValues,
	"netbird_groups.ids":                                                 idValues,
	"netbird_identity_provider.id":                                       idValues,
	"netbird_nameserver_group.groups":                                    idValues,
	"netbird_nameserver_group.id":                                        idValues,
	"netbird_nameserver_groups.ids":                                      idValues,
	"netbird_nameserver_groups.nameserver_groups.groups":                 idValues,
	"netbird_nameserver_groups.nameserver_groups.id":                     idValues,
	"netbird_network.id":                                                 idValues,
	"netbird_network.policies":                                           idValues,
	"netbird_network.resources":                                          idValues,
	"netbird_network.routers":                                            idValues,
	"netbird_network_resource.groups":                                    idValues,
	"netbird_network_resource.id":                                        idValues,
	"netbird_network_resource.network_id":                                idValues,
	"netbird_network_resources.ids":                                      idValues,
	"netbird_network_resources.network_id":                               idValues,
	"netbird_network_resources.resources.groups":                         idValues,
	"netbird_network_resources.resources.id":                             idValues,
	"netbird_network_resources.resources.network_id":                     idValues,
	"netbird_network_router.id":                                          idValues,
	"netbird_network_router.network_id":                                  idValues,
	"netbird_network_router.peer":                                        idValues,
	"netbird_network_router.peer_groups":                                 idValues,
	"netbird_networks.ids":                                               idValues,
	"netbird_networks.networks.id":                                       idValues,
	"netbird_networks.networks.policies":                                 idValues,
	"netbird_networks.networks.resources":                                idValues,
	"netbird_networks.networks.routers":                                  idValues,
	"netbird_peer.groups":                                                idValues,
	"netbird_peer.id":                                                    idValues,
	"netbird_peer.user_id":                                               idValues,
	"netbird_peers.groups":                                               idValues,
	"netbird_peers.ids":                                                  idValues,
	"netbird_peers.user_id":                                              idValues,
	"netbird_policies.ids":                                               idValues,
	"netbird_policies.policies.id":                                       idValues,
	"netbird_policies.policies.rule.authorized_groups":                   idKeys,
	"netbird_policies.policies.rule.destinations":                        idValues,
	"netbird_policies.policies.rule.id":                                  idValues,
	"netbird_policies.policies.rule.sources":                             idValues,
	"netbird_policies.policies.source_posture_checks":                    idValues,
	"netbird_policy.id":                                                  idValues,
	"netbird_policy.rule.authorized_groups":                              idKeys,
	"netbird_policy.rule.destinations":                                   idValues,
	"netbird_policy.rule.id":                                             idValues,
	"netbird_policy.rule.sources":                                        idValues,
	"netbird_policy.source_posture_checks":                               idValues,
	"netbird_posture_check.id":                                           idValues,
	"netbird_posture_checks.ids":                                         idValues,
	"netbird_posture_checks.posture_checks.id":                           idValues,
	"netbird_reverse_proxy_domain.id":                                    idValues,
	"netbird_reverse_proxy_service.access_groups":                        idValues,
	"netbird_reverse_proxy_service.auth.bearer_auth.distribution_groups": idValues,
	"netbird_reverse_proxy_service.id":                                   idValues,
	"netbird_reverse_proxy_service.targets.target_id":                    idValues,
	"netbird_reverse_proxy_token.id":                                     idValues,
	"netbird_route.access_control_groups":                                idValues,
	"netbird_route.groups":                                               idValues,
	"netbird_route.id":                                                   idValues,
	"netbird_route.peer":                                                 idValues,
	"netbird_route.peer_groups":                                          idValues,
	"netbird_routes.ids":                                                 idValues,
	"netbird_routes.routes.access_control_groups":                        idValues,
	"netbird_routes.routes.groups":                                       idValues,
	"netbird_routes.routes.id":                                           idValues,
	"netbird_routes.routes.peer":                                         idValues,
	"netbird_routes.routes.peer_groups":                                  idValues,
	"netbird_scim.id":                                                    idValues,
	"netbird_setup_key.auto_groups":                                      idValues,
	"netbird_setup_key.id":                                               idValues,
	"netbird_setup_keys.ids":                                             idValues,
	"netbird_setup_keys.setup_keys.auto_groups":                          idValues,
	"netbird_setup_keys.setup_keys.id":                                   idValues,
	"netbird_token.created_by":                                           idValues,
	"netbird_token.id":                                                   idValues,
	"netbird_token.user_id":                                              idValues,
	"netbird_user.auto_groups":                                           idValues,
	"netbird_user.id":                                                    idValues,
	"netbird_user_invite.auto_groups":                                    idValues,
	"netbird_user_invite.id":                                             idValues,
	"netbird_users.auto_groups":                                          idValues,
	"netbird_users.ids":                                                  idValues,
	"netbird_users.users.auto_groups":                                    idValues,
	"netbird_users.users.id":                                             idValues,
}

// idExempt lists attributes whose names read like IDs but that hold
// something else, each with what it holds; nonNFCIDs does not check them.
var idExempt = map[string]string{
	"netbird_account_settings.jwt_allow_groups":              "names of groups in the JWT group claim, not group IDs",
	"netbird_account_settings.jwt_groups_claim_name":         "the name of a JWT claim",
	"netbird_agent_network_provider.identity_header_groups":  "the name of an HTTP header",
	"netbird_agent_network_provider.identity_header_user_id": "the name of an HTTP header",
	"netbird_identity_provider.client_id":                    "an OAuth client ID the identity provider issued, configured, not a NetBird ID",
	"netbird_route.network_id":                               "the route's network identifier, a label routes of one HA group share, not an object ID",
	"netbird_routes.network_id":                              "a filter on the route network identifier, a label, not an object ID",
	"netbird_routes.routes.network_id":                       "the route's network identifier, a label, not an object ID",
	"netbird_scim.group_prefixes":                            "prefixes of group names",
	"netbird_scim.user_group_prefixes":                       "prefixes of group names",
}
