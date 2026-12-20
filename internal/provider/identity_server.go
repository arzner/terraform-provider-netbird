// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"golang.org/x/text/unicode/norm"
)

// The protocol server derives resource identities (#209), see identity.go:
// the framework is never sent one and never returns one.

// identityType is the type of a resource's identity: an object of its parts.
func identityType(typeName string) tftypes.Object {
	attrs := map[string]tftypes.Type{}
	for _, p := range resourceIdentities[typeName] {
		attrs[p.name] = tftypes.String
	}
	return tftypes.Object{AttributeTypes: attrs}
}

// GetResourceIdentitySchemas declares the identities of resourceIdentities.
func (s *nfcIDServer) GetResourceIdentitySchemas(ctx context.Context, req *tfprotov6.GetResourceIdentitySchemasRequest) (*tfprotov6.GetResourceIdentitySchemasResponse, error) {
	resp, err := s.ProviderServer.GetResourceIdentitySchemas(ctx, req)
	if err != nil {
		return resp, err
	}
	if resp == nil {
		resp = &tfprotov6.GetResourceIdentitySchemasResponse{}
	}
	if resp.IdentitySchemas == nil {
		resp.IdentitySchemas = map[string]*tfprotov6.ResourceIdentitySchema{}
	}
	for name, parts := range resourceIdentities {
		sch := &tfprotov6.ResourceIdentitySchema{}
		for _, p := range parts {
			sch.IdentityAttributes = append(sch.IdentityAttributes, &tfprotov6.ResourceIdentitySchemaAttribute{
				Name:              p.name,
				Type:              tftypes.String,
				RequiredForImport: true,
				Description:       "The ID of " + p.what + ".",
			})
		}
		resp.IdentitySchemas[name] = sch
	}
	return resp, nil
}

// identityOf is the identity of what a state holds: each part from the
// state attribute of its name. A null state, or one whose parts are not all
// known, has none.
func (s *nfcIDServer) identityOf(ctx context.Context, typeName string, state *tfprotov6.DynamicValue) *tfprotov6.ResourceIdentityData {
	parts := resourceIdentities[typeName]
	if len(parts) == 0 || state == nil {
		return nil
	}
	typ, err := s.typeOf(ctx, "resource", typeName)
	if err != nil {
		return nil
	}
	value, err := state.Unmarshal(typ)
	if err != nil || value.IsNull() || !value.IsKnown() {
		return nil
	}
	var attrs map[string]tftypes.Value
	if value.As(&attrs) != nil {
		return nil
	}
	identity := map[string]tftypes.Value{}
	for _, p := range parts {
		v, ok := attrs[p.name]
		if !ok || !v.IsKnown() || v.IsNull() {
			return nil
		}
		identity[p.name] = v
	}
	it := identityType(typeName)
	dv, err := tfprotov6.NewDynamicValue(it, tftypes.NewValue(it, identity))
	if err != nil {
		return nil
	}
	return &tfprotov6.ResourceIdentityData{IdentityData: &dv}
}

// emitIdentity is the one way an identity leaves the server: it is checked
// for IDs not in NFC like a state is (#203), and a refused one is not
// returned. Every answer that carries an identity sets it through here.
func (s *nfcIDServer) emitIdentity(typeName string, identity *tfprotov6.ResourceIdentityData, diags *[]*tfprotov6.Diagnostic) *tfprotov6.ResourceIdentityData {
	if identity == nil || identity.IdentityData == nil {
		return identity
	}
	value, err := identity.IdentityData.Unmarshal(identityType(typeName))
	if err != nil {
		*diags = append(*diags, uncheckedResult("resource identity", typeName, "the identity does not decode against its schema"))
		return nil
	}
	if value.IsNull() {
		return identity
	}
	var parts map[string]tftypes.Value
	if value.As(&parts) != nil {
		*diags = append(*diags, uncheckedResult("resource identity", typeName, "the identity does not decode against its schema"))
		return nil
	}
	refused := false
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var id string
		if parts[name].As(&id) == nil && !norm.NFC.IsNormalString(id) {
			*diags = append(*diags, nonNFCDiagnostic("resource identity", typeName, tftypes.NewAttributePath().WithAttributeName(name), false))
			refused = true
		}
	}
	if refused {
		return nil
	}
	return identity
}

func (s *nfcIDServer) PlanResourceChange(ctx context.Context, req *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	inner := *req
	inner.PriorIdentity = nil
	resp, err := s.ProviderServer.PlanResourceChange(ctx, &inner)
	if err == nil && resp != nil {
		// What the planned state names, or what the state named while its
		// ID is unknown in the plan; a create's is null until it applies.
		planned := s.identityOf(ctx, req.TypeName, resp.PlannedState)
		typ, typeErr := s.typeOf(ctx, "resource", req.TypeName)
		if planned == nil && typeErr == nil && !isNull(resp.PlannedState, typ) {
			planned = req.PriorIdentity
		}
		resp.PlannedIdentity = s.emitIdentity(req.TypeName, planned, &resp.Diagnostics)
	}
	return resp, err
}

// importResourceState imports through the resource, also by identity: the
// identity is translated into the import ID it stands for, so the resource's
// import, and what the framework does around it (deferral while the
// provider's configuration is unknown, private data), apply alike.
func (s *nfcIDServer) importResourceState(ctx context.Context, req *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	inner := *req
	inner.Identity = nil
	parts := resourceIdentities[req.TypeName]
	if req.ID != "" || req.Identity == nil || req.Identity.IdentityData == nil || len(parts) == 0 {
		return s.ProviderServer.ImportResourceState(ctx, &inner)
	}
	refuse := func(detail string) *tfprotov6.ImportResourceStateResponse {
		return &tfprotov6.ImportResourceStateResponse{Diagnostics: []*tfprotov6.Diagnostic{{
			Severity: tfprotov6.DiagnosticSeverityError, Summary: "Invalid import identity", Detail: detail,
		}}}
	}
	value, err := req.Identity.IdentityData.Unmarshal(identityType(req.TypeName))
	var given map[string]tftypes.Value
	if err != nil || value.As(&given) != nil {
		return refuse("The import identity does not match the identity schema of " + req.TypeName + "."), nil //nolint:nilerr // reported to Terraform as a diagnostic
	}
	ids := map[string]string{}
	for _, p := range parts {
		var id string
		if v, ok := given[p.name]; !ok || !v.IsKnown() || v.IsNull() || v.As(&id) != nil || id == "" {
			return refuse("The import identity needs " + p.name + "."), nil //nolint:nilerr // reported to Terraform as a diagnostic
		}
		ids[p.name] = id
	}
	// The import ID the identity stands for, through the resource's own
	// import: the parts joined with "/" in their order. A part that holds
	// "/" would split elsewhere, so it is refused.
	joined := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(parts) > 1 && strings.Contains(ids[p.name], "/") {
			return refuse(fmt.Sprintf("The import identity's %s holds \"/\", which the import ID of %s cannot carry.", p.name, req.TypeName)), nil
		}
		joined = append(joined, ids[p.name])
	}
	inner.ID = strings.Join(joined, "/")
	return s.ProviderServer.ImportResourceState(ctx, &inner)
}

// UpgradeResourceIdentity reads a stored identity back: version 0 is the
// only one there is.
func (s *nfcIDServer) UpgradeResourceIdentity(_ context.Context, req *tfprotov6.UpgradeResourceIdentityRequest) (*tfprotov6.UpgradeResourceIdentityResponse, error) {
	refuse := func(detail string) *tfprotov6.UpgradeResourceIdentityResponse {
		return &tfprotov6.UpgradeResourceIdentityResponse{Diagnostics: []*tfprotov6.Diagnostic{{
			Severity: tfprotov6.DiagnosticSeverityError, Summary: "Unsupported resource identity", Detail: detail,
		}}}
	}
	if _, ok := resourceIdentities[req.TypeName]; !ok {
		return refuse(req.TypeName + " has no identity."), nil
	}
	if req.Version != 0 || req.RawIdentity == nil {
		return refuse(fmt.Sprintf("The identity of %s stored by a later provider version (%d) cannot be read by this one.", req.TypeName, req.Version)), nil
	}
	typ := identityType(req.TypeName)
	value, err := req.RawIdentity.Unmarshal(typ)
	if err != nil {
		return refuse("The stored identity of " + req.TypeName + " does not match its identity schema."), nil //nolint:nilerr // reported to Terraform as a diagnostic
	}
	dv, err := tfprotov6.NewDynamicValue(typ, value)
	if err != nil {
		return refuse("The stored identity of " + req.TypeName + " could not be encoded."), nil //nolint:nilerr // reported to Terraform as a diagnostic
	}
	resp := &tfprotov6.UpgradeResourceIdentityResponse{}
	resp.UpgradedIdentity = s.emitIdentity(req.TypeName, &tfprotov6.ResourceIdentityData{IdentityData: &dv}, &resp.Diagnostics)
	return resp, nil
}

// MoveResourceState moves without the identity, which the framework does
// not know, and gives the moved state the identity of what it holds.
func (s *nfcIDServer) MoveResourceState(ctx context.Context, req *tfprotov6.MoveResourceStateRequest) (*tfprotov6.MoveResourceStateResponse, error) {
	inner := *req
	inner.SourceIdentity = nil
	resp, err := s.ProviderServer.MoveResourceState(ctx, &inner)
	if err == nil && resp != nil {
		resp.TargetIdentity = s.emitIdentity(req.TargetTypeName, s.identityOf(ctx, req.TargetTypeName, resp.TargetState), &resp.Diagnostics)
	}
	return resp, err
}
