// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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

func (s *nfcIDServer) PlanResourceChange(ctx context.Context, req *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	inner := *req
	inner.PriorIdentity = nil
	resp, err := s.ProviderServer.PlanResourceChange(ctx, &inner)
	if err == nil && resp != nil {
		// What the planned state names, or what the state named while its
		// ID is unknown in the plan; a create's is null until it applies.
		resp.PlannedIdentity = s.identityOf(ctx, req.TypeName, resp.PlannedState)
		typ, typeErr := s.typeOf(ctx, "resource", req.TypeName)
		if resp.PlannedIdentity == nil && typeErr == nil && !isNull(resp.PlannedState, typ) {
			resp.PlannedIdentity = req.PriorIdentity
		}
	}
	return resp, err
}

// importResourceState imports by import ID through the resource. An import
// by identity is translated: an identity of one part is that ID; one of
// several parts (a record within its zone) builds the state from them as
// they are, so a part that holds "/" is not split.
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
	if len(parts) == 1 {
		inner.ID = ids[parts[0].name]
		return s.ProviderServer.ImportResourceState(ctx, &inner)
	}
	typ, err := s.typeOf(ctx, "resource", req.TypeName)
	obj, isObject := typ.(tftypes.Object)
	if err != nil || !isObject {
		return refuse("The provider could not read the schema of " + req.TypeName + "."), nil //nolint:nilerr // reported to Terraform as a diagnostic
	}
	values := map[string]tftypes.Value{}
	for name, at := range obj.AttributeTypes {
		values[name] = tftypes.NewValue(at, nil)
	}
	for name, id := range ids {
		values[name] = tftypes.NewValue(tftypes.String, id)
	}
	state, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
	if err != nil {
		return refuse(fmt.Sprintf("The provider could not build the state of %s to import.", req.TypeName)), nil //nolint:nilerr // reported to Terraform as a diagnostic
	}
	return &tfprotov6.ImportResourceStateResponse{ImportedResources: []*tfprotov6.ImportedResource{{TypeName: req.TypeName, State: &state}}}, nil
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
	return &tfprotov6.UpgradeResourceIdentityResponse{UpgradedIdentity: &tfprotov6.ResourceIdentityData{IdentityData: &dv}}, nil
}

// MoveResourceState moves without the identity, which the framework does
// not know, and gives the moved state the identity of what it holds.
func (s *nfcIDServer) MoveResourceState(ctx context.Context, req *tfprotov6.MoveResourceStateRequest) (*tfprotov6.MoveResourceStateResponse, error) {
	inner := *req
	inner.SourceIdentity = nil
	resp, err := s.ProviderServer.MoveResourceState(ctx, &inner)
	if err == nil && resp != nil {
		resp.TargetIdentity = s.identityOf(ctx, req.TargetTypeName, resp.TargetState)
	}
	return resp, err
}
