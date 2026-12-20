// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"strings"
	"sync"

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
// as they come; most it makes itself (xid, uuid, always ASCII), but user IDs
// come from the identity provider's user-ID claim and the IDs of integration
// groups from the integration (#117).
//
// The check is made once, on what a resource or data source hands to
// Terraform (see nfcIDServer), not per resource and not on every answer of
// the API: a list the provider filters may hold objects that never reach
// the state.
func NewProtocol6Server(p func() provider.Provider) func() tfprotov6.ProviderServer {
	return func() tfprotov6.ProviderServer {
		return &nfcIDServer{ProviderServer: providerserver.NewProtocol6(p())()}
	}
}

// nfcIDServer is the framework's server with the IDs of every state it
// returns checked: of a resource read, created, updated or imported, and of
// a data source read. A plan holds what the configuration and the state
// hold, which are NFC already.
type nfcIDServer struct {
	tfprotov6.ProviderServer

	once        sync.Once
	resources   map[string]tftypes.Type
	dataSources map[string]tftypes.Type
}

// types reads the schema types of every resource and data source once.
func (s *nfcIDServer) types(ctx context.Context) {
	s.once.Do(func() {
		s.resources, s.dataSources = map[string]tftypes.Type{}, map[string]tftypes.Type{}
		resp, err := s.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
		if err != nil || resp == nil {
			return
		}
		for name, sch := range resp.ResourceSchemas {
			s.resources[name] = sch.ValueType()
		}
		for name, sch := range resp.DataSourceSchemas {
			s.dataSources[name] = sch.ValueType()
		}
	})
}

func (s *nfcIDServer) ReadResource(ctx context.Context, req *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	resp, err := s.ProviderServer.ReadResource(ctx, req)
	if err == nil && resp != nil {
		s.types(ctx)
		resp.Diagnostics = append(resp.Diagnostics, nfcIDDiagnostics("resource", req.TypeName, s.resources[req.TypeName], resp.NewState)...)
	}
	return resp, err
}

func (s *nfcIDServer) ApplyResourceChange(ctx context.Context, req *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	resp, err := s.ProviderServer.ApplyResourceChange(ctx, req)
	if err == nil && resp != nil {
		s.types(ctx)
		resp.Diagnostics = append(resp.Diagnostics, nfcIDDiagnostics("resource", req.TypeName, s.resources[req.TypeName], resp.NewState)...)
	}
	return resp, err
}

func (s *nfcIDServer) ImportResourceState(ctx context.Context, req *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	resp, err := s.ProviderServer.ImportResourceState(ctx, req)
	if err == nil && resp != nil {
		s.types(ctx)
		for _, imported := range resp.ImportedResources {
			resp.Diagnostics = append(resp.Diagnostics, nfcIDDiagnostics("resource", imported.TypeName, s.resources[imported.TypeName], imported.State)...)
		}
	}
	return resp, err
}

func (s *nfcIDServer) ReadDataSource(ctx context.Context, req *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	resp, err := s.ProviderServer.ReadDataSource(ctx, req)
	if err == nil && resp != nil {
		s.types(ctx)
		resp.Diagnostics = append(resp.Diagnostics, nfcIDDiagnostics("data source", req.TypeName, s.dataSources[req.TypeName], resp.State)...)
	}
	return resp, err
}

// nfcIDDiagnostics checks the IDs of a state as the provider returns it. A
// state it cannot decode is left to Terraform, which refuses it anyway.
func nfcIDDiagnostics(kind, typeName string, typ tftypes.Type, state *tfprotov6.DynamicValue) []*tfprotov6.Diagnostic {
	if typ == nil || state == nil {
		return nil
	}
	value, err := state.Unmarshal(typ)
	if err != nil {
		return nil
	}
	var out []*tfprotov6.Diagnostic
	for _, path := range nonNFCIDs(value) {
		out = append(out, &tfprotov6.Diagnostic{
			Severity:  tfprotov6.DiagnosticSeverityError,
			Summary:   "ID not in Unicode normal form C",
			Attribute: path,
			Detail: fmt.Sprintf("NetBird returned an ID in %s of the %s %s that is not in Unicode normal form C (NFC). "+
				"Terraform keeps every string in NFC, so it would store another ID, which can refer to no object or to "+
				"another one. The ID is not shown: it can come from an identity provider. Make the identity provider "+
				"issue IDs in NFC; to stop managing the object, run terraform state rm, or terraform destroy with "+
				"-refresh=false. See the provider documentation (IDs outside Unicode normal form C).",
				attributePathText(path), kind, typeName),
		})
	}
	return out
}

// nonNFCIDs returns the path of every ID in a value that is not in NFC, each
// cut before a map key or a set element (see idPath).
func nonNFCIDs(value tftypes.Value) []*tftypes.AttributePath {
	var out []*tftypes.AttributePath
	seen := map[string]bool{}
	_ = tftypes.Walk(value, func(path *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		id, at, ok := idAt(path, v)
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

// idAt returns the ID a step of the walk reaches, if any, and the path to
// report it at. The attribute it belongs to is the last attribute on the
// path: its strings are IDs when idAttribute says so, through lists and sets.
// In a map, the IDs are the keys (authorized_groups maps group IDs to local
// users), and what the values hold is not looked at.
func idAt(path *tftypes.AttributePath, v tftypes.Value) (string, *tftypes.AttributePath, bool) {
	steps := path.Steps()
	last := -1
	for i, step := range steps {
		if _, ok := step.(tftypes.AttributeName); ok {
			last = i
		}
	}
	if last < 0 || !idAttribute(string(steps[last].(tftypes.AttributeName))) { //nolint:forcetypeassert // checked above
		return "", nil, false
	}
	report := idPath(steps)
	for i := last + 1; i < len(steps); i++ {
		if key, ok := steps[i].(tftypes.ElementKeyString); ok {
			// The key of a map element: checked once, at the element itself.
			return string(key), report, i == len(steps)-1
		}
	}
	var s string
	if !v.Type().Is(tftypes.String) || !v.IsKnown() || v.IsNull() || v.As(&s) != nil {
		return "", nil, false
	}
	return s, report, true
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

// idAttribute reports whether an attribute holds NetBird IDs, by the names
// the provider gives them: the ID of an object or a reference to one (id,
// ids, user_id, zone_id, guardrail_ids, created_by), and the lists of
// references (groups, auto_groups, peer_groups, sources, destinations,
// peers, target_users, policies, resources, routers).
func idAttribute(name string) bool {
	switch name {
	case "id", "ids", "groups", "sources", "destinations", "peers", "policies", "resources", "routers", "created_by":
		return true
	}
	for _, suffix := range []string{"_id", "_ids", "_groups", "_users"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}
