// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

var _ tfprotov6.ListResourceServer = &nfcIDServer{}

// listServer is the framework's server of list resources (#210).
func (s *nfcIDServer) listServer() (tfprotov6.ListResourceServer, []*tfprotov6.Diagnostic) {
	if ls, ok := s.ProviderServer.(tfprotov6.ListResourceServer); ok {
		return ls, nil
	}
	return nil, []*tfprotov6.Diagnostic{{
		Severity: tfprotov6.DiagnosticSeverityError,
		Summary:  "List resources not served",
		Detail:   "The provider's server does not serve list resources. Please report this issue to the provider developers.",
	}}
}

func (s *nfcIDServer) ValidateListResourceConfig(ctx context.Context, req *tfprotov6.ValidateListResourceConfigRequest) (*tfprotov6.ValidateListResourceConfigResponse, error) {
	ls, diags := s.listServer()
	if ls == nil {
		return &tfprotov6.ValidateListResourceConfigResponse{Diagnostics: diags}, nil
	}
	return ls.ValidateListResourceConfig(ctx, req)
}

// ListResource lists through the framework and checks each result as a
// read is checked: its identity and its resource object for IDs not in NFC
// (#203). A refused result keeps only its diagnostics, so no part of it
// reaches a generated configuration.
func (s *nfcIDServer) ListResource(ctx context.Context, req *tfprotov6.ListResourceRequest) (*tfprotov6.ListResourceServerStream, error) {
	ls, diags := s.listServer()
	if ls == nil {
		return &tfprotov6.ListResourceServerStream{Results: func(push func(tfprotov6.ListResourceResult) bool) {
			push(tfprotov6.ListResourceResult{Diagnostics: diags})
		}}, nil
	}
	if req.Config == nil {
		// The framework reads an absent config against the resource
		// schema, which a list resource does not hand it.
		return &tfprotov6.ListResourceServerStream{Results: func(push func(tfprotov6.ListResourceResult) bool) {
			push(tfprotov6.ListResourceResult{Diagnostics: []*tfprotov6.Diagnostic{{
				Severity: tfprotov6.DiagnosticSeverityError,
				Summary:  "Missing list configuration",
				Detail:   "Terraform sent no configuration for the list block of " + req.TypeName + ".",
			}}})
		}}, nil
	}
	stream, err := ls.ListResource(ctx, req)
	if err != nil || stream == nil || stream.Results == nil {
		return stream, err
	}
	results := stream.Results
	stream.Results = func(push func(tfprotov6.ListResourceResult) bool) {
		for result := range results {
			if !push(s.checkListResult(ctx, req.TypeName, result)) {
				return
			}
		}
	}
	return stream, nil
}

// checkListResult checks a list result's identity and resource object.
func (s *nfcIDServer) checkListResult(ctx context.Context, typeName string, result tfprotov6.ListResourceResult) tfprotov6.ListResourceResult {
	var diags []*tfprotov6.Diagnostic
	identity := s.emitIdentity(typeName, result.Identity, &diags)
	// A refused identity has its reason in diags; the object's ID is the
	// same, so the resource object is not checked again.
	if refused := result.Identity != nil && identity == nil; !refused && result.Resource != nil {
		diags = append(diags, s.check(ctx, "resource", typeName, result.Resource, false)...)
	}
	if len(diags) == 0 {
		return result
	}
	for _, d := range diags {
		// The path is the listed object's, not one of the list block:
		// the detail names it.
		d.Attribute = nil
	}
	return tfprotov6.ListResourceResult{Diagnostics: append(result.Diagnostics, diags...)}
}
