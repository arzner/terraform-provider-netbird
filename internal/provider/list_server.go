// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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

// ListResource lists through the framework and reviews each result (see
// checkListResult). Terraform's limit counts the results it gets with an
// identity, so it is applied here, after the results left out; a limit of 0
// lists nothing.
func (s *nfcIDServer) ListResource(ctx context.Context, req *tfprotov6.ListResourceRequest) (*tfprotov6.ListResourceServerStream, error) {
	ls, diags := s.listServer()
	if ls == nil {
		return &tfprotov6.ListResourceServerStream{Results: func(push func(tfprotov6.ListResourceResult) bool) {
			push(tfprotov6.ListResourceResult{Diagnostics: diags})
		}}, nil
	}
	if req.Limit == 0 {
		return &tfprotov6.ListResourceServerStream{Results: tfprotov6.NoListResults}, nil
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
		var listed int64
		for result := range results {
			result = s.checkListResult(ctx, req.TypeName, result)
			if !push(result) {
				return
			}
			if result.Identity != nil {
				if listed++; req.Limit > 0 && listed >= req.Limit {
					return
				}
			}
		}
	}
	return stream, nil
}

// checkListResult checks a list result as a read is checked: its identity
// and its resource object for IDs not in NFC (#203). A refused result keeps
// only warnings, so Terraform leaves it out and lists the others, and no
// part of it reaches a generated configuration. A resource object is then
// reviewed for what the configuration generated from it does (see
// reviewListed).
func (s *nfcIDServer) checkListResult(ctx context.Context, typeName string, result tfprotov6.ListResourceResult) tfprotov6.ListResourceResult {
	if hasError(result.Diagnostics) {
		return result
	}
	var diags []*tfprotov6.Diagnostic
	identity := s.emitIdentity(typeName, result.Identity, &diags)
	if result.Identity != nil && identity == nil {
		return leftOut(result, diags)
	}
	if result.Resource == nil {
		return result
	}
	if diags := s.check(ctx, "resource", typeName, result.Resource, false); len(diags) > 0 {
		return leftOut(result, diags)
	}
	resource, warnings, keep := s.reviewListed(ctx, typeName, result.DisplayName, result.Resource)
	if !keep {
		return leftOut(result, warnings)
	}
	result.Resource = resource
	result.Diagnostics = append(result.Diagnostics, warnings...)
	return result
}

func hasError(diags []*tfprotov6.Diagnostic) bool {
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			return true
		}
	}
	return false
}

// leftOut is a result that keeps only its diagnostics, as warnings.
func leftOut(result tfprotov6.ListResourceResult, diags []*tfprotov6.Diagnostic) tfprotov6.ListResourceResult {
	out := result.Diagnostics
	for _, d := range diags {
		w := *d
		// The path is the listed object's, not one of the list block:
		// the detail names it.
		w.Attribute = nil
		if w.Severity == tfprotov6.DiagnosticSeverityError {
			w.Severity = tfprotov6.DiagnosticSeverityWarning
			w.Summary = "Listed object left out: " + w.Summary
		}
		out = append(out, &w)
	}
	return tfprotov6.ListResourceResult{Diagnostics: out}
}

// maxReviews bounds how often a listed object is validated again after an
// attribute is left out.
const maxReviews = 16

// reviewListed reviews the configuration Terraform generates from a listed
// object, which is the object without its read-only attributes:
//   - It runs the resource's own validation on it. NetBird can hold values
//     the resource refuses (a role it does not know, a port written "00080").
//     An optional attribute that fails is left out of the object, and so of
//     the generated configuration, with a warning: left out, it keeps
//     NetBird's value (#214). One that cannot be left out (a required
//     attribute, a block) leaves the object out of the results (keep false).
//   - It warns of a string Terraform writes as jsonencode(...) of another
//     string (see jsonWrittenAlike): planned, the import would change it.
func (s *nfcIDServer) reviewListed(ctx context.Context, typeName, display string, resource *tfprotov6.DynamicValue) (*tfprotov6.DynamicValue, []*tfprotov6.Diagnostic, bool) {
	refuse := func(reason string) (*tfprotov6.DynamicValue, []*tfprotov6.Diagnostic, bool) {
		return nil, []*tfprotov6.Diagnostic{uncheckedResult("resource", typeName, reason)}, false
	}
	sch, err := s.resourceSchema(ctx, typeName)
	if err != nil || sch == nil || sch.Block == nil {
		return refuse("the provider could not read its schema")
	}
	typ := sch.ValueType()
	value, err := resource.Unmarshal(typ)
	if err != nil {
		return refuse("the result does not decode against its schema")
	}
	var warnings []*tfprotov6.Diagnostic
	leftOutPaths := map[string]bool{}
	for review := 0; ; review++ {
		if review == maxReviews {
			return refuse("the validation of the object did not settle")
		}
		config, err := tfprotov6.NewDynamicValue(typ, generatedConfig(sch.Block, value))
		if err != nil {
			return refuse("the object could not be encoded")
		}
		resp, err := s.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: typeName, Config: &config})
		if err != nil || resp == nil {
			return refuse("the object could not be validated")
		}
		failed := false
		for _, d := range resp.Diagnostics {
			if d.Severity != tfprotov6.DiagnosticSeverityError {
				continue
			}
			failed = true
			path := attributePrefix(d.Attribute)
			attr := schemaAttributeAt(sch.Block, path)
			if attr == nil || !attr.Optional {
				where := "the object"
				if path != nil {
					where = attributePathText(path)
				}
				return nil, append(warnings, &tfprotov6.Diagnostic{
					Severity: tfprotov6.DiagnosticSeverityWarning,
					Summary:  "Listed object left out: NetBird holds a value the resource refuses",
					Detail: fmt.Sprintf("The %s named %q holds a value in %s that the resource refuses (%s: %s), and it "+
						"cannot be left out of the configuration, so the object is left out of the results. Correct the "+
						"value in NetBird to import it.", typeName, display, where, d.Summary, d.Detail),
				}), false
			}
			if leftOutPaths[path.String()] {
				continue
			}
			leftOutPaths[path.String()] = true
			value = nullAt(value, path)
			warnings = append(warnings, &tfprotov6.Diagnostic{
				Severity: tfprotov6.DiagnosticSeverityWarning,
				Summary:  "Generated configuration leaves out " + attributePathText(path),
				Detail: fmt.Sprintf("The %s named %q holds a value in %s that the resource refuses (%s: %s). The listed "+
					"object, and so the configuration generated from it, leaves the attribute out; left out of the "+
					"configuration, the attribute keeps the value NetBird holds.", typeName, display, attributePathText(path), d.Summary, d.Detail),
			})
		}
		if !failed {
			break
		}
	}
	warnings = append(warnings, jsonWarnings(sch.Block, typeName, display, generatedConfig(sch.Block, value))...)
	out, err := tfprotov6.NewDynamicValue(typ, value)
	if err != nil {
		return refuse("the object could not be encoded")
	}
	return &out, warnings, true
}

// resourceSchema is the protocol schema of a resource.
func (s *nfcIDServer) resourceSchema(ctx context.Context, typeName string) (*tfprotov6.Schema, error) {
	if _, err := s.typeOf(ctx, "resource", typeName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resources[typeName], nil
}

// attributePrefix is a path up to its last attribute: the attribute that
// holds the element or map key a diagnostic names.
func attributePrefix(path *tftypes.AttributePath) *tftypes.AttributePath {
	if path == nil {
		return nil
	}
	steps := path.Steps()
	for i := len(steps) - 1; i >= 0; i-- {
		if _, ok := steps[i].(tftypes.AttributeName); ok {
			return tftypes.NewAttributePathWithSteps(steps[:i+1])
		}
	}
	return nil
}

// schemaAttributeAt is the attribute a path names in a schema, or nil for a
// block or a path the schema does not have.
func schemaAttributeAt(block *tfprotov6.SchemaBlock, path *tftypes.AttributePath) *tfprotov6.SchemaAttribute {
	if path == nil {
		return nil
	}
	attrs, blocks := block.Attributes, block.BlockTypes
	var cur *tfprotov6.SchemaAttribute
	for _, step := range path.Steps() {
		name, ok := step.(tftypes.AttributeName)
		if !ok {
			continue // an element of a list, set or map
		}
		cur = nil
		found := false
		for _, a := range attrs {
			if a.Name == string(name) {
				cur, found = a, true
				attrs, blocks = nil, nil
				if a.NestedType != nil {
					attrs = a.NestedType.Attributes
				}
				break
			}
		}
		if !found {
			for _, b := range blocks {
				if b.TypeName == string(name) && b.Block != nil {
					attrs, blocks, found = b.Block.Attributes, b.Block.BlockTypes, true
					break
				}
			}
		}
		if !found {
			return nil
		}
	}
	return cur
}

// generatedConfig is what Terraform's generator writes of an object: no
// read-only attribute, and an optional string "" as null.
func generatedConfig(block *tfprotov6.SchemaBlock, value tftypes.Value) tftypes.Value {
	out, err := tftypes.Transform(value, func(path *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		steps := path.Steps()
		if len(steps) == 0 {
			return v, nil
		}
		if _, ok := steps[len(steps)-1].(tftypes.AttributeName); !ok {
			return v, nil
		}
		attr := schemaAttributeAt(block, path)
		if attr == nil {
			return v, nil
		}
		if attr.Computed && !attr.Optional {
			return tftypes.NewValue(v.Type(), nil), nil
		}
		var str string
		if attr.Optional && v.Type().Is(tftypes.String) && v.IsKnown() && !v.IsNull() && v.As(&str) == nil && str == "" {
			return tftypes.NewValue(v.Type(), nil), nil
		}
		return v, nil
	})
	if err != nil {
		return value
	}
	return out
}

// nullAt is a value with the value at path null.
func nullAt(value tftypes.Value, target *tftypes.AttributePath) tftypes.Value {
	out, err := tftypes.Transform(value, func(path *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		if path.Equal(target) {
			return tftypes.NewValue(v.Type(), nil), nil
		}
		return v, nil
	})
	if err != nil {
		return value
	}
	return out
}

// jsonWarnings warns of every string attribute of a generated configuration
// that Terraform writes as jsonencode(...) of another string.
func jsonWarnings(block *tfprotov6.SchemaBlock, typeName, display string, config tftypes.Value) []*tfprotov6.Diagnostic {
	var out []*tfprotov6.Diagnostic
	_ = tftypes.Walk(config, func(path *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		steps := path.Steps()
		if len(steps) == 0 || !v.Type().Is(tftypes.String) || !v.IsKnown() || v.IsNull() {
			return true, nil
		}
		name, ok := steps[len(steps)-1].(tftypes.AttributeName)
		if !ok {
			return true, nil
		}
		attr := schemaAttributeAt(block, path)
		if attr == nil || attr.Sensitive {
			return true, nil
		}
		var str string
		if err := v.As(&str); err != nil {
			return false, err // a known string is one; never so
		}
		if jsonWrittenAlike(str) {
			return true, nil
		}
		out = append(out, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityWarning,
			Summary:  "Generated configuration changes " + attributePathText(path),
			Detail: fmt.Sprintf("The %s of the %s named %q is JSON, which Terraform's generator writes as jsonencode(...) "+
				"of another string: the import would plan to change it, and where a change forces replacement (as "+
				"netbird_setup_key's name does) to replace the object. In the generated configuration, replace the "+
				"expression with the string itself: %s = %s", attributePathText(path), typeName, display, string(name), hclString(str)),
		})
		return true, nil
	})
	return out
}

// jsonWrittenAlike reports whether Terraform's generator writes a string
// back as it is. A string that holds a JSON array or object is written as
// jsonencode() of its value, which is the string only if it is in
// jsonencode's form: no spaces, object keys sorted and once each, numbers
// as integers, and <, > and & escaped. A number in another form is taken as
// written otherwise.
func jsonWrittenAlike(s string) bool {
	if !json.Valid([]byte(s)) {
		return true
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return false
	}
	switch v.(type) {
	case map[string]any, []any:
	default:
		return true // a lone number, string, bool or null is written as the string
	}
	if !integersOnly(v) {
		return false
	}
	encoded, err := json.Marshal(v)
	return err == nil && string(encoded) == s
}

// integersOnly reports whether every number in a decoded JSON value is an
// integer as jsonencode writes it.
func integersOnly(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for _, e := range v {
			if !integersOnly(e) {
				return false
			}
		}
	case []any:
		for _, e := range v {
			if !integersOnly(e) {
				return false
			}
		}
	case json.Number:
		i, err := strconv.ParseInt(string(v), 10, 64)
		return err == nil && strconv.FormatInt(i, 10) == string(v)
	}
	return true
}

// hclString is a string as an HCL literal.
func hclString(s string) string {
	q := strconv.Quote(s)
	q = strings.ReplaceAll(q, "${", "$${")
	return strings.ReplaceAll(q, "%{", "%%{")
}
