// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	ctyjson "github.com/zclconf/go-cty/cty/json"
	"golang.org/x/text/unicode/norm"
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
// and its resource object for IDs not in NFC (#203). A resource object is
// then reviewed for what the configuration generated from it does (see
// reviewListed). Where the provider cannot tell that the generated
// configuration is safe, the object is left out: the result keeps only
// warnings, which name the object, so Terraform skips it and lists the
// others, and no part of it reaches a generated configuration. The provider
// does not repair an object for the user.
func (s *nfcIDServer) checkListResult(ctx context.Context, typeName string, result tfprotov6.ListResourceResult) tfprotov6.ListResourceResult {
	if hasError(result.Diagnostics) {
		return result
	}
	var diags []*tfprotov6.Diagnostic
	identity := s.emitIdentity(typeName, result.Identity, &diags)
	if result.Identity != nil && identity == nil {
		// The ID is not shown: it is not in NFC.
		return leftOut(result, objectLabel(typeName, "", result.DisplayName), diags, correctInNetBird)
	}
	label := objectLabel(typeName, identityID(typeName, result.Identity), result.DisplayName)
	if result.Resource == nil {
		return result
	}
	var paths []string
	kept := result.Diagnostics[:0:0]
	for _, d := range result.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityWarning && d.Summary == pendingNonNFC {
			paths = append(paths, d.Detail)
		} else {
			kept = append(kept, d)
		}
	}
	result.Diagnostics = kept
	unreadable := s.check(ctx, "resource", typeName, result.Resource, false)
	if len(paths) > 0 {
		// Strings not in NFC: the advice depends on whether a read of
		// the object fails too, for every field.
		var diags []*tfprotov6.Diagnostic
		for _, p := range paths {
			summary, detail := nonNFCWarning(label, p, len(unreadable) == 0)
			diags = append(diags, &tfprotov6.Diagnostic{Severity: tfprotov6.DiagnosticSeverityWarning, Summary: summary, Detail: detail})
		}
		for _, d := range unreadable {
			// An ID not in NFC is a string not in NFC the warnings above
			// name already, by its API field: one warning per field.
			if d.Summary != nfcIDSummary {
				diags = append(diags, d)
			}
		}
		result.Resource = nil
		return leftOut(result, label, diags, correctInNetBird)
	}
	if len(unreadable) > 0 {
		// The identity's ID is in NFC: the label names it.
		return leftOut(result, label, unreadable, correctInNetBird)
	}
	warnings, refusal := s.reviewListed(ctx, typeName, label, result.Resource)
	if refusal != nil {
		// The warnings would say to edit a block that is not generated.
		return leftOut(result, label, []*tfprotov6.Diagnostic{refusal}, "")
	}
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

// identityID is the id part of an identity, or "".
func identityID(typeName string, identity *tfprotov6.ResourceIdentityData) string {
	if identity == nil || identity.IdentityData == nil {
		return ""
	}
	value, err := identity.IdentityData.Unmarshal(identityType(typeName))
	var parts map[string]tftypes.Value
	var id string
	if err != nil || value.As(&parts) != nil || parts["id"].As(&id) != nil {
		return ""
	}
	return id
}

// objectLabel names a listed object in a warning: its type, its name and,
// when it is in NFC, its ID. Terraform merges warnings with the same
// summary, so each summary names its object. A name not in NFC is quoted
// in ASCII, so the warning shows how it is spelled.
func objectLabel(typeName, id, display string) string {
	quoted := strconv.Quote(display)
	if !norm.NFC.IsNormalString(display) {
		quoted = strconv.QuoteToASCII(display)
	}
	label := typeName + " " + quoted
	if id != "" && norm.NFC.IsNormalString(id) {
		label += " (" + id + ")"
	}
	return label
}

// leftOut is a result that keeps only its diagnostics, as warnings whose
// summaries name the object and the attribute (Terraform merges warnings
// that share a summary), each error followed by advice.
func leftOut(result tfprotov6.ListResourceResult, label string, diags []*tfprotov6.Diagnostic, advice string) tfprotov6.ListResourceResult {
	out := result.Diagnostics
	for _, d := range diags {
		w := *d
		if w.Severity == tfprotov6.DiagnosticSeverityError {
			w.Severity = tfprotov6.DiagnosticSeverityWarning
			w.Summary = "Listed " + label + " left out: " + w.Summary
			if w.Attribute != nil && len(w.Attribute.Steps()) > 0 {
				w.Summary += " in " + attributePathText(w.Attribute)
			}
			w.Detail += " The object is left out of the results."
			if advice != "" {
				w.Detail += " " + advice
			}
		}
		// The path is the listed object's, not one of the list block:
		// the summary names it.
		w.Attribute = nil
		out = append(out, &w)
	}
	return tfprotov6.ListResourceResult{Diagnostics: out}
}

// importByHand is the advice for an object left out that the resource can
// read, but whose generated configuration the provider cannot vouch for.
const importByHand = "Import it by hand, with a resource block you write and an import block."

// assignment says where to set an attribute to a literal: a nested
// attribute is set in its block, by its own name.
func assignment(where, literal string) string {
	if i := strings.LastIndex(where, "."); i >= 0 {
		return fmt.Sprintf("in the block %s, set %s = %s", where[:i], where[i+1:], literal)
	}
	return fmt.Sprintf("set %s = %s", where, literal)
}

// replacingStrings are the string attributes whose change replaces the
// object, by resource type, an element of a list written [0]
// (Test_replacingStrings keeps it complete).
var elementIndex = regexp.MustCompile(`\[\d+\]`)

var replacingStrings = map[string]map[string]bool{
	"netbird_setup_key": {"name": true, "type": true},
}

// reviewListed reviews the configuration Terraform generates from a listed
// object: the object without its read-only attributes, each attribute
// written as hclwrite writes its value, and a string that is valid JSON as
// jsonencode() of the decoded value. It returns warnings, and a refusal
// (an error) when the object is to be left out:
//   - when the resource's own validation refuses the object: NetBird can
//     hold values the resource refuses (a role it does not know, a port
//     written "00080"), and the generated configuration would be invalid;
//   - when an attribute would be written so that it does not parse back to
//     its value (a map key "for" opens a for expression);
//   - when a string that forces replacement is valid JSON, which Terraform
//     may write as jsonencode() of another string ("null " as null).
//
// Another string that is valid JSON, which jsonencode() would give back as
// another string, is listed with a warning that gives the literal to write
// instead: re-encoded, it only plans an update.
func (s *nfcIDServer) reviewListed(ctx context.Context, typeName, label string, resource *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, *tfprotov6.Diagnostic) {
	refuse := func(summary, detail string) *tfprotov6.Diagnostic {
		return &tfprotov6.Diagnostic{Severity: tfprotov6.DiagnosticSeverityError, Summary: summary, Detail: detail}
	}
	sch, err := s.resourceSchema(ctx, typeName)
	if err != nil || sch == nil || sch.Block == nil {
		return nil, uncheckedResult("resource", typeName, "the provider could not read its schema")
	}
	typ := sch.ValueType()
	value, err := resource.Unmarshal(typ)
	if err != nil {
		return nil, uncheckedResult("resource", typeName, "the result does not decode against its schema")
	}
	config := generatedConfig(sch.Block, value)
	encoded, err := tfprotov6.NewDynamicValue(typ, config)
	if err != nil {
		return nil, uncheckedResult("resource", typeName, "the object could not be encoded")
	}
	resp, err := s.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: typeName, Config: &encoded})
	if err != nil || resp == nil {
		return nil, uncheckedResult("resource", typeName, "the object could not be validated")
	}
	for _, d := range resp.Diagnostics {
		if d.Severity != tfprotov6.DiagnosticSeverityError {
			continue
		}
		where := "the object"
		if path := attributePrefix(d.Attribute); path != nil {
			where = attributePathText(path)
		}
		return nil, refuse("NetBird holds a value in "+where+" the resource refuses",
			fmt.Sprintf("NetBird holds a value in %s of the %s that the resource's validation refuses (%s: %s), so the "+
				"configuration generated for it would be invalid. Correct the value in NetBird, then list the object. It "+
				"can be imported by hand with the attribute left out, but an attribute left out can change on a later "+
				"update (a rule without ports loses its port restriction).",
				where, label, d.Summary, d.Detail))
	}

	var warnings []*tfprotov6.Diagnostic
	var refusal *tfprotov6.Diagnostic
	_ = tftypes.Walk(config, func(path *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		if refusal != nil {
			return false, nil
		}
		steps := path.Steps()
		if len(steps) == 0 {
			return true, nil
		}
		if _, ok := steps[len(steps)-1].(tftypes.AttributeName); !ok {
			// An element of a block or a nested attribute: an attribute
			// is reviewed whole, and its elements are not walked.
			return true, nil
		}
		attr := schemaAttributeAt(sch.Block, path)
		if attr == nil || attr.NestedType != nil {
			return true, nil // a block or a nested attribute: each attribute in it
		}
		if attr.Sensitive || v.IsNull() || !v.IsKnown() {
			return false, nil
		}
		warning, refused := attributeReview(typeName, label, attributePathText(path), v)
		if warning != nil {
			warnings = append(warnings, warning)
		}
		refusal = refused
		return false, nil
	})
	return warnings, refusal
}

// attributeReview reviews the value of one attribute as Terraform's
// generator writes it: a warning, or a refusal that leaves the object out.
func attributeReview(typeName, label, where string, v tftypes.Value) (*tfprotov6.Diagnostic, *tfprotov6.Diagnostic) {
	val, err := ctyValueOf(v)
	if err != nil {
		return nil, uncheckedResult("resource", typeName, "an attribute could not be converted")
	}
	if val.Type() == cty.String && json.Valid([]byte(val.AsString())) {
		return jsonStringReview(typeName, label, where, val.AsString())
	}
	if !writtenAlike(hclwrite.TokensForValue(val).Bytes(), val) {
		return nil, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityError,
			Summary:  "Terraform would write " + where + " so that it does not read back",
			Detail: fmt.Sprintf("Terraform's generator would write %s of the %s so that it does not parse, or parses to "+
				"another value (as a map key \"for\" opens a for expression). %s In the resource block you write, quote "+
				"such a map key (\"for\" = ...).", where, label, importByHand),
		}
	}
	return nil, nil
}

// jsonStringReview reviews a string attribute that is valid JSON, which
// Terraform's generator writes as jsonencode() of the decoded value unless
// that value is a lone number, bool or string.
func jsonStringReview(typeName, label, where, str string) (*tfprotov6.Diagnostic, *tfprotov6.Diagnostic) {
	literal := string(hclwrite.TokensForValue(cty.StringVal(str)).Bytes())
	if replacingStrings[typeName][elementIndex.ReplaceAllString(where, "[0]")] {
		return nil, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityError,
			Summary:  where + " is JSON, and a changed " + where + " replaces the object",
			Detail: fmt.Sprintf("The %s of the %s is valid JSON, which Terraform's generator can write as jsonencode(...) "+
				"of another string (\"null \" as null), and a changed %s replaces the object. %s In the resource block "+
				"you write, %s.", where, label, where, importByHand, assignment(where, literal)),
		}
	}
	var decoded ctyjson.SimpleJSONValue
	if err := decoded.UnmarshalJSON([]byte(str)); err != nil {
		return nil, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityError,
			Summary:  where + " is JSON Terraform cannot read",
			Detail:   fmt.Sprintf("Terraform's generator would leave %s of the %s out. %s In the resource block you write, %s.", where, label, importByHand, assignment(where, literal)),
		}
	}
	if decoded.Type().IsPrimitiveType() {
		return nil, nil // written as the string itself
	}
	expression := []byte("jsonencode(" + string(hclwrite.TokensForValue(decoded.Value).Bytes()) + ")")
	if writtenAlike(expression, cty.StringVal(str)) {
		return nil, nil // jsonencode() gives the string back
	}
	if back, ok := evaluated(expression); !ok || back.Type() != cty.String {
		return nil, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityError,
			Summary:  "Terraform would write " + where + " so that it does not parse",
			Detail: fmt.Sprintf("Terraform's generator would write %s of the %s as an expression that does not parse "+
				"or evaluate (as a key \"for\" opens a for expression). %s In the resource block you write, %s.", where, label, importByHand, assignment(where, literal)),
		}
	}
	return &tfprotov6.Diagnostic{
		Severity: tfprotov6.DiagnosticSeverityWarning,
		Summary:  "Generated configuration of " + label + ": write " + where + " as a string",
		Detail: fmt.Sprintf("The %s of the %s is valid JSON, which Terraform's generator writes as jsonencode(...) of "+
			"another string: left so, the plan changes the string, or fails where the resource does not let it change "+
			"(a user's name). In the generated resource block, %s", where, label, assignment(where, literal)),
	}, nil
}

// writtenAlike reports whether written, an HCL expression, parses and
// evaluates to want.
func writtenAlike(written []byte, want cty.Value) bool {
	got, ok := evaluated(written)
	if !ok {
		return false
	}
	converted, err := convert.Convert(got, want.Type())
	if err != nil {
		return false
	}
	eq := converted.Equals(want)
	return eq.IsKnown() && eq.True()
}

// evaluated is the value of an HCL expression, with jsonencode as
// Terraform defines it.
func evaluated(expression []byte) (cty.Value, bool) {
	expr, diags := hclsyntax.ParseExpression(expression, "generated.tf", hcl.InitialPos)
	if diags.HasErrors() {
		return cty.NilVal, false
	}
	got, diags := expr.Value(&hcl.EvalContext{Functions: map[string]function.Function{"jsonencode": stdlib.JSONEncodeFunc}})
	if diags.HasErrors() || !got.IsWhollyKnown() {
		return cty.NilVal, false
	}
	return got, true
}

// ctyValueOf converts a protocol value into the cty value Terraform holds.
func ctyValueOf(v tftypes.Value) (cty.Value, error) {
	typ, err := ctyTypeOf(v.Type())
	if err != nil {
		return cty.NilVal, err
	}
	if v.IsNull() {
		return cty.NullVal(typ), nil
	}
	switch t := v.Type().(type) {
	case tftypes.List, tftypes.Set, tftypes.Tuple:
		var elems []tftypes.Value
		if err := v.As(&elems); err != nil {
			return cty.NilVal, err
		}
		vals := make([]cty.Value, 0, len(elems))
		for _, e := range elems {
			c, err := ctyValueOf(e)
			if err != nil {
				return cty.NilVal, err
			}
			vals = append(vals, c)
		}
		switch t.(type) {
		case tftypes.List:
			if len(vals) == 0 {
				return cty.ListValEmpty(typ.ElementType()), nil
			}
			return cty.ListVal(vals), nil
		case tftypes.Set:
			if len(vals) == 0 {
				return cty.SetValEmpty(typ.ElementType()), nil
			}
			return cty.SetVal(vals), nil
		default:
			return cty.TupleVal(vals), nil
		}
	case tftypes.Map, tftypes.Object:
		var elems map[string]tftypes.Value
		if err := v.As(&elems); err != nil {
			return cty.NilVal, err
		}
		vals := make(map[string]cty.Value, len(elems))
		for k, e := range elems {
			c, err := ctyValueOf(e)
			if err != nil {
				return cty.NilVal, err
			}
			vals[k] = c
		}
		if _, ok := t.(tftypes.Map); ok {
			if len(vals) == 0 {
				return cty.MapValEmpty(typ.ElementType()), nil
			}
			return cty.MapVal(vals), nil
		}
		return cty.ObjectVal(vals), nil
	}
	switch {
	case v.Type().Is(tftypes.String):
		var str string
		err := v.As(&str)
		return cty.StringVal(str), err
	case v.Type().Is(tftypes.Bool):
		var b bool
		err := v.As(&b)
		return cty.BoolVal(b), err
	case v.Type().Is(tftypes.Number):
		n := new(big.Float)
		err := v.As(&n)
		return cty.NumberVal(n), err
	}
	return cty.NilVal, fmt.Errorf("unsupported type %s", v.Type())
}

// ctyTypeOf converts a protocol type.
func ctyTypeOf(t tftypes.Type) (cty.Type, error) {
	switch t := t.(type) {
	case tftypes.List:
		e, err := ctyTypeOf(t.ElementType)
		return cty.List(e), err
	case tftypes.Set:
		e, err := ctyTypeOf(t.ElementType)
		return cty.Set(e), err
	case tftypes.Map:
		e, err := ctyTypeOf(t.ElementType)
		return cty.Map(e), err
	case tftypes.Tuple:
		elems := make([]cty.Type, 0, len(t.ElementTypes))
		for _, et := range t.ElementTypes {
			e, err := ctyTypeOf(et)
			if err != nil {
				return cty.NilType, err
			}
			elems = append(elems, e)
		}
		return cty.Tuple(elems), nil
	case tftypes.Object:
		attrs := make(map[string]cty.Type, len(t.AttributeTypes))
		for name, at := range t.AttributeTypes {
			a, err := ctyTypeOf(at)
			if err != nil {
				return cty.NilType, err
			}
			attrs[name] = a
		}
		return cty.Object(attrs), nil
	}
	switch {
	case t.Is(tftypes.String):
		return cty.String, nil
	case t.Is(tftypes.Bool):
		return cty.Bool, nil
	case t.Is(tftypes.Number):
		return cty.Number, nil
	}
	return cty.NilType, fmt.Errorf("unsupported type %s", t)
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
