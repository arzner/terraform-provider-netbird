package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Test_dataSourceExamples checks that every data source example, which the
// docs copy, uses the data source it documents and neither declares nor
// refers to a resource. The examples are parsed, so a commented-out block
// counts for nothing.
func Test_dataSourceExamples(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("..", "..", "examples", "data-sources", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no data source examples found: %v", err)
	}
	for _, dir := range dirs {
		name := filepath.Base(dir)
		file := filepath.Join(dir, "data-source.tf")
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		f, diags := hclsyntax.ParseConfig(raw, file, hcl.InitialPos)
		if diags.HasErrors() {
			t.Errorf("%s: %s", name, diags.Error())
			continue
		}
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			t.Fatalf("%s: unexpected body type %T", name, f.Body)
		}
		uses := false
		for _, b := range body.Blocks {
			switch {
			case b.Type == "resource":
				t.Errorf("%s: the data source example declares a resource; use data %q", name, name)
			case b.Type == "data" && len(b.Labels) == 2 && b.Labels[0] == name:
				uses = true
			}
			for _, ref := range blockReferences(b.Body) {
				if strings.HasPrefix(ref.RootName(), "netbird_") {
					t.Errorf("%s: the data source example refers to the resource %s; use a data source", name, ref.RootName())
				}
			}
		}
		if !uses {
			t.Errorf("%s: the data source example does not use data %q", name, name)
		}
	}
}

// blockReferences returns the references in a block's attributes, nested
// blocks included.
func blockReferences(body *hclsyntax.Body) []hcl.Traversal {
	var refs []hcl.Traversal
	for _, a := range body.Attributes {
		refs = append(refs, a.Expr.Variables()...)
	}
	for _, b := range body.Blocks {
		refs = append(refs, blockReferences(b.Body)...)
	}
	return refs
}
