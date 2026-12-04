package provider

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_identityProviderAPIToTerraform(t *testing.T) {
	cases := []struct {
		resource *api.IdentityProvider
		expected IdentityProviderModel
	}{
		{
			resource: &api.IdentityProvider{
				Id:       valPtr("idp1"),
				Name:     "OIDC Provider",
				Type:     api.IdentityProviderTypeOidc,
				ClientId: "client-id",
				Issuer:   "https://auth.example.com",
			},
			expected: IdentityProviderModel{
				Id:       types.StringValue("idp1"),
				Name:     types.StringValue("OIDC Provider"),
				Type:     types.StringValue("oidc"),
				ClientId: types.StringValue("client-id"),
				Issuer:   types.StringValue("https://auth.example.com"),
			},
		},
		{
			resource: &api.IdentityProvider{
				Id:       valPtr("idp2"),
				Name:     "Okta",
				Type:     api.IdentityProviderTypeOkta,
				ClientId: "okta-client",
				Issuer:   "https://dev-123.okta.com",
			},
			expected: IdentityProviderModel{
				Id:       types.StringValue("idp2"),
				Name:     types.StringValue("Okta"),
				Type:     types.StringValue("okta"),
				ClientId: types.StringValue("okta-client"),
				Issuer:   types.StringValue("https://dev-123.okta.com"),
			},
		},
	}

	for _, c := range cases {
		var out IdentityProviderModel
		// Preserve client_secret as it's write-only
		out.ClientSecret = types.StringValue("preserved-secret")
		identityProviderAPIToTerraform(c.resource, &out)

		// client_secret should be preserved from existing state
		c.expected.ClientSecret = types.StringValue("preserved-secret")
		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

func Test_identityProviderTerraformToAPI(t *testing.T) {
	cases := []struct {
		data     IdentityProviderModel
		expected api.IdentityProviderRequest
	}{
		{
			data: IdentityProviderModel{
				Id:           types.StringValue("idp1"),
				Name:         types.StringValue("OIDC Provider"),
				Type:         types.StringValue("oidc"),
				ClientId:     types.StringValue("client-id"),
				ClientSecret: types.StringValue("secret"),
				Issuer:       types.StringValue("https://auth.example.com"),
			},
			expected: api.IdentityProviderRequest{
				Name:         "OIDC Provider",
				Type:         api.IdentityProviderTypeOidc,
				ClientId:     "client-id",
				ClientSecret: "secret",
				Issuer:       "https://auth.example.com",
			},
		},
		{
			data: IdentityProviderModel{
				Name:         types.StringValue("Entra ID"),
				Type:         types.StringValue("entra"),
				ClientId:     types.StringValue("entra-client"),
				ClientSecret: types.StringValue("entra-secret"),
				Issuer:       types.StringValue("https://login.microsoftonline.com/tenant/v2.0"),
			},
			expected: api.IdentityProviderRequest{
				Name:         "Entra ID",
				Type:         api.IdentityProviderTypeEntra,
				ClientId:     "entra-client",
				ClientSecret: "entra-secret",
				Issuer:       "https://login.microsoftonline.com/tenant/v2.0",
			},
		},
	}

	for _, c := range cases {
		out := identityProviderTerraformToAPI(context.Background(), c.data)
		if !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
		}
	}
}

// Test_identityProviderTypes compares the accepted types with the cases of
// IdentityProviderType.IsValid in the pinned netbird module, the check the
// server makes, so a type NetBird adds or stops accepting fails here instead
// of at plan time for users.
func Test_identityProviderTypes(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/netbirdio/netbird").Output()
	if err != nil {
		t.Fatalf("locate the netbird module (run `go mod download`): %v", err)
	}
	file := filepath.Join(strings.TrimSpace(string(out)), "management", "server", "types", "identity_provider.go")
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	constants := map[string]string{}
	var isValid *ast.FuncDecl
	for _, decl := range parsed.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.CONST {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, v := range vs.Values {
					if lit, ok := v.(*ast.BasicLit); ok && lit.Kind == token.STRING && i < len(vs.Names) {
						constants[vs.Names[i].Name] = strings.Trim(lit.Value, `"`)
					}
				}
			}
		case *ast.FuncDecl:
			if d.Name.Name == "IsValid" && d.Recv != nil && len(d.Recv.List) == 1 {
				if id, ok := d.Recv.List[0].Type.(*ast.Ident); ok && id.Name == "IdentityProviderType" {
					isValid = d
				}
			}
		}
	}
	if isValid == nil {
		t.Fatalf("no IdentityProviderType.IsValid in %s", file)
	}
	// IsValid must be `switch t { case ...: return true }; return false`, so
	// the types are exactly the cases; any other shape fails here to be read
	// again.
	body := isValid.Body.List
	var sw *ast.SwitchStmt
	if len(body) == 2 && testReturns(body[1], "false") {
		sw, _ = body[0].(*ast.SwitchStmt)
	}
	if sw == nil {
		t.Fatalf("IsValid in %s is no longer a switch followed by return false", file)
	}
	// The switch must be on the receiver itself, so a case is the type as
	// sent, not a transformed one.
	recv := isValid.Recv.List[0].Names
	if tag, ok := sw.Tag.(*ast.Ident); sw.Init != nil || !ok || len(recv) != 1 || tag.Name != recv[0].Name {
		t.Fatalf("IsValid in %s no longer switches on its receiver", file)
	}
	var server []string
	for _, st := range sw.Body.List {
		clause, ok := st.(*ast.CaseClause)
		if !ok || len(clause.List) == 0 || len(clause.Body) != 1 || !testReturns(clause.Body[0], "true") {
			t.Fatalf("IsValid in %s has a clause other than case ...: return true", file)
		}
		for _, e := range clause.List {
			id, ok := e.(*ast.Ident)
			if !ok {
				t.Fatalf("unexpected case expression %T in IsValid", e)
			}
			v, ok := constants[id.Name]
			if !ok {
				t.Fatalf("IsValid case %s is not a string constant of %s", id.Name, file)
			}
			server = append(server, v)
		}
	}
	slices.Sort(server)
	if len(server) == 0 {
		t.Fatalf("no accepted types found in IsValid of %s", file)
	}
	if !slices.Equal(server, identityProviderTypes) {
		t.Errorf("the server accepts the types %v, the provider accepts %v", server, identityProviderTypes)
	}
}

// testReturns reports whether st is `return <ident>`.
func testReturns(st ast.Stmt, ident string) bool {
	ret, ok := st.(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	id, ok := ret.Results[0].(*ast.Ident)
	return ok && id.Name == ident
}
