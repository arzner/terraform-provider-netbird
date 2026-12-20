// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_apiErrorDetail: the errors whose text the provider controls are shown
// as they are; anything else, decoding errors first of all, is replaced by a
// fixed text that quotes nothing.
func Test_apiErrorDetail(t *testing.T) {
	_, parseErr := time.Parse(time.RFC3339, "SECRET-in-a-timestamp")
	var syntaxErr error = &json.SyntaxError{Offset: 1}
	var typeErr error
	{
		var v struct{ N int }
		typeErr = json.Unmarshal([]byte(`{"N":"SECRET"}`), &v)
	}
	apiErr := &netbird.APIError{StatusCode: 404, Message: "group not found"}
	decodeText := "The Management API answered, but the answer holds a value of a form the provider cannot read."
	for name, tc := range map[string]struct {
		err  error
		want string // exact, or a prefix ending in "..."
	}{
		"nil":                     {nil, ""},
		"API client error":        {requestError{msg: "the connection to the management API was refused", err: errors.New("SECRET")}, "the connection to the management API was refused"},
		"NetBird denial":          {netbirdDenial{msg: "permission denied"}, "permission denied"},
		"client's own message":    {safeError("the management API redirected the request"), "the management API redirected the request"},
		"NetBird's error":         {apiErr, "group not found"},
		"unknown configuration":   {errProviderConfigUnknown, errProviderConfigUnknown.Error()},
		"provider's message":      {providerErrorf("user %s not found", "u1"), "user u1 not found"},
		"prefix and safe cause":   {withPrefix("list networks", apiErr), "list networks: group not found"},
		"prefix and unsafe cause": {withPrefix("decoding the users list", parseErr), "decoding the users list: " + decodeText + "..."},
		"time value":              {parseErr, decodeText + "..."},
		"JSON syntax":             {syntaxErr, decodeText + "..."},
		"JSON type":               {typeErr, decodeText + "..."},
		"URL error": {
			&url.Error{Op: "Get", URL: "https://user:SECRET@nb/api?sig=SECRET", Err: errors.New("SECRET")},
			"The request to the Management API did not complete...",
		},
		// A wrapper the provider does not know may add text that is not
		// checked, also around an error that is safe on its own.
		"unknown wrapper":  {fmt.Errorf("SECRET: %w", apiErr), "The request to the Management API failed with an error the provider does not show..."},
		"unknown error":    {errors.New("SECRET"), "The request to the Management API failed with an error the provider does not show..."},
		"wrapped decoding": {fmt.Errorf("x: %w", parseErr), decodeText + "..."},
	} {
		t.Run(name, func(t *testing.T) {
			got := apiErrorDetail(tc.err)
			if want, prefix := strings.CutSuffix(tc.want, "..."); prefix {
				if !strings.HasPrefix(got, want) {
					t.Errorf("expected %q..., found %q", want, got)
				}
			} else if got != tc.want {
				t.Errorf("expected %q, found %q", tc.want, got)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("the detail quotes the error: %q", got)
			}
		})
	}
}

// Test_providerErrorf_refusesErrors: a provider message cannot carry an
// error's text, which is what prefixedError is for.
func Test_providerErrorf_refusesErrors(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected a panic for an error argument")
		}
	}()
	_ = providerErrorf("failed: %v", errors.New("x"))
}

// A 2xx answer the client library cannot decode reaches the diagnostics of a
// resource and of a data source without the value it could not read.
func Test_apiErrorDetail_callSites(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/setup-keys/id":
			_, _ = io.WriteString(w, `{"id":"id","name":"k","expires":"SECRET-signed-url","last_used":"SECRET"}`)
		case "/api/users":
			_, _ = io.WriteString(w, `[{"id":"u1","name":"n","email":"e","role":"user","status":"active","auto_groups":[],"is_blocked":false,"last_login":"SECRET-token"}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
	}))
	t.Cleanup(srv.Close)
	client := netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"),
		netbird.WithHttpClient(testAPIClient(http.DefaultClient, time.Second, 0)))

	t.Run("resource read", func(t *testing.T) {
		r := &SetupKey{client: client}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
		if !ok {
			t.Fatal("schema type is not an object")
		}
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "id")
		state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
		resp := resource.ReadResponse{State: state}
		r.Read(ctx, resource.ReadRequest{State: state}, &resp)
		got := diagText(resp.Diagnostics)
		if !resp.Diagnostics.HasError() || strings.Contains(got, "SECRET") || !strings.Contains(got, "cannot read") {
			t.Errorf("expected a decoding error without the value, found %q", got)
		}
	})
	t.Run("data source read", func(t *testing.T) {
		d := &UserDataSource{client: client}
		var sch datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sch)
		typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
		if !ok {
			t.Fatal("schema type is not an object")
		}
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "u1")
		config := tfsdk.Config{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
		resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
		d.Read(ctx, datasource.ReadRequest{Config: config}, &resp)
		got := diagText(resp.Diagnostics)
		if !resp.Diagnostics.HasError() || strings.Contains(got, "SECRET") || !strings.Contains(got, "cannot read") {
			t.Errorf("expected a decoding error without the value, found %q", got)
		}
	})
}

// errorValueName matches the names the provider gives error values; the
// check works on the syntax alone, since the golang.org/x/tools in go.mod
// cannot load the types of this Go version.
var errorValueName = regexp.MustCompile(`^(err|e|[a-z][A-Za-z]*Err)$`)

// isErrorValue reports an expression the provider uses for an error: a name
// errorValueName matches (a variable or a field), or a call that returns a
// new error (errors.Join, errors.New, fmt.Errorf).
func isErrorValue(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return errorValueName.MatchString(e.Name)
	case *ast.SelectorExpr:
		return errorValueName.MatchString(e.Sel.Name)
	case *ast.ParenExpr:
		return isErrorValue(e.X)
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok {
				switch pkg.Name + "." + sel.Sel.Name {
				case "errors.Join", "errors.New", "fmt.Errorf":
					return true
				}
			}
		}
	}
	return false
}

// rawErrorFindings parses the Go files in dir (tests left out) and reports,
// for every file not in exempt, each place that turns an error into text: a
// call of an Error method, or a fmt function given an error value as an
// argument (fmt.Sprint(err), a Sprintf across lines, errors.Join passed to
// fmt). Where the text goes is not traced: any such formatting outside the
// API client and apiErrorDetail is reported, which covers what reaches a
// diagnostic or a log. A line marked "not an API error", the call's or the
// argument's, is let pass. Findings are "file:line".
func rawErrorFindings(t *testing.T, dir string, exempt map[string]bool) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var findings []string
	parsed := 0
	for _, path := range files {
		name := filepath.Base(path)
		if strings.HasSuffix(name, "_test.go") || exempt[name] {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		parsed++
		marked := map[int]bool{}
		for _, group := range file.Comments {
			for _, c := range group.List {
				if strings.Contains(c.Text, "not an API error") {
					marked[fset.Position(c.Pos()).Line] = true
				}
			}
		}
		report := func(call, arg ast.Node) {
			callLine, argLine := fset.Position(call.Pos()).Line, fset.Position(arg.Pos()).Line
			if !marked[callLine] && !marked[argLine] {
				findings = append(findings, fmt.Sprintf("%s:%d", name, argLine))
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "Error" && len(call.Args) == 0 {
				report(call, call)
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" {
				for _, arg := range call.Args {
					if isErrorValue(arg) {
						report(call, arg)
					}
				}
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return findings
}

// Test_rawErrorCheck: the check finds what the fixture marks "want", and
// nothing else.
func Test_rawErrorCheck(t *testing.T) {
	dir := filepath.Join("testdata", "rawerrors")
	src, err := os.ReadFile(filepath.Join(dir, "rawerrors.go"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), "// want") {
			want = append(want, fmt.Sprintf("rawerrors.go:%d", i+1))
		}
	}
	got := rawErrorFindings(t, dir, nil)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("expected findings %v, found %v", want, got)
	}
}

// Test_noRawErrorsInDiagnostics: no resource, data source or helper turns an
// error into text itself; apiErrorDetail (or addAPIError) decides what is
// shown. A line that formats an error the provider makes from configuration,
// not from an API call, says so with the marker "not an API error". The API
// client and the helper itself are exempt: they are where the decision is
// made.
func Test_noRawErrorsInDiagnostics(t *testing.T) {
	exempt := map[string]bool{"api_error.go": true, "http_client.go": true, "connection.go": true}
	for _, f := range rawErrorFindings(t, ".", exempt) {
		t.Errorf("%s turns an error into text; use addAPIError or apiErrorDetail, or mark a configuration "+
			"error with \"// not an API error: <why>\"", f)
	}
}
