// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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

// rawErrorText matches a line that puts an error's text, or an error
// formatted with %v or %s, into a string.
var rawErrorText = regexp.MustCompile(`\.Error\(\)|Sprintf\(.*%[vs].*\berr\b`)

// Test_noRawErrorsInDiagnostics: no resource, data source or helper puts an
// error's text into a diagnostic or a message itself; apiErrorDetail (or
// addAPIError) decides what is shown. A line that does so for an error the
// provider makes from configuration, not from an API call, says so with the
// marker "not an API error". The API client and the helper itself are
// exempt: they are where the decision is made.
func Test_noRawErrorsInDiagnostics(t *testing.T) {
	exempt := map[string]bool{"api_error.go": true, "http_client.go": true, "connection.go": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || exempt[f] {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for i, line := range strings.Split(string(src), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "//") || !rawErrorText.MatchString(code) || strings.Contains(code, "not an API error") {
				continue
			}
			t.Errorf("%s:%d puts an error's text into a message; use addAPIError or apiErrorDetail, or mark a "+
				"configuration error with \"// not an API error: <why>\": %s", f, i+1, code)
		}
	}
	if checked < 50 {
		t.Fatalf("checked only %d files; the test runs in the wrong directory", checked)
	}
}
