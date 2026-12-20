// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// decomposed is José with the accent as a combining character: not in NFC.
const decomposed = "Jose\u0301"

// Test_nonNFCIDs: every ID attribute is checked, through lists, sets, maps
// and nested objects; other attributes are not; and the path reported never
// spells the ID.
func Test_nonNFCIDs(t *testing.T) {
	str := tftypes.String
	strs := tftypes.List{ElementType: str}
	user := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"id": str, "name": str}}
	rule := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"sources": strs}}
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                  str,
		"name":                str,
		"auto_groups":         strs,
		"distribution_groups": tftypes.Set{ElementType: str},
		"authorized_groups":   tftypes.Map{ElementType: strs},
		"users":               tftypes.List{ElementType: user},
		"rule":                tftypes.List{ElementType: rule},
	}}
	list := func(values ...string) tftypes.Value {
		out := make([]tftypes.Value, len(values))
		for i, v := range values {
			out[i] = tftypes.NewValue(str, v)
		}
		return tftypes.NewValue(strs, out)
	}
	build := func(edit func(map[string]tftypes.Value)) tftypes.Value {
		v := map[string]tftypes.Value{
			"id":                  tftypes.NewValue(str, "a"),
			"name":                tftypes.NewValue(str, decomposed), // a name, not an ID
			"auto_groups":         list("g1", "g2"),
			"distribution_groups": tftypes.NewValue(tftypes.Set{ElementType: str}, []tftypes.Value{tftypes.NewValue(str, "g1")}),
			"authorized_groups":   tftypes.NewValue(tftypes.Map{ElementType: strs}, map[string]tftypes.Value{"g1": list(decomposed)}),
			"users": tftypes.NewValue(tftypes.List{ElementType: user}, []tftypes.Value{
				tftypes.NewValue(user, map[string]tftypes.Value{"id": tftypes.NewValue(str, "u1"), "name": tftypes.NewValue(str, decomposed)}),
			}),
			"rule": tftypes.NewValue(tftypes.List{ElementType: rule}, []tftypes.Value{
				tftypes.NewValue(rule, map[string]tftypes.Value{"sources": list("g1")}),
			}),
		}
		if edit != nil {
			edit(v)
		}
		return tftypes.NewValue(typ, v)
	}
	for name, tc := range map[string]struct {
		edit func(map[string]tftypes.Value)
		want []string
	}{
		"all in NFC, names aside": {},
		"the object's ID":         {edit: func(v map[string]tftypes.Value) { v["id"] = tftypes.NewValue(str, decomposed) }, want: []string{"id"}},
		"an ID in a list":         {edit: func(v map[string]tftypes.Value) { v["auto_groups"] = list("g1", decomposed) }, want: []string{"auto_groups[1]"}},
		"an ID in a set": {edit: func(v map[string]tftypes.Value) {
			v["distribution_groups"] = tftypes.NewValue(tftypes.Set{ElementType: str}, []tftypes.Value{tftypes.NewValue(str, decomposed)})
		}, want: []string{"distribution_groups"}},
		"an ID as a map key": {edit: func(v map[string]tftypes.Value) {
			v["authorized_groups"] = tftypes.NewValue(tftypes.Map{ElementType: strs}, map[string]tftypes.Value{decomposed: list("root")})
		}, want: []string{"authorized_groups"}},
		"an ID of a nested object": {edit: func(v map[string]tftypes.Value) {
			v["users"] = tftypes.NewValue(tftypes.List{ElementType: user}, []tftypes.Value{
				tftypes.NewValue(user, map[string]tftypes.Value{"id": tftypes.NewValue(str, decomposed), "name": tftypes.NewValue(str, "n")}),
			})
		}, want: []string{"users[0].id"}},
		"an ID in a nested list": {edit: func(v map[string]tftypes.Value) {
			v["rule"] = tftypes.NewValue(tftypes.List{ElementType: rule}, []tftypes.Value{
				tftypes.NewValue(rule, map[string]tftypes.Value{"sources": list(decomposed)}),
			})
		}, want: []string{"rule[0].sources[0]"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, p := range nonNFCIDs(build(tc.edit)) {
				text := attributePathText(p)
				got = append(got, text)
				if strings.Contains(p.String(), "Jose") || strings.Contains(text, "Jose") {
					t.Errorf("the path %s spells the ID", p)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

func Test_idAttribute(t *testing.T) {
	for name, want := range map[string]bool{
		"id": true, "ids": true, "user_id": true, "guardrail_ids": true, "created_by": true,
		"groups": true, "auto_groups": true, "peer_groups": true, "sources": true, "destinations": true,
		"peers": true, "target_users": true, "policies": true, "resources": true, "routers": true,
		"name": false, "email": false, "description": false, "domain": false, "users": false, "rule": false,
	} {
		if idAttribute(name) != want {
			t.Errorf("%s: expected %t", name, want)
		}
	}
}

// Test_NewProtocol6Server_keepsOptionalInterfaces: the wrapper embeds the
// required interface only. The provider defines no list resources, actions
// or state stores, whose optional interfaces it would hide; one that does
// has to extend the wrapper first.
func Test_NewProtocol6Server_keepsOptionalInterfaces(t *testing.T) {
	p := New("test")()
	if _, ok := p.(fwprovider.ProviderWithListResources); ok {
		t.Error("the provider has list resources: forward ProviderServerWithListResource in nfcIDServer")
	}
	if _, ok := p.(fwprovider.ProviderWithActions); ok {
		t.Error("the provider has actions: forward ProviderServerWithActions in nfcIDServer")
	}
}

// protocolValue is a value of an object type with the given attributes set
// and every other one null.
func protocolValue(t *testing.T, typ tftypes.Type, set map[string]tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("%v is no object type", typ)
	}
	values := map[string]tftypes.Value{}
	for name, at := range obj.AttributeTypes {
		values[name] = tftypes.NewValue(at, nil)
	}
	for name, v := range set {
		values[name] = v
	}
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
	if err != nil {
		t.Fatal(err)
	}
	return &dv
}

// configuredServer is the provider's server, configured against a stub.
func configuredServer(t *testing.T, url string) (tfprotov6.ProviderServer, *tfprotov6.GetProviderSchemaResponse) {
	t.Helper()
	ctx := context.Background()
	server := NewProtocol6Server(New("test"))()
	schema, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NB_PAT", "")
	t.Setenv("NB_BEARER_TOKEN", "")
	t.Setenv("NB_MANAGEMENT_URL", "")
	t.Setenv("NB_ACCOUNT_ID", "")
	config := protocolValue(t, schema.Provider.ValueType(), map[string]tftypes.Value{
		"management_url": tftypes.NewValue(tftypes.String, url),
		"token":          tftypes.NewValue(tftypes.String, "t"),
	})
	resp, err := server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: config})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("configure: %s: %s", d.Summary, d.Detail)
		}
	}
	return server, schema
}

// Test_UserDataSource_refusesDecomposedID reads netbird_user through the
// provider's server against a stub whose user IDs come, as from an identity
// provider, in another normal form.
func Test_UserDataSource_refusesDecomposedID(t *testing.T) {
	for name, tc := range map[string]struct {
		users []map[string]any
		want  string // the attribute the error names; none when empty
	}{
		"the user's ID decomposed": {
			users: []map[string]any{{"id": decomposed, "email": "jose@example.com", "name": "Jose", "role": "user", "auto_groups": []string{"g1"}}},
			want:  "id",
		},
		"a group ID of the user decomposed": {
			users: []map[string]any{{"id": "u1", "email": "jose@example.com", "name": "Jose", "role": "user", "auto_groups": []string{"g1", decomposed}}},
			want:  "auto_groups[", // sorted, so at whichever index
		},
		"another user's ID decomposed": {
			users: []map[string]any{
				{"id": "u1", "email": "jose@example.com", "name": "Jose", "role": "user", "auto_groups": []string{"g1"}},
				{"id": decomposed, "email": "other@example.com", "name": "Other", "role": "user", "auto_groups": []string{}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/api/accounts" {
					_, _ = io.WriteString(w, `[{"id":"a1"}]`)
					return
				}
				if r.Method != http.MethodGet || r.URL.Path != "/api/users" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
					return
				}
				out, _ := json.Marshal(tc.users)
				_, _ = w.Write(out)
			}))
			defer srv.Close()
			server, schema := configuredServer(t, srv.URL)
			typ := schema.DataSourceSchemas["netbird_user"].ValueType()
			resp, err := server.ReadDataSource(context.Background(), &tfprotov6.ReadDataSourceRequest{
				TypeName: "netbird_user",
				Config:   protocolValue(t, typ, map[string]tftypes.Value{"email": tftypes.NewValue(tftypes.String, "jose@example.com")}),
			})
			if err != nil {
				t.Fatal(err)
			}
			var errs []*tfprotov6.Diagnostic
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					errs = append(errs, d)
				}
			}
			if tc.want == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no error, found %s: %s", errs[0].Summary, errs[0].Detail)
				}
				return
			}
			if len(errs) != 1 || errs[0].Summary != "ID not in Unicode normal form C" ||
				!strings.Contains(errs[0].Detail, "in "+tc.want) || !strings.Contains(errs[0].Detail, "of the data source netbird_user") {
				t.Fatalf("expected one error naming %s of netbird_user, found %+v", tc.want, errs)
			}
			if strings.Contains(errs[0].Detail, "Jose") || strings.Contains(errs[0].Attribute.String(), "Jose") {
				t.Errorf("the error spells the ID: %s", errs[0].Detail)
			}
		})
	}
}

// Test_Group_nonNFCIDEscape: a group whose answer holds a peer ID not in NFC
// is refused on read, so a refresh stops; deleting it without a refresh
// (terraform destroy -refresh=false) still works, since a deleted object has
// no state to check.
func Test_Group_nonNFCIDEscape(t *testing.T) {
	var deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/accounts":
			_, _ = io.WriteString(w, `[{"id":"a1"}]`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/groups/g1":
			out, _ := json.Marshal(map[string]any{"id": "g1", "name": "g", "peers_count": 1, "resources_count": 0,
				"peers": []map[string]any{{"id": decomposed, "name": "p"}}, "resources": []any{}, "issued": "api"})
			_, _ = w.Write(out)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/groups/g1":
			deleted = true
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found","code":404}`)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	server, schema := configuredServer(t, srv.URL)
	typ := schema.ResourceSchemas["netbird_group"].ValueType()
	prior := protocolValue(t, typ, map[string]tftypes.Value{
		"id":   tftypes.NewValue(tftypes.String, "g1"),
		"name": tftypes.NewValue(tftypes.String, "g"),
	})
	read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "netbird_group", CurrentState: prior})
	if err != nil {
		t.Fatal(err)
	}
	refused := false
	for _, d := range read.Diagnostics {
		refused = refused || d.Summary == "ID not in Unicode normal form C"
	}
	if !refused {
		t.Fatalf("expected the read refused, found %+v", read.Diagnostics)
	}
	null, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, nil))
	if err != nil {
		t.Fatal(err)
	}
	apply, err := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "netbird_group", PriorState: prior, PlannedState: &null, Config: &null,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range apply.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("expected the delete to pass, found %s: %s", d.Summary, d.Detail)
		}
	}
	if !deleted {
		t.Error("expected the group deleted")
	}
}
