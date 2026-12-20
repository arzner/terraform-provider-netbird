// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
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
	for path, decl := range map[string]idDeclaration{
		"test_type.id": idValues, "test_type.auto_groups": idValues, "test_type.distribution_groups": idValues,
		"test_type.authorized_groups": idKeys, "test_type.users.id": idValues, "test_type.rule.sources": idValues,
	} {
		idAttributes[path] = decl
		defer delete(idAttributes, path)
	}
	for name, tc := range map[string]struct {
		edit func(map[string]tftypes.Value)
		want []string
	}{
		"all in NFC, names and the values of a map aside": {},
		"the object's ID": {edit: func(v map[string]tftypes.Value) { v["id"] = tftypes.NewValue(str, decomposed) }, want: []string{"id"}},
		"an ID in a list": {edit: func(v map[string]tftypes.Value) { v["auto_groups"] = list("g1", decomposed) }, want: []string{"auto_groups[1]"}},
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
			for _, p := range nonNFCIDs("test_type", build(tc.edit)) {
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
	clearConnectionEnv(t, nil)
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
// is refused on read, so a refresh stops. A delete has no state to check, so
// one without a refresh still goes through; whether it deletes the right
// object depends on the group's own ID in the state, which the provider
// documentation says to check in NetBird first (terraform state rm and a
// cleanup in NetBird are the safe way out).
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

// fakeServer is a provider server with one resource, data source and
// ephemeral resource of the type test_type, whose results are set per test.
type fakeServer struct {
	tfprotov6.ProviderServer
	schemaFails int // GetProviderSchema fails this many times first
	result      *tfprotov6.DynamicValue
	identity    *tfprotov6.ResourceIdentityData // returned with a resource result
	closed      [][]byte                        // the private data of each CloseEphemeralResource
}

func fakeIdentitySchema() *tfprotov6.ResourceIdentitySchema {
	return &tfprotov6.ResourceIdentitySchema{IdentityAttributes: []*tfprotov6.ResourceIdentitySchemaAttribute{
		{Name: "id", Type: tftypes.String, RequiredForImport: true},
	}}
}

func (f *fakeServer) GetResourceIdentitySchemas(context.Context, *tfprotov6.GetResourceIdentitySchemasRequest) (*tfprotov6.GetResourceIdentitySchemasResponse, error) {
	return &tfprotov6.GetResourceIdentitySchemasResponse{IdentitySchemas: map[string]*tfprotov6.ResourceIdentitySchema{"test_type": fakeIdentitySchema()}}, nil
}

func fakeSchema() *tfprotov6.Schema {
	return &tfprotov6.Schema{Block: &tfprotov6.SchemaBlock{Attributes: []*tfprotov6.SchemaAttribute{
		{Name: "id", Type: tftypes.String, Computed: true},
		{Name: "name", Type: tftypes.String, Optional: true},
	}}}
}

func (f *fakeServer) GetProviderSchema(context.Context, *tfprotov6.GetProviderSchemaRequest) (*tfprotov6.GetProviderSchemaResponse, error) {
	if f.schemaFails > 0 {
		f.schemaFails--
		return &tfprotov6.GetProviderSchemaResponse{Diagnostics: []*tfprotov6.Diagnostic{{Severity: tfprotov6.DiagnosticSeverityError, Summary: "no schema"}}}, nil
	}
	return &tfprotov6.GetProviderSchemaResponse{
		ResourceSchemas:          map[string]*tfprotov6.Schema{"test_type": fakeSchema()},
		DataSourceSchemas:        map[string]*tfprotov6.Schema{"test_type": fakeSchema()},
		EphemeralResourceSchemas: map[string]*tfprotov6.Schema{"test_type": fakeSchema()},
	}, nil
}

func (f *fakeServer) ApplyResourceChange(context.Context, *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	return &tfprotov6.ApplyResourceChangeResponse{NewState: f.result, NewIdentity: f.identity}, nil
}

func (f *fakeServer) ReadResource(context.Context, *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	return &tfprotov6.ReadResourceResponse{NewState: f.result, NewIdentity: f.identity}, nil
}

func (f *fakeServer) ImportResourceState(context.Context, *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	return &tfprotov6.ImportResourceStateResponse{ImportedResources: []*tfprotov6.ImportedResource{{TypeName: "test_type", State: f.result, Identity: f.identity}}}, nil
}

func (f *fakeServer) ReadDataSource(context.Context, *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	return &tfprotov6.ReadDataSourceResponse{State: f.result}, nil
}

func (f *fakeServer) OpenEphemeralResource(context.Context, *tfprotov6.OpenEphemeralResourceRequest) (*tfprotov6.OpenEphemeralResourceResponse, error) {
	return &tfprotov6.OpenEphemeralResourceResponse{Result: f.result, Private: []byte(`{"created":"k1"}`)}, nil
}

func (f *fakeServer) CloseEphemeralResource(_ context.Context, req *tfprotov6.CloseEphemeralResourceRequest) (*tfprotov6.CloseEphemeralResourceResponse, error) {
	f.closed = append(f.closed, req.Private)
	return &tfprotov6.CloseEphemeralResourceResponse{}, nil
}

// Test_nfcIDServer_refusedResults: a result refused never reaches Terraform.
// A create leaves no state and says the object is in NetBird; an update
// leaves the prior state; a read keeps the current state; an import, a data
// source read and an ephemeral resource return nothing.
func Test_nfcIDServer_refusedResults(t *testing.T) {
	idAttributes["test_type.id"] = idValues
	defer delete(idAttributes, "test_type.id")
	ctx := context.Background()
	typ := fakeSchema().ValueType()
	state := func(id string) *tfprotov6.DynamicValue {
		return protocolValue(t, typ, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, id)})
	}
	null, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, nil))
	if err != nil {
		t.Fatal(err)
	}
	refused := func(t *testing.T, diags []*tfprotov6.Diagnostic, created bool) {
		t.Helper()
		if len(diags) != 1 || diags[0].Summary != "ID not in Unicode normal form C" {
			t.Fatalf("expected one refusal, found %+v", diags)
		}
		if strings.Contains(diags[0].Detail, "created in NetBird") != created {
			t.Errorf("the note that the object was created in NetBird: expected %t, found %q", created, diags[0].Detail)
		}
	}
	idOf := func(t *testing.T, v *tfprotov6.DynamicValue) string {
		t.Helper()
		if v == nil {
			return "<none>"
		}
		val, err := v.Unmarshal(typ)
		if err != nil {
			t.Fatal(err)
		}
		if val.IsNull() {
			return "<null>"
		}
		var m map[string]tftypes.Value
		_ = val.As(&m)
		var id string
		_ = m["id"].As(&id)
		return id
	}
	fake := &fakeServer{result: state(decomposed)}
	server := &nfcIDServer{ProviderServer: fake}

	create, _ := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_type", PriorState: &null, PlannedState: state("x")})
	refused(t, create.Diagnostics, true)
	if got := idOf(t, create.NewState); got != "<null>" {
		t.Errorf("create: expected a null state, found %q", got)
	}
	update, _ := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_type", PriorState: state("prior"), PlannedState: state("prior")})
	refused(t, update.Diagnostics, false)
	if got := idOf(t, update.NewState); got != "prior" {
		t.Errorf("update: expected the prior state, found %q", got)
	}
	read, _ := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "test_type", CurrentState: state("current")})
	refused(t, read.Diagnostics, false)
	if got := idOf(t, read.NewState); got != "current" {
		t.Errorf("read: expected the current state, found %q", got)
	}
	imported, _ := server.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "test_type"})
	refused(t, imported.Diagnostics, false)
	if len(imported.ImportedResources) != 0 {
		t.Errorf("import: expected nothing imported, found %d", len(imported.ImportedResources))
	}
	data, _ := server.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{TypeName: "test_type"})
	refused(t, data.Diagnostics, false)
	if data.State != nil {
		t.Error("data source: expected no state")
	}
	ephemeral, _ := server.OpenEphemeralResource(ctx, &tfprotov6.OpenEphemeralResourceRequest{TypeName: "test_type"})
	refused(t, ephemeral.Diagnostics, false)
	if ephemeral.Result != nil || ephemeral.Private != nil {
		t.Error("ephemeral resource: expected no result and no private data")
	}
	// Terraform calls Close only after a successful Open: the refused Open
	// closes what it opened, such as a credential it created.
	if len(fake.closed) != 1 || string(fake.closed[0]) != `{"created":"k1"}` {
		t.Errorf("ephemeral resource: expected one close with the private data, found %q", fake.closed)
	}
}

// Test_nfcIDServer_unchecked: a result the server cannot check is refused,
// and a failed schema read is not kept: the next result is checked.
func Test_nfcIDServer_unchecked(t *testing.T) {
	ctx := context.Background()
	typ := fakeSchema().ValueType()
	fake := &fakeServer{schemaFails: 1, result: protocolValue(t, typ, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "a")})}
	server := &nfcIDServer{ProviderServer: fake}
	first, _ := server.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{TypeName: "test_type"})
	if len(first.Diagnostics) != 1 || first.Diagnostics[0].Summary != "Result not checked" || first.State != nil {
		t.Fatalf("schema read failed: expected the result refused, found %+v", first.Diagnostics)
	}
	second, _ := server.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{TypeName: "test_type"})
	if len(second.Diagnostics) != 0 || second.State == nil {
		t.Fatalf("schema read succeeded: expected the result passed, found %+v", second.Diagnostics)
	}
	unknown, _ := server.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{TypeName: "other_type"})
	if len(unknown.Diagnostics) != 1 || unknown.Diagnostics[0].Summary != "Result not checked" || unknown.State != nil {
		t.Fatalf("a type the schema lacks: expected the result refused, found %+v", unknown.Diagnostics)
	}
}

// specIDLike is the name pattern of attributes that may hold IDs: every one
// of them, in every schema, is declared in idAttributes or exempted in
// idExempt with what it holds.
var specIDLike = regexp.MustCompile(`^(id|ids|peer|peers|groups|sources|destinations|policies|resources|routers|created_by|models)$|_id$|_ids$|_groups$|_users$|_checks$`)

// Test_idAttributes_declared walks every resource, data source and ephemeral
// resource schema: an attribute named like an ID is declared or exempted, a
// declaration names an attribute that exists and fits it (keys on a map,
// values on a string or a collection of strings), and no path is both.
func Test_idAttributes_declared(t *testing.T) {
	server := NewProtocol6Server(New("test"))()
	resp, err := server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]tftypes.Type{}
	// typed records an attribute and, through objects, lists, sets, maps and
	// tuples at any depth, the members of the objects its type holds.
	var typed func(path string, typ tftypes.Type)
	typed = func(path string, typ tftypes.Type) {
		found[path] = typ
		switch v := typ.(type) {
		case tftypes.Object:
			for name, at := range v.AttributeTypes {
				typed(path+"."+name, at)
			}
		case tftypes.List:
			memberTypes(path, v.ElementType, typed)
		case tftypes.Set:
			memberTypes(path, v.ElementType, typed)
		case tftypes.Map:
			memberTypes(path, v.ElementType, typed)
		case tftypes.Tuple:
			for _, et := range v.ElementTypes {
				memberTypes(path, et, typed)
			}
		}
	}
	var walk func(prefix string, attrs []*tfprotov6.SchemaAttribute, blocks []*tfprotov6.SchemaNestedBlock)
	walk = func(prefix string, attrs []*tfprotov6.SchemaAttribute, blocks []*tfprotov6.SchemaNestedBlock) {
		for _, a := range attrs {
			if a.NestedType != nil {
				walk(prefix+"."+a.Name, a.NestedType.Attributes, nil)
				continue
			}
			typed(prefix+"."+a.Name, a.Type)
		}
		for _, b := range blocks {
			walk(prefix+"."+b.TypeName, b.Block.Attributes, b.Block.BlockTypes)
		}
	}
	for _, schemas := range []map[string]*tfprotov6.Schema{resp.ResourceSchemas, resp.DataSourceSchemas, resp.EphemeralResourceSchemas} {
		for name, sch := range schemas {
			walk(name, sch.Block.Attributes, sch.Block.BlockTypes)
		}
	}
	identities, err := server.GetResourceIdentitySchemas(context.Background(), &tfprotov6.GetResourceIdentitySchemasRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for name, sch := range identities.IdentitySchemas {
		for _, a := range sch.IdentityAttributes {
			// Every attribute of an identity is an ID: declared, never exempted.
			path := name + "#identity." + a.Name
			found[path] = a.Type
			if _, ok := idAttributes[path]; !ok {
				t.Errorf("%s is an identity attribute: declare it in idAttributes", path)
			}
		}
	}
	strings := func(typ tftypes.Type) bool {
		switch v := typ.(type) {
		case tftypes.List:
			return v.ElementType.Is(tftypes.String)
		case tftypes.Set:
			return v.ElementType.Is(tftypes.String)
		}
		return typ.Is(tftypes.String)
	}
	for path, typ := range found {
		name := path[lastDot(path)+1:]
		_, declared := idAttributes[path]
		_, exempt := idExempt[path]
		if specIDLike.MatchString(name) && !typ.Is(tftypes.Bool) && !typ.Is(tftypes.Number) && !declared && !exempt {
			t.Errorf("%s is named like an ID: declare it in idAttributes, or exempt it in idExempt with what it holds", path)
		}
	}
	for path, decl := range idAttributes {
		typ, ok := found[path]
		switch {
		case !ok:
			t.Errorf("idAttributes declares %s, which no schema has", path)
		case decl == idKeys && !typ.Is(tftypes.Map{}):
			t.Errorf("idAttributes declares the keys of %s, which is no map", path)
		case decl == idValues && !strings(typ):
			t.Errorf("idAttributes declares the values of %s, which is no string or collection of strings", path)
		}
		if _, exempt := idExempt[path]; exempt {
			t.Errorf("%s is both declared and exempted", path)
		}
	}
	for path, reason := range idExempt {
		if _, ok := found[path]; !ok {
			t.Errorf("idExempt lists %s, which no schema has", path)
		}
		if reason == "" {
			t.Errorf("idExempt lists %s without what it holds", path)
		}
	}
}

// memberTypes descends into the element type of a collection: the members of
// the objects it holds are named under the collection's own path, as a
// value's path names them without indexes or keys.
func memberTypes(path string, elem tftypes.Type, typed func(string, tftypes.Type)) {
	switch v := elem.(type) {
	case tftypes.Object:
		for name, at := range v.AttributeTypes {
			typed(path+"."+name, at)
		}
	case tftypes.List:
		memberTypes(path, v.ElementType, typed)
	case tftypes.Set:
		memberTypes(path, v.ElementType, typed)
	case tftypes.Map:
		memberTypes(path, v.ElementType, typed)
	case tftypes.Tuple:
		for _, et := range v.ElementTypes {
			memberTypes(path, et, typed)
		}
	}
}

func lastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}

// Test_nonNFCIDs_objectAttributes: an ID in an object attribute (a policy
// rule's source_resource and destination_resource) is checked like any
// other, at any depth.
func Test_nonNFCIDs_objectAttributes(t *testing.T) {
	res := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"id": tftypes.String, "type": tftypes.String}}
	rule := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"source_resource": res, "destination_resource": res}}
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"rule": tftypes.List{ElementType: rule}}}
	resource := func(id string) tftypes.Value {
		return tftypes.NewValue(res, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, id), "type": tftypes.NewValue(tftypes.String, "host")})
	}
	value := tftypes.NewValue(typ, map[string]tftypes.Value{"rule": tftypes.NewValue(tftypes.List{ElementType: rule}, []tftypes.Value{
		tftypes.NewValue(rule, map[string]tftypes.Value{"source_resource": resource("r1"), "destination_resource": resource(decomposed)}),
	})})
	var got []string
	for _, p := range nonNFCIDs("netbird_policy", value) {
		got = append(got, attributePathText(p))
	}
	if strings.Join(got, ",") != "rule[0].destination_resource.id" {
		t.Errorf("expected rule[0].destination_resource.id, found %v", got)
	}
}

// Test_nfcIDServer_createWithoutSchema: a create whose result cannot be
// checked, with no prior state at all, is refused without encoding a value
// of an unknown type.
func Test_nfcIDServer_createWithoutSchema(t *testing.T) {
	typ := fakeSchema().ValueType()
	server := &nfcIDServer{ProviderServer: &fakeServer{schemaFails: 2, result: protocolValue(t, typ, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "a")})}}
	resp, err := server.ApplyResourceChange(context.Background(), &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_type"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Summary != "Result not checked" || resp.NewState != nil {
		t.Fatalf("expected the result refused and no state, found %+v and %v", resp.Diagnostics, resp.NewState)
	}
}

// Test_nfcIDServer_undecodable: a result that does not decode is refused
// with a fixed text: the decoder's error can quote a map key, an ID.
func Test_nfcIDServer_undecodable(t *testing.T) {
	server := &nfcIDServer{ProviderServer: &fakeServer{result: &tfprotov6.DynamicValue{JSON: []byte(`{"id":"a","name":null,"` + decomposed + `":"x"}`)}}}
	resp, err := server.ReadDataSource(context.Background(), &tfprotov6.ReadDataSourceRequest{TypeName: "test_type"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Summary != "Result not checked" || resp.State != nil {
		t.Fatalf("expected the result refused, found %+v", resp.Diagnostics)
	}
	if strings.Contains(resp.Diagnostics[0].Detail, "Jose") {
		t.Errorf("the diagnostic quotes the decoder: %s", resp.Diagnostics[0].Detail)
	}
}

// Test_nfcIDServer_refusedIdentity: an identity is checked like a state (its
// attributes are IDs, #209), and a refused one goes with the state: a read
// keeps the current identity, an update the planned one, a create and an
// import return none.
func Test_nfcIDServer_refusedIdentity(t *testing.T) {
	idAttributes["test_type#identity.id"] = idValues
	defer delete(idAttributes, "test_type#identity.id")
	ctx := context.Background()
	typ := fakeSchema().ValueType()
	idTyp := fakeIdentitySchema().ValueType()
	identity := func(id string) *tfprotov6.ResourceIdentityData {
		dv, err := tfprotov6.NewDynamicValue(idTyp, tftypes.NewValue(idTyp, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, id)}))
		if err != nil {
			t.Fatal(err)
		}
		return &tfprotov6.ResourceIdentityData{IdentityData: &dv}
	}
	state := protocolValue(t, typ, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "a")})
	null, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, nil))
	if err != nil {
		t.Fatal(err)
	}
	// The state is in NFC, the identity is not.
	server := &nfcIDServer{ProviderServer: &fakeServer{result: state, identity: identity(decomposed)}}
	refused := func(t *testing.T, diags []*tfprotov6.Diagnostic) {
		t.Helper()
		if len(diags) != 1 || diags[0].Summary != "ID not in Unicode normal form C" || !strings.Contains(diags[0].Detail, "resource identity test_type") {
			t.Fatalf("expected the identity refused, found %+v", diags)
		}
	}
	current := identity("current")
	read, _ := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "test_type", CurrentState: state, CurrentIdentity: current})
	refused(t, read.Diagnostics)
	if read.NewIdentity != current {
		t.Error("read: expected the current identity kept")
	}
	planned := identity("planned")
	update, _ := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_type", PriorState: state, PlannedState: state, PlannedIdentity: planned})
	refused(t, update.Diagnostics)
	if update.NewIdentity != planned {
		t.Error("update: expected the planned identity kept")
	}
	create, _ := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_type", PriorState: &null, PlannedState: state})
	refused(t, create.Diagnostics)
	if create.NewIdentity != nil {
		t.Error("create: expected no identity")
	}
	imported, _ := server.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "test_type"})
	refused(t, imported.Diagnostics)
	if len(imported.ImportedResources) != 0 {
		t.Error("import: expected nothing imported")
	}
}
