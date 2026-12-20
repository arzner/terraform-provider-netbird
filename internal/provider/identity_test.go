// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// identityPending lists importable resources without an identity yet, with
// the reason.
var identityPending = map[string]string{
	"netbird_reverse_proxy_service": "after its changed-after-plan guard (#204, #205) lands",
}

// Test_identity_everyImportableResource: every resource that can be imported
// has an identity, whose attributes are string attributes of its state of
// the same name (syncIdentity copies them).
func Test_identity_everyImportableResource(t *testing.T) {
	ctx := context.Background()
	for _, f := range New("test")().Resources(ctx) {
		r := f()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		if _, importable := r.(resource.ResourceWithImportState); !importable {
			continue
		}
		withIdentity, ok := r.(resource.ResourceWithIdentity)
		if _, pending := identityPending[meta.TypeName]; pending {
			if ok {
				t.Errorf("%s has an identity: remove it from identityPending", meta.TypeName)
			}
			continue
		}
		if !ok {
			t.Errorf("%s can be imported but has no identity", meta.TypeName)
			continue
		}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		var ident resource.IdentitySchemaResponse
		withIdentity.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, &ident)
		if len(ident.IdentitySchema.Attributes) == 0 {
			t.Errorf("%s: empty identity schema", meta.TypeName)
		}
		for name, a := range ident.IdentitySchema.Attributes {
			if !a.IsRequiredForImport() {
				t.Errorf("%s: identity attribute %s is not required for import", meta.TypeName, name)
			}
			sa, ok := sch.Schema.Attributes[name]
			if !ok || !sa.GetType().Equal(types.StringType) {
				t.Errorf("%s: identity attribute %s is no string attribute of the state", meta.TypeName, name)
			}
		}
	}
}

// Test_identity_setOnEveryPath reads the resources' sources: Create, Read
// and Update of a resource with an identity call syncIdentity after they
// set the state, unless they set no state (an update that always fails).
func Test_identity_setOnEveryPath(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	withIdentity := map[string]bool{}
	methods := map[string]*ast.FuncDecl{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) != 1 {
				continue
			}
			star, ok := fd.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			recv, ok := star.X.(*ast.Ident)
			if !ok {
				continue
			}
			switch fd.Name.Name {
			case "IdentitySchema":
				withIdentity[recv.Name] = true
			case "Create", "Read", "Update", "ImportState":
				methods[recv.Name+"."+fd.Name.Name] = fd
			}
		}
	}
	if len(withIdentity) < 20 {
		t.Fatalf("expected the resources with an identity, found %d", len(withIdentity))
	}
	calls := func(fd *ast.FuncDecl, name string) bool {
		found := false
		ast.Inspect(fd, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch fun := c.Fun.(type) {
				case *ast.Ident:
					found = found || fun.Name == name
				case *ast.SelectorExpr:
					found = found || fun.Sel.Name == name
				}
			}
			return !found
		})
		return found
	}
	for recv := range withIdentity {
		for _, m := range []string{"Create", "Read", "Update"} {
			fd := methods[recv+"."+m]
			if fd == nil {
				t.Errorf("%s has an identity but no %s", recv, m)
				continue
			}
			if calls(fd, "Set") && !calls(fd, "syncIdentity") {
				t.Errorf("%s.%s sets the state but not the identity: call syncIdentity", recv, m)
			}
		}
		// The read after an import starts from the identity the import
		// sets, also when it finds no object.
		fd := methods[recv+".ImportState"]
		if fd == nil || !calls(fd, "importPassthrough") && !calls(fd, "importComposite") && !calls(fd, "syncIdentity") {
			t.Errorf("%s.ImportState does not set the identity: use importPassthrough or importComposite", recv)
		}
	}
}

// Test_importPassthrough: an import by ID sets the identity too.
func Test_importPassthrough(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Group{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	ident := testIdentity(t, identityPart{"id", "the group"})
	resp := resource.ImportStateResponse{
		State:    tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)},
		Identity: &ident,
	}
	importPassthrough(ctx, resource.ImportStateRequest{ID: "g1"}, &resp)
	var id types.String
	resp.Identity.GetAttribute(ctx, path.Root("id"), &id)
	if resp.Diagnostics.HasError() || id.ValueString() != "g1" {
		t.Errorf("expected the identity g1, found %s (%v)", id, resp.Diagnostics)
	}
}

func testIdentity(t *testing.T, parts ...identityPart) tfsdk.ResourceIdentity {
	t.Helper()
	sch := identitySchema(parts...)
	return tfsdk.ResourceIdentity{Schema: sch, Raw: tftypes.NewValue(sch.Type().TerraformType(context.Background()), nil)}
}

// Test_syncIdentity: the identity takes the state's attributes of the same
// names; a removed state leaves it as it is.
func Test_syncIdentity(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&NetworkRouter{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if d := state.SetAttribute(ctx, path.Root("id"), "r1"); d.HasError() {
		t.Fatal(d)
	}
	if d := state.SetAttribute(ctx, path.Root("network_id"), "n1"); d.HasError() {
		t.Fatal(d)
	}
	ident := testIdentity(t, identityPart{"network_id", "the network"}, identityPart{"id", "the router"})
	if d := syncIdentity(ctx, state, &ident); d.HasError() {
		t.Fatal(d)
	}
	var id, network types.String
	ident.GetAttribute(ctx, path.Root("id"), &id)
	ident.GetAttribute(ctx, path.Root("network_id"), &network)
	if id.ValueString() != "r1" || network.ValueString() != "n1" {
		t.Errorf("expected the identity n1/r1, found %s/%s", network, id)
	}
	removed := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if d := syncIdentity(ctx, removed, &ident); d.HasError() {
		t.Fatal(d)
	}
	ident.GetAttribute(ctx, path.Root("id"), &id)
	if id.ValueString() != "r1" {
		t.Error("a removed state changed the identity")
	}
}

// Test_importComposite: an import ID with "/", the deprecated ":" with a
// warning, a malformed one refused with the format, and an identity.
func Test_importComposite(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&DNSRecord{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	run := func(req resource.ImportStateRequest) (resource.ImportStateResponse, string, string) {
		resp := resource.ImportStateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}}
		importComposite(ctx, req, &resp, "zone_id", "zone_id/record_id", ":")
		var zone, id types.String
		resp.State.GetAttribute(ctx, path.Root("zone_id"), &zone)
		resp.State.GetAttribute(ctx, path.Root("id"), &id)
		return resp, zone.ValueString(), id.ValueString()
	}
	for importID, want := range map[string]struct {
		zone, id, warning, err string
	}{
		"z1/r1":  {zone: "z1", id: "r1"},
		"z1:r1":  {zone: "z1", id: "r1", warning: "Deprecated import ID separator"},
		"z1":     {err: "zone_id/record_id"},
		"/r1":    {err: "zone_id/record_id"},
		"a/b/c":  {err: "zone_id/record_id"},
		"z1:r:1": {err: "zone_id/record_id"},
	} {
		resp, zone, id := run(resource.ImportStateRequest{ID: importID})
		switch {
		case want.err != "":
			if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), want.err) {
				t.Errorf("%q: expected an error naming %s, found %v", importID, want.err, resp.Diagnostics)
			}
		case zone != want.zone || id != want.id || resp.Diagnostics.HasError():
			t.Errorf("%q: expected %s and %s, found %s and %s (%v)", importID, want.zone, want.id, zone, id, resp.Diagnostics)
		case (want.warning == "") != (len(resp.Diagnostics.Warnings()) == 0):
			t.Errorf("%q: expected the warning %q, found %v", importID, want.warning, resp.Diagnostics.Warnings())
		}
	}
	ident := testIdentity(t, identityPart{"zone_id", "the zone"}, identityPart{"id", "the record"})
	ident.SetAttribute(ctx, path.Root("zone_id"), "z/1") // identity parts are taken as they are
	ident.SetAttribute(ctx, path.Root("id"), "r1")
	resp, zone, id := run(resource.ImportStateRequest{Identity: &ident})
	if resp.Diagnostics.HasError() || zone != "z/1" || id != "r1" {
		t.Errorf("identity: expected z/1 and r1, found %s and %s (%v)", zone, id, resp.Diagnostics)
	}
}
