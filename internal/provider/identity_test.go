// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// identityPending lists importable resources without an identity yet, with
// the reason.
var identityPending = map[string]string{
	"netbird_reverse_proxy_service": "after its changed-after-plan guard (#204, #205) lands",
}

// Test_identity_everyImportableResource: every resource that can be imported
// has an identity in resourceIdentities, and every part of it is a string
// attribute of its state, declared as an ID (#203), so the identity derived
// from a state holds what the state does.
func Test_identity_everyImportableResource(t *testing.T) {
	ctx := context.Background()
	seen := map[string]bool{}
	for _, f := range New("test")().Resources(ctx) {
		r := f()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		if _, ok := r.(resource.ResourceWithIdentity); ok {
			t.Errorf("%s tells the framework about its identity: the protocol server derives it", meta.TypeName)
		}
		if _, importable := r.(resource.ResourceWithImportState); !importable {
			continue
		}
		parts, declared := resourceIdentities[meta.TypeName]
		if _, pending := identityPending[meta.TypeName]; pending {
			if declared {
				t.Errorf("%s has an identity: remove it from identityPending", meta.TypeName)
			}
			continue
		}
		if !declared {
			t.Errorf("%s can be imported but has no identity", meta.TypeName)
			continue
		}
		seen[meta.TypeName] = true
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		for _, p := range parts {
			a, ok := sch.Schema.Attributes[p.name]
			if !ok || !a.GetType().Equal(types.StringType) {
				t.Errorf("%s: identity part %s is no string attribute of the state", meta.TypeName, p.name)
			}
			if idAttributes[meta.TypeName+"."+p.name] != idValues {
				t.Errorf("%s: identity part %s is not declared as an ID in idAttributes", meta.TypeName, p.name)
			}
		}
	}
	for name := range resourceIdentities {
		if !seen[name] {
			t.Errorf("resourceIdentities declares %s, which is no importable resource", name)
		}
	}
}

// identityFake is a provider server with a resource test_type named by id
// and a resource test_child named within a parent (parent_id, id). It
// records what it is asked, and answers what the test sets.
type identityFake struct {
	tfprotov6.ProviderServer
	readState, applyState, plannedState *tfprotov6.DynamicValue
	moveState                           *tfprotov6.DynamicValue
	applyErr                            bool // the apply answers its state with an error
	readReq                             *tfprotov6.ReadResourceRequest
	planReq                             *tfprotov6.PlanResourceChangeRequest
	applyReq                            *tfprotov6.ApplyResourceChangeRequest
	importReq                           *tfprotov6.ImportResourceStateRequest
}

func identityFakeSchemas() map[string]*tfprotov6.Schema {
	attrs := func(names ...string) *tfprotov6.Schema {
		var out []*tfprotov6.SchemaAttribute
		for _, n := range names {
			out = append(out, &tfprotov6.SchemaAttribute{Name: n, Type: tftypes.String, Optional: true, Computed: true})
		}
		return &tfprotov6.Schema{Block: &tfprotov6.SchemaBlock{Attributes: out}}
	}
	return map[string]*tfprotov6.Schema{"test_type": attrs("id", "name"), "test_child": attrs("parent_id", "id", "name")}
}

func (f *identityFake) GetProviderSchema(context.Context, *tfprotov6.GetProviderSchemaRequest) (*tfprotov6.GetProviderSchemaResponse, error) {
	return &tfprotov6.GetProviderSchemaResponse{ResourceSchemas: identityFakeSchemas()}, nil
}

func (f *identityFake) GetResourceIdentitySchemas(context.Context, *tfprotov6.GetResourceIdentitySchemasRequest) (*tfprotov6.GetResourceIdentitySchemasResponse, error) {
	return &tfprotov6.GetResourceIdentitySchemasResponse{}, nil
}

func (f *identityFake) ReadResource(_ context.Context, req *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	f.readReq = req
	return &tfprotov6.ReadResourceResponse{NewState: f.readState}, nil
}

func (f *identityFake) PlanResourceChange(_ context.Context, req *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	f.planReq = req
	return &tfprotov6.PlanResourceChangeResponse{PlannedState: f.plannedState}, nil
}

func (f *identityFake) ApplyResourceChange(_ context.Context, req *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	f.applyReq = req
	resp := &tfprotov6.ApplyResourceChangeResponse{NewState: f.applyState}
	if f.applyErr {
		resp.Diagnostics = []*tfprotov6.Diagnostic{{Severity: tfprotov6.DiagnosticSeverityError, Summary: "written halfway"}}
	}
	return resp, nil
}

func (f *identityFake) MoveResourceState(context.Context, *tfprotov6.MoveResourceStateRequest) (*tfprotov6.MoveResourceStateResponse, error) {
	return &tfprotov6.MoveResourceStateResponse{TargetState: f.moveState}, nil
}

func (f *identityFake) ImportResourceState(_ context.Context, req *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	f.importReq = req
	typ := identityFakeSchemas()[req.TypeName].ValueType()
	obj, _ := typ.(tftypes.Object)
	values := map[string]tftypes.Value{}
	for n, at := range obj.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["id"] = tftypes.NewValue(tftypes.String, req.ID)
	if parent, id, ok := strings.Cut(req.ID, "/"); ok && req.TypeName == "test_child" {
		values["parent_id"], values["id"] = tftypes.NewValue(tftypes.String, parent), tftypes.NewValue(tftypes.String, id)
	}
	state, _ := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
	return &tfprotov6.ImportResourceStateResponse{ImportedResources: []*tfprotov6.ImportedResource{{TypeName: req.TypeName, State: &state}}}, nil
}

// identityTestServer is the protocol server over identityFake, with the
// fake's types declared.
func identityTestServer(t *testing.T) (*nfcIDServer, *identityFake) {
	t.Helper()
	resourceIdentities["test_type"] = []identityPart{{"id", "the thing"}}
	resourceIdentities["test_child"] = []identityPart{{"parent_id", "the parent"}, {"id", "the child"}}
	t.Cleanup(func() {
		delete(resourceIdentities, "test_type")
		delete(resourceIdentities, "test_child")
	})
	fake := &identityFake{}
	return &nfcIDServer{ProviderServer: fake}, fake
}

// fakeState is a test_type or test_child state with the given attributes.
func fakeState(t *testing.T, typeName string, set map[string]string) *tfprotov6.DynamicValue {
	t.Helper()
	values := map[string]tftypes.Value{}
	for k, v := range set {
		values[k] = tftypes.NewValue(tftypes.String, v)
	}
	return protocolValue(t, identityFakeSchemas()[typeName].ValueType(), values)
}

// identityOf decodes an identity into its parts, "" for a null one.
func identityOf(t *testing.T, typeName string, ident *tfprotov6.ResourceIdentityData) map[string]string {
	t.Helper()
	if ident == nil || ident.IdentityData == nil {
		return nil
	}
	v, err := ident.IdentityData.Unmarshal(identityType(typeName))
	if err != nil {
		t.Fatal(err)
	}
	if v.IsNull() {
		return nil
	}
	var m map[string]tftypes.Value
	if err := v.As(&m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, x := range m {
		var str string
		_ = x.As(&str)
		out[k] = str
	}
	return out
}

func identityValue(t *testing.T, typeName string, parts map[string]string) *tfprotov6.ResourceIdentityData {
	t.Helper()
	typ := identityType(typeName)
	values := map[string]tftypes.Value{}
	for k, v := range parts {
		values[k] = tftypes.NewValue(tftypes.String, v)
	}
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
	if err != nil {
		t.Fatal(err)
	}
	return &tfprotov6.ResourceIdentityData{IdentityData: &dv}
}

// Test_identityServer_schemas: the identity schemas come from
// resourceIdentities, every part required for import.
func Test_identityServer_schemas(t *testing.T) {
	s, _ := identityTestServer(t)
	resp, err := s.GetResourceIdentitySchemas(context.Background(), &tfprotov6.GetResourceIdentitySchemasRequest{})
	if err != nil {
		t.Fatal(err)
	}
	sch := resp.IdentitySchemas["test_child"]
	if sch == nil || len(sch.IdentityAttributes) != 2 {
		t.Fatalf("expected the identity schema of test_child, found %+v", sch)
	}
	for _, a := range sch.IdentityAttributes {
		if !a.RequiredForImport || !a.Type.Is(tftypes.String) {
			t.Errorf("%s: expected a string required for import", a.Name)
		}
	}
}

// Test_identityServer_derivesFromState: every state handed to Terraform
// carries the identity of what it holds, and the framework is never sent an
// identity.
func Test_identityServer_derivesFromState(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	stored := identityValue(t, "test_child", map[string]string{"parent_id": "p", "id": "old"})

	fake.readState = fakeState(t, "test_child", map[string]string{"parent_id": "p", "id": "c1", "name": "n"})
	read, _ := s.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "test_child", CurrentState: fake.readState, CurrentIdentity: stored})
	if got := identityOf(t, "test_child", read.NewIdentity); got["parent_id"] != "p" || got["id"] != "c1" {
		t.Errorf("read: expected the identity p/c1, found %v", got)
	}
	if fake.readReq.CurrentIdentity != nil {
		t.Error("read: the framework was sent an identity")
	}

	fake.applyState = fake.readState
	null := protocolValue(t, identityFakeSchemas()["test_child"].ValueType(), nil)
	created, _ := s.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_child", PriorState: null, PlannedState: fake.readState})
	if got := identityOf(t, "test_child", created.NewIdentity); got["id"] != "c1" {
		t.Errorf("create: expected the identity c1, found %v", got)
	}
	// Retargeted: the identity follows the new ID, also on update.
	fake.applyState = fakeState(t, "test_child", map[string]string{"parent_id": "p", "id": "c2"})
	updated, _ := s.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_child", PriorState: fake.readState, PlannedState: fake.applyState, PlannedIdentity: stored})
	if got := identityOf(t, "test_child", updated.NewIdentity); got["id"] != "c2" {
		t.Errorf("update: expected the identity c2, found %v", got)
	}
	if fake.applyReq.PlannedIdentity != nil {
		t.Error("apply: the framework was sent an identity")
	}

	fake.plannedState = fake.applyState
	plan, _ := s.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{TypeName: "test_child", PriorState: fake.readState, PriorIdentity: stored})
	if got := identityOf(t, "test_child", plan.PlannedIdentity); got["id"] != "c2" {
		t.Errorf("plan: expected the identity c2, found %v", got)
	}
	if fake.planReq.PriorIdentity != nil {
		t.Error("plan: the framework was sent an identity")
	}
	// A create plans its ID unknown: the identity is null, not a guess.
	fake.plannedState = protocolValue(t, identityFakeSchemas()["test_child"].ValueType(), map[string]tftypes.Value{
		"parent_id": tftypes.NewValue(tftypes.String, "p"), "id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	createPlan, _ := s.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{TypeName: "test_child", PriorState: null})
	if got := identityOf(t, "test_child", createPlan.PlannedIdentity); got != nil {
		t.Errorf("create plan: expected a null identity, found %v", got)
	}
}

// Test_identityServer_readRemoved: a read that drops the object, also one
// whose state has no identity yet (from a version before identities), keeps
// an identity, the one of the state it read.
func Test_identityServer_readRemoved(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	fake.readState = protocolValue(t, identityFakeSchemas()["test_type"].ValueType(), nil)
	read, _ := s.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "test_type", CurrentState: fakeState(t, "test_type", map[string]string{"id": "g1"})})
	if got := identityOf(t, "test_type", read.NewIdentity); got["id"] != "g1" {
		t.Errorf("expected the identity g1 of the state read, found %v", got)
	}
}

// Test_identityServer_importByIdentity: an import by identity goes through
// the resource as the import ID the identity stands for, its parts joined
// with "/", so the resource's own import (and the provider's deferral while
// its configuration is unknown) applies; a part that holds "/" cannot be
// joined and is refused.
func Test_identityServer_importByIdentity(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	single, _ := s.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "test_type", Identity: identityValue(t, "test_type", map[string]string{"id": "g1"})})
	if fake.importReq == nil || fake.importReq.ID != "g1" || fake.importReq.Identity != nil {
		t.Fatalf("single part: expected the resource asked for g1 without an identity, found %+v", fake.importReq)
	}
	if len(single.ImportedResources) != 1 || identityOf(t, "test_type", single.ImportedResources[0].Identity)["id"] != "g1" {
		t.Errorf("single part: expected one object with the identity g1, found %+v", single.ImportedResources)
	}
	fake.importReq = nil
	composite, _ := s.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "test_child", Identity: identityValue(t, "test_child", map[string]string{"parent_id": "p", "id": "c1"})})
	if fake.importReq == nil || fake.importReq.ID != "p/c1" || fake.importReq.Identity != nil {
		t.Fatalf("several parts: expected the resource asked for p/c1 without an identity, found %+v", fake.importReq)
	}
	if len(composite.ImportedResources) != 1 {
		t.Fatalf("several parts: expected the resource's answer, found %+v", composite)
	}
	fake.importReq = nil
	slashed, _ := s.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "test_child", Identity: identityValue(t, "test_child", map[string]string{"parent_id": "a/b", "id": "c1"})})
	if fake.importReq != nil || len(slashed.Diagnostics) != 1 || !strings.Contains(slashed.Diagnostics[0].Detail, "parent_id") {
		t.Errorf("a part with \"/\": expected a refusal naming parent_id before the resource is asked, found %+v", slashed.Diagnostics)
	}
}

// Test_identityServer_everyIdentityChecked: an identity the server returns
// in an ID not in NFC is refused wherever it comes from, an upgrade and a
// move included, without showing the ID (#203).
func Test_identityServer_everyIdentityChecked(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	idAttributes["test_child.parent_id"], idAttributes["test_child.id"] = idValues, idValues
	defer delete(idAttributes, "test_child.parent_id")
	defer delete(idAttributes, "test_child.id")
	refused := func(t *testing.T, what string, diags []*tfprotov6.Diagnostic, ident *tfprotov6.ResourceIdentityData) {
		t.Helper()
		found := false
		for _, d := range diags {
			found = found || d.Summary == "ID not in Unicode normal form C"
			if strings.Contains(d.Summary+d.Detail, "Jose") {
				t.Errorf("%s: a diagnostic shows the ID", what)
			}
		}
		if !found || identityOf(t, "test_child", ident) != nil {
			t.Errorf("%s: expected the identity refused, found %+v and %v", what, diags, identityOf(t, "test_child", ident))
		}
	}
	upgraded, _ := s.UpgradeResourceIdentity(ctx, &tfprotov6.UpgradeResourceIdentityRequest{
		TypeName: "test_child", RawIdentity: &tfprotov6.RawState{JSON: []byte(`{"parent_id":"p","id":"` + decomposed + `"}`)},
	})
	refused(t, "upgrade", upgraded.Diagnostics, upgraded.UpgradedIdentity)
	fake.moveState = fakeState(t, "test_child", map[string]string{"parent_id": decomposed, "id": "c1"})
	moved, _ := s.MoveResourceState(ctx, &tfprotov6.MoveResourceStateRequest{TargetTypeName: "test_child"})
	refused(t, "move", moved.Diagnostics, moved.TargetIdentity)
}

// Test_identityServer_failedApply: an apply that fails after it wrote,
// returning what it has with an error, still gives that state its identity,
// on create and on update.
func Test_identityServer_failedApply(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	fake.applyErr = true
	// The plan names B; the apply wrote A and failed: the identity is A's.
	fake.applyState = fakeState(t, "test_child", map[string]string{"parent_id": "p", "id": "c1"})
	planned := fakeState(t, "test_child", map[string]string{"parent_id": "p", "id": "planned"})
	null := protocolValue(t, identityFakeSchemas()["test_child"].ValueType(), nil)
	for name, prior := range map[string]*tfprotov6.DynamicValue{"create": null, "update": planned} {
		resp, _ := s.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "test_child", PriorState: prior, PlannedState: planned})
		if len(resp.Diagnostics) == 0 {
			t.Errorf("%s: expected the error kept", name)
		}
		if got := identityOf(t, "test_child", resp.NewIdentity); got["id"] != "c1" {
			t.Errorf("%s: expected the identity of the partial state, found %v", name, got)
		}
	}
}

// Test_identityServer_upgrade: a stored identity of version 0 is read back
// as it is; another version is refused.
func Test_identityServer_upgrade(t *testing.T) {
	ctx := context.Background()
	s, _ := identityTestServer(t)
	resp, err := s.UpgradeResourceIdentity(ctx, &tfprotov6.UpgradeResourceIdentityRequest{
		TypeName: "test_child", Version: 0, RawIdentity: &tfprotov6.RawState{JSON: []byte(`{"parent_id":"p","id":"c1"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := identityOf(t, "test_child", resp.UpgradedIdentity); got["parent_id"] != "p" || got["id"] != "c1" {
		t.Errorf("expected the identity p/c1, found %v (%v)", got, resp.Diagnostics)
	}
	later, _ := s.UpgradeResourceIdentity(ctx, &tfprotov6.UpgradeResourceIdentityRequest{
		TypeName: "test_child", Version: 1, RawIdentity: &tfprotov6.RawState{JSON: []byte(`{"parent_id":"p","id":"c1"}`)},
	})
	if len(later.Diagnostics) == 0 {
		t.Error("version 1: expected a refusal")
	}
}

// Test_identityServer_refusalShowsNoID: a read refused for an ID not in NFC
// keeps the state and identity it had, and no diagnostic shows the ID.
func Test_identityServer_refusalShowsNoID(t *testing.T) {
	ctx := context.Background()
	s, fake := identityTestServer(t)
	idAttributes["test_type.id"] = idValues
	defer delete(idAttributes, "test_type.id")
	current := fakeState(t, "test_type", map[string]string{"id": "g1"})
	stored := identityValue(t, "test_type", map[string]string{"id": "g1"})
	fake.readState = fakeState(t, "test_type", map[string]string{"id": decomposed})
	read, _ := s.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "test_type", CurrentState: current, CurrentIdentity: stored})
	if len(read.Diagnostics) == 0 {
		t.Fatal("expected the read refused")
	}
	for _, d := range read.Diagnostics {
		if strings.Contains(d.Summary+d.Detail, "Jose") {
			t.Errorf("a diagnostic shows the ID: %s: %s", d.Summary, d.Detail)
		}
	}
	if got := identityOf(t, "test_type", read.NewIdentity); got["id"] != "g1" {
		t.Errorf("expected the identity g1 kept, found %v", got)
	}
}

// Test_importComposite: an import ID with "/", the deprecated ":" with a
// warning, and a malformed one refused with the format.
func Test_importComposite(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&DNSRecord{}).Schema(ctx, resource.SchemaRequest{}, &sch)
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
		resp := resource.ImportStateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}}
		importComposite(ctx, resource.ImportStateRequest{ID: importID}, &resp, "zone_id", "zone_id/record_id", ":")
		var zone, id types.String
		resp.State.GetAttribute(ctx, path.Root("zone_id"), &zone)
		resp.State.GetAttribute(ctx, path.Root("id"), &id)
		switch {
		case want.err != "":
			if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), want.err) {
				t.Errorf("%q: expected an error naming %s, found %v", importID, want.err, resp.Diagnostics)
			}
		case zone.ValueString() != want.zone || id.ValueString() != want.id || resp.Diagnostics.HasError():
			t.Errorf("%q: expected %s and %s, found %s and %s (%v)", importID, want.zone, want.id, zone, id, resp.Diagnostics)
		case (want.warning == "") != (len(resp.Diagnostics.Warnings()) == 0):
			t.Errorf("%q: expected the warning %q, found %v", importID, want.warning, resp.Diagnostics.Warnings())
		}
	}
}
