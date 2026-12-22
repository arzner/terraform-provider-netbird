// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// writeOnlySecrets lists every write-only attribute of a resource, by its
// path of attribute names (a nested one as "auth.password_auth.password_wo"),
// with the stored attribute next to it that it is the write-only variant of.
// Both send the same request member, the stored attribute's, which
// Test_SpecConformance checks.
var writeOnlySecrets = map[string]map[string]string{
	"netbird_identity_provider":      {"client_secret_wo": "client_secret"},
	"netbird_agent_network_provider": {"api_key_wo": "api_key"},
	"netbird_reverse_proxy_service": {
		"auth.password_auth.password_wo": "password",
		"auth.pin_auth.pin_wo":           "pin",
		"auth.header_auths.value_wo":     "value",
	},
}

// storedAllowsBlank lists stored attributes that predate their write-only
// variant and refuse only "": NetBird takes any other value as the secret,
// whitespace included, and refusing one now would break configurations that
// use it.
var storedAllowsBlank = map[string]bool{
	"netbird_reverse_proxy_service.auth.password_auth.password": true,
	"netbird_reverse_proxy_service.auth.pin_auth.pin":           true,
	"netbird_reverse_proxy_service.auth.header_auths.value":     true,
}

// schemaAttributes returns every attribute of a resource schema by its path
// of attribute names, nested ones included, with the attributes next to it.
func schemaAttributes(attrs map[string]rschema.Attribute, prefix string, out map[string]attributeAt) {
	for name, a := range attrs {
		p := prefix + name
		out[p] = attributeAt{attr: a, siblings: attrs, prefix: prefix}
		switch n := a.(type) {
		case rschema.SingleNestedAttribute:
			schemaAttributes(n.Attributes, p+".", out)
		case rschema.ListNestedAttribute:
			schemaAttributes(n.NestedObject.Attributes, p+".", out)
		case rschema.SetNestedAttribute:
			schemaAttributes(n.NestedObject.Attributes, p+".", out)
		case rschema.MapNestedAttribute:
			schemaAttributes(n.NestedObject.Attributes, p+".", out)
		}
	}
}

type attributeAt struct {
	attr     rschema.Attribute
	siblings map[string]rschema.Attribute
	prefix   string
}

// Test_writeOnlySecrets checks the write-only attributes against
// writeOnlySecrets and the convention they follow: sensitive and optional, a
// stored variant to set instead, and an optional *_version that triggers
// sending the value again. Every stored variant is a member of the request
// the resource sends, so the write-only one maps to that member too.
func Test_writeOnlySecrets(t *testing.T) {
	ctx := context.Background()
	spec := loadSpec(t)
	seen := map[string]bool{}
	for _, newResource := range New("test")().Resources(ctx) {
		r := newResource()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		all := map[string]attributeAt{}
		schemaAttributes(sch.Schema.Attributes, "", all)
		for name, at := range all {
			a := at.attr
			if !a.IsWriteOnly() {
				continue
			}
			seen[meta.TypeName] = true
			stored, ok := writeOnlySecrets[meta.TypeName][name]
			if !ok {
				t.Errorf("%s.%s is write-only but not in writeOnlySecrets", meta.TypeName, name)
				continue
			}
			leaf := strings.TrimPrefix(name, at.prefix)
			if !a.IsOptional() || !a.IsSensitive() {
				t.Errorf("%s.%s: expected an optional, sensitive attribute", meta.TypeName, name)
			}
			s, ok := at.siblings[stored]
			if !ok || s.IsWriteOnly() || !s.IsOptional() || !s.IsSensitive() {
				t.Errorf("%s.%s: expected an optional, sensitive, stored %s", meta.TypeName, name, stored)
			}
			// An empty secret would be sent as "keep the one NetBird has", a
			// blank one fails only at apply: both are refused at plan, for the
			// write-only value too, which validation sees.
			for _, attr := range []string{leaf, stored} {
				blanks := []string{"", " \t\u00a0"}
				if attr == stored && storedAllowsBlank[meta.TypeName+"."+at.prefix+stored] {
					blanks = blanks[:1]
				}
				for _, blank := range blanks {
					if !refusesString(ctx, at.siblings[attr], blank) {
						t.Errorf("%s.%s%s: expected %q to be refused", meta.TypeName, at.prefix, attr, blank)
					}
				}
				if refusesString(ctx, at.siblings[attr], "secret") {
					t.Errorf("%s.%s%s: expected a secret to be accepted", meta.TypeName, at.prefix, attr)
				}
			}
			v, ok := at.siblings[leaf+"_version"].(rschema.Int64Attribute)
			if !ok || !v.IsOptional() || v.IsComputed() || v.IsWriteOnly() {
				t.Errorf("%s.%s: expected an optional number %s_version", meta.TypeName, name, leaf)
			}
			if at.prefix != "" {
				// The spec's request members are matched by top-level
				// attribute name; a nested one is in its parent's member.
				continue
			}
			var members map[string]bool
			for _, rm := range specResources {
				if rm.typeName != meta.TypeName {
					continue
				}
				members = map[string]bool{}
				for _, sm := range rm.schemas {
					props, err := spec.request(sm.schema, false)
					if err != nil {
						t.Fatalf("%s: %v", sm.schema, err)
					}
					for p := range props {
						members[attrName(sm.schema+"."+p, p)] = true
					}
				}
			}
			if !members[stored] {
				t.Errorf("%s.%s: %s is not a member of the resource's request in the spec", meta.TypeName, name, stored)
			}
		}
	}
	for typeName := range writeOnlySecrets {
		if !seen[typeName] {
			t.Errorf("writeOnlySecrets lists %s, which has no write-only attribute", typeName)
		}
	}
}

// refusesString reports whether a string attribute's nonBlankString
// validator refuses value; the others need the whole configuration.
func refusesString(ctx context.Context, a rschema.Attribute, value string) bool {
	sa, ok := a.(rschema.StringAttribute)
	if !ok {
		return false
	}
	// The value checks: nonBlankString, and stringvalidator.LengthAtLeast(1)
	// (by its description; its type is not exported). The others need a
	// configuration.
	for _, v := range sa.Validators {
		if _, ok := v.(nonBlankString); !ok && v.Description(ctx) != "string length must be at least 1" {
			continue
		}
		var resp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{Path: path.Root("x"), ConfigValue: types.StringValue(value)}, &resp)
		if resp.Diagnostics.HasError() {
			return true
		}
	}
	return false
}

// writeOnlyCase is a create (prior nil) or an update of a resource with a
// secret: the stored attribute in the plan, the write-only one in the
// configuration, and the version in both.
type writeOnlyCase struct {
	stored       *string
	wo           *string
	version      *int64
	priorStored  *string
	priorVersion *int64
	create       bool
	// sent is the request member's value, nil for a request without it.
	sent *string
}

func writeOnlyCases() map[string]writeOnlyCase {
	return map[string]writeOnlyCase{
		"create with the stored secret":      {stored: ptr("s1"), create: true, sent: ptr("s1")},
		"create with the write-only one":     {wo: ptr("w1"), create: true, sent: ptr("w1")},
		"create with a version":              {wo: ptr("w1"), version: ptr(int64(1)), create: true, sent: ptr("w1")},
		"update with the stored secret":      {stored: ptr("s2"), priorStored: ptr("s1"), sent: ptr("s2")},
		"update, version unchanged":          {wo: ptr("w2"), version: ptr(int64(1)), priorVersion: ptr(int64(1))},
		"update without a version":           {wo: ptr("w2")},
		"update, version bumped":             {wo: ptr("w2"), version: ptr(int64(2)), priorVersion: ptr(int64(1)), sent: ptr("w2")},
		"update, version removed":            {wo: ptr("w2"), priorVersion: ptr(int64(1))},
		"migration with a version":           {wo: ptr("w1"), version: ptr(int64(1)), priorStored: ptr("s1"), sent: ptr("w1")},
		"migration without a version":        {wo: ptr("w1"), priorStored: ptr("s1")},
		"back to the stored secret":          {stored: ptr("s1"), priorVersion: ptr(int64(1)), sent: ptr("s1")},
		"update with the stored secret, too": {stored: ptr("s1"), priorStored: ptr("s1"), sent: ptr("s1")},
	}
}

func strValue(v *string) types.String {
	if v == nil {
		return types.StringNull()
	}
	return types.StringValue(*v)
}

func intValue(v *int64) types.Int64 {
	if v == nil {
		return types.Int64Null()
	}
	return types.Int64Value(*v)
}

// writeOnlyServer answers every request with object and records the bodies
// of the writes, decoded into maps. The Agent Network settings, which a
// provider's create reads, come with an endpoint.
func writeOnlyServer(t *testing.T, object any) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var sent []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			sent = append(sent, body)
		}
		out := object
		if strings.HasSuffix(r.URL.Path, "/agent-network/settings") {
			out = map[string]any{"endpoint": "agents.example.com"}
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &sent
}

// runWriteOnlyCase sets prior, planned and configured into the resource's
// schema and runs its Create or Update, returning the response's state.
func runWriteOnlyCase(t *testing.T, r resource.Resource, create bool, prior, planned, configured any) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	set := func(v any) tfsdk.State {
		s := tfsdk.State{Schema: sch.Schema}
		if err := diagErr(s.Set(ctx, v)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	plan := tfsdk.Plan(set(planned))
	config := tfsdk.Config(set(configured))
	if create {
		resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: plan, Config: config}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatal(resp.Diagnostics)
		}
		return resp.State
	}
	state := set(prior)
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return resp.State
}

// checkWriteOnlySent checks the one write's request member against want.
func checkWriteOnlySent(t *testing.T, sent []map[string]any, member string, want *string) {
	t.Helper()
	if len(sent) != 1 {
		t.Fatalf("expected one write, found %d", len(sent))
	}
	got, ok := sent[0][member]
	switch {
	case want == nil && ok && got != "":
		t.Errorf("expected no %s in the request, found one", member)
	case want != nil && got != *want:
		t.Errorf("expected the request's %s to be %q, found %v", member, *want, got)
	}
}

func Test_IdentityProvider_writeOnlySecret(t *testing.T) {
	for name, tc := range writeOnlyCases() {
		t.Run(name, func(t *testing.T) {
			srv, sent := writeOnlyServer(t, map[string]any{
				"id": "idp1", "name": "n", "type": "oidc", "client_id": "c", "issuer": "https://issuer.example.com",
			})
			r := &IdentityProvider{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			model := func(id types.String, stored *string, version *int64) IdentityProviderModel {
				return IdentityProviderModel{
					Id: id, Name: types.StringValue("n"), Type: types.StringValue("oidc"),
					ClientId: types.StringValue("c"), Issuer: types.StringValue("https://issuer.example.com"),
					ClientSecret: strValue(stored), ClientSecretWo: types.StringNull(), ClientSecretWoVersion: intValue(version),
				}
			}
			id := types.StringValue("idp1")
			if tc.create {
				id = types.StringUnknown()
			}
			planned := model(id, tc.stored, tc.version)
			configured := model(types.StringNull(), tc.stored, tc.version)
			configured.ClientSecretWo = strValue(tc.wo)
			state := runWriteOnlyCase(t, r, tc.create, model(types.StringValue("idp1"), tc.priorStored, tc.priorVersion), planned, configured)
			// Without the secret the request carries an empty client_secret,
			// which NetBird reads as "keep the stored one".
			checkWriteOnlySent(t, *sent, "client_secret", tc.sent)
			var got IdentityProviderModel
			if err := diagErr(state.Get(context.Background(), &got)); err != nil {
				t.Fatal(err)
			}
			if !got.ClientSecretWo.IsNull() || !got.ClientSecret.Equal(strValue(tc.stored)) || !got.ClientSecretWoVersion.Equal(intValue(tc.version)) {
				t.Errorf("expected the state to hold the stored secret %v and version %v and no write-only secret, found %v, %v and %v",
					tc.stored, tc.version, got.ClientSecret, got.ClientSecretWoVersion, got.ClientSecretWo)
			}
		})
	}
}

func Test_AgentNetworkProvider_writeOnlySecret(t *testing.T) {
	for name, tc := range writeOnlyCases() {
		t.Run(name, func(t *testing.T) {
			srv, sent := writeOnlyServer(t, map[string]any{
				"id": "p1", "provider_id": "openai_api", "name": "n", "upstream_url": "https://api.example.com",
				"enabled": true, "models": []any{},
			})
			r := &AgentNetworkProvider{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t")).AgentNetwork}
			model := func(id types.String, stored *string, version *int64) agentNetworkProviderResourceModel {
				return agentNetworkProviderResourceModel{
					AgentNetworkProviderModel: AgentNetworkProviderModel{
						Id: id, ProviderId: types.StringValue("openai_api"), Name: types.StringValue("n"),
						UpstreamUrl: types.StringValue("https://api.example.com"), ApiKey: strValue(stored),
						Enabled: types.BoolValue(true), SkipTlsVerification: types.BoolValue(false),
						IdentityHeaderUserId: types.StringValue(""), IdentityHeaderGroups: types.StringValue(""),
						MetadataDisabled: types.BoolValue(false), ExtraValues: types.MapNull(types.StringType),
						// As a read maps the server's empty list: [] (#208
						// compares whether a list is there at all).
						Models: types.ListValueMust(AgentNetworkProviderModelItem{}.TFType(), []attr.Value{}),
					},
					ApiKeyWo: types.StringNull(), ApiKeyWoVersion: intValue(version),
				}
			}
			id := types.StringValue("p1")
			if tc.create {
				id = types.StringUnknown()
			}
			planned := model(id, tc.stored, tc.version)
			configured := model(types.StringNull(), tc.stored, tc.version)
			configured.ApiKeyWo = strValue(tc.wo)
			state := runWriteOnlyCase(t, r, tc.create, model(types.StringValue("p1"), tc.priorStored, tc.priorVersion), planned, configured)
			checkWriteOnlySent(t, *sent, "api_key", tc.sent)
			if tc.sent == nil {
				if _, ok := (*sent)[0]["api_key"]; ok {
					t.Error("expected the request to leave api_key out, which keeps the stored key")
				}
			}
			var got agentNetworkProviderResourceModel
			if err := diagErr(state.Get(context.Background(), &got)); err != nil {
				t.Fatal(err)
			}
			if !got.ApiKeyWo.IsNull() || !got.ApiKey.Equal(strValue(tc.stored)) || !got.ApiKeyWoVersion.Equal(intValue(tc.version)) {
				t.Errorf("expected the state to hold the stored key %v and version %v and no write-only key, found %v, %v and %v",
					tc.stored, tc.version, got.ApiKey, got.ApiKeyWoVersion, got.ApiKeyWo)
			}
		})
	}
}

// Test_writeOnlyStoredKept: a configuration with the write-only secret
// whose plan keeps the stored one, which only ignore_changes on the stored
// attribute does, is refused at plan: the old secret would stay in the state
// and be sent again on the next version bump.
func Test_writeOnlyStoredKept(t *testing.T) {
	ctx := context.Background()
	idp := func(stored, wo types.String) IdentityProviderModel {
		return IdentityProviderModel{
			Id: types.StringValue("idp1"), Name: types.StringValue("n"), Type: types.StringValue("oidc"),
			ClientId: types.StringValue("c"), Issuer: types.StringValue("https://issuer.example.com"),
			ClientSecret: stored, ClientSecretWo: wo, ClientSecretWoVersion: types.Int64Value(1),
		}
	}
	anp := func(stored, wo types.String) agentNetworkProviderResourceModel {
		return agentNetworkProviderResourceModel{
			AgentNetworkProviderModel: AgentNetworkProviderModel{
				Id: types.StringValue("p1"), ProviderId: types.StringValue("openai_api"), Name: types.StringValue("n"),
				UpstreamUrl: types.StringValue("https://api.example.com"), ApiKey: stored,
				Enabled: types.BoolValue(true), SkipTlsVerification: types.BoolValue(false),
				IdentityHeaderUserId: types.StringValue(""), IdentityHeaderGroups: types.StringValue(""),
				MetadataDisabled: types.BoolValue(false), ExtraValues: types.MapNull(types.StringType),
				Models: types.ListNull(AgentNetworkProviderModelItem{}.TFType()),
			},
			ApiKeyWo: wo, ApiKeyWoVersion: types.Int64Value(1),
		}
	}
	old, wo, null := types.StringValue("old-secret"), types.StringValue("new-secret"), types.StringNull()
	// Complementary conditionals known only at apply: either may end up set.
	unknown := types.StringUnknown()
	for name, tc := range map[string]struct {
		r               resource.ResourceWithModifyPlan
		planned, config any
		wantError       bool
	}{
		"identity provider, stored kept":         {r: &IdentityProvider{}, planned: idp(old, null), config: idp(null, wo), wantError: true},
		"identity provider, migrated":            {r: &IdentityProvider{}, planned: idp(null, null), config: idp(null, wo)},
		"identity provider, stored":              {r: &IdentityProvider{}, planned: idp(old, null), config: idp(old, null)},
		"agent network provider, stored kept":    {r: &AgentNetworkProvider{}, planned: anp(old, null), config: anp(null, wo), wantError: true},
		"agent network provider, migrated":       {r: &AgentNetworkProvider{}, planned: anp(null, null), config: anp(null, wo)},
		"agent network provider, stored":         {r: &AgentNetworkProvider{}, planned: anp(old, null), config: anp(old, null)},
		"identity provider, both unknown":        {r: &IdentityProvider{}, planned: idp(unknown, null), config: idp(unknown, unknown)},
		"identity provider, write-only unknown":  {r: &IdentityProvider{}, planned: idp(old, null), config: idp(old, unknown)},
		"identity provider, stored unknown":      {r: &IdentityProvider{}, planned: idp(unknown, null), config: idp(unknown, wo)},
		"agent network provider, both unknown":   {r: &AgentNetworkProvider{}, planned: anp(unknown, null), config: anp(unknown, unknown)},
		"agent network provider, stored unknown": {r: &AgentNetworkProvider{}, planned: anp(unknown, null), config: anp(unknown, wo)},
	} {
		t.Run(name, func(t *testing.T) {
			var sch resource.SchemaResponse
			tc.r.Schema(ctx, resource.SchemaRequest{}, &sch)
			set := func(v any) tfsdk.State {
				s := tfsdk.State{Schema: sch.Schema}
				if err := diagErr(s.Set(ctx, v)); err != nil {
					t.Fatal(err)
				}
				return s
			}
			plan := tfsdk.Plan(set(tc.planned))
			resp := resource.ModifyPlanResponse{Plan: plan}
			tc.r.ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: plan, Config: tfsdk.Config(set(tc.config)), State: set(tc.planned)}, &resp)
			text := diagText(resp.Diagnostics)
			if resp.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("expected an error: %v, found %s", tc.wantError, text)
			}
			if tc.wantError && (!strings.Contains(text, "ignore_changes") || strings.Contains(text, "old-secret") || strings.Contains(text, "new-secret")) {
				t.Errorf("expected an error naming ignore_changes without the secrets, found %s", text)
			}
		})
	}
}

// Test_writeOnlyNotGuarded: the changed-after-plan guard leaves write-only
// attributes out. They are null in the plan and the state, so a value there
// could only come from the configuration; comparing it would refuse the
// update or name the secret's attribute for nothing.
func Test_writeOnlyNotGuarded(t *testing.T) {
	ctx := context.Background()
	r := &IdentityProvider{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	model := func(wo types.String, version int64) IdentityProviderModel {
		return IdentityProviderModel{
			Id: types.StringValue("idp1"), Name: types.StringValue("n"), Type: types.StringValue("oidc"),
			ClientId: types.StringValue("c"), Issuer: types.StringValue("https://issuer.example.com"),
			ClientSecret: types.StringNull(), ClientSecretWo: wo, ClientSecretWoVersion: types.Int64Value(version),
		}
	}
	set := func(v any) tfsdk.State {
		s := tfsdk.State{Schema: sch.Schema}
		if err := diagErr(s.Set(ctx, v)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	prior := set(model(types.StringNull(), 1))
	plan := tfsdk.Plan(set(model(types.StringNull(), 2)))
	config := tfsdk.Config(set(model(types.StringValue("new-secret"), 2)))
	// A live value no plan or state can hold.
	live := set(model(types.StringValue("other-secret"), 1))
	stale, diags := changedAfterPlan(ctx, "netbird_test", prior, plan, config, live, changedAfterPlanOptions{})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if len(stale) != 0 {
		t.Errorf("expected no stale attribute, found %v", staleNames(stale))
	}
}

// Test_writeOnlyNotGuarded_nested: the changed-after-plan guard skips a
// write-only leaf at any depth, in a nested object and in the elements of a
// nested list, by schema; the leaves next to it are compared.
func Test_writeOnlyNotGuarded_nested(t *testing.T) {
	ctx := context.Background()
	sch := rschema.Schema{Attributes: map[string]rschema.Attribute{
		"id": rschema.StringAttribute{Computed: true},
		"auth": rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{
			"name":      rschema.StringAttribute{Optional: true},
			"secret_wo": rschema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true},
			"items": rschema.ListNestedAttribute{Optional: true, NestedObject: rschema.NestedAttributeObject{Attributes: map[string]rschema.Attribute{
				"header":   rschema.StringAttribute{Optional: true},
				"value_wo": rschema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true},
			}}},
		}},
	}}
	typ, ok1 := sch.Type().TerraformType(ctx).(tftypes.Object)
	authType, ok2 := typ.AttributeTypes["auth"].(tftypes.Object)
	itemsType, ok3 := authType.AttributeTypes["items"].(tftypes.List)
	itemType, ok4 := itemsType.ElementType.(tftypes.Object)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		t.Fatal("unexpected schema types")
	}
	value := func(name, secret, item string) tftypes.Value {
		str := func(s string) tftypes.Value {
			if s == "" {
				return tftypes.NewValue(tftypes.String, nil)
			}
			return tftypes.NewValue(tftypes.String, s)
		}
		return tftypes.NewValue(typ, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "s1"),
			"auth": tftypes.NewValue(authType, map[string]tftypes.Value{
				"name":      str(name),
				"secret_wo": str(secret),
				"items": tftypes.NewValue(itemsType, []tftypes.Value{tftypes.NewValue(itemType, map[string]tftypes.Value{
					"header": tftypes.NewValue(tftypes.String, "X-Key"), "value_wo": str(item),
				})}),
			}),
		})
	}
	state := func(v tftypes.Value) tfsdk.State { return tfsdk.State{Schema: sch, Raw: v} }
	prior := state(value("n", "", ""))
	plan := tfsdk.Plan(state(value("n", "", "")))
	config := tfsdk.Config(state(value("n", "new-secret", "new-item")))
	// Live write-only values no plan or state can hold.
	live := state(value("n", "other-secret", "other-item"))
	stale, diags := changedAfterPlan(ctx, "netbird_test", prior, plan, config, live, changedAfterPlanOptions{})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if len(stale) != 0 {
		t.Errorf("expected no stale attribute, found %v", staleNames(stale))
	}
	// The leaf next to them is still compared.
	stale, _ = changedAfterPlan(ctx, "netbird_test", prior, plan, config, state(value("changed", "", "")), changedAfterPlanOptions{})
	if names := staleNames(stale); len(names) != 1 || names[0] != "auth.name" {
		t.Errorf("expected auth.name stale, found %v", names)
	}
}

// Test_writeOnlyVersionChanged: a version set and changed sends the secret
// again, also when it is added; a version removed from the configuration
// does not, so a secret rotated in NetBird is not overwritten.
func Test_writeOnlyVersionChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		plan, state types.Int64
		want        bool
	}{
		"bumped":    {types.Int64Value(2), types.Int64Value(1), true},
		"added":     {types.Int64Value(1), types.Int64Null(), true},
		"unknown":   {types.Int64Unknown(), types.Int64Value(1), true},
		"unchanged": {types.Int64Value(1), types.Int64Value(1), false},
		"removed":   {types.Int64Null(), types.Int64Value(1), false},
		"never set": {types.Int64Null(), types.Int64Null(), false},
	} {
		if got := writeOnlyVersionChanged(tc.plan, tc.state); got != tc.want {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}
