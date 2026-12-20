package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_scimAPIToTerraform(t *testing.T) {
	syncTime := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	cases := []struct {
		name     string
		resource *api.ScimIntegration
		expected ScimModel
	}{
		{
			name: "basic integration",
			resource: &api.ScimIntegration{
				Id:                1,
				Provider:          "okta",
				Enabled:           true,
				AuthToken:         "masked-token",
				GroupPrefixes:     []string{"engineering-"},
				UserGroupPrefixes: []string{"users-"},
				LastSyncedAt:      syncTime,
			},
			expected: ScimModel{
				Id:                types.StringValue("1"),
				ProviderName:      types.StringValue("okta"),
				Enabled:           types.BoolValue(true),
				GroupPrefixes:     types.ListValueMust(types.StringType, []attr.Value{types.StringValue("engineering-")}),
				UserGroupPrefixes: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("users-")}),
				LastSyncedAt:      types.StringValue("2025-01-15T10:30:00Z"),
			},
		},
		{
			name: "empty prefixes",
			resource: &api.ScimIntegration{
				Id:                2,
				Provider:          "azure",
				Enabled:           false,
				AuthToken:         "masked",
				GroupPrefixes:     []string{},
				UserGroupPrefixes: []string{},
				LastSyncedAt:      syncTime,
			},
			expected: ScimModel{
				Id:                types.StringValue("2"),
				ProviderName:      types.StringValue("azure"),
				Enabled:           types.BoolValue(false),
				GroupPrefixes:     types.ListValueMust(types.StringType, []attr.Value{}),
				UserGroupPrefixes: types.ListValueMust(types.StringType, []attr.Value{}),
				LastSyncedAt:      types.StringValue("2025-01-15T10:30:00Z"),
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out ScimModel
			// Preserve write-only fields
			out.AuthToken = types.StringValue("preserved-token")
			out.Prefix = types.StringValue("preserved-prefix")

			outDiag := scimAPIToTerraform(context.Background(), c.resource, &out)
			if outDiag.HasError() {
				t.Fatalf("Expected no error diagnostics, found %d errors", outDiag.ErrorsCount())
			}

			// auth_token is preserved; the prefix is read from the response.
			c.expected.AuthToken = types.StringValue("preserved-token")
			c.expected.Prefix = types.StringValue(c.resource.Prefix)

			if !reflect.DeepEqual(out, c.expected) {
				t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
			}
		})
	}
}

func Test_scim_connectorID(t *testing.T) {
	ctx := context.Background()
	id := "dex-okta"
	var data ScimModel
	if d := scimAPIToTerraform(ctx, &api.ScimIntegration{Id: 3, ConnectorId: &id}, &data); d.HasError() {
		t.Fatal(d)
	}
	if data.ConnectorId.ValueString() != id {
		t.Errorf("read: expected %s, found %v", id, data.ConnectorId)
	}
	var none ScimModel
	if d := scimAPIToTerraform(ctx, &api.ScimIntegration{Id: 4}, &none); d.HasError() {
		t.Fatal(d)
	}
	if !none.ConnectorId.IsNull() {
		t.Errorf("read: expected null without a connector, found %v", none.ConnectorId)
	}
}

// Test_scim_connectorIDRequests drives Create and Update against a stub server
// and checks the request bodies: a configured connector is sent, a left-out one
// is not, even when the plan carries a value from state.
func Test_scim_connectorIDRequests(t *testing.T) {
	ctx := context.Background()
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The writes only; an update reads the integration first.
		if r.Method != http.MethodGet {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			bodies = append(bodies, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"p","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"t","last_synced_at":"2026-01-01T00:00:00Z","connector_id":"dex-okta"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	value := func(connector tftypes.Value, id any, groups ...string) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		// As a refresh leaves them: the server reports both lists and the
		// flag.
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["group_prefixes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
		values["user_group_prefixes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
		if groups != nil {
			list := []tftypes.Value{}
			for _, g := range groups {
				list = append(list, tftypes.NewValue(tftypes.String, g))
			}
			values["group_prefixes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, list)
		}
		values["provider_name"] = tftypes.NewValue(tftypes.String, "okta")
		values["prefix"] = tftypes.NewValue(tftypes.String, "p")
		values["connector_id"] = connector
		if id != nil {
			values["id"] = tftypes.NewValue(tftypes.String, id)
		}
		return tftypes.NewValue(typ, values)
	}
	set := tftypes.NewValue(tftypes.String, "dex-okta")
	unset := tftypes.NewValue(tftypes.String, nil)

	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: value(set, nil)}, Config: tfsdk.Config{Schema: sch.Schema, Raw: value(set, nil)}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}

	// Update with a configured connector the plan does not change (as
	// ignore_changes plans it) while it clears group_prefixes: the filter
	// is sent, the connector is not, so it does not revert a change made in
	// NetBird since.
	state := tfsdk.State{Schema: sch.Schema, Raw: value(set, "7")}
	withGroups := tfsdk.State{Schema: sch.Schema, Raw: value(set, "7", "eng")}
	update := resource.UpdateResponse{State: withGroups}
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: value(set, "7", []string{}...)}, Config: tfsdk.Config{Schema: sch.Schema, Raw: value(set, "7", []string{}...)}, State: withGroups}, &update)
	if update.Diagnostics.HasError() {
		t.Fatal(update.Diagnostics)
	}

	// Update with the connector left out: unknown in the plan, not sent, and
	// the answer is taken even when NetBird changed it since the state.
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	// group_prefixes is cleared too, so the plan has a change to send.
	other := tfsdk.State{Schema: sch.Schema, Raw: value(tftypes.NewValue(tftypes.String, "dex-other"), "7", "eng")}
	update3 := resource.UpdateResponse{State: other}
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: value(unknown, "7", []string{}...)}, Config: tfsdk.Config{Schema: sch.Schema, Raw: value(unset, "7", []string{}...)}, State: other}, &update3)
	if update3.Diagnostics.HasError() {
		t.Fatal(update3.Diagnostics)
	}
	var got ScimModel
	if d := update3.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.ConnectorId.ValueString() != "dex-okta" {
		t.Errorf("left out: expected the answer's connector, found %v", got.ConnectorId)
	}

	// Update with a configured connector: the planned value is sent, not the
	// raw configuration (they differ here to tell them apart).
	planned := tftypes.NewValue(tftypes.String, "dex-planned")
	configured := tftypes.NewValue(tftypes.String, "dex-config")
	update2 := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: value(planned, "7")}, Config: tfsdk.Config{Schema: sch.Schema, Raw: value(configured, "7")}, State: state}, &update2)
	// The stub answers dex-okta, which the update reports as differing from
	// the plan.
	if !update2.Diagnostics.HasError() || !strings.Contains(update2.Diagnostics.Errors()[0].Detail(), "connector_id") {
		t.Fatalf("expected an error naming connector_id, found %v", update2.Diagnostics)
	}

	if len(bodies) != 4 {
		t.Fatalf("expected four requests, found %d", len(bodies))
	}
	if !reflect.DeepEqual(bodies[2], map[string]any{"group_prefixes": []any{}}) {
		t.Errorf("update: expected only the cleared group_prefixes sent, found %v", bodies[2])
	}
	if bodies[3]["connector_id"] != "dex-planned" {
		t.Errorf("update: expected the planned connector dex-planned, found %v", bodies[3]["connector_id"])
	}
	if bodies[0]["connector_id"] != "dex-okta" {
		t.Errorf("create: expected connector_id dex-okta, found %v", bodies[0]["connector_id"])
	}
	if _, sent := bodies[1]["connector_id"]; sent {
		t.Errorf("update: a connector the plan does not change must not be sent, found %v", bodies[1]["connector_id"])
	}
	if groups, ok := bodies[1]["group_prefixes"].([]any); !ok || len(groups) != 0 {
		t.Errorf("update: expected the cleared group_prefixes sent, found %v", bodies[1])
	}
}

// Test_scim_disabledOnCreate: the create request has no enabled field, so a
// planned enabled = false is sent by an update right after the create; the
// prefix is read from the response.
func Test_scim_disabledOnCreate(t *testing.T) {
	ctx := context.Background()
	var methods, paths []string
	var bodies []map[string]any
	enabled := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		methods, bodies, paths = append(methods, r.Method), append(bodies, body), append(paths, r.URL.Path)
		if v, ok := body["enabled"].(bool); ok {
			enabled = v
		}
		w.Header().Set("Content-Type", "application/json")
		token := "full-token" // only the create returns the full token
		if r.Method != http.MethodPost {
			token = "nbs_****"
		}
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"server-prefix","enabled":%t,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, enabled, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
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
	values["provider_name"] = tftypes.NewValue(tftypes.String, "okta")
	values["prefix"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	values["enabled"] = tftypes.NewValue(tftypes.Bool, false)
	plan := tftypes.NewValue(typ, values)
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}
	if !slices.Equal(methods, []string{"POST", "PUT"}) || bodies[1]["enabled"] != false || len(bodies[1]) != 1 {
		t.Fatalf("expected a create then an update with only enabled false, found %v %v", methods, bodies)
	}
	// The API requires prefix on create: a left-out one is sent empty.
	if prefix, sent := bodies[0]["prefix"]; !sent || prefix != "" {
		t.Errorf("expected an empty prefix in the create request, found %v", bodies[0])
	}
	if paths[1] != "/api/integrations/scim-idp/7" {
		t.Errorf("expected the disable to target the created integration, found %s", paths[1])
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if !got.Enabled.Equal(types.BoolValue(false)) || got.Prefix.ValueString() != "server-prefix" || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("expected enabled false, the server's prefix and the token, found %v %v %v", got.Enabled, got.Prefix, got.AuthToken)
	}
}

func Test_scimAPIToTerraform_prefix(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		prior    types.String
		response string
		want     types.String
	}{
		"changed on the server": {types.StringValue("old"), "new", types.StringValue("new")},
		"import":                {types.StringNull(), "p", types.StringValue("p")},
		"cleared":               {types.StringValue("old"), "", types.StringValue("")},
	} {
		data := ScimModel{Prefix: tc.prior}
		if d := scimAPIToTerraform(ctx, &api.ScimIntegration{Id: 1, Provider: "okta", Prefix: tc.response}, &data); d.HasError() {
			t.Fatal(d)
		}
		if !data.Prefix.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, data.Prefix)
		}
	}
}

// scimStub serves one integration; failPut makes every PUT fail.
func scimStub(t *testing.T, prefix string, failPut bool) (*Scim, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && failPut {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"refused","code":400}`)
			return
		}
		token := "full-token"
		if r.Method != http.MethodPost {
			token = "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":%q,"enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, prefix, token)
	}))
	return &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}, srv.Close
}

// scimValue builds a resource value with the given attributes set.
func scimValue(t *testing.T, sch resource.SchemaResponse, set map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	typ, ok := sch.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	for n, v := range set {
		values[n] = v
	}
	return tftypes.NewValue(typ, values)
}

func Test_scim_disableFailureKeepsState(t *testing.T) {
	ctx := context.Background()
	r, stop := scimStub(t, "p", true)
	defer stop()
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, false),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	// The stub's refusal in the error shows the update was sent and failed.
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "refused") {
		t.Fatalf("expected the failed disable to be reported, found %v", create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" || !got.Enabled.ValueBool() {
		t.Errorf("expected the created integration in state (id 7, the full token, enabled true), found %v %v %v", got.Id, got.AuthToken, got.Enabled)
	}
}

func Test_scim_readPrefix(t *testing.T) {
	ctx := context.Background()
	r, stop := scimStub(t, "server-prefix", false)
	defer stop()
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	for name, state := range map[string]tftypes.Value{
		"drift":  scimValue(t, sch, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "7"), "prefix": tftypes.NewValue(tftypes.String, "old"), "auth_token": tftypes.NewValue(tftypes.String, "full-token")}),
		"import": scimValue(t, sch, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "7")}),
	} {
		resp := resource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: state}}
		r.Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: sch.Schema, Raw: state}}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatal(resp.Diagnostics)
		}
		var got ScimModel
		if d := resp.State.Get(ctx, &got); d.HasError() {
			t.Fatal(d)
		}
		if got.Prefix.ValueString() != "server-prefix" {
			t.Errorf("%s: expected the server's prefix, found %v", name, got.Prefix)
		}
		// The API returns the token masked: a refresh keeps the full one from
		// state, and an import, which has none, leaves it null.
		wantToken := types.StringValue("full-token")
		if name == "import" {
			wantToken = types.StringNull()
		}
		if !got.AuthToken.Equal(wantToken) {
			t.Errorf("%s: expected auth_token %v, found %v", name, wantToken, got.AuthToken)
		}
	}
}

// The prefix is sent only when the plan changes it. Left out of the
// configuration, the plan has it unknown and the result takes the answer; a
// known one not sent (as under ignore_changes) that the answer contradicts
// fails the apply, with the answer in the state.
func Test_scim_updatePrefix(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		planned  tftypes.Value
		wantSent bool
		wantErr  bool
	}{
		"unknown, left out": {tftypes.NewValue(tftypes.String, tftypes.UnknownValue), false, false},
		// The plan keeps a prefix the server no longer has: the update
		// stops before anything is written (changedAfterPlan).
		"unchanged, changed meanwhile, fails": {tftypes.NewValue(tftypes.String, "old"), false, true},
		"changed, set in place":               {tftypes.NewValue(tftypes.String, "changed-meanwhile"), true, false},
	} {
		var put map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				_ = json.NewDecoder(r.Body).Decode(&put)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"changed-meanwhile","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"nbs_****","last_synced_at":"2026-01-01T00:00:00Z"}`)
		}))
		r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		set := map[string]tftypes.Value{
			"id":                  tftypes.NewValue(tftypes.String, "7"),
			"provider_name":       tftypes.NewValue(tftypes.String, "okta"),
			"prefix":              tftypes.NewValue(tftypes.String, "old"),
			"enabled":             tftypes.NewValue(tftypes.Bool, false),
			"auth_token":          tftypes.NewValue(tftypes.String, "full-token"),
			"group_prefixes":      tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
			"user_group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
		}
		state := tfsdk.State{Schema: sch.Schema, Raw: scimValue(t, sch, set)}
		// enabled changes too, so the update has a PUT to send, as Terraform
		// calls Update only for a plan that differs from the state.
		set["prefix"] = tc.planned
		set["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		plan := scimValue(t, sch, set)
		resp := resource.UpdateResponse{State: state}
		r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}, State: state}, &resp)
		srv.Close()
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Fatalf("%s: expected an error %v, found %v", name, tc.wantErr, resp.Diagnostics)
		}
		if tc.wantErr && !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "prefix") {
			t.Errorf("%s: expected the error to name the prefix, found %v", name, resp.Diagnostics)
		}
		if tc.wantErr {
			if put != nil {
				t.Errorf("%s: expected nothing written, found %v", name, put)
			}
			continue
		}
		if put["enabled"] != true {
			t.Errorf("%s: expected enabled sent, found %v", name, put)
		}
		if _, sent := put["prefix"]; sent != tc.wantSent {
			t.Errorf("%s: expected the prefix sent %v, found %v", name, tc.wantSent, put)
		}
		var got ScimModel
		if d := resp.State.Get(ctx, &got); d.HasError() {
			t.Fatal(d)
		}
		// The state holds the answer, so nothing uses a stale prefix.
		if got.Prefix.ValueString() != "changed-meanwhile" || got.AuthToken.ValueString() != "full-token" {
			t.Errorf("%s: expected the answer's prefix and the stored token, found %v", name, got.Prefix)
		}
	}
}

// A planned enabled = true that the new integration does not have is set by
// an update too.
func Test_scim_enableOnCreate(t *testing.T) {
	ctx := context.Background()
	var put map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enabled, token := false, "full-token"
		if r.Method == http.MethodPut {
			_ = json.NewDecoder(r.Body).Decode(&put)
			enabled, token = true, "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":%t,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, enabled, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}
	if put["enabled"] != true {
		t.Errorf("expected an update enabling the integration, found %v", put)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if !got.Enabled.Equal(types.BoolValue(true)) || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("expected enabled true and the create's token, found %v", got)
	}
}

// Test_scim_updateKeepsNullPrefix: state from before the prefix was read
// holds null, and an update changes enabled. The prefix is null in the
// configuration (also under ignore_changes, which Terraform applies to it),
// so the plan has it unknown and the state takes the server's.
func Test_scim_updateKeepsNullPrefix(t *testing.T) {
	ctx := context.Background()
	var put map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_ = json.NewDecoder(r.Body).Decode(&put)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"server-prefix","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"nbs_****","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	for name, tc := range map[string]struct {
		planned tftypes.Value
		want    types.String
	}{
		"left out": {tftypes.NewValue(tftypes.String, tftypes.UnknownValue), types.StringValue("server-prefix")},
	} {
		set := map[string]tftypes.Value{
			"id":            tftypes.NewValue(tftypes.String, "7"),
			"provider_name": tftypes.NewValue(tftypes.String, "okta"),
			"enabled":       tftypes.NewValue(tftypes.Bool, false),
			"auth_token":    tftypes.NewValue(tftypes.String, "full-token"),
			// As a refresh leaves them, from the server's answer.
			"group_prefixes":      tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
			"user_group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
		}
		state := tfsdk.State{Schema: sch.Schema, Raw: scimValue(t, sch, set)}
		set["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		set["prefix"] = tc.planned
		plan := scimValue(t, sch, set)
		resp := resource.UpdateResponse{State: state}
		r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}, State: state}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("%s: %v", name, resp.Diagnostics)
		}
		var got ScimModel
		if d := resp.State.Get(ctx, &got); d.HasError() {
			t.Fatal(d)
		}
		if !got.Prefix.Equal(tc.want) {
			t.Errorf("%s: expected prefix %v, found %v", name, tc.want, got.Prefix)
		}
		// Only enabled is sent, not a prefix that would clear the server's.
		if !reflect.DeepEqual(put, map[string]any{"enabled": true}) {
			t.Errorf("%s: expected the update to send only enabled, found %v", name, put)
		}
	}
}

// Test_scim_disableReportsChangedPrefix: the prefix changes between the
// create and the disable. The disable's answer is the integration as it is
// now: a planned prefix it contradicts fails the apply, while the state
// keeps the new integration, its token and the answer.
func Test_scim_disableReportsChangedPrefix(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix, token, enabled := "p", "full-token", true
		if r.Method == http.MethodPut {
			prefix, token, enabled = "changed", "nbs_****", false
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":%q,"enabled":%t,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, prefix, enabled, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, false),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "prefix") {
		t.Fatalf("expected an error naming the prefix, found %v", create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" || got.Prefix.ValueString() != "changed" || !got.Enabled.Equal(types.BoolValue(false)) {
		t.Errorf("expected the integration, its token and the answer in the state, found %+v", got)
	}
}

// A configured prefix is set in place by the update.
func Test_scim_updateSendsConfiguredPrefix(t *testing.T) {
	ctx := context.Background()
	var put map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_ = json.NewDecoder(r.Body).Decode(&put)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"new","enabled":true,"group_prefixes":["eng"],"user_group_prefixes":["users"],"connector_id":"dex-okta","auth_token":"nbs_****","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	set := map[string]tftypes.Value{
		"id":            tftypes.NewValue(tftypes.String, "7"),
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "old"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
		"auth_token":    tftypes.NewValue(tftypes.String, "full-token"),
		// Unchanged filters and connector, which the rename must not send.
		"connector_id":        tftypes.NewValue(tftypes.String, "dex-okta"),
		"group_prefixes":      tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "eng")}),
		"user_group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "users")}),
	}
	state := tfsdk.State{Schema: sch.Schema, Raw: scimValue(t, sch, set)}
	set["prefix"] = tftypes.NewValue(tftypes.String, "new")
	plan := scimValue(t, sch, set)
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}, State: state}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	// enabled is planned as in the state (as ignore_changes plans it) and is
	// not sent, so it does not revert a change made in NetBird since.
	if !reflect.DeepEqual(put, map[string]any{"prefix": "new"}) {
		t.Errorf("expected the update to send only the prefix, found %v", put)
	}
	var got ScimModel
	if d := resp.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.Prefix.ValueString() != "new" || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("expected the same integration with the new prefix and its token, found %+v", got)
	}
}

func Test_scimDataSource_prefix(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"id":7,"provider":"okta","prefix":"looked-up","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"nbs_****","last_synced_at":"2026-01-01T00:00:00Z"}`
		if !strings.HasSuffix(r.URL.Path, "/7") {
			body = "[" + body + "]"
		}
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	d := &ScimDataSource{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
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
	values["provider_name"] = tftypes.NewValue(tftypes.String, "okta")
	cfg := tftypes.NewValue(typ, values)
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: cfg}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: cfg}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var got ScimDataSourceModel
	if diags := resp.State.Get(ctx, &got); diags.HasError() {
		t.Fatal(diags)
	}
	if got.Prefix.ValueString() != "looked-up" {
		t.Errorf("expected the integration's prefix, found %v", got.Prefix)
	}
}

// Test_scim_disableWithOptions: configured options reach the create and not
// the disable; values the plan did not know take the disable's answer.
func Test_scim_disableWithOptions(t *testing.T) {
	ctx := context.Background()
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The writes only; an update reads the integration first.
		if r.Method != http.MethodGet {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			bodies = append(bodies, body)
		}
		userPrefixes, token, enabled := `["created-"]`, "full-token", true
		if r.Method == http.MethodPut {
			userPrefixes, token, enabled = `["changed-"]`, "nbs_****", false
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":%t,"group_prefixes":["eng-"],"user_group_prefixes":%s,"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z","connector_id":"dex-okta"}`, enabled, userPrefixes, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	strs := func(v ...string) tftypes.Value {
		var l []tftypes.Value
		for _, s := range v {
			l = append(l, tftypes.NewValue(tftypes.String, s))
		}
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, l)
	}
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name":       tftypes.NewValue(tftypes.String, "okta"),
		"prefix":              tftypes.NewValue(tftypes.String, "p"),
		"enabled":             tftypes.NewValue(tftypes.Bool, false),
		"connector_id":        tftypes.NewValue(tftypes.String, "dex-okta"),
		"group_prefixes":      strs("eng-"),
		"user_group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}
	if len(bodies) != 2 || bodies[0]["prefix"] != "p" || bodies[0]["connector_id"] != "dex-okta" || fmt.Sprint(bodies[0]["group_prefixes"]) != "[eng-]" {
		t.Fatalf("expected the create to carry the prefix, connector and filters, found %v", bodies)
	}
	if len(bodies[1]) != 1 || bodies[1]["enabled"] != false {
		t.Fatalf("expected the disable to carry only enabled false, found %v", bodies[1])
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	var user []string
	got.UserGroupPrefixes.ElementsAs(ctx, &user, false)
	if !slices.Equal(user, []string{"changed-"}) || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("expected the disable's user group prefixes and the create's token, found %v %v", user, got.AuthToken)
	}
}

// Test_scim_disableReportsEnabled: the update after the create returns the
// integration still enabled; the apply fails naming enabled and keeps the
// integration and its token.
func Test_scim_disableReportsEnabled(t *testing.T) {
	ctx := context.Background()
	var puts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := "full-token"
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			puts = append(puts, body)
			token = "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, false),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if len(puts) != 1 || !reflect.DeepEqual(puts[0], map[string]any{"enabled": false}) {
		t.Errorf("expected one update disabling the integration, found %v", puts)
	}
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "enabled") {
		t.Fatalf("expected an error naming enabled, found %v", create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" || !got.Enabled.Equal(types.BoolValue(true)) {
		t.Errorf("expected the integration, its token and the answer in the state, found %+v", got)
	}
}

// A prefix change is planned in place, keeping the token: no plan modifier
// on prefix, so none can require a replacement.
func Test_scim_schemaPrefixInPlace(t *testing.T) {
	var sch resource.SchemaResponse
	(&Scim{}).Schema(context.Background(), resource.SchemaRequest{}, &sch)
	prefix, ok := sch.Schema.Attributes["prefix"].(rschema.StringAttribute)
	if !ok {
		t.Fatal("prefix is not a string attribute")
	}
	// Optional and Computed: a left-out value is unknown in an update's
	// plan and takes the answer.
	if len(prefix.PlanModifiers) != 0 || !prefix.Optional || !prefix.Computed {
		t.Errorf("expected prefix optional, computed and without plan modifiers, found %+v", prefix)
	}
	// A left-out connector is unknown in an update's plan and takes the
	// answer; one planned from state would fail an update when NetBird
	// changed it since.
	if connector, ok := sch.Schema.Attributes["connector_id"].(rschema.StringAttribute); !ok || len(connector.PlanModifiers) != 0 || !connector.Optional || !connector.Computed {
		t.Errorf("expected connector_id optional, computed and without plan modifiers")
	}
	// The token stays as it is through an update, so the plan must not
	// show it unknown (which would replace anything depending on it).
	token, ok := sch.Schema.Attributes["auth_token"].(rschema.StringAttribute)
	if !ok || len(token.PlanModifiers) != 1 {
		t.Fatalf("expected one plan modifier on auth_token")
	}
	// An update: there is prior state.
	prior := tfsdk.State{Schema: sch.Schema, Raw: scimValue(t, sch, map[string]tftypes.Value{
		"id":         tftypes.NewValue(tftypes.String, "7"),
		"auth_token": tftypes.NewValue(tftypes.String, "full-token"),
	})}
	req := planmodifier.StringRequest{
		State:       prior,
		StateValue:  types.StringValue("full-token"),
		PlanValue:   types.StringUnknown(),
		ConfigValue: types.StringNull(),
	}
	resp := planmodifier.StringResponse{PlanValue: req.PlanValue}
	token.PlanModifiers[0].PlanModifyString(context.Background(), req, &resp)
	if !resp.PlanValue.Equal(types.StringValue("full-token")) || resp.RequiresReplace {
		t.Errorf("expected the token planned from state without a replacement, found %v (replace %v)", resp.PlanValue, resp.RequiresReplace)
	}
}

// Test_scim_disableKeepsFilterOrder: both answers list the planned filters
// in another order; the state keeps the configured order and the create
// succeeds.
func Test_scim_disableKeepsFilterOrder(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		groups, enabled, token := `["a","z"]`, true, "full-token"
		if r.Method == http.MethodPut {
			enabled, token = false, "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":%t,"group_prefixes":%s,"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, enabled, groups, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, false),
		"group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "z"), tftypes.NewValue(tftypes.String, "a"),
		}),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	want, _ := types.ListValueFrom(ctx, types.StringType, []string{"z", "a"})
	if !got.GroupPrefixes.Equal(want) {
		t.Errorf("expected the configured order [z a], found %v", got.GroupPrefixes)
	}
}

// Test_scim_createReportsMissingFilter: the create's answer lacks a planned
// filter and no update follows (enabled matches); the apply fails naming
// the filter and keeps the integration and its token.
func Test_scim_createReportsMissingFilter(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"p","enabled":true,"group_prefixes":["z"],"user_group_prefixes":[],"auth_token":"full-token","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
		"group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "z"), tftypes.NewValue(tftypes.String, "a"),
		}),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "group_prefixes") {
		t.Fatalf("expected an error naming group_prefixes, found %v", create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("expected the integration and its token in the state, found %+v", got)
	}
}

// Test_scim_noEnableOnDifferentPrefix: the create's answer already has
// another prefix than planned; the new integration is not enabled, and the
// apply fails naming the prefix, keeping the integration and its token.
func Test_scim_noEnableOnDifferentPrefix(t *testing.T) {
	ctx := context.Background()
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts++
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"other","enabled":false,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"full-token","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "corp"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if puts != 0 {
		t.Errorf("expected no update enabling the integration, found %d", puts)
	}
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "prefix") {
		t.Fatalf("expected an error naming the prefix, found %v", create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" || got.Enabled.ValueBool() {
		t.Errorf("expected the disabled integration and its token in the state, found %+v", got)
	}
}

// Test_scim_disableDespiteDifferentFilters: the create's answer is enabled
// with other filters than planned; the planned disable still goes out, and
// the apply fails naming the filters.
func Test_scim_disableDespiteDifferentFilters(t *testing.T) {
	ctx := context.Background()
	var puts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enabled, token := true, "full-token"
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			puts = append(puts, body)
			enabled, token = false, "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":%t,"group_prefixes":[],"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, enabled, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name":  tftypes.NewValue(tftypes.String, "okta"),
		"prefix":         tftypes.NewValue(tftypes.String, "p"),
		"enabled":        tftypes.NewValue(tftypes.Bool, false),
		"group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "eng")}),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if len(puts) != 1 || !reflect.DeepEqual(puts[0], map[string]any{"enabled": false}) {
		t.Errorf("expected one update disabling the integration, found %v", puts)
	}
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "group_prefixes") {
		t.Fatalf("expected an error naming group_prefixes, found %v", create.Diagnostics)
	}
}

// Test_scim_noEnableOnDifferentProvider: the create's answer has another
// provider than planned; the integration is not enabled.
func Test_scim_noEnableOnDifferentProvider(t *testing.T) {
	ctx := context.Background()
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts++
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"azure","prefix":"p","enabled":false,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"full-token","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if puts != 0 {
		t.Errorf("expected no update enabling the integration, found %d", puts)
	}
	// The list of differences, not the recovery note, which names
	// provider_name too.
	if !create.Diagnostics.HasError() || !strings.Contains(create.Diagnostics.Errors()[0].Detail(), "planned for provider_name") {
		t.Fatalf("expected an error naming provider_name, found %v", create.Diagnostics)
	}
}

// Test_scim_disableMapsAgainstPlan: the create's answer lacks a planned
// filter that the disable's answer has; the disable's answer is mapped
// against the plan, so it keeps the configured order and the create
// succeeds.
func Test_scim_disableMapsAgainstPlan(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		groups, enabled, token := `["z"]`, true, "full-token"
		if r.Method == http.MethodPut {
			groups, enabled, token = `["z","a"]`, false, "nbs_****"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":7,"provider":"okta","prefix":"p","enabled":%t,"group_prefixes":%s,"user_group_prefixes":[],"auth_token":%q,"last_synced_at":"2026-01-01T00:00:00Z"}`, enabled, groups, token)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name": tftypes.NewValue(tftypes.String, "okta"),
		"prefix":        tftypes.NewValue(tftypes.String, "p"),
		"enabled":       tftypes.NewValue(tftypes.Bool, false),
		"group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "z"), tftypes.NewValue(tftypes.String, "a"),
		}),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if create.Diagnostics.HasError() {
		t.Fatal(create.Diagnostics)
	}
	var got ScimModel
	if d := create.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	want, _ := types.ListValueFrom(ctx, types.StringType, []string{"z", "a"})
	if !got.GroupPrefixes.Equal(want) {
		t.Errorf("expected the configured order [z a], found %v", got.GroupPrefixes)
	}
}

// Test_scim_disableFailureNamesDifferences: the create's answer is enabled
// with other filters than planned and the disable is refused; the error
// names the filters too.
func Test_scim_disableFailureNamesDifferences(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"refused","code":400}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":7,"provider":"okta","prefix":"p","enabled":true,"group_prefixes":[],"user_group_prefixes":[],"auth_token":"full-token","last_synced_at":"2026-01-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	plan := scimValue(t, sch, map[string]tftypes.Value{
		"provider_name":  tftypes.NewValue(tftypes.String, "okta"),
		"prefix":         tftypes.NewValue(tftypes.String, "p"),
		"enabled":        tftypes.NewValue(tftypes.Bool, false),
		"group_prefixes": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "eng")}),
	})
	create := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sch.Schema, Raw: plan}}, &create)
	if !create.Diagnostics.HasError() {
		t.Fatal("expected the refused disable to be reported")
	}
	detail := create.Diagnostics.Errors()[0].Detail()
	if !strings.Contains(detail, "refused") || !strings.Contains(detail, "planned for enabled, group_prefixes") {
		t.Errorf("expected the refusal and the differences, found %q", detail)
	}
}

// Test_scim_readGone: the server answers a deleted integration with 404 and
// "Not found"; the read drops it from the state, as after a failed create
// whose integration was deleted since.
func Test_scim_readGone(t *testing.T) {
	// By status: the message is free text.
	for _, message := range []string{"Not found", "integration missing"} {
		scimReadGone(t, message)
	}
}

func scimReadGone(t *testing.T, message string) {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": message, "code": 404})
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	state := scimValue(t, sch, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "7")})
	resp := resource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: state}}
	r.Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: sch.Schema, Raw: state}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Errorf("%q: expected the integration removed from the state, found %v", message, resp.State.Raw)
	}
}

// A gateway error with the message of a 404 is not a deleted integration:
// the read fails and keeps the state, with its stored token.
func Test_scim_readGatewayErrorKeepsState(t *testing.T) {
	for _, message := range []string{"Not found", "upstream not found"} {
		scimReadGatewayError(t, message)
	}
}

func scimReadGatewayError(t *testing.T, message string) {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": message, "code": 502})
	}))
	defer srv.Close()
	r := &Scim{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	state := scimValue(t, sch, map[string]tftypes.Value{
		"id":         tftypes.NewValue(tftypes.String, "7"),
		"auth_token": tftypes.NewValue(tftypes.String, "full-token"),
	})
	resp := resource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: state}}
	r.Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: sch.Schema, Raw: state}}, &resp)
	if !resp.Diagnostics.HasError() {
		t.Fatalf("%q: expected an error for a gateway failure", message)
	}
	var got ScimModel
	if d := resp.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	if got.Id.ValueString() != "7" || got.AuthToken.ValueString() != "full-token" {
		t.Errorf("%q: expected the state kept, found id %v, token %v", message, got.Id, got.AuthToken)
	}
}
