package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// orderTarget is a peer target for the order tests; a nil path is left out.
func orderTarget(id string, p *string, host string, enabled bool) ReverseProxyServiceTargetModel {
	h := types.StringNull()
	if host != "" {
		h = types.StringValue(host)
	}
	return ReverseProxyServiceTargetModel{
		TargetId: types.StringValue(id), TargetType: types.StringValue("peer"), Host: h,
		Port: types.Int64Value(80), Protocol: types.StringValue("http"), Path: types.StringPointerValue(p),
		Enabled: types.BoolValue(enabled), AccessAction: types.StringValue("inherit"),
		Options: types.ObjectNull(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes),
	}
}

// A target changed outside Terraform keeps its stored position when the
// pairing of stored and live targets is the only one possible, so the plan
// shows the change and no reordering. A pairing with an alternative, or a
// stored order that routes differently, keeps the server's order.
func Test_preserveTargetPlanValues_changedTargetOrder(t *testing.T) {
	ctx := context.Background()
	list := func(targets ...ReverseProxyServiceTargetModel) types.List {
		l, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), targets)
		if d.HasError() {
			t.Fatal(d)
		}
		return l
	}
	describe := func(l types.List) []string {
		var models []ReverseProxyServiceTargetModel
		l.ElementsAs(ctx, &models, false)
		var out []string
		for _, m := range models {
			out = append(out, fmt.Sprintf("%s %s %s %t", m.TargetId.ValueString(), m.Path, m.Host, m.Enabled.ValueBool()))
		}
		return out
	}
	a, b, root, empty := valPtr("/a"), valPtr("/b"), valPtr("/"), valPtr("")
	for name, tc := range map[string]struct {
		stored, live, want []ReverseProxyServiceTargetModel
	}{
		"a disabled target keeps its position": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", a, "", true), orderTarget("b", b, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", b, "", false), orderTarget("a", a, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", a, "", true), orderTarget("b", b, "", false)},
		},
		// Each configured host stays on its own target: "" and "/" are
		// different stored paths, so each pairs with its own.
		"hosts stay on their targets after a disable and a reorder": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "one.example", true), orderTarget("a", root, "two.example", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", root, "100.64.0.1", true), orderTarget("a", empty, "100.64.0.1", false)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "one.example", false), orderTarget("a", root, "two.example", true)},
		},
		// A left-out path and "/" serve alike, but each keeps its spelling.
		"a left-out path stays left out": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", nil, "", true), orderTarget("a", root, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", root, "", true), orderTarget("a", nil, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", nil, "", true), orderTarget("a", root, "", true)},
		},
		// Two targets on one endpoint and one of them changed: either could
		// be the changed one.
		"a changed target on a shared endpoint keeps the server order": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", a, "", true), orderTarget("a", a, "", false), orderTarget("b", b, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", b, "", true), orderTarget("a", a, "", false), orderTarget("a", a, "", false)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", b, "", true), orderTarget("a", a, "", false), orderTarget("a", a, "", false)},
		},
		// b was enabled outside Terraform; in the stored order it would serve
		// "/", on the server a does.
		"a stored order that routes differently keeps the server order": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", root, "", true), orderTarget("b", root, "", false)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", root, "", true), orderTarget("a", root, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", root, "", true), orderTarget("a", root, "", true)},
		},
		// The two A targets share the full endpoint and swapped their flags
		// outside Terraform, so A now serves "/" and the server order stands;
		// nothing tells which stored host belongs to which A, so both keep
		// the server's.
		"ambiguous targets keep the server values when the server order stands": {
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", root, "one.example", true), orderTarget("a", root, "two.example", false), orderTarget("b", root, "", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("b", root, "100.64.0.2", true), orderTarget("a", root, "100.64.0.1", false), orderTarget("a", root, "100.64.0.1", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("b", root, "100.64.0.2", true), orderTarget("a", root, "100.64.0.1", false), orderTarget("a", root, "100.64.0.1", true),
			},
		},
		"a path moved outside Terraform keeps the server order": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", a, "", true), orderTarget("b", b, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", valPtr("/c"), "", true), orderTarget("a", a, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("b", valPtr("/c"), "", true), orderTarget("a", a, "", true)},
		},
		// The third target moved from a left-out path to "/" outside
		// Terraform, so two live targets hold the "/" endpoint and either
		// could be the stored "/" one: both keep the server's values. Only
		// the "" target pairs in one way and gets its configured host.
		"an ambiguous endpoint copies nothing": {
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", empty, "one.example", true), orderTarget("a", root, "two.example", true), orderTarget("a", nil, "", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", root, "100.64.0.1", true), orderTarget("a", empty, "100.64.0.1", true), orderTarget("a", root, "100.64.0.1", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", root, "100.64.0.1", true), orderTarget("a", empty, "one.example", true), orderTarget("a", root, "100.64.0.1", true),
			},
		},
		// The same backend serves "" and "/", so their order routes alike
		// whether the proxy merges the two paths or not.
		"identical backends on \"\" and / keep the stored order": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "", true), orderTarget("a", root, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", root, "", true), orderTarget("a", empty, "", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "", true), orderTarget("a", root, "", true)},
		},
	} {
		got, d := preserveTargetPlanValues(ctx, list(tc.stored...), list(tc.live...))
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if g, w := describe(got), describe(list(tc.want...)); !slices.Equal(g, w) {
			t.Errorf("%s: expected %q, found %q", name, w, g)
		}
	}
}

// "" and "/" route as one path when an enabled target blocks or bypasses
// (strict path handling), so swapping the enabled targets serving them may
// change routing and counts as a change.
func Test_swapsRouting_emptyPathAndRoot(t *testing.T) {
	live := []ReverseProxyServiceTargetModel{orderTarget("b", valPtr("/"), "", true), orderTarget("a", valPtr(""), "", true)}
	if !swapsRouting(live, map[int]int{0: 1, 1: 0}) {
		t.Error("swapping the targets on \"\" and \"/\" is no change in routing")
	}
	// One backend on both paths serves alike in either order.
	live = []ReverseProxyServiceTargetModel{orderTarget("a", valPtr("/"), "", true), orderTarget("a", valPtr(""), "", true)}
	if swapsRouting(live, map[int]int{0: 1, 1: 0}) {
		t.Error("one backend on \"\" and \"/\" in either order counts as a change in routing")
	}
}

// Update sends the targets in the planned order and keeps that order in
// state, also when the server answers in another order.
func Test_reverseProxyService_updateSendsPlannedTargetOrder(t *testing.T) {
	ctx := context.Background()
	liveTargets := `[{"target_id":"b","target_type":"peer","port":9090,"protocol":"http","path":"/b","enabled":true},` +
		`{"target_id":"a","target_type":"peer","port":8080,"protocol":"http","path":"/a","enabled":true}]`
	service := func(targets string) string {
		return `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","listen_port":0,` +
			`"targets":` + targets + `,"auth":{},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`
	}
	var sent []api.ServiceTarget
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPut {
			_, _ = io.WriteString(w, service(liveTargets))
			return
		}
		var req api.ServiceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Targets != nil {
			sent = *req.Targets
		}
		// The server stores the targets without an order and answers in
		// the reverse one.
		reversed := slices.Clone(sent)
		slices.Reverse(reversed)
		body, err := json.Marshal(reversed)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, service(string(body)))
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	targetsType, ok := typ.AttributeTypes["targets"].(tftypes.List)
	if !ok {
		t.Fatal("targets is not a list")
	}
	targetType, ok := targetsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a target is not an object")
	}
	target := func(id string, port int) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range targetType.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["target_id"] = tftypes.NewValue(tftypes.String, id)
		values["target_type"] = tftypes.NewValue(tftypes.String, "peer")
		values["port"] = tftypes.NewValue(tftypes.Number, port)
		values["protocol"] = tftypes.NewValue(tftypes.String, "http")
		values["path"] = tftypes.NewValue(tftypes.String, "/"+id)
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		return tftypes.NewValue(targetType, values)
	}
	object := func(targets ...tftypes.Value) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range typ.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["id"] = tftypes.NewValue(tftypes.String, "s1")
		values["name"] = tftypes.NewValue(tftypes.String, "svc")
		values["domain"] = tftypes.NewValue(tftypes.String, "svc.example")
		values["enabled"] = tftypes.NewValue(tftypes.Bool, true)
		values["mode"] = tftypes.NewValue(tftypes.String, "http")
		values["targets"] = tftypes.NewValue(targetsType, targets)
		return tftypes.NewValue(typ, values)
	}
	// The stored order is b, a; the configuration swaps it to a, b.
	state := tfsdk.State{Schema: sch.Schema, Raw: object(target("b", 9090), target("a", 8080))}
	planned := object(target("a", 8080), target("b", 9090))
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: sch.Schema, Raw: planned},
		Config: tfsdk.Config{Schema: sch.Schema, Raw: planned},
		State:  state,
	}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var sentIDs []string
	for _, st := range sent {
		sentIDs = append(sentIDs, st.TargetId)
	}
	if !slices.Equal(sentIDs, []string{"a", "b"}) {
		t.Errorf("expected the PUT to carry the planned order a, b, found %v", sentIDs)
	}
	var got []ReverseProxyServiceTargetModel
	var targets types.List
	resp.State.GetAttribute(ctx, path.Root("targets"), &targets)
	targets.ElementsAs(ctx, &got, false)
	if len(got) != 2 || got[0].TargetId.ValueString() != "a" || got[0].Port.ValueInt64() != 8080 ||
		got[1].TargetId.ValueString() != "b" || got[1].Port.ValueInt64() != 9090 {
		t.Errorf("expected the planned order a, b in state, found %+v", got)
	}
}

// Read keeps the server's values on targets that share a full endpoint when
// the server's order stands: the two A targets swapped their enabled flags
// outside Terraform and B moved first, so A serves "/" now.
func Test_reverseProxyService_readAmbiguousTargetsKeepServerValues(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","listen_port":0,`+
			`"targets":[{"target_id":"b","target_type":"peer","host":"100.64.0.2","port":80,"protocol":"http","path":"/","enabled":true},`+
			`{"target_id":"a","target_type":"peer","host":"100.64.0.1","port":80,"protocol":"http","path":"/","enabled":false},`+
			`{"target_id":"a","target_type":"peer","host":"100.64.0.1","port":80,"protocol":"http","path":"/","enabled":true}],`+
			`"auth":{},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`)
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	typ, ok := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatal("schema type is not an object")
	}
	targetsType, ok := typ.AttributeTypes["targets"].(tftypes.List)
	if !ok {
		t.Fatal("targets is not a list")
	}
	targetType, ok := targetsType.ElementType.(tftypes.Object)
	if !ok {
		t.Fatal("a target is not an object")
	}
	target := func(id, host string, enabled bool) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range targetType.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["target_id"] = tftypes.NewValue(tftypes.String, id)
		values["target_type"] = tftypes.NewValue(tftypes.String, "peer")
		values["host"] = tftypes.NewValue(tftypes.String, host)
		values["port"] = tftypes.NewValue(tftypes.Number, 80)
		values["protocol"] = tftypes.NewValue(tftypes.String, "http")
		values["path"] = tftypes.NewValue(tftypes.String, "/")
		values["enabled"] = tftypes.NewValue(tftypes.Bool, enabled)
		return tftypes.NewValue(targetType, values)
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["id"] = tftypes.NewValue(tftypes.String, "s1")
	values["targets"] = tftypes.NewValue(targetsType, []tftypes.Value{
		target("a", "one.example", true), target("a", "two.example", false), target("b", "b.example", true),
	})
	state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, values)}
	resp := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var got []ReverseProxyServiceTargetModel
	var targets types.List
	resp.State.GetAttribute(ctx, path.Root("targets"), &targets)
	targets.ElementsAs(ctx, &got, false)
	var found []string
	for _, m := range got {
		found = append(found, fmt.Sprintf("%s %s %t", m.TargetId.ValueString(), m.Host.ValueString(), m.Enabled.ValueBool()))
	}
	// B pairs in one way only and keeps its configured host.
	want := []string{"b b.example true", "a 100.64.0.1 false", "a 100.64.0.1 true"}
	if !slices.Equal(found, want) {
		t.Errorf("expected %q, found %q", want, found)
	}
}
