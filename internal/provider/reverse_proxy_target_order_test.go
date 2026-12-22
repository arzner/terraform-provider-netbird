package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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
		// Each target keeps its position after a disable and a reorder: ""
		// and "/" are different stored paths, so each pairs with its own.
		// The host is the server's (#51).
		"targets stay in place after a disable and a reorder": {
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "one.example", true), orderTarget("a", root, "two.example", true)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", root, "100.64.0.1", true), orderTarget("a", empty, "100.64.0.1", false)},
			[]ReverseProxyServiceTargetModel{orderTarget("a", empty, "100.64.0.1", false), orderTarget("a", root, "100.64.0.1", true)},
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
		// As above with B on its own path: the stored order now routes alike
		// and is restored, but still no stored host lands on either A.
		"ambiguous targets keep the server values when the stored order is restored": {
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", root, "one.example", true), orderTarget("a", root, "two.example", false), orderTarget("b", b, "b.example", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("b", b, "100.64.0.2", true), orderTarget("a", root, "100.64.0.1", false), orderTarget("a", root, "100.64.0.1", true),
			},
			[]ReverseProxyServiceTargetModel{
				orderTarget("a", root, "100.64.0.1", true), orderTarget("a", root, "100.64.0.1", false), orderTarget("b", b, "100.64.0.2", true),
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
				orderTarget("a", root, "100.64.0.1", true), orderTarget("a", empty, "100.64.0.1", true), orderTarget("a", root, "100.64.0.1", true),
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

// unknownPath marks a planned path not known yet; the request leaves it out.
var unknownPath = valPtr("(unknown)")

// applyTarget describes a target for runApply; a nil path is left out.
// applyTarget is a peer target of runApply. timeout is its planned
// request_timeout, "" for none: NetBird answers with the duration in Go's
// spelling ("60s" and "1m" both as "1m0s"), so a planned spelling stays only
// where the answer pairs with the planned target. A peer target has no
// configured host (#51).
type applyTarget struct {
	id, timeout string
	port        int
	path        *string
	enabled     bool
}

// normalTimeout is a request_timeout as NetBird answers it.
func normalTimeout(t *testing.T, timeout string) *api.ServiceTargetOptions {
	t.Helper()
	if timeout == "" {
		return nil
	}
	d, err := time.ParseDuration(timeout)
	if err != nil {
		t.Fatal(err)
	}
	s := d.String()
	return &api.ServiceTargetOptions{RequestTimeout: &s}
}

// runApply runs Create (stored == nil) or Update against a stub server whose
// GET returns the stored targets and whose POST or PUT answers with what
// answer makes of the request's targets. It returns the request's targets,
// the state targets written (nil when none) and the diagnostics.
func runApply(t *testing.T, planned, stored []applyTarget, answer func([]api.ServiceTarget) []api.ServiceTarget) ([]api.ServiceTarget, []ReverseProxyServiceTargetModel, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	service := func(targets []api.ServiceTarget) string {
		body, err := json.Marshal(targets)
		if err != nil {
			t.Fatal(err)
		}
		return `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","listen_port":0,` +
			`"targets":` + string(body) + `,"auth":{},"meta":{"created_at":"2026-01-01T00:00:00Z","status":"active"}}`
	}
	apiTargets := func(ts []applyTarget) []api.ServiceTarget {
		var out []api.ServiceTarget
		for _, tg := range ts {
			host := "100.64.0.1"
			if tg.path == unknownPath {
				t.Fatal("stored targets have known paths")
			}
			out = append(out, api.ServiceTarget{
				TargetId: tg.id, TargetType: "peer", Host: &host, Port: tg.port,
				Protocol: "http", Path: tg.path, Enabled: tg.enabled, Options: normalTimeout(t, tg.timeout),
			})
		}
		return out
	}
	var sent []api.ServiceTarget
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, service(apiTargets(stored)))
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
		// The server resolves the peer's address as the host.
		answered := answer(slices.Clone(sent))
		for i := range answered {
			host := "100.64.0.1"
			answered[i].Host = &host
			if o := answered[i].Options; o != nil && o.RequestTimeout != nil {
				answered[i].Options = normalTimeout(t, *o.RequestTimeout)
			}
		}
		_, _ = io.WriteString(w, service(answered))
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
	object := func(ts []applyTarget) tftypes.Value {
		var targets []tftypes.Value
		for _, tg := range ts {
			values := map[string]tftypes.Value{}
			for n, at := range targetType.AttributeTypes {
				values[n] = tftypes.NewValue(at, nil)
			}
			values["target_id"] = tftypes.NewValue(tftypes.String, tg.id)
			values["target_type"] = tftypes.NewValue(tftypes.String, "peer")
			if tg.timeout != "" {
				optsType, _ := targetType.AttributeTypes["options"].(tftypes.Object)
				opts := map[string]tftypes.Value{}
				for n, at := range optsType.AttributeTypes {
					opts[n] = tftypes.NewValue(at, nil)
				}
				opts["request_timeout"] = tftypes.NewValue(tftypes.String, tg.timeout)
				values["options"] = tftypes.NewValue(optsType, opts)
			}
			values["port"] = tftypes.NewValue(tftypes.Number, tg.port)
			values["protocol"] = tftypes.NewValue(tftypes.String, "http")
			switch {
			case tg.path == unknownPath:
				values["path"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
			case tg.path != nil:
				values["path"] = tftypes.NewValue(tftypes.String, *tg.path)
			}
			values["enabled"] = tftypes.NewValue(tftypes.Bool, tg.enabled)
			targets = append(targets, tftypes.NewValue(targetType, values))
		}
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
	plan := tfsdk.Plan{Schema: sch.Schema, Raw: object(planned)}
	config := tfsdk.Config{Schema: sch.Schema, Raw: object(planned)}
	var state tfsdk.State
	var diags diag.Diagnostics
	if stored == nil {
		resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(typ, nil)}}
		r.Create(ctx, resource.CreateRequest{Plan: plan, Config: config}, &resp)
		state, diags = resp.State, resp.Diagnostics
	} else {
		prior := tfsdk.State{Schema: sch.Schema, Raw: refreshedServiceState(t, r, sch.Schema, object(stored))}
		resp := resource.UpdateResponse{State: prior}
		recordedUpdate(t, r, ctx, resource.UpdateRequest{Plan: plan, Config: config, State: prior}, &resp)
		state, diags = resp.State, resp.Diagnostics
		if state.Raw.Equal(prior.Raw) {
			return sent, nil, diags
		}
	}
	if state.Raw.IsNull() {
		return sent, nil, diags
	}
	var targets types.List
	state.GetAttribute(ctx, path.Root("targets"), &targets)
	if targets.IsNull() {
		return sent, nil, diags
	}
	got := []ReverseProxyServiceTargetModel{}
	targets.ElementsAs(ctx, &got, false)
	return sent, got, diags
}

// describeApplied lists targets as "id host request_timeout enabled".
func describeApplied(targets []ReverseProxyServiceTargetModel) []string {
	var out []string
	for _, m := range targets {
		timeout := ""
		if !m.Options.IsNull() && !m.Options.IsUnknown() {
			v, _ := m.Options.Attributes()["request_timeout"].(types.String)
			timeout = v.ValueString()
		}
		out = append(out, fmt.Sprintf("%s %s %s %t", m.TargetId.ValueString(), m.Host.ValueString(), timeout, m.Enabled.ValueBool()))
	}
	return out
}

// NetBird answers a create or update with the targets in request order, so
// each pairs with the planned one at its position, also among targets that
// share an endpoint. The request carries the planned order.
func Test_reverseProxyService_applyPairsByPosition(t *testing.T) {
	root, b := valPtr("/"), valPtr("/b")
	planned := []applyTarget{
		{"a", "60s", 80, root, true}, {"a", "1m", 80, root, false}, {"b", "90s", 80, b, true},
	}
	inOrder := func(ts []api.ServiceTarget) []api.ServiceTarget { return ts }
	// In the planned order, with the server's hosts (NetBird looks up the
	// host of a peer target, #51) and each planned spelling at its own
	// position: the two A targets share an endpoint and NetBird answers both
	// timeouts as "1m0s", so only pairing by position keeps "60s" and "1m".
	want := []string{"a 100.64.0.1 60s true", "a 100.64.0.1 1m false", "b 100.64.0.1 90s true"}
	for name, stored := range map[string][]applyTarget{
		"create": nil,
		// The stored order differs from the planned one.
		"update": {{"b", "90s", 80, b, true}, {"a", "1m", 80, root, false}, {"a", "60s", 80, root, true}},
	} {
		sent, got, d := runApply(t, planned, stored, inOrder)
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		var sentIDs []string
		for _, st := range sent {
			sentIDs = append(sentIDs, fmt.Sprintf("%s %t", st.TargetId, st.Enabled))
		}
		if w := []string{"a true", "a false", "b true"}; !slices.Equal(sentIDs, w) {
			t.Errorf("%s: expected the request to carry the planned order %q, found %q", name, w, sentIDs)
		}
		if g := describeApplied(got); !slices.Equal(g, want) {
			t.Errorf("%s: expected %q in state, found %q", name, want, g)
		}
	}
}

// An answer whose targets do not hold the planned endpoints position by
// position cannot be matched without a guess: the apply fails, and state
// takes the server's targets with nothing from the plan, so a created
// service stays tracked (tainted) and an update shows what the server holds.
func Test_reverseProxyService_applyKeepsServerTargetsOnAnotherOrder(t *testing.T) {
	root, b := valPtr("/"), valPtr("/b")
	planned := []applyTarget{
		{"a", "60s", 80, root, true}, {"a", "1m", 80, root, false}, {"b", "90s", 80, b, true},
	}
	// B first, then the two A targets in reverse.
	moved := func(ts []api.ServiceTarget) []api.ServiceTarget {
		return []api.ServiceTarget{ts[2], ts[1], ts[0]}
	}
	for name, stored := range map[string][]applyTarget{
		"create": nil,
		"update": planned,
	} {
		_, got, d := runApply(t, planned, stored, moved)
		if !d.HasError() {
			t.Fatalf("%s: expected an error for an answer in another order", name)
		}
		want := []string{"b 100.64.0.1 1m30s true", "a 100.64.0.1 1m0s false", "a 100.64.0.1 1m0s true"}
		if g := describeApplied(got); !slices.Equal(g, want) {
			t.Errorf("%s: expected the server's targets %q in state, found %q", name, want, g)
		}
	}
}

// Read keeps the server's values on targets that share a full endpoint when
// the server's order stands: the two A targets swapped their enabled flags
// outside Terraform and B moved first, so A serves "/" now.
func Test_reverseProxyService_readAmbiguousTargetsKeepServerValues(t *testing.T) {
	// B on "/": A serves "/" now and the server order stands.
	if got, want := readAmbiguous(t, "/"), []string{"b 100.64.0.2 true", "a 100.64.0.1 false", "a 100.64.0.1 true"}; !slices.Equal(got, want) {
		t.Errorf("B on /: expected %q, found %q", want, got)
	}
	// B on "/b": the stored order routes alike and is restored.
	if got, want := readAmbiguous(t, "/b"), []string{"a 100.64.0.1 true", "a 100.64.0.1 false", "b 100.64.0.2 true"}; !slices.Equal(got, want) {
		t.Errorf("B on /b: expected %q, found %q", want, got)
	}
}

// readAmbiguous runs Read for that scenario with B on bPath and returns the
// state targets as "id host enabled".
func readAmbiguous(t *testing.T, bPath string) []string {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","listen_port":0,`+
			`"targets":[{"target_id":"b","target_type":"peer","host":"100.64.0.2","port":80,"protocol":"http","path":"`+bPath+`","enabled":true},`+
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
	target := func(id, host, p string, enabled bool) tftypes.Value {
		values := map[string]tftypes.Value{}
		for n, at := range targetType.AttributeTypes {
			values[n] = tftypes.NewValue(at, nil)
		}
		values["target_id"] = tftypes.NewValue(tftypes.String, id)
		values["target_type"] = tftypes.NewValue(tftypes.String, "peer")
		values["host"] = tftypes.NewValue(tftypes.String, host)
		values["port"] = tftypes.NewValue(tftypes.Number, 80)
		values["protocol"] = tftypes.NewValue(tftypes.String, "http")
		values["path"] = tftypes.NewValue(tftypes.String, p)
		values["enabled"] = tftypes.NewValue(tftypes.Bool, enabled)
		return tftypes.NewValue(targetType, values)
	}
	values := map[string]tftypes.Value{}
	for n, at := range typ.AttributeTypes {
		values[n] = tftypes.NewValue(at, nil)
	}
	values["id"] = tftypes.NewValue(tftypes.String, "s1")
	values["targets"] = tftypes.NewValue(targetsType, []tftypes.Value{
		target("a", "one.example", "/", true), target("a", "two.example", "/", false), target("b", "b.example", bPath, true),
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
	return found
}

// A planned endpoint not fully known pairs nothing: the answer is checked
// against the target the request sent, and the position keeps the server's
// values, the spelling of request_timeout included.
func Test_reverseProxyService_applyUnknownPathCopiesNothing(t *testing.T) {
	root := valPtr("/")
	planned := []applyTarget{{"a", "2m", 80, unknownPath, true}}
	inOrder := func(ts []api.ServiceTarget) []api.ServiceTarget { return ts }
	for name, stored := range map[string][]applyTarget{
		"create": nil,
		"update": {{"a", "2m", 80, root, true}},
	} {
		sent, got, d := runApply(t, planned, stored, inOrder)
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if len(sent) != 1 || sent[0].Path != nil {
			t.Fatalf("%s: expected one target sent without a path, found %+v", name, sent)
		}
		if g, want := describeApplied(got), []string{"a 100.64.0.1 2m0s true"}; !slices.Equal(g, want) {
			t.Errorf("%s: expected %q in state, found %q", name, want, g)
		}
	}
}

// An answer without targets fails with the provider's own diagnostic and
// leaves an empty list in state, not null.
func Test_reverseProxyService_applyEmptyAnswer(t *testing.T) {
	root, b := valPtr("/"), valPtr("/b")
	planned := []applyTarget{{"a", "", 80, root, true}, {"b", "", 80, b, true}}
	none := func([]api.ServiceTarget) []api.ServiceTarget { return []api.ServiceTarget{} }
	for name, stored := range map[string][]applyTarget{
		"create": nil,
		"update": planned,
	} {
		_, got, d := runApply(t, planned, stored, none)
		found := false
		for _, e := range d.Errors() {
			if e.Summary() == "Unexpected targets in the server's answer" && strings.Contains(e.Detail(), "sent 2 targets") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: expected the target count diagnostic, found %v", name, d)
		}
		if got == nil || len(got) != 0 {
			t.Errorf("%s: expected an empty target list in state, found %q", name, describeApplied(got))
		}
	}
}
