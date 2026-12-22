package provider

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// strictService is a service as NetBird answers with it: a plain HTTP
// service, with each override ("key": value) replacing its field.
func strictService(t *testing.T, overrides ...string) *api.Service {
	t.Helper()
	fields := map[string]json.RawMessage{}
	base := `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,` +
		`"pass_host_header":false,"rewrite_redirects":false,"private":false,"listen_port":0,"port_auto_assigned":false,"proxy_cluster":"example",` +
		`"access_groups":[],"targets":[` + liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}) + `],"auth":{},` +
		`"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}}`
	for _, raw := range append([]string{base}, overrides...) {
		if !strings.HasPrefix(raw, "{") {
			raw = "{" + raw + "}"
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		maps.Copy(fields, m)
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var svc api.Service
	if err := json.Unmarshal(raw, &svc); err != nil {
		t.Fatal(err)
	}
	return &svc
}

// inState is m as Terraform keeps it in a state or plan: every string in
// NFC.
func inState(t *testing.T, m ReverseProxyServiceModel) ReverseProxyServiceModel {
	t.Helper()
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&ReverseProxyService{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	st := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
	if d := st.Set(ctx, &m); d.HasError() {
		t.Fatal(d)
	}
	raw, err := tftypes.Transform(st.Raw, func(_ *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		if !v.Type().Is(tftypes.String) || !v.IsKnown() || v.IsNull() {
			return v, nil
		}
		var s string
		if err := v.As(&s); err != nil {
			return v, err
		}
		return tftypes.NewValue(tftypes.String, norm.NFC.String(s)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Raw = raw
	var out ReverseProxyServiceModel
	if d := st.Get(ctx, &out); d.HasError() {
		t.Fatal(d)
	}
	return out
}

// withTarget is m with f applied to its target i.
func withTarget(t *testing.T, m ReverseProxyServiceModel, i int, f func(*ReverseProxyServiceTargetModel)) ReverseProxyServiceModel {
	t.Helper()
	ctx := context.Background()
	var targets []ReverseProxyServiceTargetModel
	if d := m.Targets.ElementsAs(ctx, &targets, false); d.HasError() {
		t.Fatal(d)
	}
	f(&targets[i])
	l, d := types.ListValueFrom(ctx, ReverseProxyServiceTargetModel{}.TFType(), targets)
	if d.HasError() {
		t.Fatal(d)
	}
	m.Targets = l
	return m
}

// Test_reverseProxyService_strictChangedAfterPlan: before the PUT, the live
// service must be the one the plan was made from on every compared field,
// exactly, or already the planned result; anything else, a partial match
// included, is refused with the fields named. Each case runs with the read
// the private state keeps (byte-exact, with the real listen port) and
// without one (the state stands for it, in NFC as Terraform keeps it).
func Test_reverseProxyService_strictChangedAfterPlan(t *testing.T) {
	ctx := context.Background()
	targets := func(ts ...liveTarget) string { return `"targets":[` + liveTargetsJSON(ts...) + `]` }
	one := targets(liveTarget{id: "peer1", path: "/a"})
	two := targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer2", path: "/b"})
	renamed := `"name":"renamed"`
	tcp := func(port int, auto bool) string {
		a := "false"
		if auto {
			a = "true"
		}
		return `{"mode":"tcp","listen_port":` + itoa(port) + `,"port_auto_assigned":` + a + `,"targets":[{"target_id":"peer1",` +
			`"target_type":"peer","port":8080,"protocol":"tcp","enabled":true,"host":"100.64.0.1"}]}`
	}
	headerAuth := func(header, value string) string {
		return `"auth":{"header_auths":[{"header":"` + header + `","enabled":true,"value":"` + value + `"}]}`
	}
	same := func(paths ...string) *[]string { return &paths }
	pinned := func(port int64) func(ReverseProxyServiceModel) ReverseProxyServiceModel {
		return func(m ReverseProxyServiceModel) ReverseProxyServiceModel {
			m.ListenPort, m.PortAutoAssigned = types.Int64Value(port), types.BoolUnknown()
			return m
		}
	}
	for name, tc := range map[string]struct {
		before, planned, live []string // overrides of strictService
		autoPort              bool     // the state keeps 0 for the listen port
		legacyMode            bool     // the state holds the legacy mode ""
		plan                  func(ReverseProxyServiceModel) ReverseProxyServiceModel
		want                  []string  // the fields named, nil when sent
		withoutRead           *[]string // without a read, when it differs
	}{
		"unchanged":                  {planned: []string{renamed}},
		"the update already applied": {planned: []string{renamed}, live: []string{renamed}},
		"the update applied in part": {
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"})},
			live:    []string{renamed},
			want:    []string{"name"},
		},
		"targets in another order on separate paths": {
			before: []string{two}, planned: []string{renamed, two},
			live: []string{targets(liveTarget{id: "peer2", path: "/b"}, liveTarget{id: "peer1", path: "/a"})},
			want: []string{"targets[0].path", "targets[0].target_id", "targets[1].path", "targets[1].target_id"}, withoutRead: same("targets"),
		},
		"a removed target already gone, the rename not yet": {
			before: []string{two}, planned: []string{renamed, one}, live: []string{one},
			want: []string{"targets"},
		},
		"a removal and the rename already applied": {before: []string{two}, planned: []string{renamed, one}, live: []string{renamed, one}},
		"an action the plan leaves out changed": {
			planned: []string{renamed},
			plan: func(m ReverseProxyServiceModel) ReverseProxyServiceModel {
				return withTarget(t, m, 0, func(tg *ReverseProxyServiceTargetModel) { tg.AccessAction = types.StringUnknown() })
			},
			live: []string{targets(liveTarget{id: "peer1", path: "/a", action: "block"})},
			want: []string{"targets[0].access_action"},
		},
		// A value the plan does not know yet can be anything: the update
		// is not proven done.
		"the update applied, an action the plan leaves out": {
			planned: []string{renamed},
			plan: func(m ReverseProxyServiceModel) ReverseProxyServiceModel {
				return withTarget(t, m, 0, func(tg *ReverseProxyServiceTargetModel) { tg.AccessAction = types.StringUnknown() })
			},
			live: []string{renamed},
			want: []string{"name"},
		},
		// Round 6 (newSecondAction): the plan adds two targets on /p; the
		// server got only the second, with block.
		"a target added on the server, the plan adds it too": {
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer1", path: "/p", port: 8081, disabled: true},
				liveTarget{id: "peer1", path: "/p", port: 8082})},
			plan: func(m ReverseProxyServiceModel) ReverseProxyServiceModel {
				return withTarget(t, m, 2, func(tg *ReverseProxyServiceTargetModel) { tg.AccessAction = types.StringUnknown() })
			},
			live: []string{targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer1", path: "/p", port: 8082, action: "block"})},
			want: []string{"targets"},
		},
		// Headers compare as a whole: no header name is shown.
		"a custom header removed": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "a", "X-B": "b"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "a", "X-B": "b"}})},
			live:    []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "a"}})},
			want:    []string{"targets[0].options.custom_headers"},
		},
		// Round 6 (nonNFCCustomHeader): NetBird forwards the value's bytes.
		"a custom header value in another Unicode form": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "caf\u00e9"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "caf\u00e9"}})},
			live:    []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "cafe\u0301"}})},
			want:    []string{"targets[0].options.custom_headers"},
		},
		// The read holds the bytes the state cannot; without it the state's
		// NFC form differs from the server's, which is refused.
		"a custom header read in another Unicode form, unchanged": {
			before:      []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "cafe\u0301"}})},
			planned:     []string{renamed, targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "cafe\u0301"}})},
			live:        []string{targets(liveTarget{id: "peer1", path: "/a", headers: map[string]string{"X-A": "cafe\u0301"}})},
			withoutRead: same("targets[0].options.custom_headers"),
		},
		"a path read in another Unicode form, planned back": {
			before:      []string{targets(liveTarget{id: "peer1", path: "/cafe\u0301"})},
			planned:     []string{targets(liveTarget{id: "peer1", path: "/caf\u00e9"})},
			live:        []string{targets(liveTarget{id: "peer1", path: "/cafe\u0301"})},
			withoutRead: same("targets[0].path"),
		},
		"a path changed to another Unicode form": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/caf\u00e9"})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/caf\u00e9"})},
			live:    []string{targets(liveTarget{id: "peer1", path: "/cafe\u0301"})},
			want:    []string{"targets[0].path"},
		},
		"a target ID in another Unicode form": {
			before:  []string{targets(liveTarget{id: "caf\u00e9", path: "/a"})},
			planned: []string{renamed, targets(liveTarget{id: "caf\u00e9", path: "/a"})},
			live:    []string{targets(liveTarget{id: "cafe\u0301", path: "/a"})},
			want:    []string{"targets[0].target_id"},
		},
		"the domain in another Unicode form": {
			before: []string{`"domain":"caf\u00e9.example"`}, planned: []string{renamed, `"domain":"caf\u00e9.example"`},
			live: []string{`"domain":"cafe\u0301.example"`},
			want: []string{"domain"},
		},
		"a subnet host changed": {
			before:  []string{targets(liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.1", path: "/a"})},
			planned: []string{renamed, targets(liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.1", path: "/a"})},
			live:    []string{targets(liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.2", path: "/a"})},
			want:    []string{"targets[0].host"},
		},
		// The address NetBird looks up for a peer is the server's.
		"a peer moved to another address": {
			planned: []string{renamed},
			live:    []string{targets(liveTarget{id: "peer1", path: "/a", host: "100.64.0.9"})},
		},
		// Round 6 (newHeaderAuthAlreadyApplied): NetBird answers with ""
		// for the value; the rule's presence, name and enabled compare.
		// The plan leaves listen_port of an HTTP service to the server.
		"a header auth added as planned": {
			planned: []string{renamed, headerAuth("X-Example", "secret")},
			plan: func(m ReverseProxyServiceModel) ReverseProxyServiceModel {
				m.ListenPort = types.Int64Unknown()
				return m
			},
			live: []string{renamed, headerAuth("X-Example", "")},
		},
		"a header auth added, the rename not yet": {
			planned: []string{renamed, headerAuth("X-Example", "secret")},
			live:    []string{headerAuth("X-Example", "")},
			want:    []string{"auth.header_auths"},
		},
		"a header auth's header changed": {
			before:  []string{headerAuth("X-Example", "")},
			planned: []string{renamed, headerAuth("X-Example", "secret")},
			live:    []string{headerAuth("X-Other", "")},
			want:    []string{"auth.header_auths[0].header"},
		},
		// Round 6 (autoToFixed): the state keeps 0 for the auto-assigned
		// port; the read holds the real one.
		"an auto-assigned port pinned on the server": {
			before: []string{tcp(15600, true)}, autoPort: true, planned: []string{tcp(15603, false)}, plan: pinned(15603), live: []string{tcp(15602, false)},
			want: []string{"listen_port", "port_auto_assigned"}, withoutRead: same("port_auto_assigned"),
		},
		"an auto-assigned port pinned as planned": {
			before: []string{tcp(15600, true)}, autoPort: true, planned: []string{tcp(15603, false)}, plan: pinned(15603), live: []string{tcp(15603, false)},
		},
		// The plan keeps the assignment (0); another port pinned meanwhile.
		"an auto-assigned port pinned, the plan keeps it auto-assigned": {
			before: []string{tcp(15600, true)}, autoPort: true, planned: []string{renamed}, live: []string{renamed, tcp(15602, false)},
			want: []string{"listen_port", "name", "port_auto_assigned"}, withoutRead: same("name", "port_auto_assigned"),
		},
		"an access group revoked": {
			before:  []string{`"private":true,"access_groups":["g1","g2"]`},
			planned: []string{renamed, `"private":true,"access_groups":["g1","g2"]`},
			live:    []string{`"private":true,"access_groups":["g1"]`},
			want:    []string{"access_groups"},
		},
		"the service opened": {
			before:  []string{`"private":true,"access_groups":["g1"]`},
			planned: []string{renamed, `"private":true,"access_groups":["g1"]`},
			live:    []string{`"private":false,"access_groups":["g1"]`},
			want:    []string{"private"},
		},
		// Earlier rounds, now under the strict rule.
		"two enabled targets on one path reversed": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/p"}, liveTarget{id: "peer2", path: "/p"})},
			planned: []string{renamed},
			live:    []string{targets(liveTarget{id: "peer2", path: "/p"}, liveTarget{id: "peer1", path: "/p"})},
			want:    []string{"targets[0].target_id", "targets[1].target_id"}, withoutRead: same("targets", "targets[0].target_id", "targets[1].target_id"),
		},
		"a target the plan removes got an action": {
			before:  []string{two},
			planned: []string{renamed, one},
			live:    []string{targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer2", path: "/b", action: "block"})},
			want:    []string{"targets[1].access_action"},
		},
		"durations by length, unchanged": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"}, liveTarget{id: "peer1", path: "/a", timeout: "3m0s"})},
			planned: []string{renamed},
		},
		"seven targets sharing an endpoint, unchanged": {
			before: []string{targets(liveTarget{id: "peer1", path: "/d", timeout: "1m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "2m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "3m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "4m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "5m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "6m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "7m0s"})},
			planned: []string{renamed},
		},
		// Round 6 (duplicateDropKey): the plan keeps one of two targets on
		// one endpoint; a header of the other was removed meanwhile.
		"targets sharing an endpoint, the dropped one changed": {
			before: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-B": "b", "X-C": "c"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			live: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-C": "c"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			want: []string{"targets[0].options.custom_headers"},
		},
		// Round 6 (duplicateAlreadyGone): the dropped one is gone, the kept
		// one still has its old value: the plan is done in part.
		"targets sharing an endpoint, the dropped one gone, the kept one not updated": {
			before: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-B": "b"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "old"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			live:    []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "old"}})},
			want:    []string{"targets"},
		},
		"the serving target switched, its timeout not yet": {
			before: []string{targets(liveTarget{id: "peer1", path: "/p", timeout: "1m0s"}, liveTarget{id: "peer2", path: "/p", timeout: "2m0s", disabled: true})},
			planned: []string{targets(liveTarget{id: "peer1", path: "/p", timeout: "1m0s", disabled: true},
				liveTarget{id: "peer2", path: "/p", timeout: "3m0s"})},
			live: []string{targets(liveTarget{id: "peer1", path: "/p", timeout: "1m0s", disabled: true},
				liveTarget{id: "peer2", path: "/p", timeout: "2m0s"})},
			want: []string{"targets[0].enabled", "targets[1].enabled"},
		},
		"cluster targets sharing an endpoint, a host changed": {
			before: []string{targets(liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.1", direct: true, path: "/d"},
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.2", direct: true, path: "/d", disabled: true})},
			planned: []string{renamed},
			live: []string{targets(liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.1", direct: true, path: "/d"},
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.9", direct: true, path: "/d", disabled: true})},
			want: []string{"targets[1].host"},
		},
		"the legacy mode kept": {legacyMode: true, planned: []string{renamed}},
	} {
		t.Run(name, func(t *testing.T) {
			before := strictService(t, tc.before...)
			prior := ReverseProxyServiceModel{}
			if tc.autoPort {
				prior.ListenPort = types.Int64Value(0)
			}
			if d := readServiceOnto(ctx, before, &prior); d.HasError() {
				t.Fatal(d)
			}
			if tc.legacyMode {
				prior.Mode = types.StringValue("")
			}
			plan := prior
			if d := readServiceOnto(ctx, strictService(t, append(slices.Clone(tc.before), tc.planned...)...), &plan); d.HasError() {
				t.Fatal(d)
			}
			if tc.legacyMode {
				plan.Mode = types.StringValue("")
			}
			if tc.plan != nil {
				plan = tc.plan(plan)
			}
			prior, plan = inState(t, prior), inState(t, plan)
			live := strictService(t, append(slices.Clone(tc.before), tc.live...)...)
			read, err := comparedService(before)
			if err != nil {
				t.Fatal(err)
			}
			for _, run := range []struct {
				name string
				read map[string]any
				want []string
			}{
				{"with the read", read, tc.want},
				{"without a read", nil, func() []string {
					if tc.withoutRead != nil {
						return *tc.withoutRead
					}
					return tc.want
				}()},
			} {
				got, d := serviceChangedAfterPlan(ctx, run.read, prior, plan, live)
				if d.HasError() {
					t.Fatalf("%s: %v", run.name, d)
				}
				if len(run.want) == 0 {
					run.want = nil
				}
				if !slices.Equal(got, run.want) {
					t.Errorf("%s: expected %v, found %v", run.name, run.want, got)
				}
			}
		})
	}
}

// Test_reverseProxyService_comparedService: the read leaves out what the
// guard never compares, and saveServiceRead keeps it only from a refresh.
func Test_reverseProxyService_comparedService(t *testing.T) {
	ctx := context.Background()
	svc := strictService(t, `"auth":{"password_auth":{"enabled":true,"password":"p"},"pin_auth":{"enabled":true,"pin":"1"},`+
		`"header_auths":[{"header":"X","enabled":true,"value":"v"}]}`,
		`"targets":[`+liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.1", path: "/b"})+`]`)
	got, err := comparedService(svc)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "meta", "proxy_cluster", "terminated"} {
		if _, ok := got[k]; ok {
			t.Errorf("expected %s left out", k)
		}
	}
	raw, _ := json.Marshal(got)
	for _, secret := range []string{`"password"`, `"pin"`, `"value"`, `100.64.0.1`} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("expected %s left out, found %s", secret, raw)
		}
	}
	for _, kept := range []string{`"enabled":true,"header":"X"`, `10.0.0.1`, `"port_auto_assigned":false`} {
		if !strings.Contains(string(raw), kept) {
			t.Errorf("expected %s kept, found %s", kept, raw)
		}
	}

	private := fakePrivate{}
	if d := saveServiceRead(ctx, private, svc); d.HasError() || len(private[serviceReadKey]) == 0 {
		t.Fatalf("expected the read kept, found %v", d)
	}
	read, d := serviceReadOf(ctx, private)
	if d.HasError() || !strings.Contains(string(raw), `"name":"svc"`) || read["name"] != "svc" {
		t.Errorf("expected the read back, found %v %v", read, d)
	}
	if d := saveServiceRead(ctx, private, nil); d.HasError() || len(private[serviceReadKey]) != 0 {
		t.Errorf("expected the read removed after a write, found %v", private)
	}
	if read, _ := serviceReadOf(ctx, private); read != nil {
		t.Errorf("expected no read, found %v", read)
	}
}
