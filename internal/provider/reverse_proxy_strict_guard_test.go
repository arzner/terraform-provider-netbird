package provider

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// strictService is a service as NetBird answers with it: a plain HTTP
// service, with each override ("key": value) replacing its field.
func strictService(t *testing.T, overrides ...string) *api.Service {
	t.Helper()
	fields := map[string]json.RawMessage{}
	base := `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,` +
		`"pass_host_header":false,"rewrite_redirects":false,"private":false,"listen_port":0,"port_auto_assigned":false,"proxy_cluster":"example",` +
		`"targets":[` + liveTargetsJSON(liveTarget{id: "peer1", path: "/a"}) + `],"auth":{},` +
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

// strictRequest is the request a plan sends, as written by JSON overrides
// of strictService (a service request has the same field names); drop
// removes fields the plan leaves out, by target index and name.
func strictRequest(t *testing.T, svc *api.Service, drop map[int][]string) api.ServiceRequest {
	t.Helper()
	raw, err := json.Marshal(svc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	targets, _ := m["targets"].([]any)
	for i, names := range drop {
		for _, n := range names {
			delete(targets[i].(map[string]any), n) //nolint:forcetypeassert // a target is an object
		}
	}
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var req api.ServiceRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	return req
}

// Test_reverseProxyService_strictChangedAfterPlan: before the PUT the live
// service must be the recorded one exactly, in NetBird's order and
// spelling, or already what the request writes; anything else, a partial
// match included, is refused with the fields named.
func Test_reverseProxyService_strictChangedAfterPlan(t *testing.T) {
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
			`"target_type":"peer","port":8080,"protocol":"tcp","enabled":true,"access_action":"inherit","host":"100.64.0.1","options":{}}]}`
	}
	headerAuth := func(header, value string) string {
		return `"auth":{"header_auths":[{"header":"` + header + `","enabled":true,"value":"` + value + `"}]}`
	}
	headers := func(h map[string]string) string { return targets(liveTarget{id: "peer1", path: "/a", headers: h}) }
	private := `"private":true,"access_groups":["g1","g2"]`
	countries := `"access_restrictions":{"allowed_countries":["DE","US"]}`
	bearer := `"auth":{"bearer_auth":{"enabled":true,"distribution_groups":["g1","g2"]}}`
	for name, tc := range map[string]struct {
		before, planned, live []string // overrides of strictService
		drop                  map[int][]string
		want                  []string // the fields named, nil when sent
	}{
		"unchanged":                  {planned: []string{renamed}},
		"the update already applied": {planned: []string{renamed}, live: []string{renamed}},
		"the update applied in part": {
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"})},
			live:    []string{renamed},
			want:    []string{"name"},
		},
		// Round 7: an order changed with the rename made too.
		"targets in another order, the rename made": {
			before: []string{two}, planned: []string{renamed},
			live: []string{renamed, targets(liveTarget{id: "peer2", path: "/b"}, liveTarget{id: "peer1", path: "/a"})},
			want: []string{"name", "targets[0].path", "targets[0].target_id", "targets[1].path", "targets[1].target_id"},
		},
		"targets sharing an endpoint in another order, the rename made": {
			before: []string{targets(liveTarget{id: "peer1", path: "/a", disabled: true, headers: map[string]string{"X": "a"}},
				liveTarget{id: "peer1", path: "/a", disabled: true, headers: map[string]string{"X": "b"}})},
			planned: []string{renamed},
			live: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", disabled: true, headers: map[string]string{"X": "b"}},
				liveTarget{id: "peer1", path: "/a", disabled: true, headers: map[string]string{"X": "a"}})},
			want: []string{"name", "targets[0].options.custom_headers", "targets[1].options.custom_headers"},
		},
		"access groups in another order, the rename made": {
			before: []string{private}, planned: []string{renamed},
			live: []string{renamed, `"private":true,"access_groups":["g2","g1"]`},
			want: []string{"access_groups[0]", "access_groups[1]", "name"},
		},
		"allowed countries in another order": {
			before: []string{countries}, planned: []string{renamed},
			live: []string{`"access_restrictions":{"allowed_countries":["US","DE"]}`},
			want: []string{"access_restrictions.allowed_countries[0]", "access_restrictions.allowed_countries[1]"},
		},
		"bearer groups in another order, the rename made": {
			before: []string{bearer}, planned: []string{renamed},
			live: []string{renamed, `"auth":{"bearer_auth":{"enabled":true,"distribution_groups":["g2","g1"]}}`},
			want: []string{"auth.bearer_auth.distribution_groups[0]", "auth.bearer_auth.distribution_groups[1]", "name"},
		},
		"a removed target already gone, the rename not yet": {
			before: []string{two}, planned: []string{renamed, one}, live: []string{one},
			want: []string{"targets"},
		},
		"a removal and the rename already applied": {before: []string{two}, planned: []string{renamed, one}, live: []string{renamed, one}},
		"an action the plan leaves out changed": {
			planned: []string{renamed}, drop: map[int][]string{0: {"access_action"}},
			live: []string{targets(liveTarget{id: "peer1", path: "/a", action: "block"})},
			want: []string{"targets[0].access_action"},
		},
		// A value the request leaves out is NetBird's to decide: the
		// update is not proven done.
		"the update applied, an action the plan leaves out": {
			planned: []string{renamed}, drop: map[int][]string{0: {"access_action"}},
			live: []string{renamed},
			want: []string{"name"},
		},
		// NetBird answers with 2m0s for a sent 2m: a safe refusal.
		"the update applied, a duration in another spelling": {
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a", timeout: "2m"})},
			live:    []string{renamed, targets(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"})},
			want:    []string{"name", "targets[0].options.request_timeout"},
		},
		// NetBird answers with the options set only, and without empty
		// access groups (answeredAs).
		"the update applied, default options and no groups sent": {
			planned: []string{renamed, `"access_groups":[]`, `"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http",` +
				`"enabled":true,"access_action":"inherit","path":"/a","options":{"skip_tls_verify":false,"path_rewrite":"","custom_headers":{},"direct_upstream":false}}]`},
			live: []string{renamed},
		},
		"the update applied, an option set": {
			planned: []string{renamed, `"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http",` +
				`"enabled":true,"access_action":"inherit","path":"/a","options":{"skip_tls_verify":true,"direct_upstream":false}}]`},
			live: []string{renamed, `"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http",` +
				`"enabled":true,"access_action":"inherit","host":"100.64.0.1","path":"/a","options":{"skip_tls_verify":true}}]`},
		},
		"durations as recorded": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/a", timeout: "2m0s"}, liveTarget{id: "peer1", path: "/a", timeout: "3m0s", disabled: true})},
			planned: []string{renamed},
		},
		"a target added on the server, the plan adds it too": {
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer1", path: "/p", port: 8081, disabled: true},
				liveTarget{id: "peer1", path: "/p", port: 8082})},
			drop: map[int][]string{2: {"access_action"}},
			live: []string{targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer1", path: "/p", port: 8082, action: "block"})},
			want: []string{"targets"},
		},
		"a custom header removed": {
			before: []string{headers(map[string]string{"X-A": "a", "X-B": "b"})}, planned: []string{renamed},
			live: []string{headers(map[string]string{"X-A": "a"})},
			want: []string{"targets[0].options.custom_headers"},
		},
		"a custom header value in another Unicode form": {
			before: []string{headers(map[string]string{"X-A": "caf\u00e9"})}, planned: []string{renamed},
			live: []string{headers(map[string]string{"X-A": "cafe\u0301"})},
			want: []string{"targets[0].options.custom_headers"},
		},
		"a custom header recorded in another Unicode form, unchanged": {
			before: []string{headers(map[string]string{"X-A": "cafe\u0301"})}, planned: []string{renamed},
		},
		"a path recorded in another Unicode form, planned back": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/cafe\u0301"})},
			planned: []string{targets(liveTarget{id: "peer1", path: "/caf\u00e9"})},
		},
		"a path changed to another Unicode form": {
			before: []string{targets(liveTarget{id: "peer1", path: "/caf\u00e9"})}, planned: []string{renamed},
			live: []string{targets(liveTarget{id: "peer1", path: "/cafe\u0301"})},
			want: []string{"targets[0].path"},
		},
		"a target ID in another Unicode form": {
			before: []string{targets(liveTarget{id: "caf\u00e9", path: "/a"})}, planned: []string{renamed},
			live: []string{targets(liveTarget{id: "cafe\u0301", path: "/a"})},
			want: []string{"targets[0].target_id"},
		},
		"the domain in another Unicode form": {
			before: []string{`"domain":"caf\u00e9.example"`}, planned: []string{renamed},
			live: []string{`"domain":"cafe\u0301.example"`},
			want: []string{"domain"},
		},
		"a subnet host changed": {
			before:  []string{targets(liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.1", path: "/a"})},
			planned: []string{renamed},
			live:    []string{targets(liveTarget{id: "res1", targetType: "subnet", host: "10.0.0.2", path: "/a"})},
			want:    []string{"targets[0].host"},
		},
		"a peer moved to another address": {
			planned: []string{renamed},
			live:    []string{targets(liveTarget{id: "peer1", path: "/a", host: "100.64.0.9"})},
		},
		// NetBird answers with "" for a header auth's value.
		"a header auth added as planned": {
			planned: []string{renamed, headerAuth("X-Example", "secret")},
			live:    []string{renamed, headerAuth("X-Example", "")},
		},
		"a header auth added, the rename not yet": {
			planned: []string{renamed, headerAuth("X-Example", "secret")},
			live:    []string{headerAuth("X-Example", "")},
			want:    []string{"auth.header_auths"},
		},
		"a header auth's header changed": {
			before: []string{headerAuth("X-Example", "")}, planned: []string{renamed, headerAuth("X-Example", "secret")},
			live: []string{headerAuth("X-Other", "")},
			want: []string{"auth.header_auths[0].header"},
		},
		"an auto-assigned port pinned on the server": {
			before: []string{tcp(15600, true)}, planned: []string{tcp(15603, false)}, live: []string{tcp(15602, false)},
			want: []string{"listen_port", "port_auto_assigned"},
		},
		"an auto-assigned port pinned as planned": {
			before: []string{tcp(15600, true)}, planned: []string{tcp(15603, false)}, live: []string{tcp(15603, false)},
		},
		// The request sends 0, which keeps the recorded port.
		"an auto-assigned port pinned, the plan keeps it": {
			before: []string{tcp(15600, true)}, planned: []string{renamed, tcp(0, true)}, live: []string{renamed, tcp(15602, false)},
			want: []string{"listen_port", "name", "port_auto_assigned"},
		},
		// Round 7: a fixed port the state keeps as 0.
		"a fixed port changed, the plan pins another": {
			before: []string{tcp(16700, false)}, planned: []string{tcp(16702, false)}, live: []string{tcp(16701, false)},
			want: []string{"listen_port"},
		},
		"a fixed port kept by 0, unchanged": {before: []string{tcp(16700, false)}, planned: []string{renamed, tcp(0, false)}},
		// The request's 0 keeps the recorded port, which the live service
		// still has.
		"a fixed port kept by 0, the rename already made": {
			before: []string{tcp(16700, false)}, planned: []string{renamed, tcp(0, false)}, live: []string{renamed},
		},
		"an access group revoked": {
			before: []string{private}, planned: []string{renamed},
			live: []string{`"private":true,"access_groups":["g1"]`},
			want: []string{"access_groups"},
		},
		"the service opened": {
			before: []string{private}, planned: []string{renamed},
			live: []string{`"private":false,"access_groups":["g1","g2"]`},
			want: []string{"private"},
		},
		"two enabled targets on one path reversed": {
			before:  []string{targets(liveTarget{id: "peer1", path: "/p"}, liveTarget{id: "peer2", path: "/p"})},
			planned: []string{renamed},
			live:    []string{targets(liveTarget{id: "peer2", path: "/p"}, liveTarget{id: "peer1", path: "/p"})},
			want:    []string{"targets[0].target_id", "targets[1].target_id"},
		},
		"a target the plan removes got an action": {
			before: []string{two}, planned: []string{renamed, one},
			live: []string{targets(liveTarget{id: "peer1", path: "/a"}, liveTarget{id: "peer2", path: "/b", action: "block"})},
			want: []string{"targets[1].access_action"},
		},
		"seven targets sharing an endpoint, unchanged": {
			before: []string{targets(liveTarget{id: "peer1", path: "/d", timeout: "1m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "2m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "3m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "4m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "5m0s"}, liveTarget{id: "peer1", path: "/d", timeout: "6m0s"},
				liveTarget{id: "peer1", path: "/d", timeout: "7m0s"})},
			planned: []string{renamed},
		},
		"targets sharing an endpoint, the dropped one changed": {
			before: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-B": "b", "X-C": "c"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			live: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-C": "c"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			want: []string{"targets[0].options.custom_headers"},
		},
		"targets sharing an endpoint, the dropped one gone, the kept one not updated": {
			before: []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a", "X-B": "b"}},
				liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "old"}})},
			planned: []string{renamed, targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "a"}})},
			live:    []string{targets(liveTarget{id: "peer1", path: "/p", headers: map[string]string{"X-A": "old"}})},
			want:    []string{"targets"},
		},
		"cluster targets sharing an endpoint, a host changed": {
			before: []string{targets(liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.1", direct: true, path: "/d"},
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.2", direct: true, path: "/d", disabled: true})},
			planned: []string{renamed},
			live: []string{targets(liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.1", direct: true, path: "/d"},
				liveTarget{id: "eu.proxy.example", targetType: "cluster", host: "10.0.0.9", direct: true, path: "/d", disabled: true})},
			want: []string{"targets[1].host"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := strictService(t, tc.before...)
			read, err := comparedService(before)
			if err != nil {
				t.Fatal(err)
			}
			req := strictRequest(t, strictService(t, append(slices.Clone(tc.before), tc.planned...)...), tc.drop)
			live := strictService(t, append(slices.Clone(tc.before), tc.live...)...)
			got, _, err := serviceChangedAfterPlan(read, req, live)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("expected %v, found %v", tc.want, got)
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
	if d := saveServiceRead(ctx, private, svc, nil, tfsdk.State{}); d.HasError() || len(private[serviceReadKey]) == 0 {
		t.Fatalf("expected the read kept, found %v", d)
	}
	read, d := serviceReadOf(ctx, private)
	if d.HasError() || !strings.Contains(string(raw), `"name":"svc"`) || read["name"] != "svc" {
		t.Errorf("expected the read back, found %v %v", read, d)
	}
	if d := saveServiceRead(ctx, private, nil, nil, tfsdk.State{}); d.HasError() || len(private[serviceReadKey]) != 0 {
		t.Errorf("expected the record removed without a service, found %v", private)
	}
	if read, _ := serviceReadOf(ctx, private); read != nil {
		t.Errorf("expected no read, found %v", read)
	}
}
