package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func decodedJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode %s: %v", s, err)
	}
	return out
}

// Test_reverseProxyService_answeredAs checks the request mapping against
// what NetBird v0.85.2 stores and answers (FromAPIRequest, Validate,
// preserveTargetAccessActions, preserveListenPort, ensureL4Port, the
// store's JSON with omitempty, ToAPIResponse, targetOptionsToAPI,
// restrictionsToAPI).
func Test_reverseProxyService_answeredAs(t *testing.T) {
	const target = `{"target_id":"r1","target_type":"subnet","port":80,"protocol":"http","enabled":true,"access_action":"inherit","host":"10.0.0.5"`
	const answeredTarget = target + `,"options":{}}`
	base := func(extra string) string {
		return `{"name":"svc","domain":"svc.example","enabled":true,"mode":"http","targets":[` + target + `}]` + extra + `}`
	}
	answered := func(extra string) string {
		return `{"name":"svc","domain":"svc.example","enabled":true,"mode":"http","pass_host_header":false,"rewrite_redirects":false,` +
			`"private":false,"listen_port":0,"port_auto_assigned":false,"targets":[` + answeredTarget + `]` + extra + `}`
	}
	keptHTTP := `{"listen_port":0,"port_auto_assigned":false}`
	for _, tc := range []struct {
		name, sent, kept string
		respell          bool
		want             string
	}{
		{"defaults", base(``), keptHTTP, true, answered(`,"auth":{}`)},
		{"no mode is http", strings.Replace(base(``), `"mode":"http",`, ``, 1), keptHTTP, true, answered(`,"auth":{}`)},
		{"flags kept", base(`,"pass_host_header":true,"rewrite_redirects":true,"auth":{}`), keptHTTP, true,
			strings.Replace(strings.Replace(answered(`,"auth":{}`), `"pass_host_header":false`, `"pass_host_header":true`, 1), `"rewrite_redirects":false`, `"rewrite_redirects":true`, 1)},
		{"empty access groups", base(`,"access_groups":[],"auth":{}`), keptHTTP, true, answered(`,"auth":{}`)},
		{"access groups", base(`,"access_groups":["g2","g1"],"auth":{}`), keptHTTP, true, answered(`,"access_groups":["g2","g1"],"auth":{}`)},
		{"empty restrictions", base(`,"access_restrictions":{"allowed_cidrs":[]},"auth":{}`), keptHTTP, true, answered(`,"auth":{}`)},
		{"no restriction set", base(`,"access_restrictions":{},"auth":{}`), keptHTTP, true, answered(`,"auth":{}`)},
		{"mixed restrictions", base(`,"access_restrictions":{"allowed_countries":["DE"],"blocked_countries":[],"blocked_cidrs":["10.0.0.0/8"],"allowed_cidrs":[]},"auth":{}`), keptHTTP, true,
			answered(`,"access_restrictions":{"allowed_countries":["DE"],"blocked_cidrs":["10.0.0.0/8"]},"auth":{}`)},
		{"crowdsec mode", base(`,"access_restrictions":{"crowdsec_mode":"observe"},"auth":{}`), keptHTTP, true, answered(`,"access_restrictions":{"crowdsec_mode":"observe"},"auth":{}`)},
		{"countries upper-cased", base(`,"access_restrictions":{"allowed_countries":["us","De"]},"auth":{}`), keptHTTP, true,
			answered(`,"access_restrictions":{"allowed_countries":["US","DE"]},"auth":{}`)},
		{"countries as sent", base(`,"access_restrictions":{"allowed_countries":["us"]},"auth":{}`), keptHTTP, false,
			answered(`,"access_restrictions":{"allowed_countries":["us"]},"auth":{}`)},
		{"link auth not stored", base(`,"auth":{"link_auth":{"enabled":true}}`), keptHTTP, true, answered(`,"auth":{}`)},
		{"bearer without groups", base(`,"auth":{"bearer_auth":{"enabled":true,"distribution_groups":[]}}`), keptHTTP, true,
			answered(`,"auth":{"bearer_auth":{"enabled":true}}`)},
		{"bearer groups left out", base(`,"auth":{"bearer_auth":{"enabled":false}}`), keptHTTP, true,
			answered(`,"auth":{"bearer_auth":{"enabled":false}}`)},
		{"bearer groups", base(`,"auth":{"bearer_auth":{"enabled":true,"distribution_groups":["g2","g1"]}}`), keptHTTP, true,
			answered(`,"auth":{"bearer_auth":{"enabled":true,"distribution_groups":["g2","g1"]}}`)},
		{"no header auths", base(`,"auth":{"header_auths":[]}`), keptHTTP, true, answered(`,"auth":{}`)},
		{"header auths", base(`,"auth":{"header_auths":[{"enabled":true,"header":"X-B"},{"enabled":false,"header":"X-A"}]}`), keptHTTP, true,
			answered(`,"auth":{"header_auths":[{"enabled":true,"header":"X-B"},{"enabled":false,"header":"X-A"}]}`)},
		{"password and pin", base(`,"auth":{"password_auth":{"enabled":true},"pin_auth":{"enabled":false}}`), keptHTTP, true,
			answered(`,"auth":{"password_auth":{"enabled":true},"pin_auth":{"enabled":false}}`)},
		{"default options", strings.Replace(base(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":"10.0.0.5","options":{"skip_tls_verify":false,"direct_upstream":false,"custom_headers":{},"request_timeout":"0s"}`, 1), keptHTTP, true,
			answered(`,"auth":{}`)},
		{"options set", strings.Replace(base(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":"10.0.0.5","options":{"skip_tls_verify":true,"path_rewrite":"preserve","custom_headers":{"X-A":"1"},"request_timeout":"2m","session_idle_timeout":"90s"}`, 1), keptHTTP, true,
			strings.Replace(answered(`,"auth":{}`), `"options":{}`, `"options":{"skip_tls_verify":true,"path_rewrite":"preserve","custom_headers":{"X-A":"1"},"request_timeout":"2m0s","session_idle_timeout":"1m30s"}`, 1)},
		{"durations as sent", strings.Replace(base(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":"10.0.0.5","options":{"request_timeout":"2m"}`, 1), keptHTTP, false,
			strings.Replace(answered(`,"auth":{}`), `"options":{}`, `"options":{"request_timeout":"2m"}`, 1)},
		{"no host", strings.Replace(base(`,"auth":{}`), `,"host":"10.0.0.5"`, ``, 1), keptHTTP, true,
			strings.Replace(answered(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":""`, 1)},
		{"looked-up host left out", strings.Replace(strings.Replace(base(`,"auth":{}`), `,"host":"10.0.0.5"`, ``, 1), `"subnet"`, `"peer"`, 1), keptHTTP, true,
			strings.Replace(strings.Replace(answered(`,"auth":{}`), `,"host":"10.0.0.5"`, ``, 1), `"subnet"`, `"peer"`, 1)},
		{"path kept", strings.Replace(base(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":"10.0.0.5","path":""`, 1), keptHTTP, true,
			strings.Replace(answered(`,"auth":{}`), `"host":"10.0.0.5"`, `"host":"10.0.0.5","path":""`, 1)},
		{"action kept by NetBird", strings.Replace(base(`,"auth":{}`), `"access_action":"inherit",`, ``, 1),
			`{"listen_port":0,"port_auto_assigned":false,"targets":[{"access_action":"block"}]}`, true,
			strings.Replace(answered(`,"auth":{}`), `"access_action":"inherit"`, `"access_action":"block"`, 1)},
		{"action left out", strings.Replace(base(`,"auth":{}`), `"access_action":"inherit",`, ``, 1), keptHTTP, true,
			strings.Replace(answered(`,"auth":{}`), `"access_action":"inherit",`, ``, 1)},
		{"L4 port assigned", strings.Replace(strings.Replace(base(`,"auth":{}`), `"mode":"http"`, `"mode":"tcp"`, 1), `"enabled":true,"access`, `"enabled":false,"access`, 1),
			`{"listen_port":15001,"port_auto_assigned":true}`, true,
			strings.Replace(strings.Replace(answered(`,"auth":{}`), `"mode":"http"`, `"mode":"tcp"`, 1), `"listen_port":0,"port_auto_assigned":false`, `"listen_port":15001,"port_auto_assigned":true`, 1)},
		{"L4 port sent", strings.Replace(base(`,"listen_port":15002,"auth":{}`), `"mode":"http"`, `"mode":"tls"`, 1),
			`{"listen_port":15001,"port_auto_assigned":true}`, true,
			strings.Replace(strings.Replace(answered(`,"auth":{}`), `"mode":"http"`, `"mode":"tls"`, 1), `"listen_port":0`, `"listen_port":15002`, 1)},
		{"L4 port 0 kept", strings.Replace(base(`,"listen_port":0,"auth":{}`), `"mode":"http"`, `"mode":"udp"`, 1),
			`{"listen_port":15001,"port_auto_assigned":true}`, true,
			strings.Replace(strings.Replace(answered(`,"auth":{}`), `"mode":"http"`, `"mode":"udp"`, 1), `"listen_port":0,"port_auto_assigned":false`, `"listen_port":15001,"port_auto_assigned":true`, 1)},
		{"proxy protocol", strings.Replace(strings.Replace(base(`,"auth":{}`), `"mode":"http"`, `"mode":"tcp"`, 1), `"host":"10.0.0.5"`, `"host":"10.0.0.5","options":{"proxy_protocol":true}`, 1),
			`{"listen_port":15001,"port_auto_assigned":true}`, true,
			strings.Replace(strings.Replace(strings.Replace(answered(`,"auth":{}`), `"mode":"http"`, `"mode":"tcp"`, 1), `"listen_port":0,"port_auto_assigned":false`, `"listen_port":15001,"port_auto_assigned":true`, 1), `"options":{}`, `"options":{"proxy_protocol":true}`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := decodedJSON(t, tc.sent)
			answeredAs(sent, decodedJSON(t, tc.kept), tc.respell)
			want := decodedJSON(t, tc.want)
			var diff []string
			readChanges("", want, sent, &diff)
			if len(diff) > 0 || !reflect.DeepEqual(sent, want) {
				got, _ := json.Marshal(sent)
				t.Errorf("differs at %v:\n got  %s\n want %s", diff, got, tc.want)
			}
		})
	}
}

// Test_reverseProxyService_recordWritten checks that the service read back
// after a write is recorded only when it is what the write stores.
func Test_reverseProxyService_recordWritten(t *testing.T) {
	ctx := context.Background()
	decode := func(s string) *api.Service {
		var svc api.Service
		if err := json.Unmarshal([]byte(s), &svc); err != nil {
			t.Fatal(err)
		}
		return &svc
	}
	var sent api.ServiceRequest
	if err := json.Unmarshal([]byte(`{"name":"svc","domain":"svc.example","enabled":true,"auth":{"bearer_auth":{"enabled":true,"distribution_groups":[]},"link_auth":{"enabled":true}},`+
		`"access_restrictions":{"allowed_cidrs":[]},"access_groups":[],"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,`+
		`"options":{"skip_tls_verify":false,"request_timeout":"2m"}}]}`), &sent); err != nil {
		t.Fatal(err)
	}
	const answer = `{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http","terminated":false,"pass_host_header":false,` +
		`"rewrite_redirects":false,"private":false,"listen_port":0,"port_auto_assigned":false,"proxy_cluster":"example",` +
		`"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,"access_action":"bypass",` +
		`"host":"100.64.0.5","options":{"request_timeout":"2m0s"}}],"auth":{"bearer_auth":{"enabled":true,"distribution_groups":%s}},` +
		`"meta":{"created_at":"2026-12-20T09:10:22Z","status":"active"}%s}`
	written := decode(strings.Replace(strings.Replace(answer, "%s", "[]", 1), "%s", "", 1))
	for _, tc := range []struct {
		name      string
		stored    *api.Service
		recorded  bool
		warnPaths []string
	}{
		{"what was written", decode(strings.Replace(strings.Replace(answer, "%s", "null", 1), "%s", "", 1)), true, nil},
		{"made private meanwhile", decode(strings.Replace(strings.Replace(strings.Replace(answer, "%s", "null", 1), "%s", `,"access_groups":["g1"]`, 1), `"private":false`, `"private":true`, 1)),
			false, []string{"access_groups", "private"}},
		{"renamed meanwhile", decode(strings.Replace(strings.Replace(strings.Replace(answer, "%s", "null", 1), "%s", "", 1), `"name":"svc"`, `"name":"other"`, 1)), false, []string{"name"}},
		{"action changed meanwhile", decode(strings.Replace(strings.Replace(strings.Replace(answer, "%s", "null", 1), "%s", "", 1), `"bypass"`, `"block"`, 1)), false, []string{"targets[0].access_action"}},
		{"not read back", nil, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			private := fakePrivate{serviceReadKey: []byte(`{"name":"old"}`)}
			diags := recordWritten(ctx, private, sent, written, tc.stored, nil, tfsdk.State{})
			if diags.HasError() {
				t.Fatal(diags)
			}
			recorded := len(private[serviceReadKey]) > 0
			if recorded != tc.recorded {
				t.Fatalf("expected recorded %v, found %s", tc.recorded, private[serviceReadKey])
			}
			if recorded && !strings.Contains(string(private[serviceReadKey]), `"name":"svc"`) {
				t.Errorf("expected the service read back recorded, found %s", private[serviceReadKey])
			}
			if len(tc.warnPaths) == 0 {
				if diags.WarningsCount() != 0 {
					t.Errorf("expected no warning, found %v", diags)
				}
				return
			}
			if diags.WarningsCount() != 1 || diags[0].Summary() != "Reverse proxy service changed while it was written" {
				t.Fatalf("expected the changed-while-written warning, found %v", diags)
			}
			for _, p := range tc.warnPaths {
				if !strings.Contains(diags[0].Detail(), "- "+p+"\n") && !strings.HasSuffix(diags[0].Detail(), "- "+p) && !strings.Contains(diags[0].Detail(), "- "+p+"\n\n") {
					t.Errorf("expected %s in %q", p, diags[0].Detail())
				}
			}
		})
	}
}
