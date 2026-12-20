// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_peerRequest_keepsLiveValuesOfUnconfiguredAttributes(t *testing.T) {
	live := &api.Peer{Id: "p", Name: "live-name", SshEnabled: false, LoginExpirationEnabled: true}
	// The plan carries the prior state (ssh on); the configuration sets only the name.
	plan := PeerModel{Name: types.StringValue("new-name"), SshEnabled: types.BoolValue(true), LoginExpirationEnabled: types.BoolValue(false)}
	config := PeerModel{Name: types.StringValue("new-name"), SshEnabled: types.BoolNull(), LoginExpirationEnabled: types.BoolNull()}
	req, changed := peerRequest(live, plan, config)
	if !changed || req.Name != "new-name" {
		t.Errorf("configured name: expected new-name and a change, found %q %v", req.Name, changed)
	}
	if req.SshEnabled || !req.LoginExpirationEnabled {
		t.Errorf("left-out attributes must keep the live values, found ssh %v login expiration %v", req.SshEnabled, req.LoginExpirationEnabled)
	}
	if _, changed := peerRequest(live, plan, PeerModel{}); changed {
		t.Error("nothing configured: expected no change")
	}
}

func Test_applyPeer_oneRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		failPut      bool
		failGet      bool
		setupKeyPeer bool
		loginExpiry  bool
		noChange     bool
		wantPuts     int
		wantErr      string
		wantObserved bool
	}{
		"rename and move":              {wantPuts: 1},
		"nothing to change":            {noChange: true},
		"refused, read back":           {failPut: true, wantPuts: 1, wantErr: "refused", wantObserved: true},
		"refused, read-back fails":     {failPut: true, failGet: true, wantPuts: 1, wantErr: "unavailable"},
		"expiry on a setup-key peer":   {setupKeyPeer: true, loginExpiry: true, wantErr: "added with SSO login"},
		"expiry on an SSO peer":        {loginExpiry: true, wantPuts: 1},
		"setup-key peer, other change": {setupKeyPeer: true, wantPuts: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var puts []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					if tc.failGet {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, `{"message":"unavailable","code":500}`)
						return
					}
					_, _ = io.WriteString(w, `{"id":"p","name":"old","ipv6":"fd00::7","dns_label":"read-back"}`)
					return
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				puts = append(puts, body)
				if tc.failPut {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, `{"message":"refused","code":422}`)
					return
				}
				out, _ := json.Marshal(map[string]any{"id": "p", "name": body["name"], "ipv6": body["ipv6"], "login_expiration_enabled": body["login_expiration_enabled"]})
				_, _ = w.Write(out)
			}))
			defer srv.Close()
			r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			live := &api.Peer{Id: "p", Name: "old", Ipv6: ptr("fd00::7"), UserId: "u"}
			if tc.setupKeyPeer {
				live.UserId = ""
			}
			plan := testPlannedUpdate(PeerModel{Name: types.StringValue("new"), Ipv6: types.StringValue("fd00::9"), LoginExpirationEnabled: types.BoolValue(tc.loginExpiry)})
			config := plan
			if !tc.loginExpiry {
				config.LoginExpirationEnabled = types.BoolNull()
			}
			if tc.noChange {
				plan.Name, plan.Ipv6 = types.StringValue("old"), types.StringValue("fd00::7")
				config = plan
			}
			peer, observed, err := r.applyPeer(context.Background(), live, plan, config)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("expected error containing %q, found %v", tc.wantErr, err)
			}
			if observed != tc.wantObserved {
				t.Errorf("expected observed %v, found %v", tc.wantObserved, observed)
			}
			if tc.failPut && tc.failGet && !strings.Contains(err.Error(), "refused") {
				t.Errorf("both errors must be reported, found %v", err)
			}
			if tc.wantObserved && (peer == nil || peer.DnsLabel != "read-back") {
				t.Errorf("a failed request must return the peer as read back, found %+v", peer)
			}
			if len(puts) != tc.wantPuts {
				t.Fatalf("expected %d requests, found %d: %v", tc.wantPuts, len(puts), puts)
			}
			if tc.wantPuts == 1 && !tc.noChange && (puts[0]["ipv6"] != "fd00::9" || puts[0]["name"] != "new") {
				t.Errorf("the request must carry the address and the name together, found %v", puts[0])
			}
		})
	}
}

func Test_peerChangedSincePlan(t *testing.T) {
	prior := PeerModel{Name: types.StringValue("a"), Ip: types.StringValue("100.64.0.1"), Ipv6: types.StringValue("fd00::1"), SshEnabled: types.BoolValue(false),
		LoginExpirationEnabled: types.BoolValue(true), InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(false)}
	for name, tc := range map[string]struct {
		prior func(*PeerModel)
		plan  func(*PeerModel)
		live  func(*api.Peer)
		want  []string
	}{
		"nothing changed": {},
		"planned change":  {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }},
		"done already":    {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }, live: func(l *api.Peer) { l.Name = "b" }},
		// Planned a to b, the server holds c: writing b would discard it.
		"planned rename, renamed elsewhere": {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }, live: func(l *api.Peer) { l.Name = "c" }, want: []string{"name"}},
		"unplanned rename":                  {live: func(l *api.Peer) { l.Name = "c" }, want: []string{"name"}},
		"moved address":                     {live: func(l *api.Peer) { l.Ipv6 = ptr("fd00::2") }, want: []string{"ipv6"}},
		"removed address":                   {live: func(l *api.Peer) { l.Ipv6 = nil }, want: []string{"ipv6"}},
		"ssh switched on":                   {live: func(l *api.Peer) { l.SshEnabled = true }, want: []string{"ssh_enabled"}},
		// The server assigned another address than the planned one.
		"address assigned, another one configured": {
			prior: func(p *PeerModel) { p.Ipv6 = types.StringNull() },
			plan:  func(p *PeerModel) { p.Ipv6 = types.StringValue("fd00::5") }, want: []string{"ipv6"}},
		"address assigned, the configured one": {
			prior: func(p *PeerModel) { p.Ipv6 = types.StringNull() },
			plan:  func(p *PeerModel) { p.Ipv6 = types.StringValue("fd00::1") }},
		"address assigned, none configured": {
			prior: func(p *PeerModel) { p.Ipv6 = types.StringNull() },
			plan:  func(p *PeerModel) { p.Ipv6 = types.StringNull() }, want: []string{"ipv6"}},
		"unknown is no promise": {plan: func(p *PeerModel) { p.Name = types.StringUnknown() }, live: func(l *api.Peer) { l.Name = "c" }},
		"several": {live: func(l *api.Peer) { l.LoginExpirationEnabled = false; l.ApprovalRequired = true },
			want: []string{"login_expiration_enabled", "approval_required"}},
	} {
		t.Run(name, func(t *testing.T) {
			prior := prior
			if tc.prior != nil {
				tc.prior(&prior)
			}
			plan := prior
			if tc.plan != nil {
				tc.plan(&plan)
			}
			live := &api.Peer{Name: "a", Ip: "100.64.0.1", Ipv6: ptr("fd00::1"), LoginExpirationEnabled: true}
			if tc.live != nil {
				tc.live(live)
			}
			got := peerChangedSincePlan(prior, plan, live)
			if len(got) != len(tc.want) {
				t.Fatalf("expected %v, found %v", tc.want, got)
			}
			for i, w := range tc.want {
				if got[i] != "- "+w {
					t.Errorf("expected %s at %d, found %q", w, i, got[i])
				}
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// Test_Peer_Update_savesPartialUpdate drives Update against a stub server that
// moves the address and then refuses the rest of the update, as NetBird does
// for a refused rename: the error is reported and the state holds the peer as
// read back (new address, old name), not the prior state.
func Test_Peer_Update_savesPartialUpdate(t *testing.T) {
	ctx := context.Background()
	moved := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			moved = true
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, `{"message":"peer with the same name already exists","code":412}`)
			return
		}
		ipv6 := "fd00::7"
		if moved {
			ipv6 = "fd00::9"
		}
		_, _ = io.WriteString(w, `{"id":"p","name":"old","ipv6":"`+ipv6+`","user_id":"u"}`)
	}))
	defer srv.Close()
	r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	model := func(name, ipv6 string) PeerModel {
		return PeerModel{
			Id: types.StringValue("p"), Name: types.StringValue(name), Ip: types.StringValue(""), Ipv6: types.StringValue(ipv6),
			SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
			InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(false),
			Groups: types.ListNull(types.StringType), ExtraDnsLabels: types.ListNull(types.StringType),
			LocalFlags: types.ObjectNull(peerLocalFlagsAttrTypes()), NetworkAddresses: types.ListNull(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}),
		}
	}
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{
		state.Set(ctx, model("old", "fd00::7")),
		plan.Set(ctx, testPlannedUpdate(model("new", "fd00::9"))),
	} {
		if d.HasError() {
			t.Fatal(d)
		}
	}
	config.Raw = plan.Raw.Copy()
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected the refusal as an error")
	}
	var saved PeerModel
	if d := resp.State.Get(ctx, &saved); d.HasError() {
		t.Fatal(d)
	}
	if saved.Ipv6.ValueString() != "fd00::9" || saved.Name.ValueString() != "old" {
		t.Errorf("expected the peer as read back (fd00::9, old) in state, found %s, %s", saved.Ipv6, saved.Name)
	}
}

// Test_applyPeer_approval stubs a server that reports its own
// approval_required, as NetBird does (it evaluates approval for every
// response): true for an approved peer is refused before anything is sent,
// and a peer that does not end with the planned value is an error, with the
// peer as returned when a request was made.
func Test_applyPeer_approval(t *testing.T) {
	for name, tc := range map[string]struct {
		live, want, reported bool
		unconfigured         bool
		noRename             bool
		reason               string
		wantPuts             int
		wantErr              string
	}{
		"true on an approved peer": {want: true, wantErr: "approval_required = true cannot be applied"},
		"true on a pending peer":   {live: true, want: true, reported: true, wantPuts: 1},
		"true, approved meanwhile": {live: true, want: true, reported: false, wantPuts: 1, wantErr: "approval_required = true did not take effect"},
		"approve withheld":         {live: true, want: false, reported: true, reason: "pending", wantPuts: 1, wantErr: "approval_required = false did not take effect"},
		"approve held":             {live: true, want: false, reported: false, wantPuts: 1},
		// The server evaluates approval again for the response, so a value
		// the request does not change can still come back different.
		"unchanged false comes back true": {want: false, reported: true, reason: "edr", wantPuts: 1, wantErr: "approval_required = false did not take effect"},
		"unconfigured comes back true":    {want: false, reported: true, unconfigured: true, wantPuts: 1, wantErr: "evaluated the peer's approval again"},
		"unconfigured held":               {want: false, reported: false, unconfigured: true, wantPuts: 1},
		// Nothing to send, but the plan keeps a value the peer does not
		// have, as after a new id with the attribute left out.
		"no request, plan differs": {live: true, want: false, unconfigured: true, noRename: true, wantErr: "Set approval_required = true to match this peer"},
		"no request, plan matches": {live: true, want: true, unconfigured: true, noRename: true},
	} {
		t.Run(name, func(t *testing.T) {
			var puts []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				puts = append(puts, body)
				out := map[string]any{"id": "p", "name": body["name"], "ssh_enabled": body["ssh_enabled"], "approval_required": tc.reported}
				if tc.reason != "" {
					out["disapproval_reason"] = tc.reason
				}
				b, _ := json.Marshal(out)
				_, _ = w.Write(b)
			}))
			defer srv.Close()
			r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			live := &api.Peer{Id: "p", Name: "old", ApprovalRequired: tc.live, UserId: "u"}
			plan := testPlannedUpdate(PeerModel{Name: types.StringValue("new"), ApprovalRequired: types.BoolValue(tc.want)})
			if tc.noRename {
				plan.Name = types.StringValue("old")
			}
			config := plan
			if tc.unconfigured {
				config.ApprovalRequired = types.BoolNull()
			}
			peer, observed, err := r.applyPeer(context.Background(), live, plan, config)
			if len(puts) != tc.wantPuts {
				t.Fatalf("expected %d requests, found %v", tc.wantPuts, puts)
			}
			if tc.wantPuts == 1 && !tc.unconfigured && puts[0]["approval_required"] != tc.want {
				t.Errorf("expected approval_required %v in the request, found %v", tc.want, puts[0])
			}
			if tc.wantErr == "" {
				if err != nil || observed {
					t.Fatalf("expected success, found observed %v, %v", observed, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, found %v", tc.wantErr, err)
			}
			if tc.reason != "" && !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("expected the disapproval reason in the error, found %v", err)
			}
			if wantObserved := tc.wantPuts == 1; observed != wantObserved {
				t.Fatalf("expected observed %v, found %v", wantObserved, observed)
			}
			if observed && (peer == nil || peer.Name != "new" || peer.ApprovalRequired != tc.reported) {
				t.Errorf("expected the peer as the server reported it, found %+v", peer)
			}
		})
	}
}

// testPeerUpdate drives Update against a stub server holding peers p and q,
// and returns the response and the PUT bodies it received. A PUT renames the
// peer; the server reports approval as approval(id, whether it was written).
// The configuration is the plan, with approval_required left out when
// unconfigured is set.
func testPeerUpdate(t *testing.T, prior, planned PeerModel, unconfigured bool, approval func(id string, written bool) bool) (resource.UpdateResponse, []api.PeerRequest) {
	t.Helper()
	ctx := context.Background()
	names := map[string]string{"p": "old", "q": "other"}
	written := map[string]bool{}
	var puts []api.PeerRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if r.Method == http.MethodPut {
			var body api.PeerRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			puts = append(puts, body)
			names[id] = body.Name
			written[id] = true
		}
		body := map[string]any{"id": id, "name": names[id], "user_id": "u", "approval_required": approval(id, written[id])}
		if body["approval_required"] == true {
			body["disapproval_reason"] = "pending"
		}
		out, _ := json.Marshal(body)
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	cfg := planned
	if unconfigured {
		cfg.ApprovalRequired = types.BoolNull()
	}
	cfgPlan := tfsdk.Plan{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{state.Set(ctx, prior), plan.Set(ctx, planned), cfgPlan.Set(ctx, cfg)} {
		if d.HasError() {
			t.Fatal(d)
		}
	}
	config.Raw = cfgPlan.Raw
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
	return resp, puts
}

func testPeerModel(id, name string, approval types.Bool) PeerModel {
	return PeerModel{
		Id: types.StringValue(id), Name: types.StringValue(name), Ip: types.StringValue(""), Ipv6: types.StringNull(),
		SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
		InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: approval,
		Groups: types.ListNull(types.StringType), ExtraDnsLabels: types.ListNull(types.StringType),
		LocalFlags: types.ObjectNull(peerLocalFlagsAttrTypes()), NetworkAddresses: types.ListNull(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}),
	}
}

// Test_Peer_Update_approval covers what Update leaves in state when the peer
// does not end with the planned approval_required.
func Test_Peer_Update_approval(t *testing.T) {
	ctx := context.Background()
	t.Run("re-evaluated response saved", func(t *testing.T) {
		// The rename applies, and the server reports the peer as pending:
		// the state holds the peer as reported, not the plan.
		resp, puts := testPeerUpdate(t, testPeerModel("p", "old", types.BoolValue(false)),
			testPlannedUpdate(testPeerModel("p", "new", types.BoolValue(false))), false, func(_ string, written bool) bool { return written })
		if len(puts) != 1 || !resp.Diagnostics.HasError() {
			t.Fatalf("expected one request and an error, found %d, %v", len(puts), resp.Diagnostics)
		}
		var saved PeerModel
		if d := resp.State.Get(ctx, &saved); d.HasError() {
			t.Fatal(d)
		}
		if !saved.ApprovalRequired.ValueBool() || saved.Name.ValueString() != "new" {
			t.Errorf("expected the peer as the server reported it (new, approval true), found %s, %s", saved.Name, saved.ApprovalRequired)
		}
	})
	t.Run("true on an approved peer sends nothing", func(t *testing.T) {
		resp, puts := testPeerUpdate(t, testPeerModel("p", "old", types.BoolValue(false)),
			testPlannedUpdate(testPeerModel("p", "new", types.BoolValue(true))), false, func(string, bool) bool { return false })
		if len(puts) != 0 || !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "Community") {
			t.Fatalf("expected no request and an error naming the Community server, found %v, %v", puts, resp.Diagnostics)
		}
		var saved PeerModel
		if d := resp.State.Get(ctx, &saved); d.HasError() {
			t.Fatal(d)
		}
		if saved.Name.ValueString() != "old" {
			t.Errorf("expected the prior state, found %s", saved.Name)
		}
	})
	t.Run("new id, pending peer, nothing to send", func(t *testing.T) {
		// Only the id changes, to a pending peer; approval_required is left
		// out, so the plan keeps the old peer's false. No request is needed,
		// and the state keeps managing the old peer.
		prior := testPeerModel("p", "other", types.BoolValue(false))
		resp, puts := testPeerUpdate(t, prior, testPlannedUpdate(testPeerModel("q", "other", types.BoolValue(false))), true,
			func(id string, _ bool) bool { return id == "q" })
		if len(puts) != 0 || !resp.Diagnostics.HasError() {
			t.Fatalf("expected no request and an error, found %v, %v", puts, resp.Diagnostics)
		}
		var saved PeerModel
		if d := resp.State.Get(ctx, &saved); d.HasError() {
			t.Fatal(d)
		}
		if saved.Id.ValueString() != "p" {
			t.Errorf("expected the state to keep peer p, found %s", saved.Id)
		}
	})
}

// Test_applyPeer_disapprovalReasonChecked: the reason the server gives for
// withholding approval is shown, as NetBird's error messages are: without
// control characters, and not at all when it repeats a configured secret,
// as written or once its control characters are replaced, or is overlong.
// The secrets reach the peer the way they do in production: Configure hands
// them over with the client, also for an alias that impersonates an account.
func Test_applyPeer_disapprovalReasonChecked(t *testing.T) {
	const secret = "nbp_SECRET_CREDENTIAL_1234"
	const headerValue = "gateway SECRET value"
	for name, tc := range map[string]struct {
		reason   string
		want     string
		withheld bool
	}{
		"plain":              {reason: "EDR check failed", want: ": EDR check failed"},
		"control characters": {reason: "EDR\r\nX-Injected: 1\x1b[31m", want: ": EDR  X-Injected: 1 [31m"},
		"repeats the token":  {reason: "token " + secret + " seen", withheld: true},
		"repeats a header":   {reason: "seen " + headerValue, withheld: true},
		// The tab becomes the space the header value has.
		"header with a tab": {reason: "seen gateway\tSECRET value", withheld: true},
		"overlong":          {reason: strings.Repeat("x", maxErrorMessage+1), withheld: true},
	} {
		for _, alias := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/impersonating %v", name, alias), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					if r.URL.Path == "/api/accounts" {
						// The startup check.
						_, _ = w.Write([]byte(`[{"id":"acc-1"}]`))
						return
					}
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					b, _ := json.Marshal(map[string]any{"id": "p", "name": body["name"], "approval_required": true, "disapproval_reason": tc.reason})
					_, _ = w.Write(b)
				}))
				defer srv.Close()
				clearConnectionEnv(t, nil)
				values := map[string]tftypes.Value{
					"management_url": tftypes.NewValue(tftypes.String, srv.URL),
					"token":          tftypes.NewValue(tftypes.String, secret),
					"headers": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String},
						map[string]tftypes.Value{"X-Gateway": tftypes.NewValue(tftypes.String, headerValue)}),
				}
				if alias {
					values["tenant_account"] = tftypes.NewValue(tftypes.String, "acc-1")
				}
				resp := configureProvider(t, values)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Configure failed: %s", diagText(resp.Diagnostics))
				}
				r := &Peer{}
				var cr resource.ConfigureResponse
				r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: resp.ResourceData}, &cr)
				if cr.Diagnostics.HasError() {
					t.Fatal(cr.Diagnostics)
				}
				live := &api.Peer{Id: "p", Name: "old", ApprovalRequired: true, UserId: "u"}
				plan := testPlannedUpdate(PeerModel{Name: types.StringValue("new"), ApprovalRequired: types.BoolValue(false)})
				_, _, err := r.applyPeer(context.Background(), live, plan, plan)
				// What Create and Update put into the diagnostic.
				got := apiErrorDetail(err)
				if !strings.Contains(got, "approval_required = false did not take effect") {
					t.Fatalf("unexpected detail %q", got)
				}
				if strings.Contains(got, "SECRET") || strings.ContainsAny(got, "\r\n\t\x1b") {
					t.Errorf("the detail repeats a secret or a control character: %q", got)
				}
				if tc.withheld != strings.Contains(got, "the reason the server gave is not shown") {
					t.Errorf("expected the reason withheld %v: %q", tc.withheld, got)
				}
				if !tc.withheld && !strings.HasSuffix(got, tc.want) {
					t.Errorf("expected the detail to end in %q, found %q", tc.want, got)
				}
			})
		}
	}
}

// Test_samePeerUseState checks that an attribute left out keeps the state's
// value only while the id stays the same: a new id, or one not known yet,
// leaves it unknown so the apply records the adopted peer's value.
func Test_samePeerUseState(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Peer{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	for name, tc := range map[string]struct {
		planID    types.String
		config    types.String
		noState   bool
		nullValue bool
		wantKeeps bool
		wantPlan  types.String
	}{
		"same id": {planID: types.StringValue("p"), config: types.StringNull(), wantKeeps: true},
		// A peer without an IPv6 address keeps the known null, so a plan
		// that only renames does not turn it unknown.
		"same id, null value": {planID: types.StringValue("p"), config: types.StringNull(), nullValue: true, wantKeeps: true},
		"new id":              {planID: types.StringValue("q"), config: types.StringNull()},
		"id not known yet":    {planID: types.StringUnknown(), config: types.StringNull()},
		"first adoption":      {planID: types.StringValue("p"), config: types.StringNull(), noState: true},
		"configured value":    {planID: types.StringValue("q"), config: types.StringValue("set"), wantPlan: types.StringValue("set")},
	} {
		t.Run(name, func(t *testing.T) {
			stateModel := testPeerModel("p", "old", types.BoolValue(false))
			planModel := testPeerModel("p", "old", types.BoolValue(false))
			planModel.Id = tc.planID
			state := tfsdk.State{Schema: sch.Schema}
			plan := tfsdk.Plan{Schema: sch.Schema}
			if d := plan.Set(ctx, planModel); d.HasError() {
				t.Fatal(d)
			}
			stateValue := types.StringNull()
			if !tc.noState {
				if d := state.Set(ctx, stateModel); d.HasError() {
					t.Fatal(d)
				}
				stateValue = types.StringValue("old")
				if tc.nullValue {
					stateValue = types.StringNull()
				}
			}
			planValue := types.StringUnknown()
			if !tc.config.IsNull() {
				planValue = tc.config
			}
			req := planmodifier.StringRequest{Plan: plan, State: state, StateValue: stateValue, PlanValue: planValue, ConfigValue: tc.config}
			resp := planmodifier.StringResponse{PlanValue: planValue}
			samePeerUseState{}.PlanModifyString(ctx, req, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			want := tc.wantPlan
			switch {
			case tc.wantKeeps:
				want = stateValue
			case want.IsNull():
				want = types.StringUnknown()
			}
			if !resp.PlanValue.Equal(want) {
				t.Errorf("expected %s, found %s", want, resp.PlanValue)
			}
			bresp := planmodifier.BoolResponse{PlanValue: types.BoolUnknown()}
			samePeerUseState{}.PlanModifyBool(ctx, planmodifier.BoolRequest{Plan: plan, State: state,
				StateValue: stateModel.SshEnabled, PlanValue: types.BoolUnknown(), ConfigValue: types.BoolNull()}, &bresp)
			if keeps := !bresp.PlanValue.IsUnknown(); keeps != tc.wantKeeps {
				t.Errorf("bool: expected keeps %v, found %s", tc.wantKeeps, bresp.PlanValue)
			}
		})
	}
}

// Test_peerRetargetKeepsPrior checks the guard against a plan, after a new id,
// that carries a value of the previous peer: what ignore_changes plans for an
// attribute the configuration leaves out, or for a configured one whose state
// value moved away from the configuration.
func Test_peerRetargetKeepsPrior(t *testing.T) {
	live := &api.Peer{Id: "q", Name: "dest", Ipv6: ptr("fd00::2"), SshEnabled: true}
	unknown := func(m *PeerModel) {
		m.Name, m.Ip, m.Ipv6 = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
		m.SshEnabled, m.LoginExpirationEnabled = types.BoolUnknown(), types.BoolUnknown()
		m.InactivityExpirationEnabled, m.ApprovalRequired = types.BoolUnknown(), types.BoolUnknown()
	}
	for name, tc := range map[string]struct {
		plan, config func(*PeerModel)
		want         []string
	}{
		"left out, adopted":   {plan: unknown},
		"configured":          {plan: func(m *PeerModel) { unknown(m); m.Name = types.StringValue("set") }, config: func(m *PeerModel) { m.Name = types.StringValue("set") }},
		"left out, ignored":   {plan: func(m *PeerModel) { unknown(m); m.Name = types.StringValue("source") }, want: []string{"name"}},
		"configured, drifted": {plan: func(m *PeerModel) { unknown(m); m.Name = types.StringValue("source-drift") }, config: func(m *PeerModel) { m.Name = types.StringValue("set") }, want: []string{"name"}},
		"ignored, same value": {plan: func(m *PeerModel) { unknown(m); m.SshEnabled = types.BoolValue(true) }},
		"several ignored": {plan: func(m *PeerModel) {
			unknown(m)
			m.Ipv6, m.ApprovalRequired = types.StringValue("fd00::1"), types.BoolValue(true)
		}, want: []string{"ipv6", "approval_required"}},
		"null ipv6 ignored": {plan: func(m *PeerModel) { unknown(m); m.Ipv6 = types.StringNull() }, want: []string{"ipv6"}},
	} {
		t.Run(name, func(t *testing.T) {
			var plan, config PeerModel
			tc.plan(&plan)
			config = PeerModel{Name: types.StringNull(), Ipv6: types.StringNull(), SshEnabled: types.BoolNull(),
				LoginExpirationEnabled: types.BoolNull(), InactivityExpirationEnabled: types.BoolNull(), ApprovalRequired: types.BoolNull()}
			if tc.config != nil {
				tc.config(&config)
			}
			got := peerRetargetKeepsPrior(plan, config, live)
			if len(got) != len(tc.want) {
				t.Fatalf("expected %v, found %v", tc.want, got)
			}
			for i, w := range tc.want {
				if got[i] != "- "+w {
					t.Errorf("expected %s at %d, found %q", w, i, got[i])
				}
			}
		})
	}
}

// testPlannedUpdate plans the attributes the server decides as an update
// does: unknown, with created_at and ephemeral left to samePeerUseState.
func testPlannedUpdate(m PeerModel) PeerModel {
	m.CreatedAt, m.Ephemeral = types.StringUnknown(), types.BoolUnknown()
	m.DisapprovalReason = types.StringUnknown()
	m.LocalFlags = types.ObjectUnknown(peerLocalFlagsAttrTypes())
	m.NetworkAddresses = types.ListUnknown(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes})
	return m
}

// Test_Peer_Update_serverDecidedHeld adopts, through a new id, a peer that
// reports no interfaces while ignore_changes keeps the previous peer's one in
// the plan: refused before any request, and the state keeps the previous peer.
func Test_Peer_Update_serverDecidedHeld(t *testing.T) {
	ctx := context.Background()
	one := types.ListValueMust(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes}, []attr.Value{
		types.ObjectValueMust(peerNetworkAddressAttrTypes, map[string]attr.Value{
			"net_ip": types.StringValue("10.0.0.2/24"), "mac": types.StringValue("aa:bb")}),
	})
	prior := testPeerModel("p", "other", types.BoolValue(false))
	prior.NetworkAddresses = one
	planned := testPlannedUpdate(testPeerModel("q", "other", types.BoolValue(false)))
	planned.Name, planned.Ipv6 = types.StringUnknown(), types.StringUnknown()
	planned.ApprovalRequired = types.BoolUnknown()
	planned.NetworkAddresses = one
	// A configured rename: a guard that ran only after the request would
	// send it, and the test would see the request.
	planned.Name = types.StringValue("renamed")
	resp, puts := testPeerUpdate(t, prior, planned, true, func(string, bool) bool { return false })
	if len(puts) != 0 || !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "network_addresses") {
		t.Fatalf("expected no request and an error naming network_addresses, found %v, %v", puts, resp.Diagnostics)
	}
	var saved PeerModel
	if d := resp.State.Get(ctx, &saved); d.HasError() {
		t.Fatal(d)
	}
	if saved.Id.ValueString() != "p" {
		t.Errorf("expected the state to keep peer p, found %s", saved.Id)
	}
}

// Test_peerServerDecidedHeld lists the read-only attributes whose known
// planned value the peer contradicts; unknown is what a plan normally holds.
func Test_peerServerDecidedHeld(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	yes := true
	reason := "pending"
	peer := &api.Peer{CreatedAt: created, LocalFlags: &api.PeerLocalFlags{BlockInbound: &yes}, DisapprovalReason: &reason}
	var reported PeerModel
	if d := peerReportedAPIToTerraform(peer, &reported); d.HasError() {
		t.Fatal(d)
	}
	for name, tc := range map[string]struct {
		plan func(*PeerModel)
		want []string
	}{
		"all unknown": {},
		"same values": {plan: func(m *PeerModel) {
			m.CreatedAt = types.StringValue(created.Format(time.RFC3339Nano))
			m.LocalFlags = reported.LocalFlags
		}},
		"created_at of another": {plan: func(m *PeerModel) { m.CreatedAt = types.StringValue("2025-01-01T00:00:00Z") }, want: []string{"created_at"}},
		"flags kept":            {plan: func(m *PeerModel) { m.LocalFlags = types.ObjectNull(peerLocalFlagsAttrTypes()) }, want: []string{"local_flags"}},
		"null reason kept":      {plan: func(m *PeerModel) { m.DisapprovalReason = types.StringNull() }, want: []string{"disapproval_reason"}},
		"interfaces kept": {plan: func(m *PeerModel) {
			m.Ephemeral = types.BoolValue(true)
			m.NetworkAddresses = types.ListNull(types.ObjectType{AttrTypes: peerNetworkAddressAttrTypes})
		}, want: []string{"ephemeral", "network_addresses"}},
	} {
		t.Run(name, func(t *testing.T) {
			plan := testPlannedUpdate(PeerModel{})
			if tc.plan != nil {
				tc.plan(&plan)
			}
			if got := peerServerDecidedHeld(plan, peer); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("expected %v, found %v", tc.want, got)
			}
		})
	}
}

// Test_samePeerUseState_nonNull plans created_at from a state written before
// the attribute existed (null): unknown, so the apply records the server's
// value instead of a null it cannot keep; a known value is kept.
func Test_samePeerUseState_nonNull(t *testing.T) {
	ctx := context.Background()
	var sch resource.SchemaResponse
	(&Peer{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	m := testPeerModel("p", "n", types.BoolValue(false))
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{state.Set(ctx, m), plan.Set(ctx, m)} {
		if d.HasError() {
			t.Fatal(d)
		}
	}
	for _, stateValue := range []types.String{types.StringNull(), types.StringValue("2026-01-02T03:04:05Z")} {
		resp := planmodifier.StringResponse{PlanValue: types.StringUnknown()}
		samePeerUseState{nonNull: true}.PlanModifyString(ctx, planmodifier.StringRequest{Plan: plan, State: state,
			StateValue: stateValue, PlanValue: types.StringUnknown(), ConfigValue: types.StringNull()}, &resp)
		want := stateValue
		if stateValue.IsNull() {
			want = types.StringUnknown()
		}
		if !resp.PlanValue.Equal(want) {
			t.Errorf("state %s: expected %s, found %s", stateValue, want, resp.PlanValue)
		}
	}
}

// Test_Peer_Update_serverDecidedAfterWrite approves a pending peer while
// ignore_changes keeps its disapproval_reason: the request is sent, the
// answer has no reason, and the apply fails with the explanation (not the
// fixed text an unexpected error gets), with the peer as reported in state.
func Test_Peer_Update_serverDecidedAfterWrite(t *testing.T) {
	ctx := context.Background()
	prior := testPeerModel("p", "old", types.BoolValue(true))
	prior.DisapprovalReason = types.StringValue("pending")
	planned := testPlannedUpdate(testPeerModel("p", "old", types.BoolValue(false)))
	planned.DisapprovalReason = types.StringValue("pending")
	resp, puts := testPeerUpdate(t, prior, planned, false, func(_ string, written bool) bool { return !written })
	if len(puts) != 1 || !resp.Diagnostics.HasError() {
		t.Fatalf("expected one request and an error, found %v, %v", puts, resp.Diagnostics)
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	if !strings.Contains(detail, "disapproval_reason") || !strings.Contains(detail, "ignore_changes") {
		t.Errorf("expected the explanation naming disapproval_reason and ignore_changes, found %q", detail)
	}
	var saved PeerModel
	if d := resp.State.Get(ctx, &saved); d.HasError() {
		t.Fatal(d)
	}
	if saved.ApprovalRequired.ValueBool() || !saved.DisapprovalReason.IsNull() {
		t.Errorf("expected the approved peer as reported in state, found %s, %s", saved.ApprovalRequired, saved.DisapprovalReason)
	}
}

// Test_applyPeer_ipv4: a configured IPv4 address that differs from the live
// one goes into the request, before NetBird applies anything else; the live
// address, or none configured, sends no address.
func Test_applyPeer_ipv4(t *testing.T) {
	for name, tc := range map[string]struct {
		configured types.String
		wantIP     any
		wantPuts   int
	}{
		"moved":         {configured: types.StringValue("100.64.0.9"), wantIP: "100.64.0.9", wantPuts: 1},
		"same address":  {configured: types.StringValue("100.64.0.7")},
		"left out":      {configured: types.StringNull()},
		"not known yet": {configured: types.StringUnknown()},
	} {
		t.Run(name, func(t *testing.T) {
			var puts []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				puts = append(puts, body)
				out, _ := json.Marshal(map[string]any{"id": "p", "name": "n", "ip": body["ip"]})
				_, _ = w.Write(out)
			}))
			defer srv.Close()
			r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
			live := &api.Peer{Id: "p", Name: "n", Ip: "100.64.0.7", UserId: "u"}
			plan := testPlannedUpdate(PeerModel{Name: types.StringValue("n"), Ip: tc.configured})
			if tc.configured.IsNull() {
				plan.Ip = types.StringValue("100.64.0.7")
			}
			config := PeerModel{Name: types.StringValue("n"), Ip: tc.configured}
			if _, _, err := r.applyPeer(context.Background(), live, plan, config); err != nil {
				t.Fatal(err)
			}
			if len(puts) != tc.wantPuts {
				t.Fatalf("expected %d requests, found %v", tc.wantPuts, puts)
			}
			if tc.wantPuts == 1 && puts[0]["ip"] != tc.wantIP {
				t.Errorf("expected ip %v in the request, found %v", tc.wantIP, puts[0])
			}
		})
	}
}

// Test_peerIPv4Guards: the stale-plan check and the check for a new id cover
// the IPv4 address like the other configurable attributes.
func Test_peerIPv4Guards(t *testing.T) {
	prior := PeerModel{Name: types.StringValue("a"), Ip: types.StringValue("100.64.0.7"), Ipv6: types.StringNull(),
		SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
		InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(false)}
	live := &api.Peer{Name: "a", Ip: "100.64.0.8"}
	if got := peerChangedSincePlan(prior, prior, live); len(got) != 1 || got[0] != "- ip" {
		t.Errorf("moved outside Terraform after the plan: expected ip, found %v", got)
	}
	// After a new id, ignore_changes keeps the previous peer's address.
	plan := testPlannedUpdate(PeerModel{Name: types.StringUnknown(), Ip: types.StringValue("100.64.0.7"), Ipv6: types.StringUnknown(),
		SshEnabled: types.BoolUnknown(), LoginExpirationEnabled: types.BoolUnknown(), InactivityExpirationEnabled: types.BoolUnknown(),
		ApprovalRequired: types.BoolUnknown()})
	config := PeerModel{Name: types.StringNull(), Ip: types.StringNull(), Ipv6: types.StringNull(), SshEnabled: types.BoolNull(),
		LoginExpirationEnabled: types.BoolNull(), InactivityExpirationEnabled: types.BoolNull(), ApprovalRequired: types.BoolNull()}
	if got := peerRetargetKeepsPrior(plan, config, live); len(got) != 1 || got[0] != "- ip" {
		t.Errorf("a new id with the previous peer's address: expected ip, found %v", got)
	}
}

// Test_Peer_Update_ipv4OwnRequest: a plan that moves the IPv4 address and
// renames the peer sends the move alone first, then the rename. When the
// second request is refused, the state holds the peer as read back: moved,
// with the old name.
func Test_Peer_Update_ipv4OwnRequest(t *testing.T) {
	ctx := context.Background()
	ip, name := "100.64.0.7", "old"
	var puts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			puts = append(puts, body)
			if v, ok := body["ip"].(string); ok {
				ip = v
			}
			if body["name"] != name {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"message":"peer with the same name already exists","code":412}`)
				return
			}
		}
		_, _ = io.WriteString(w, `{"id":"p","name":"`+name+`","ip":"`+ip+`","user_id":"u"}`)
	}))
	defer srv.Close()
	r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	prior := testPeerModel("p", "old", types.BoolValue(false))
	prior.Ip = types.StringValue("100.64.0.7")
	planned := testPlannedUpdate(testPeerModel("p", "new", types.BoolValue(false)))
	planned.Ip = types.StringValue("100.64.0.9")
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{state.Set(ctx, prior), plan.Set(ctx, planned)} {
		if d.HasError() {
			t.Fatal(d)
		}
	}
	config.Raw = plan.Raw.Copy()
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
	if len(puts) != 2 {
		t.Fatalf("expected two requests, found %v", puts)
	}
	if puts[0]["ip"] != "100.64.0.9" || puts[0]["name"] != "old" {
		t.Errorf("the first request moves the address alone, found %v", puts[0])
	}
	if _, has := puts[1]["ip"]; has || puts[1]["name"] != "new" {
		t.Errorf("the second request renames without the address, found %v", puts[1])
	}
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected the refused rename as an error")
	}
	var saved PeerModel
	if d := resp.State.Get(ctx, &saved); d.HasError() {
		t.Fatal(d)
	}
	if saved.Ip.ValueString() != "100.64.0.9" || saved.Name.ValueString() != "old" {
		t.Errorf("expected the peer as read back (100.64.0.9, old) in state, found %s, %s", saved.Ip, saved.Name)
	}
}
