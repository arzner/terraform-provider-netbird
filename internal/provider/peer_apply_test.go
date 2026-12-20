// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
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
			plan := PeerModel{Name: types.StringValue("new"), Ipv6: types.StringValue("fd00::9"), LoginExpirationEnabled: types.BoolValue(tc.loginExpiry)}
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
	prior := PeerModel{Name: types.StringValue("a"), Ipv6: types.StringValue("fd00::1"), SshEnabled: types.BoolValue(false),
		LoginExpirationEnabled: types.BoolValue(true), InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(false)}
	for name, tc := range map[string]struct {
		prior func(*PeerModel)
		plan  func(*PeerModel)
		live  func(*api.Peer)
		want  []string
	}{
		"nothing changed":     {},
		"planned change":      {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }},
		"done already":        {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }, live: func(l *api.Peer) { l.Name = "b" }},
		"planned rename wins": {plan: func(p *PeerModel) { p.Name = types.StringValue("b") }, live: func(l *api.Peer) { l.Name = "c" }},
		"unplanned rename":    {live: func(l *api.Peer) { l.Name = "c" }, want: []string{"name"}},
		"moved address":       {live: func(l *api.Peer) { l.Ipv6 = ptr("fd00::2") }, want: []string{"ipv6"}},
		"removed address":     {live: func(l *api.Peer) { l.Ipv6 = nil }, want: []string{"ipv6"}},
		"ssh switched on":     {live: func(l *api.Peer) { l.SshEnabled = true }, want: []string{"ssh_enabled"}},
		"address assigned, one configured": {
			prior: func(p *PeerModel) { p.Ipv6 = types.StringNull() },
			plan:  func(p *PeerModel) { p.Ipv6 = types.StringValue("fd00::5") }},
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
			live := &api.Peer{Name: "a", Ipv6: ptr("fd00::1"), LoginExpirationEnabled: true}
			if tc.live != nil {
				tc.live(live)
			}
			got := peerChangedSincePlan(prior, plan, live)
			if len(got) != len(tc.want) {
				t.Fatalf("expected %v, found %v", tc.want, got)
			}
			for i, w := range tc.want {
				if !strings.HasPrefix(got[i], "- "+w+":") {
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
			Id: types.StringValue("p"), Name: types.StringValue(name), Ipv6: types.StringValue(ipv6),
			SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
			InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(false),
			Groups: types.ListNull(types.StringType), ExtraDnsLabels: types.ListNull(types.StringType),
		}
	}
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{
		state.Set(ctx, model("old", "fd00::7")),
		plan.Set(ctx, model("new", "fd00::9")),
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

// Test_applyPeer_approvalNotTakenEffect stubs a server that accepts
// approval_required and reports its own value back, as the self-hosted
// Community server does (it treats every peer as approved): an approval change
// the server does not hold is an error with the peer as read back, not a
// result that differs from the plan.
func Test_applyPeer_approvalNotTakenEffect(t *testing.T) {
	for name, tc := range map[string]struct {
		live, want, reported bool
		unconfigured         bool
		reason               string
		wantErr              string
	}{
		"revoke ignored":   {want: true, reported: false, wantErr: "approval_required = true did not take effect"},
		"approve withheld": {live: true, want: false, reported: true, reason: "pending", wantErr: "approval_required = false did not take effect"},
		"revoke held":      {want: true, reported: true},
		"approve held":     {live: true, want: false, reported: false},
		// The server evaluates approval again for the response, so a value
		// the request does not change can still come back different.
		"unchanged false comes back true": {want: false, reported: true, reason: "edr", wantErr: "approval_required = false did not take effect"},
		"unconfigured comes back true":    {want: false, reported: true, unconfigured: true, wantErr: "evaluated the peer's approval again"},
		"unconfigured held":               {want: false, reported: false, unconfigured: true},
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
			plan := PeerModel{Name: types.StringValue("new"), SshEnabled: types.BoolValue(true), ApprovalRequired: types.BoolValue(tc.want)}
			config := plan
			if tc.unconfigured {
				config.ApprovalRequired = types.BoolNull()
			}
			peer, observed, err := r.applyPeer(context.Background(), live, plan, config)
			if len(puts) != 1 || puts[0]["approval_required"] != tc.want {
				t.Fatalf("expected one request with approval_required %v, found %v", tc.want, puts)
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
			if !observed || peer == nil || peer.Name != "new" || peer.ApprovalRequired != tc.reported {
				t.Errorf("expected the peer as the server reported it, found observed %v, %+v", observed, peer)
			}
		})
	}
}

// Test_Peer_Update_approvalNotTakenEffect drives Update against a stub
// Community server: approval_required = true is accepted and read back as
// false. The apply fails instead of ending in an inconsistent result, and the
// state holds what the server reported, including the rename that did apply.
func Test_Peer_Update_approvalNotTakenEffect(t *testing.T) {
	ctx := context.Background()
	name := "old"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			var body api.PeerRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			name = body.Name
		}
		_, _ = io.WriteString(w, `{"id":"p","name":"`+name+`","user_id":"u","approval_required":false}`)
	}))
	defer srv.Close()
	r := &Peer{client: netbird.NewWithOptions(netbird.WithManagementURL(srv.URL), netbird.WithPAT("t"))}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	model := func(name string, approval bool) PeerModel {
		return PeerModel{
			Id: types.StringValue("p"), Name: types.StringValue(name), Ipv6: types.StringNull(),
			SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
			InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: types.BoolValue(approval),
			Groups: types.ListNull(types.StringType), ExtraDnsLabels: types.ListNull(types.StringType),
		}
	}
	state := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	for _, d := range []diag.Diagnostics{
		state.Set(ctx, model("old", false)),
		plan.Set(ctx, model("new", true)),
	} {
		if d.HasError() {
			t.Fatal(d)
		}
	}
	config.Raw = plan.Raw.Copy()
	resp := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: config, State: state}, &resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "Community") {
		t.Fatalf("expected an error that names the Community server, found %v", resp.Diagnostics)
	}
	var saved PeerModel
	if d := resp.State.Get(ctx, &saved); d.HasError() {
		t.Fatal(d)
	}
	if saved.ApprovalRequired.ValueBool() || saved.Name.ValueString() != "new" {
		t.Errorf("expected the peer as the server reported it (new, approval false), found %s, %s", saved.Name, saved.ApprovalRequired)
	}
}

// Test_Peer_ModifyPlan_approvalTrue checks the plan-time refusal: true on a
// managed peer the state reports as approved can never take effect, while a
// pending peer, a new id (adopting another peer) and a first adoption plan.
func Test_Peer_ModifyPlan_approvalTrue(t *testing.T) {
	ctx := context.Background()
	r := &Peer{}
	var sch resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sch)
	model := func(id string, approval types.Bool) PeerModel {
		return PeerModel{
			Id: types.StringValue(id), Name: types.StringValue("n"), Ipv6: types.StringNull(),
			SshEnabled: types.BoolValue(false), LoginExpirationEnabled: types.BoolValue(false),
			InactivityExpirationEnabled: types.BoolValue(false), ApprovalRequired: approval,
			Groups: types.ListNull(types.StringType), ExtraDnsLabels: types.ListNull(types.StringType),
		}
	}
	for name, tc := range map[string]struct {
		state   *PeerModel
		config  PeerModel
		wantErr bool
	}{
		"true on an approved peer":  {state: ptr(model("p", types.BoolValue(false))), config: model("p", types.BoolValue(true)), wantErr: true},
		"true on a pending peer":    {state: ptr(model("p", types.BoolValue(true))), config: model("p", types.BoolValue(true))},
		"false on an approved peer": {state: ptr(model("p", types.BoolValue(false))), config: model("p", types.BoolValue(false))},
		"left out":                  {state: ptr(model("p", types.BoolValue(false))), config: model("p", types.BoolNull())},
		"unknown":                   {state: ptr(model("p", types.BoolValue(false))), config: model("p", types.BoolUnknown())},
		"adopting another peer":     {state: ptr(model("p", types.BoolValue(false))), config: model("q", types.BoolValue(true))},
		"first adoption":            {config: model("p", types.BoolValue(true))},
	} {
		t.Run(name, func(t *testing.T) {
			state := tfsdk.State{Schema: sch.Schema}
			plan := tfsdk.Plan{Schema: sch.Schema}
			config := tfsdk.Config{Schema: sch.Schema}
			if d := plan.Set(ctx, tc.config); d.HasError() {
				t.Fatal(d)
			}
			config.Raw = plan.Raw.Copy()
			if tc.state != nil {
				if d := state.Set(ctx, *tc.state); d.HasError() {
					t.Fatal(d)
				}
			} else {
				state.Raw = tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)
			}
			resp := resource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: config, Plan: plan, State: state}, &resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Fatalf("expected error %v, found %v", tc.wantErr, resp.Diagnostics)
			}
			if tc.wantErr && !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "does not revoke") {
				t.Errorf("expected the reason in the error, found %v", resp.Diagnostics)
			}
		})
	}
}
