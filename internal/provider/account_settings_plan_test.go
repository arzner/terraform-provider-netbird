// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// nullAccountSettings is a configuration that sets nothing.
func nullAccountSettings() AccountSettingsModel {
	noGroups := types.ListNull(types.StringType)
	return AccountSettingsModel{
		JwtAllowGroups:           noGroups,
		Ipv6EnabledGroups:        noGroups,
		NetworkTrafficLogsGroups: noGroups,
		PeerExposeGroups:         noGroups,
		DashboardFeatures:        types.ObjectNull(dashboardFeaturesTypes),
	}
}

// Test_AccountSettings_planPeerLoginSelectAccount plans an update of another
// setting while the configuration leaves peer_login_select_account_enabled
// out. As for pq_mlkem_mode below, a state without a value (written before the
// attribute existed, or read from a server before v0.86) must leave it
// unknown, since a v0.86 server reports one after the update.
func Test_AccountSettings_planPeerLoginSelectAccount(t *testing.T) {
	var accounts []api.Account
	if err := json.Unmarshal([]byte(stubAccounts), &accounts); err != nil {
		t.Fatal(err)
	}
	read := nullAccountSettings()
	if d := accountAPIToTerraform(context.Background(), &accounts[0], &read); d.HasError() {
		t.Fatal(d)
	}
	for name, tc := range map[string]struct{ prior, want types.Bool }{
		"no value in state": {types.BoolNull(), types.BoolUnknown()},
		"on in state":       {types.BoolValue(true), types.BoolValue(true)},
		"off in state":      {types.BoolValue(false), types.BoolValue(false)},
	} {
		t.Run(name, func(t *testing.T) {
			prior := read
			prior.PeerLoginSelectAccountEnabled = tc.prior
			config := nullAccountSettings()
			config.PeerLoginExpiration = types.Int32Value(3600)
			proposed := prior
			proposed.PeerLoginExpiration = config.PeerLoginExpiration
			planned := planAccountSettings(t, prior, proposed, config)
			if !planned.PeerLoginSelectAccountEnabled.Equal(tc.want) {
				t.Errorf("planned peer_login_select_account_enabled: expected %s, found %s", tc.want, planned.PeerLoginSelectAccountEnabled)
			}
		})
	}
}

// planAccountSettings plans an update from prior to config through the
// provider server, with proposed as the state Terraform proposes.
func planAccountSettings(t *testing.T, prior, proposed, config AccountSettingsModel) AccountSettingsModel {
	t.Helper()
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&AccountSettings{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ := sch.Schema.Type().TerraformType(ctx)
	raw := func(m AccountSettingsModel) *tfprotov6.DynamicValue {
		state := tfsdk.State{Schema: sch.Schema}
		if d := state.Set(ctx, m); d.HasError() {
			t.Fatal(d)
		}
		v, err := tfprotov6.NewDynamicValue(typ, state.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	resp, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "netbird_account_settings", PriorState: raw(prior), ProposedNewState: raw(proposed), Config: raw(config),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("plan: %s: %s", d.Summary, d.Detail)
		}
	}
	plannedRaw, err := resp.PlannedState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	var planned AccountSettingsModel
	if d := (tfsdk.Plan{Schema: sch.Schema, Raw: plannedRaw}).Get(ctx, &planned); d.HasError() {
		t.Fatal(d)
	}
	return planned
}

// Test_AccountSettings_planPqMlkemMode plans and applies an update of another
// setting while the configuration leaves pq_mlkem_mode out. A state that holds
// a mode keeps it in the plan. A state without one (written before the
// attribute existed, or read from a server that did not report the mode) must
// leave the mode unknown: a server that knows the mode reports it after the
// update, and a mode planned as null would contradict that result after the
// write.
func Test_AccountSettings_planPqMlkemMode(t *testing.T) {
	ctx := context.Background()
	server, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{}); err != nil {
		t.Fatal(err)
	}
	var sch resource.SchemaResponse
	(&AccountSettings{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	typ := sch.Schema.Type().TerraformType(ctx)
	raw := func(m AccountSettingsModel) (tfsdk.State, *tfprotov6.DynamicValue) {
		state := tfsdk.State{Schema: sch.Schema}
		if d := state.Set(ctx, m); d.HasError() {
			t.Fatal(d)
		}
		v, err := tfprotov6.NewDynamicValue(typ, state.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return state, &v
	}
	// The state as a read of the stub account leaves it.
	var accounts []api.Account
	if err := json.Unmarshal([]byte(stubAccounts), &accounts); err != nil {
		t.Fatal(err)
	}
	read := nullAccountSettings()
	if d := accountAPIToTerraform(ctx, &accounts[0], &read); d.HasError() {
		t.Fatal(d)
	}

	for name, tc := range map[string]struct {
		prior types.String
		// expiration is the configured peer_login_expiration; the account's
		// own leaves the configuration unchanged.
		expiration int32
		// live is the mode on the server at apply time, "" for a server that
		// does not report one.
		live        string
		wantPlanned func(types.String) bool
		wantApplied types.String
	}{
		"no mode in state, the server reports one": {
			prior: types.StringNull(), expiration: 3600, live: "strict",
			wantPlanned: types.String.IsUnknown, wantApplied: types.StringValue("strict")},
		// A server before v0.85: the mode resolves to null.
		"no mode in state, the server reports none": {
			prior: types.StringNull(), expiration: 3600, live: "",
			wantPlanned: types.String.IsUnknown, wantApplied: types.StringNull()},
		"mode in state": {
			prior: types.StringValue("permissive"), expiration: 3600, live: "permissive",
			wantPlanned: func(v types.String) bool { return v.Equal(types.StringValue("permissive")) }, wantApplied: types.StringValue("permissive")},
		// Nothing to change: the plan stays empty, also without a mode.
		"no mode in state, configuration unchanged": {
			prior: types.StringNull(), expiration: read.PeerLoginExpiration.ValueInt32(),
			wantPlanned: types.String.IsNull},
	} {
		t.Run(name, func(t *testing.T) {
			prior := read
			prior.PqMlkemMode = tc.prior
			config := nullAccountSettings()
			config.PeerLoginExpiration = types.Int32Value(tc.expiration)
			// Terraform proposes the stored values for computed attributes the
			// configuration leaves null.
			proposed := prior
			proposed.PeerLoginExpiration = config.PeerLoginExpiration
			priorState, priorValue := raw(prior)
			configState, configValue := raw(config)
			_, proposedValue := raw(proposed)

			resp, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "netbird_account_settings",
				PriorState:       priorValue,
				ProposedNewState: proposedValue,
				Config:           configValue,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range resp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatalf("plan: %s: %s", d.Summary, d.Detail)
				}
			}
			plannedRaw, err := resp.PlannedState.Unmarshal(typ)
			if err != nil {
				t.Fatal(err)
			}
			plan := tfsdk.Plan{Schema: sch.Schema, Raw: plannedRaw}
			var planned AccountSettingsModel
			if d := plan.Get(ctx, &planned); d.HasError() {
				t.Fatal(d)
			}
			if !tc.wantPlanned(planned.PqMlkemMode) {
				t.Fatalf("planned pq_mlkem_mode: %s", planned.PqMlkemMode)
			}
			if plannedRaw.Equal(priorState.Raw) {
				if tc.expiration != read.PeerLoginExpiration.ValueInt32() {
					t.Fatal("the plan changes nothing")
				}
				return
			}
			if tc.expiration == read.PeerLoginExpiration.ValueInt32() {
				t.Fatal("an unchanged configuration must plan no change")
			}

			accounts := stubAccounts
			if tc.live != "" {
				accounts = stubAccountsWithMode(t, tc.live)
			}
			srv, put := settingsServer(t, accounts)
			r := &AccountSettings{client: netbird.New(srv.URL, "token")}
			update := resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: priorState.Raw}}
			r.Update(ctx, resource.UpdateRequest{
				Plan:   plan,
				State:  priorState,
				Config: tfsdk.Config{Schema: sch.Schema, Raw: configState.Raw},
			}, &update)
			if update.Diagnostics.HasError() {
				t.Fatalf("update: %v", update.Diagnostics)
			}
			if put() == nil {
				t.Fatal("no update was sent")
			}
			var applied AccountSettingsModel
			if d := update.State.Get(ctx, &applied); d.HasError() {
				t.Fatal(d)
			}
			if !applied.PqMlkemMode.Equal(tc.wantApplied) {
				t.Errorf("pq_mlkem_mode after the update: expected %s, found %s", tc.wantApplied, applied.PqMlkemMode)
			}
			// Terraform refuses a result that differs from a value the plan
			// holds as known.
			if !planned.PqMlkemMode.IsUnknown() && !applied.PqMlkemMode.Equal(planned.PqMlkemMode) {
				t.Errorf("pq_mlkem_mode: planned %s, applied %s", planned.PqMlkemMode, applied.PqMlkemMode)
			}
		})
	}
}
