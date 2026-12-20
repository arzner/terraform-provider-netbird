// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// serverDriven lists computed values the server changes on its own (usage
// counters, last-use and last-seen times, connection status): an update plans
// them unknown, as the server decides them, rather than keeping the state's
// value, which the answer would contradict when the server moved on after
// the plan (#208). Peer last_seen and connected and user last_login carry no
// plan modifier and are unknown in an update plan already.
var serverDriven = map[string][]string{
	"netbird_setup_key":           {"last_used", "used_times"},
	"netbird_token":               {"last_used"},
	"netbird_reverse_proxy_token": {"last_used"},
	"netbird_peer":                {"last_seen", "connected"},
	"netbird_user":                {"last_login"},
}

// Test_serverDriven_notKeptFromState: none of them keeps the state's value
// through a plan modifier.
func Test_serverDriven_notKeptFromState(t *testing.T) {
	ctx := context.Background()
	for _, f := range New("test")().Resources(ctx) {
		r := f()
		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "netbird"}, &meta)
		names, ok := serverDriven[meta.TypeName]
		if !ok {
			continue
		}
		var sch resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sch)
		for _, name := range names {
			a, ok := sch.Schema.Attributes[name]
			if !ok {
				t.Errorf("%s.%s: no such attribute", meta.TypeName, name)
				continue
			}
			mods := reflect.ValueOf(a).FieldByName("PlanModifiers")
			for i := 0; mods.IsValid() && i < mods.Len(); i++ {
				if typ := fmt.Sprintf("%T", mods.Index(i).Interface()); strings.Contains(strings.ToLower(typ), "state") {
					t.Errorf("%s.%s keeps the state's value (%s): the server changes it on its own", meta.TypeName, name, typ)
				}
			}
		}
	}
}

// Test_SetupKey_updatePlansUsageUnknown: a setup key update (a revocation)
// plans last_used and used_times unknown, so a peer that enrolls between the
// plan and the apply does not contradict the plan.
func Test_SetupKey_updatePlansUsageUnknown(t *testing.T) {
	ctx := context.Background()
	server := NewProtocol6Server(New("test"))()
	schema, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	typ := schema.ResourceSchemas["netbird_setup_key"].ValueType()
	values := func(revoked bool, set map[string]tftypes.Value) map[string]tftypes.Value {
		obj, _ := typ.(tftypes.Object)
		v := map[string]tftypes.Value{}
		for name, at := range obj.AttributeTypes {
			v[name] = tftypes.NewValue(at, nil)
		}
		v["revoked"] = tftypes.NewValue(tftypes.Bool, revoked)
		for k, x := range set {
			v[k] = x
		}
		return v
	}
	stateOnly := map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, "k"), "name": tftypes.NewValue(tftypes.String, "n"),
		"type": tftypes.NewValue(tftypes.String, "reusable"), "last_used": tftypes.NewValue(tftypes.String, "2026-01-01T00:00:00Z"),
		"used_times": tftypes.NewValue(tftypes.Number, 1), "expiry_seconds": tftypes.NewValue(tftypes.Number, 86400),
	}
	prior := protocolValue(t, typ, values(false, stateOnly))
	configured := map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "n"), "type": tftypes.NewValue(tftypes.String, "reusable"),
		"expiry_seconds": tftypes.NewValue(tftypes.Number, 86400),
	}
	config := protocolValue(t, typ, values(true, configured))
	// The proposed new state: the configuration, computed values from the
	// state, as Terraform proposes it.
	proposedValues := values(true, stateOnly)
	proposed := protocolValue(t, typ, proposedValues)
	resp, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "netbird_setup_key", PriorState: prior, ProposedNewState: proposed, Config: config,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("%s: %s", d.Summary, d.Detail)
		}
	}
	planned, err := resp.PlannedState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]tftypes.Value
	if err := planned.As(&m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"last_used", "used_times"} {
		if m[name].IsKnown() {
			t.Errorf("%s: expected unknown in the update plan, found %v", name, m[name])
		}
	}
}
