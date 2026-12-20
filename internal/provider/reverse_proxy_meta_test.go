package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_serviceMetaMapping: the resource takes created_at only, in UTC with
// the server's precision; the data source also takes the status and the
// certificate time, which the proxy reports at any time.
func Test_serviceMetaMapping(t *testing.T) {
	created := time.Date(2026, 12, 20, 9, 10, 22, 450631338, time.FixedZone("CET", 3600))
	issued := created.Add(-time.Hour)
	meta, d := serviceMetaAPIToTerraform(api.ServiceMeta{CreatedAt: created, Status: "pending", CertificateIssuedAt: &issued})
	if d.HasError() {
		t.Fatal(d)
	}
	if attrs := meta.Attributes(); len(attrs) != 1 || stringAttr(attrs, "created_at") != "2026-12-20T08:10:22.450631338Z" {
		t.Errorf("resource: expected created_at only, in UTC, found %v", attrs)
	}
	full, d := serviceMetaDataSourceAPIToTerraform(api.ServiceMeta{CreatedAt: created, Status: "active", CertificateIssuedAt: &issued})
	if d.HasError() {
		t.Fatal(d)
	}
	attrs := full.Attributes()
	if stringAttr(attrs, "created_at") != "2026-12-20T08:10:22.450631338Z" ||
		stringAttr(attrs, "certificate_issued_at") != "2026-12-20T07:10:22.450631338Z" ||
		stringAttr(attrs, "status") != "active" {
		t.Errorf("data source: expected the whole meta, found %v", attrs)
	}
	pending, _ := serviceMetaDataSourceAPIToTerraform(api.ServiceMeta{CreatedAt: created, Status: "pending"})
	if !pending.Attributes()["certificate_issued_at"].IsNull() {
		t.Errorf("data source: expected no certificate time before it is issued, found %v", pending)
	}
}

// stringAttr is the value of a string attribute, "" when it is not one.
func stringAttr(attrs map[string]attr.Value, name string) string {
	v, _ := attrs[name].(types.String)
	return v.ValueString()
}

func Test_serviceTerminatedMapping(t *testing.T) {
	ctx := context.Background()
	for _, terminated := range []bool{true, false} {
		var data ReverseProxyServiceModel
		svc := &api.Service{Id: "s1", Name: "s", Domain: "s.example", Terminated: &terminated}
		if d := reverseProxyServiceAPIToTerraform(ctx, svc, &data); d.HasError() {
			t.Fatal(d)
		}
		if !data.Terminated.Equal(types.BoolValue(terminated)) {
			t.Errorf("expected terminated %t, found %v", terminated, data.Terminated)
		}
	}
	var data ReverseProxyServiceModel
	if d := reverseProxyServiceAPIToTerraform(ctx, &api.Service{Id: "s1"}, &data); d.HasError() || !data.Terminated.IsNull() {
		t.Errorf("expected a terminated the server leaves out to be null, found %v %v", data.Terminated, d)
	}
}

// Test_reverseProxyService_upgradedStatePlansNewAttributesUnknown: a state
// written before meta and terminated existed (v0.2.0) holds them null. An
// update planned without a refresh (-refresh=false) must plan them unknown:
// planned null, the values the update reads back would contradict the plan
// after the write.
func Test_reverseProxyService_upgradedStatePlansNewAttributesUnknown(t *testing.T) {
	p := newHostPlanner(t)
	state := p.service("http", true, hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")})
	config := p.set(p.service("http", false, hostTarget{id: "peer1", targetType: "peer", host: hostOf("100.64.0.5")}),
		"name", tftypes.NewValue(tftypes.String, "renamed"))
	ctx := context.Background()
	d, err := tfprotov6.NewDynamicValue(p.typ, state)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tfprotov6.NewDynamicValue(p.typ, config)
	if err != nil {
		t.Fatal(err)
	}
	proposed, err := tfprotov6.NewDynamicValue(p.typ, p.proposed(state, config))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "netbird_reverse_proxy_service", PriorState: &d, ProposedNewState: &proposed, Config: &c,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, diag := range resp.Diagnostics {
		if diag.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected error %s: %s", diag.Summary, diag.Detail)
		}
	}
	planned, err := resp.PlannedState.Unmarshal(p.typ)
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]tftypes.Value
	if err := planned.As(&values); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"meta", "terminated"} {
		if values[name].IsKnown() {
			t.Errorf("expected %s planned unknown from a state without it, found %v", name, values[name])
		}
	}
}

// Test_reverseProxyService_createReadsCreatedAtBack: NetBird answers a create
// with created_at as it is in memory, while a read returns the stored value,
// which PostgreSQL keeps to the microsecond. Create reads the service back,
// so state holds the stored value and the next refresh does not change it.
func Test_reverseProxyService_createReadsCreatedAtBack(t *testing.T) {
	ctx := context.Background()
	p := newHostPlanner(t)
	const inMemory, stored = "2026-12-20T09:10:22.450631338Z", "2026-12-20T09:10:22.450631Z"
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		created := inMemory
		if r.Method == http.MethodGet {
			gets++
			created = stored
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fmt.Sprintf(`{"id":"s1","name":"svc","domain":"svc.example","enabled":true,"mode":"http",`+
			`"terminated":false,"targets":[{"target_id":"peer1","target_type":"peer","port":8080,"protocol":"http","enabled":true,`+
			`"host":"100.64.0.5"}],"auth":{},"meta":{"created_at":%q,"status":"pending"}}`, created))
	}))
	defer srv.Close()
	r := &ReverseProxyService{client: rest.NewWithOptions(rest.WithManagementURL(srv.URL), rest.WithPAT("t"))}
	plan := p.service("http", true, hostTarget{id: "peer1", targetType: "peer"})
	resp := resource.CreateResponse{State: tfsdk.State{Schema: p.schema, Raw: tftypes.NewValue(p.typ, nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: p.schema, Raw: plan}, Config: tfsdk.Config{Schema: p.schema, Raw: plan}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var created types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("meta").AtName("created_at"), &created)...)
	if gets != 1 || created.ValueString() != "2026-12-20T09:10:22.450631Z" {
		t.Errorf("expected created_at from one read after the create, found %q after %d reads", created.ValueString(), gets)
	}
}
