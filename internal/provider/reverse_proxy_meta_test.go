package provider

import (
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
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
