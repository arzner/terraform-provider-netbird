package provider

import (
	"context"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_reverseProxyDomainAPIToTerraform(t *testing.T) {
	cases := []struct {
		name     string
		domain   *api.ReverseProxyDomain
		expected ReverseProxyDomainModel
	}{
		{
			name: "custom domain with target cluster",
			domain: &api.ReverseProxyDomain{
				Id:            "dom1",
				Domain:        "app.example.com",
				TargetCluster: valPtr("cluster1"),
				Type:          api.ReverseProxyDomainTypeCustom,
				Validated:     true,
				// A custom domain never reports require_subdomain.
				SupportsCrowdsec:    valPtr(false),
				SupportsCustomPorts: valPtr(true),
				SupportsPrivate:     valPtr(true),
			},
			expected: ReverseProxyDomainModel{
				Id:            types.StringValue("dom1"),
				Domain:        types.StringValue("app.example.com"),
				TargetCluster: types.StringValue("cluster1"),
				Type:          types.StringValue("custom"),
				Validated:     types.BoolValue(true),

				RequireSubdomain:    types.BoolNull(),
				SupportsCrowdsec:    types.BoolValue(false),
				SupportsCustomPorts: types.BoolValue(true),
				SupportsPrivate:     types.BoolValue(true),
			},
		},
		{
			name: "free domain without target cluster",
			domain: &api.ReverseProxyDomain{
				Id:            "dom2",
				Domain:        "myapp.netbird.app",
				TargetCluster: nil,
				Type:          api.ReverseProxyDomainTypeFree,
				Validated:     false,

				RequireSubdomain:    valPtr(true),
				SupportsCrowdsec:    valPtr(true),
				SupportsCustomPorts: valPtr(false),
				SupportsPrivate:     valPtr(false),
			},
			expected: ReverseProxyDomainModel{
				Id:            types.StringValue("dom2"),
				Domain:        types.StringValue("myapp.netbird.app"),
				TargetCluster: types.StringNull(),
				Type:          types.StringValue("free"),
				Validated:     types.BoolValue(false),

				RequireSubdomain:    types.BoolValue(true),
				SupportsCrowdsec:    types.BoolValue(true),
				SupportsCustomPorts: types.BoolValue(false),
				SupportsPrivate:     types.BoolValue(false),
			},
		},
		{
			// No proxy of the cluster has reported its capabilities.
			name: "unreported capabilities",
			domain: &api.ReverseProxyDomain{
				Id:            "dom3",
				Domain:        "idle.example.com",
				TargetCluster: valPtr("cluster2"),
				Type:          api.ReverseProxyDomainTypeCustom,
			},
			expected: ReverseProxyDomainModel{
				Id:            types.StringValue("dom3"),
				Domain:        types.StringValue("idle.example.com"),
				TargetCluster: types.StringValue("cluster2"),
				Type:          types.StringValue("custom"),
				Validated:     types.BoolValue(false),

				RequireSubdomain:    types.BoolNull(),
				SupportsCrowdsec:    types.BoolNull(),
				SupportsCustomPorts: types.BoolNull(),
				SupportsPrivate:     types.BoolNull(),
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out ReverseProxyDomainModel
			reverseProxyDomainAPIToTerraform(c.domain, &out)

			if !reflect.DeepEqual(out, c.expected) {
				t.Fatalf("Expected:\n%#v\nFound:\n%#v", c.expected, out)
			}
		})
	}
}

func Test_reverseProxyDomainResourceSchema(t *testing.T) {
	r := &ReverseProxyDomain{}

	var metaResp resource.MetadataResponse
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "netbird"}, &metaResp)
	if metaResp.TypeName != "netbird_reverse_proxy_domain" {
		t.Errorf("Expected type name netbird_reverse_proxy_domain, got %s", metaResp.TypeName)
	}

	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("Schema returned errors")
	}

	attrs := schemaResp.Schema.Attributes
	requiredAttrs := []string{"domain", "target_cluster"}
	for _, attr := range requiredAttrs {
		if _, ok := attrs[attr]; !ok {
			t.Errorf("Expected required attribute %s in schema", attr)
		}
	}

	computedAttrs := []string{"id", "type", "validated"}
	for _, attr := range computedAttrs {
		if _, ok := attrs[attr]; !ok {
			t.Errorf("Expected computed attribute %s in schema", attr)
		}
	}

	var _ resource.Resource = &ReverseProxyDomain{}
	var _ resource.ResourceWithImportState = &ReverseProxyDomain{}
}

func Test_reverseProxyDomainDataSourceSchema(t *testing.T) {
	d := &ReverseProxyDomainDataSource{}

	var metaResp datasource.MetadataResponse
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "netbird"}, &metaResp)
	if metaResp.TypeName != "netbird_reverse_proxy_domain" {
		t.Errorf("Expected type name netbird_reverse_proxy_domain, got %s", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(context.Background(), datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("Schema returned errors")
	}

	attrs := schemaResp.Schema.Attributes
	expectedAttrs := []string{"id", "domain", "target_cluster", "type", "validated"}
	for _, attr := range expectedAttrs {
		if _, ok := attrs[attr]; !ok {
			t.Errorf("Expected attribute %s in schema", attr)
		}
	}

	var _ datasource.DataSource = &ReverseProxyDomainDataSource{}
}

func Test_reverseProxyDomainResourceUpdate(t *testing.T) {
	r := &ReverseProxyDomain{}

	var resp resource.UpdateResponse
	r.Update(context.Background(), resource.UpdateRequest{}, &resp)

	if !resp.Diagnostics.HasError() {
		t.Error("Expected Update to return an error diagnostic")
	}
	found := false
	for _, d := range resp.Diagnostics.Errors() {
		if d.Summary() == "Update not supported" {
			found = true
		}
	}
	if !found {
		t.Error("Expected 'Update not supported' error diagnostic")
	}
}
