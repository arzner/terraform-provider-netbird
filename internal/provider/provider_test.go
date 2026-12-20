// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

func valPtr[T any](s T) *T {
	return &s
}

// TestProviderUserAgent verifies that the provider sends the correct User-Agent header.
func TestProviderUserAgent(t *testing.T) {
	var capturedUserAgent string
	expectedVersion := "1.2.3"
	expectedTerraformVersion := "1.5.0"
	expectedUserAgent := fmt.Sprintf("terraform-provider-netbird/%s Terraform/%s", expectedVersion, expectedTerraformVersion)

	// Create a test HTTP server that captures the User-Agent header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUserAgent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"id":"acc-1"}]`))
	}))
	defer server.Close()

	clearConnectionEnv(t, nil)
	t.Setenv("NB_MANAGEMENT_URL", server.URL)
	t.Setenv("NB_PAT", "test-token")
	t.Setenv("NB_ACCOUNT_ID", "") // the server knows only its stand-in account

	p, ok := New(expectedVersion)().(*NetBirdProvider)
	if !ok {
		t.Fatal("failed to cast to *NetBirdProvider")
	}

	schemaReq := provider.SchemaRequest{}
	schemaResp := provider.SchemaResponse{}
	p.Schema(context.Background(), schemaReq, &schemaResp)

	configValue := schemaResp.Schema.Type().TerraformType(context.Background())

	req := provider.ConfigureRequest{
		TerraformVersion: expectedTerraformVersion,
	}
	req.Config = tfsdk.Config{
		Raw: tftypes.NewValue(configValue, map[string]tftypes.Value{
			"management_url":  tftypes.NewValue(tftypes.String, nil),
			"token":           tftypes.NewValue(tftypes.String, nil),
			"tenant_account":  tftypes.NewValue(tftypes.String, nil),
			"account_id":      tftypes.NewValue(tftypes.String, nil),
			"request_timeout": tftypes.NewValue(tftypes.Number, nil),
			"max_retries":     tftypes.NewValue(tftypes.Number, nil),

			"bearer_token":         tftypes.NewValue(tftypes.String, nil),
			"ca_certificate":       tftypes.NewValue(tftypes.String, nil),
			"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, nil),
			"headers":              tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
		}),
		Schema: schemaResp.Schema,
	}

	resp := provider.ConfigureResponse{}
	p.Configure(context.Background(), req, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Failed to configure provider: %v", resp.Diagnostics.Errors())
	}

	client, ok := resp.ResourceData.(*netbird.Client)
	if !ok {
		t.Fatal("Failed to get client from provider response")
	}

	_, err := client.Accounts.List(context.Background())
	if err != nil {
		t.Fatalf("Failed to make request: %v", err)
	}

	if capturedUserAgent != expectedUserAgent {
		t.Errorf("User-Agent mismatch:\nExpected: %s\nGot:      %s", expectedUserAgent, capturedUserAgent)
	}
}

// TestConfigure_requestSettings checks where request_timeout and max_retries
// come from, through the startup check's request.
func TestConfigure_requestSettings(t *testing.T) {
	tests := map[string]struct {
		values    map[string]tftypes.Value
		env       map[string]string
		stall     bool
		wantErr   string // empty: Configure succeeds
		wantCalls int
	}{
		"default retries": {wantCalls: 2},
		"retries off through the environment": {
			env: map[string]string{"NB_MAX_RETRIES": "0"}, wantErr: "503", wantCalls: 1,
		},
		"provider block wins over the environment": {
			values: map[string]tftypes.Value{"max_retries": num(1)},
			env:    map[string]string{"NB_MAX_RETRIES": "0"}, wantCalls: 2,
		},
		"invalid max_retries in the environment": {
			env: map[string]string{"NB_MAX_RETRIES": "-1"}, wantErr: `NB_MAX_RETRIES must be a whole number from 0 to 100.`,
		},
		"invalid request_timeout in the environment": {
			env: map[string]string{"NB_REQUEST_TIMEOUT": "nbp_SECRET"}, wantErr: `NB_REQUEST_TIMEOUT must be a whole number from 1 to 86400.`,
		},
		"zero request_timeout in the environment": {
			env: map[string]string{"NB_REQUEST_TIMEOUT": "0"}, wantErr: "NB_REQUEST_TIMEOUT must be a whole number",
		},
		"request_timeout from the environment": {
			env: map[string]string{"NB_REQUEST_TIMEOUT": "1", "NB_MAX_RETRIES": "0"}, stall: true,
			wantErr: "the request timed out", wantCalls: 1,
		},
		"unknown max_retries counts as unset": {
			values: map[string]tftypes.Value{"max_retries": tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)},
			env:    map[string]string{"NB_MAX_RETRIES": "0"}, wantErr: "503", wantCalls: 1,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if tt.stall {
					<-r.Context().Done()
					return
				}
				if n == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"message":"unavailable","code":503}`))
					return
				}
				_, _ = w.Write([]byte(`[{"id":"acc-1"}]`))
			}))
			t.Cleanup(srv.Close)
			for _, name := range []string{"NB_ACCOUNT_ID", "NB_MAX_RETRIES", "NB_REQUEST_TIMEOUT"} {
				t.Setenv(name, "")
				if err := os.Unsetenv(name); err != nil {
					t.Fatal(err)
				}
			}
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			values := map[string]tftypes.Value{"management_url": str(srv.URL), "token": str("t")}
			for k, v := range tt.values {
				values[k] = v
			}
			resp := configureProvider(t, values)
			got := diagText(resp.Diagnostics)
			if tt.wantErr == "" && resp.Diagnostics.HasError() {
				t.Fatalf("Configure failed: %s", got)
			}
			if !strings.Contains(got, tt.wantErr) {
				t.Fatalf("Configure diagnostics %q do not contain %q", got, tt.wantErr)
			}
			if strings.Contains(got, "SECRET") {
				t.Errorf("the diagnostics quote the environment value: %s", got)
			}
			if n := calls.Load(); n != int32(tt.wantCalls) {
				t.Errorf("expected %d requests, found %d", tt.wantCalls, n)
			}
		})
	}
}
