// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testLegacyProvider serves the v0.2.0 provider, which the registry does not
// have, to the steps of a test that use the returned ExternalProviders. It
// skips the test unless NB_E2E_V020_PROVIDER_DIR names the directory of its
// binary, built locally. The binary is served from a filesystem mirror at
// the registry host the harness uses (TF_ACC_PROVIDER_HOST, which is
// registry.opentofu.org under OpenTofu), as arzner/netbird 0.2.0: a mirror,
// unlike dev_overrides, also answers the package query an init makes for a
// version constraint, which OpenTofu cannot resolve otherwise (#260). It
// sets TF_CLI_CONFIG_FILE, so a test that calls it is serial (see
// e2eSerialTests), and it is called before testE2E.
func testLegacyProvider(t *testing.T) map[string]resource.ExternalProvider {
	t.Helper()
	dir := os.Getenv("NB_E2E_V020_PROVIDER_DIR")
	if dir == "" {
		t.Skip("NB_E2E_V020_PROVIDER_DIR is not set")
	}
	host := os.Getenv("TF_ACC_PROVIDER_HOST")
	if host == "" {
		host = "registry.terraform.io"
	}
	source := host + "/arzner/netbird"
	bin, err := os.ReadFile(filepath.Join(dir, "terraform-provider-netbird"))
	if err != nil {
		t.Fatalf("NB_E2E_V020_PROVIDER_DIR holds no provider binary: %v", err)
	}
	mirror := t.TempDir()
	pkg := filepath.Join(mirror, host, "arzner", "netbird", "0.2.0", runtime.GOOS+"_"+runtime.GOARCH)
	if err := os.MkdirAll(pkg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "terraform-provider-netbird_v0.2.0"), bin, 0o700); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(t.TempDir(), "v020.tfrc")
	cfg := fmt.Sprintf("provider_installation {\n  filesystem_mirror {\n    path    = %q\n    include = [%q]\n  }\n  direct {\n    exclude = [%q]\n  }\n}\n", mirror, source, source)
	if err := os.WriteFile(rc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_CLI_CONFIG_FILE", rc)
	return map[string]resource.ExternalProvider{"netbird": {Source: source, VersionConstraint: "0.2.0"}}
}
