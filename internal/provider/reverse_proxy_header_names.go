// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// answeredHeaderNamesKey is the private state key of a reverse proxy
// service's header auth names exactly as NetBird last answered them, in the
// order of the state's header auths. Terraform stores strings normalized
// (NFC), while NetBird keeps the bytes it was given, so the check for changes
// after the plan compares the server's names with these.
const answeredHeaderNamesKey = "header_names"

// storeAnsweredHeaderNames writes the header auth names of an answer (svc)
// to the private state.
func storeAnsweredHeaderNames(ctx context.Context, private interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}, svc *api.Service) diag.Diagnostics {
	names := []string{}
	if svc != nil && svc.Auth.HeaderAuths != nil {
		for _, h := range *svc.Auth.HeaderAuths {
			names = append(names, h.Header)
		}
	}
	b, _ := json.Marshal(names)
	return private.SetKey(ctx, answeredHeaderNamesKey, b)
}

// loadAnsweredHeaderNames reads the names storeAnsweredHeaderNames wrote; nil
// when there are none (a state from before them).
func loadAnsweredHeaderNames(ctx context.Context, private interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}) []string {
	b, d := private.GetKey(ctx, answeredHeaderNamesKey)
	if d.HasError() || len(b) == 0 {
		return nil
	}
	var names []string
	if json.Unmarshal(b, &names) != nil {
		return nil
	}
	return names
}
