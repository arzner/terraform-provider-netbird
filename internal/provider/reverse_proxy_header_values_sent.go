// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// headerValuesSentKey is the private state key that marks a reverse proxy
// service whose stored header auth values this provider version confirmed:
// a create, or an update in which every planned stored value, of an enabled
// or a disabled header auth, was the configuration's for the same name (or
// the marker was already set). v0.2.0 restored the stored values on refresh by position, so
// in a state it wrote a stored value may sit under another header auth's
// name; with the marker, the state's stored values are the ones sent.
const headerValuesSentKey = "header_values_sent"

var headerValuesSent = []byte("true")

// markHeaderValuesSent sets the marker after a successful write.
func markHeaderValuesSent(ctx context.Context, private interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	return private.SetKey(ctx, headerValuesSentKey, headerValuesSent)
}

// headerValuesWereSent reports whether the marker is set.
func headerValuesWereSent(ctx context.Context, private interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}) bool {
	if isNilPrivate(private) {
		return false
	}
	b, d := private.GetKey(ctx, headerValuesSentKey)
	return !d.HasError() && bytes.Equal(b, headerValuesSent)
}

// headerValuesConfirmed reports whether every header auth of the plan that
// has a stored value, enabled or disabled, has the one the configuration
// sets for the same header name: only then may a write set the marker.
func headerValuesConfirmed(ctx context.Context, config, plan types.Object) bool {
	var configured, planned []ReverseProxyHeaderAuthModel
	if headerAuthModels(ctx, config, &configured).HasError() || headerAuthModels(ctx, plan, &planned).HasError() {
		return false
	}
	for _, p := range planned {
		if !storedSecret(p.Value) {
			continue
		}
		if cfg, ok := headerByName(configured, p.Header); !ok || !cfg.Value.Equal(p.Value) {
			return false
		}
	}
	return true
}
