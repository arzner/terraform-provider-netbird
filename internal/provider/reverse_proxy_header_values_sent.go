// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// headerValuesSentKey is the private state key that records, for a reverse
// proxy service, which stored header auth value this provider version wrote
// under which name: for each header auth with a stored value, enabled or
// disabled, its name (headerKey) and the SHA-256 of the value, after a
// successful create or update. v0.2.0 restored stored values on refresh by
// position, so in a state it wrote, or refreshed (it keeps the private
// state), a stored value may sit under another header auth's name; a stored
// value the plan keeps through ignore_changes is sent only if it is the one
// recorded for its name. The values are in the state in plaintext already,
// so their hashes reveal nothing more. Write-only values are not recorded.
// A state without the key (written by v0.2.0, or the earlier "true" of this
// branch) confirms nothing.
const headerValuesSentKey = "header_values_sent"

// headerValueHashes maps a header name (headerKey) to the hex SHA-256 of the
// stored value written under it.
type headerValueHashes map[string]string

func headerValueHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// sentHeaderValues records the stored value of every header auth of the
// plan (enabled or disabled): the values the state holds after the write.
func sentHeaderValues(ctx context.Context, plan types.Object) (headerValueHashes, diag.Diagnostics) {
	var planned []ReverseProxyHeaderAuthModel
	if d := headerAuthModels(ctx, plan, &planned); d.HasError() {
		return nil, d
	}
	out := headerValueHashes{}
	for _, h := range planned {
		if storedSecret(h.Value) && !h.Header.IsNull() && !h.Header.IsUnknown() {
			out[headerKey(h.Header.ValueString())] = headerValueHash(h.Value.ValueString())
		}
	}
	return out, nil
}

// confirms reports whether value is the stored value recorded for name.
func (m headerValueHashes) confirms(name types.String, value types.String) bool {
	if name.IsNull() || name.IsUnknown() || !storedSecret(value) {
		return false
	}
	h, ok := m[headerKey(name.ValueString())]
	return ok && h == headerValueHash(value.ValueString())
}

// recordHeaderValuesSent saves the values a successful write sent.
func recordHeaderValuesSent(ctx context.Context, plan types.Object, private interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}) diag.Diagnostics {
	if isNilPrivate(private) {
		return nil
	}
	sent, d := sentHeaderValues(ctx, plan)
	if d.HasError() {
		return d
	}
	b, err := json.Marshal(sent)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Provider error", "cannot record the header auth values sent")
		return diags
	}
	return private.SetKey(ctx, headerValuesSentKey, b)
}

// headerValuesSent reads the recorded values; none when there is no record
// or it is not one (such as the earlier "true").
func headerValuesSent(ctx context.Context, private interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}) headerValueHashes {
	if isNilPrivate(private) {
		return nil
	}
	b, d := private.GetKey(ctx, headerValuesSentKey)
	if d.HasError() || len(b) == 0 {
		return nil
	}
	var out headerValueHashes
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}
