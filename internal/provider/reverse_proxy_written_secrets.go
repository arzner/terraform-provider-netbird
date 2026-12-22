// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// writtenSecretsKey is the private state key of a reverse proxy service's
// writtenSecrets.
const writtenSecretsKey = "written_secrets"

// writtenSecrets records, in the private state, the secret this provider
// last sent for each enabled password, pin and header auth (by canonical
// header name), as long as NetBird holds it enabled. It is the only proof of
// what NetBird holds: the plan's and the state's attributes are not, since a
// refresh, ignore_changes or a left-out version can set any of them.
// HeaderNames are the header auth names exactly as NetBird last answered
// them: Terraform stores strings normalized (NFC), NetBird keeps the bytes.
type writtenSecrets struct {
	Password    *writtenSecret           `json:"password,omitempty"`
	Pin         *writtenSecret           `json:"pin,omitempty"`
	Headers     map[string]writtenSecret `json:"headers,omitempty"`
	HeaderNames []string                 `json:"header_names,omitempty"`
}

// writtenSecret is one secret sent: a write-only one with the planned
// version (none when the plan had none), or a stored one by its SHA-256 (the
// stored value is in the state anyway).
type writtenSecret struct {
	Kind    string `json:"kind"`
	Version *int64 `json:"version,omitempty"`
	Stored  string `json:"stored,omitempty"`
}

const (
	writtenWriteOnly = "write_only"
	writtenStored    = "stored"
)

func writeOnlyWritten(version types.Int64) writtenSecret {
	w := writtenSecret{Kind: writtenWriteOnly}
	if !version.IsNull() && !version.IsUnknown() {
		v := version.ValueInt64()
		w.Version = &v
	}
	return w
}

func storedWritten(value string) writtenSecret {
	sum := sha256.Sum256([]byte(value))
	return writtenSecret{Kind: writtenStored, Stored: hex.EncodeToString(sum[:])}
}

func (w writtenSecret) equal(o writtenSecret) bool {
	if w.Kind != o.Kind || w.Stored != o.Stored || (w.Version == nil) != (o.Version == nil) {
		return false
	}
	return w.Version == nil || *w.Version == *o.Version
}

// loadWrittenSecrets reads the record from the private state. A state
// without one was written by a provider version from before the record
// (every write since sets it, an import an empty one), which sent every
// stored secret it planned: the state's stored secrets of enabled methods and
// header auths are taken as written, as that version did.
func loadWrittenSecrets(ctx context.Context, private interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}, prior types.Object) writtenSecrets {
	if b, d := private.GetKey(ctx, writtenSecretsKey); !d.HasError() && len(b) > 0 {
		var w writtenSecrets
		if json.Unmarshal(b, &w) == nil {
			if w.Headers == nil {
				w.Headers = map[string]writtenSecret{}
			}
			return w
		}
		// Unreadable: nothing is proven written.
		return writtenSecrets{Headers: map[string]writtenSecret{}}
	}
	w := writtenSecrets{Headers: map[string]writtenSecret{}}
	stored := func(method, name string) *writtenSecret {
		attrs := objectAttr(prior, method)
		enabled, _ := attrs["enabled"].(types.Bool)
		secret, _ := attrs[name].(types.String)
		if !enabled.Equal(types.BoolValue(true)) || !storedSecret(secret) {
			return nil
		}
		s := storedWritten(secret.ValueString())
		return &s
	}
	w.Password = stored("password_auth", "password")
	w.Pin = stored("pin_auth", "pin")
	var headers []ReverseProxyHeaderAuthModel
	if headerAuthModels(ctx, prior, &headers).HasError() {
		return w
	}
	repeated := repeatedHeaderNames(headers)
	for _, h := range headers {
		name := http.CanonicalHeaderKey(h.Header.ValueString())
		if h.Header.IsNull() || h.Header.IsUnknown() || !h.Enabled.Equal(types.BoolValue(true)) || !storedSecret(h.Value) || slices.Contains(repeated, name) {
			continue
		}
		w.Headers[name] = storedWritten(h.Value.ValueString())
	}
	return w
}

// storeWrittenSecrets writes the record to the private state; an empty one
// is written too, so a state from before the record can be told apart.
func storeWrittenSecrets(ctx context.Context, private interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}, w writtenSecrets) diag.Diagnostics {
	if len(w.Headers) == 0 {
		w.Headers = nil
	}
	b, err := json.Marshal(w)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Private state not written", "The record of the secrets sent could not be encoded: "+err.Error()) // not an API error: the provider's own record
		return diags
	}
	return private.SetKey(ctx, writtenSecretsKey, b)
}

// answeredHeaderNames are the header auth names of an answer, as NetBird
// keeps them.
func answeredHeaderNames(svc *api.Service) []string {
	var names []string
	if svc != nil && svc.Auth.HeaderAuths != nil {
		for _, h := range *svc.Auth.HeaderAuths {
			names = append(names, h.Header)
		}
	}
	return names
}

// readWrittenSecrets updates the record and the refreshed auth (auth, after
// preserveAuthSecrets) with the service as read (svc). A record whose method
// or header auth NetBird no longer holds enabled is dropped: what NetBird
// holds once it is enabled again was not sent by this provider. A method or
// header auth NetBird holds enabled without a record (enabled outside
// Terraform, imported) reads with no secret and no version, so the next plan
// shows the configured one being set rather than nothing, and sends it.
func readWrittenSecrets(ctx context.Context, svc *api.Service, auth types.Object, w writtenSecrets) (types.Object, writtenSecrets, diag.Diagnostics) {
	var diags diag.Diagnostics
	pwOn := svc.Auth.PasswordAuth != nil && svc.Auth.PasswordAuth.Enabled
	pinOn := svc.Auth.PinAuth != nil && svc.Auth.PinAuth.Enabled
	if !pwOn {
		w.Password = nil
	}
	if !pinOn {
		w.Pin = nil
	}
	count := map[string]int{}
	if svc.Auth.HeaderAuths != nil {
		for _, h := range *svc.Auth.HeaderAuths {
			if h.Enabled {
				count[http.CanonicalHeaderKey(h.Header)]++
			}
		}
	}
	for name := range w.Headers {
		if count[name] != 1 {
			delete(w.Headers, name)
		}
	}
	if auth.IsNull() || auth.IsUnknown() {
		return auth, w, diags
	}
	attrs := auth.Attributes()
	unset := func(method, name string, on bool, rec *writtenSecret, t types.ObjectType) {
		obj, ok := attrs[method].(types.Object)
		if !on || rec != nil || !ok || obj.IsNull() || obj.IsUnknown() {
			return
		}
		m := obj.Attributes()
		m[name] = types.StringNull()
		m[name+"_wo_version"] = types.Int64Null()
		v, d := types.ObjectValue(t.AttrTypes, m)
		diags.Append(d...)
		attrs[method] = v
	}
	unset("password_auth", "password", pwOn, w.Password, ReverseProxyPasswordAuthModel{}.TFType())
	unset("pin_auth", "pin", pinOn, w.Pin, ReverseProxyPinAuthModel{}.TFType())
	if list, ok := attrs["header_auths"].(types.List); ok && !list.IsNull() && !list.IsUnknown() {
		var rows []ReverseProxyHeaderAuthModel
		diags.Append(list.ElementsAs(ctx, &rows, false)...)
		for i, h := range rows {
			if _, ok := w.Headers[http.CanonicalHeaderKey(h.Header.ValueString())]; ok || !h.Enabled.Equal(types.BoolValue(true)) {
				continue
			}
			rows[i].Value = types.StringNull()
			rows[i].ValueWoVersion = types.Int64Null()
		}
		v, d := types.ListValueFrom(ctx, ReverseProxyHeaderAuthModel{}.TFType(), rows)
		diags.Append(d...)
		attrs["header_auths"] = v
	}
	out, d := types.ObjectValue(ReverseProxyServiceAuthModel{}.TFType().AttrTypes, attrs)
	diags.Append(d...)
	return out, w, diags
}

// planUnsentSecrets makes an update plan that would change nothing run when
// the configuration sets a write-only secret of an enabled method or header
// auth that the record does not hold at the planned version: NetBird may hold
// one set outside Terraform (a refresh reads such a secret's version as
// unset, so the plan changes it, unless ignore_changes keeps the version).
// meta is planned unknown, so the update runs and sends the secret; once it
// is recorded, the next plan is empty again.
func planUnsentSecrets(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if !resp.Plan.Raw.Equal(req.State.Raw) {
		return
	}
	var config, plan, prior types.Object
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("auth"), &config)...)
	resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("auth"), &plan)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("auth"), &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	unsent := unsentWriteOnlySecrets(ctx, config, plan, loadWrittenSecrets(ctx, req.Private, prior))
	if len(unsent) == 0 {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("meta"), types.ObjectUnknown(serviceMetaAttrTypes))...)
	for _, at := range unsent {
		resp.Diagnostics.AddAttributeWarning(at, "Write-only secret to be sent",
			"The provider has not sent the configured write-only secret of this enabled method or header auth at its planned version "+
				"(it was enabled outside Terraform, or imported), so NetBird may hold another one. The update sends it; meta shows as "+
				"known after apply for that only.")
	}
}

// unsentWriteOnlySecrets lists the enabled methods and header auths of the
// plan whose write-only secret the configuration sets while the record
// (written) does not hold it at the planned version.
func unsentWriteOnlySecrets(ctx context.Context, config, plan types.Object, written writtenSecrets) []path.Path {
	var out []path.Path
	for _, m := range []struct {
		method, name string
		rec          *writtenSecret
	}{{"password_auth", "password", written.Password}, {"pin_auth", "pin", written.Pin}} {
		planned, cfg := objectAttr(plan, m.method), objectAttr(config, m.method)
		enabled, _ := planned["enabled"].(types.Bool)
		stored, _ := planned[m.name].(types.String)
		version, _ := planned[m.name+"_wo_version"].(types.Int64)
		wo, _ := cfg[m.name+"_wo"].(types.String)
		if !enabled.Equal(types.BoolValue(true)) || storedSecret(stored) || wo.IsNull() || (m.rec != nil && m.rec.equal(writeOnlyWritten(version))) {
			continue
		}
		out = append(out, path.Root("auth").AtName(m.method))
	}
	var configured, planned []ReverseProxyHeaderAuthModel
	if headerAuthModels(ctx, config, &configured).HasError() || headerAuthModels(ctx, plan, &planned).HasError() {
		return out
	}
	for i, p := range planned {
		cfg, ok := headerByName(configured, p.Header)
		if !p.Enabled.Equal(types.BoolValue(true)) || storedSecret(p.Value) || !ok || cfg.ValueWo.IsNull() {
			continue
		}
		if rec, ok := written.Headers[http.CanonicalHeaderKey(p.Header.ValueString())]; ok && rec.equal(writeOnlyWritten(p.ValueWoVersion)) {
			continue
		}
		out = append(out, path.Root("auth").AtName("header_auths").AtListIndex(i))
	}
	return out
}
