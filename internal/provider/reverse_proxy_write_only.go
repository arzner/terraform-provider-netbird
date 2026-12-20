// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// reverseProxyWriteOnlySecrets puts the write-only secrets of the
// configuration (config, the auth object of the apply's configuration, which
// ignore_changes does not touch) into a create or update request built from
// the plan (plan). The plan and the state (prior, null on create) hold no
// write-only value, so the request carries "" for them, which on an update
// keeps the secret NetBird has: a password or pin while the method is
// enabled before and after the update, a header value by its canonical
// header name (preserveExistingAuthSecrets, v0.85.2 and v0.84.1).
//
// A write-only secret is sent where that keeps nothing or the wrong thing:
// on create, when NetBird holds none (live, the service as read just before
// the update, has the method or the header not enabled), and when its
// *_wo_version differs from the state's. Header auths are matched by
// canonical header name throughout: the configuration's to the plan's, and
// the plan's to the state's for the version. A method or header that is
// disabled carries no secret: NetBird hashes only enabled ones.
//
// What cannot be matched that way is refused rather than guessed, since
// ignore_changes can make the plan differ from the configuration: header
// names that repeat while a write-only value or a keep depends on them, a
// secret to send that the configuration does not hold for that name or
// method, and a stored secret the plan keeps while the configuration sets
// its write-only variant. No secret is quoted.
func reverseProxyWriteOnlySecrets(ctx context.Context, config, plan, prior types.Object, live *api.Service, req *api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	if req.Auth == nil || config.IsUnknown() || plan.IsNull() || plan.IsUnknown() {
		return diags
	}
	create := prior.IsNull() || prior.IsUnknown()
	auth := path.Root("auth")
	if pw := req.Auth.PasswordAuth; pw != nil && pw.Enabled {
		held := live != nil && live.Auth.PasswordAuth != nil && live.Auth.PasswordAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "password_auth", "password", create || !held, &diags); ok {
			pw.Password = secret
		}
	}
	if pin := req.Auth.PinAuth; pin != nil && pin.Enabled {
		held := live != nil && live.Auth.PinAuth != nil && live.Auth.PinAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "pin_auth", "pin", create || !held, &diags); ok {
			pin.Pin = secret
		}
	}
	if req.Auth.HeaderAuths == nil {
		return diags
	}
	var configured, planned, stored []ReverseProxyHeaderAuthModel
	diags.Append(headerAuthModels(ctx, config, &configured)...)
	diags.Append(headerAuthModels(ctx, plan, &planned)...)
	if !create {
		diags.Append(headerAuthModels(ctx, prior, &stored)...)
	}
	if diags.HasError() {
		return diags
	}
	headers := *req.Auth.HeaderAuths
	if len(headers) != len(planned) {
		return diags
	}
	if repeated := repeatedWriteOnlyHeaders(configured, planned); len(repeated) > 0 {
		diags.AddAttributeError(auth.AtName("header_auths"), "Header auth names repeat",
			fmt.Sprintf("More than one header auth has the name %s (header names are matched without regard to letter case) while one of them "+
				"is write-only or keeps its value. NetBird keeps header auth values by name, so it would give each of them the same value. "+
				"Give each header auth its own name. Nothing was changed.", strings.Join(repeated, ", ")))
		return diags
	}
	for i := range headers {
		h := &headers[i]
		p := planned[i]
		at := auth.AtName("header_auths").AtListIndex(i)
		cfg, found := headerByName(configured, p.Header)
		wo := types.StringNull()
		if found {
			wo = cfg.ValueWo
		}
		hasWo := !wo.IsNull() && !wo.IsUnknown()
		if !p.Value.IsNull() {
			if hasWo {
				diags.AddAttributeError(at.AtName("value"), "Stored secret kept",
					fmt.Sprintf("The configuration sets value_wo for the header auth %s, but the plan keeps its stored value, which ignore_changes on "+
						"auth.header_auths or an attribute above it does. The stored value would stay in the state. Remove it from ignore_changes. "+
						"Nothing was changed.", p.Header.ValueString()))
			}
			continue
		}
		if !h.Enabled {
			continue
		}
		send := create || !liveHeaderEnabled(live, h.Header)
		if !send {
			before, ok := headerByName(stored, p.Header)
			send = !ok || !p.ValueWoVersion.Equal(before.ValueWoVersion)
		}
		if !send {
			continue
		}
		if !hasWo {
			diags.AddAttributeError(at.AtName("value_wo"), "Write-only secret not matched",
				fmt.Sprintf("The update has to send the value of the header auth %s (its value_wo_version changed, or NetBird holds no value to keep), "+
					"but the configuration holds no value_wo for a header auth of that name: ignore_changes keeps another header list or name in the plan. "+
					"Remove the header auth from ignore_changes, or keep its name and version as they are. Nothing was changed.", p.Header.ValueString()))
			continue
		}
		h.Value = wo.ValueString()
	}
	return diags
}

// repeatedWriteOnlyHeaders returns the canonical header names that more
// than one planned header auth has while a write-only value or a keep
// depends on name matching: one of them is planned without a stored value,
// or a configured header auth of that name sets value_wo.
func repeatedWriteOnlyHeaders(configured, planned []ReverseProxyHeaderAuthModel) []string {
	count := map[string]int{}
	byName := map[string]bool{}
	for _, list := range [][]ReverseProxyHeaderAuthModel{planned, configured} {
		seen := map[string]int{}
		for _, h := range list {
			if h.Header.IsNull() || h.Header.IsUnknown() {
				continue
			}
			name := http.CanonicalHeaderKey(h.Header.ValueString())
			seen[name]++
			if seen[name] > count[name] {
				count[name] = seen[name]
			}
			if h.Value.IsNull() || (!h.ValueWo.IsNull() && !h.ValueWo.IsUnknown()) {
				byName[name] = true
			}
		}
	}
	var out []string
	for name, n := range count {
		if n > 1 && byName[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// writeOnlyMethodSecret returns the write-only secret of a password or pin
// auth (method, with the attribute name), and whether to send it: when
// sendAnyway, otherwise when the version changed. A stored secret in the
// plan is sent as it is, not replaced; one the plan keeps while the
// configuration sets the write-only variant is refused, and so is a version
// change without the write-only secret to send.
func writeOnlyMethodSecret(config, plan, prior types.Object, method, name string, sendAnyway bool, diags *diag.Diagnostics) (string, bool) {
	planned := objectAttr(plan, method)
	if planned == nil {
		return "", false
	}
	at := path.Root("auth").AtName(method)
	var wo types.String
	if cfg := objectAttr(config, method); cfg != nil {
		wo, _ = cfg[name+"_wo"].(types.String)
	}
	hasWo := !wo.IsNull() && !wo.IsUnknown()
	stored, _ := planned[name].(types.String)
	if !stored.IsNull() {
		if hasWo {
			diags.AddAttributeError(at.AtName(name), "Stored secret kept",
				fmt.Sprintf("The configuration sets %[1]s_wo, but the plan keeps the stored %[1]s, which ignore_changes on %[1]s or an attribute above it does. "+
					"The stored value would stay in the state. Remove it from ignore_changes. Nothing was changed.", name))
		}
		return "", false
	}
	version, _ := planned[name+"_wo_version"].(types.Int64)
	var before types.Int64
	if p := objectAttr(prior, method); p != nil {
		before, _ = p[name+"_wo_version"].(types.Int64)
	}
	changed := !version.Equal(before)
	if !hasWo {
		if changed && !version.IsNull() {
			diags.AddAttributeError(at.AtName(name+"_wo"), "Write-only secret not matched",
				fmt.Sprintf("%[1]s_wo_version changed, but the configuration holds no %[1]s_wo to send: ignore_changes keeps another value in the plan. "+
					"Nothing was changed.", name))
		}
		return "", false
	}
	if !sendAnyway && !changed {
		return "", false
	}
	return wo.ValueString(), true
}

// objectAttr returns the attributes of the object attribute name of auth, or
// nil when either is null or unknown.
func objectAttr(auth types.Object, name string) map[string]attr.Value {
	if auth.IsNull() || auth.IsUnknown() {
		return nil
	}
	obj, ok := auth.Attributes()[name].(types.Object)
	if !ok || obj.IsNull() || obj.IsUnknown() {
		return nil
	}
	return obj.Attributes()
}

func headerAuthModels(ctx context.Context, auth types.Object, out *[]ReverseProxyHeaderAuthModel) diag.Diagnostics {
	if auth.IsNull() || auth.IsUnknown() {
		return nil
	}
	list, ok := auth.Attributes()["header_auths"].(types.List)
	if !ok || list.IsNull() || list.IsUnknown() {
		return nil
	}
	return list.ElementsAs(ctx, out, false)
}

func sameHeaderName(a, b types.String) bool {
	return !a.IsNull() && !a.IsUnknown() && !b.IsNull() && !b.IsUnknown() &&
		http.CanonicalHeaderKey(a.ValueString()) == http.CanonicalHeaderKey(b.ValueString())
}

func headerByName(headers []ReverseProxyHeaderAuthModel, name types.String) (ReverseProxyHeaderAuthModel, bool) {
	for _, h := range headers {
		if sameHeaderName(h.Header, name) {
			return h, true
		}
	}
	return ReverseProxyHeaderAuthModel{}, false
}

// liveHeaderEnabled reports whether the service holds an enabled header auth
// of that canonical name, whose value NetBird keeps.
func liveHeaderEnabled(live *api.Service, name string) bool {
	if live == nil || live.Auth.HeaderAuths == nil {
		return false
	}
	for _, h := range *live.Auth.HeaderAuths {
		if h.Enabled && http.CanonicalHeaderKey(h.Header) == http.CanonicalHeaderKey(name) {
			return true
		}
	}
	return false
}

// refuseReverseProxyStoredKept is refuseStoredKept for the secrets of a
// reverse proxy service: the password, the pin and each header auth value.
func refuseReverseProxyStoredKept(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan, headers int, diags *diag.Diagnostics) {
	auth := path.Root("auth")
	for _, m := range []struct{ method, name string }{{"password_auth", "password"}, {"pin_auth", "pin"}} {
		at := auth.AtName(m.method)
		refuseStoredKept(ctx, config, plan, at.AtName(m.name), at.AtName(m.name+"_wo"), diags)
	}
	for i := range headers {
		at := auth.AtName("header_auths").AtListIndex(i)
		refuseStoredKept(ctx, config, plan, at.AtName("value"), at.AtName("value_wo"), diags)
	}
}

// withoutWriteOnlyAttrs drops the write-only attributes and their versions
// (names ending in _wo or _wo_version) from an object at any depth: the data
// source reads the resource's auth without them.
func withoutWriteOnlyAttrs(v attr.Value) (attr.Value, diag.Diagnostics) {
	var diags diag.Diagnostics
	switch val := v.(type) {
	case types.Object:
		attrTypes := map[string]attr.Type{}
		for name, t := range val.AttributeTypes(context.Background()) {
			if writeOnlyName(name) {
				continue
			}
			attrTypes[name] = withoutWriteOnlyType(t)
		}
		if val.IsNull() {
			return types.ObjectNull(attrTypes), diags
		}
		if val.IsUnknown() {
			return types.ObjectUnknown(attrTypes), diags
		}
		attrs := map[string]attr.Value{}
		for name, a := range val.Attributes() {
			if writeOnlyName(name) {
				continue
			}
			stripped, d := withoutWriteOnlyAttrs(a)
			diags.Append(d...)
			attrs[name] = stripped
		}
		obj, d := types.ObjectValue(attrTypes, attrs)
		diags.Append(d...)
		return obj, diags
	case types.List:
		elemType := withoutWriteOnlyType(val.ElementType(context.Background()))
		if val.IsNull() {
			return types.ListNull(elemType), diags
		}
		if val.IsUnknown() {
			return types.ListUnknown(elemType), diags
		}
		var elems []attr.Value
		for _, e := range val.Elements() {
			stripped, d := withoutWriteOnlyAttrs(e)
			diags.Append(d...)
			elems = append(elems, stripped)
		}
		list, d := types.ListValue(elemType, elems)
		diags.Append(d...)
		return list, diags
	}
	return v, diags
}

func withoutWriteOnlyType(t attr.Type) attr.Type {
	switch typ := t.(type) {
	case types.ObjectType:
		attrTypes := map[string]attr.Type{}
		for name, at := range typ.AttrTypes {
			if !writeOnlyName(name) {
				attrTypes[name] = withoutWriteOnlyType(at)
			}
		}
		return types.ObjectType{AttrTypes: attrTypes}
	case types.ListType:
		return types.ListType{ElemType: withoutWriteOnlyType(typ.ElemType)}
	}
	return t
}

func writeOnlyName(name string) bool {
	return strings.HasSuffix(name, "_wo") || strings.HasSuffix(name, "_wo_version")
}

// headerAuthRepeatProblems refuses, at plan, header auths whose canonical
// names repeat while one of them is write-only: NetBird keeps header auth
// values by name, so an update would give each of them the same value.
// Stored values are sent with every update and kept apart.
func headerAuthRepeatProblems(ctx context.Context, auth types.Object) diag.Diagnostics {
	var configured []ReverseProxyHeaderAuthModel
	diags := headerAuthModels(ctx, auth, &configured)
	if diags.HasError() {
		return diags
	}
	if repeated := repeatedWriteOnlyHeaders(configured, nil); len(repeated) > 0 {
		diags.AddAttributeError(path.Root("auth").AtName("header_auths"), "Header auth names repeat",
			fmt.Sprintf("More than one header auth has the name %s (header names are matched without regard to letter case) while one of them "+
				"is write-only. NetBird keeps header auth values by name, so an update would give each of them the same value. "+
				"Give each header auth its own name.", strings.Join(repeated, ", ")))
	}
	return diags
}
