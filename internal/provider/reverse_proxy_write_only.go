// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// reverseProxyWriteOnlySecrets puts the write-only secrets of the
// configuration (config, the auth object) into a create or update request
// built from the plan (plan). The plan and the state (prior, null on create)
// hold no write-only value, so the request carries "" for them, which on an
// update keeps the secret NetBird has: a password or pin while the method is
// enabled before and after the update, a header value by its canonical
// header name (preserveExistingAuthSecrets, v0.85.2 and v0.84.1).
//
// A write-only secret is sent where that keeps nothing or the wrong thing:
// on create, when NetBird holds none (live, the service as read just before
// the update, has the method or the header not enabled), and when its
// *_wo_version differs from the state's. A header's version is compared with
// the state's element of the same canonical header name, so a reordered list
// sends nothing. A method or header that is disabled carries no secret:
// NetBird hashes only enabled ones.
func reverseProxyWriteOnlySecrets(ctx context.Context, config, plan, prior types.Object, live *api.Service, req *api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	if req.Auth == nil || config.IsNull() || config.IsUnknown() || plan.IsNull() || plan.IsUnknown() {
		return diags
	}
	create := prior.IsNull() || prior.IsUnknown()
	if pw := req.Auth.PasswordAuth; pw != nil && pw.Enabled {
		held := live != nil && live.Auth.PasswordAuth != nil && live.Auth.PasswordAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "password_auth", "password", create || !held); ok {
			pw.Password = secret
		}
	}
	if pin := req.Auth.PinAuth; pin != nil && pin.Enabled {
		held := live != nil && live.Auth.PinAuth != nil && live.Auth.PinAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "pin_auth", "pin", create || !held); ok {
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
	for i := range headers {
		h := &headers[i]
		// The configuration's element at the plan's index, if it is the
		// same header: ignore_changes can keep another list in the plan.
		if !h.Enabled || i >= len(configured) || i >= len(planned) || !sameHeaderName(configured[i].Header, planned[i].Header) {
			continue
		}
		wo := configured[i].ValueWo
		if wo.IsNull() || wo.IsUnknown() || !planned[i].Value.IsNull() {
			continue
		}
		send := create || !liveHeaderEnabled(live, h.Header)
		if !send {
			before, found := headerByName(stored, planned[i].Header)
			send = !found || !planned[i].ValueWoVersion.Equal(before.ValueWoVersion)
		}
		if send {
			h.Value = wo.ValueString()
		}
	}
	return diags
}

// writeOnlyMethodSecret returns the write-only secret of a password or pin
// auth (method, with the attribute name), and whether to send it: always
// when sendAnyway, otherwise when the version changed. A stored secret in
// the plan is sent as it is, not replaced.
func writeOnlyMethodSecret(config, plan, prior types.Object, method, name string, sendAnyway bool) (string, bool) {
	cfg := objectAttr(config, method)
	planned := objectAttr(plan, method)
	if cfg == nil || planned == nil {
		return "", false
	}
	wo, _ := cfg[name+"_wo"].(types.String)
	stored, _ := planned[name].(types.String)
	if wo.IsNull() || wo.IsUnknown() || !stored.IsNull() {
		return "", false
	}
	if !sendAnyway {
		version, _ := planned[name+"_wo_version"].(types.Int64)
		var before types.Int64
		if p := objectAttr(prior, method); p != nil {
			before, _ = p[name+"_wo_version"].(types.Int64)
		}
		if version.Equal(before) {
			return "", false
		}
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
