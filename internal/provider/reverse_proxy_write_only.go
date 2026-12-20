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
// A secret is sent where "" would keep nothing or the wrong thing. A method
// NetBird does not hold enabled (live, the service as read just before the
// update; none on create) gets a new secret: a stored one, or the
// write-only one with a changed version (any on create); enabling it with ""
// is refused. A held method sends its write-only secret when the version
// changed. A header auth sends its write-only value on create, when NetBird
// holds no enabled header of that name, and when its version changed.
// Header auths are matched by canonical header name throughout: the
// configuration's to the plan's, and the plan's to the state's for the
// version. A disabled method or header carries no write-only secret: NetBird
// hashes only enabled ones.
//
// What cannot be matched that way is refused rather than guessed, since
// ignore_changes can make the plan differ from the configuration: header
// names that repeat in the plan or on the server, a secret to send that the
// configuration does not hold for that header or method, and a stored
// secret the plan keeps while the configuration sets its write-only variant,
// enabled or not. An empty stored header value is the placeholder an import
// reads, not a stored secret. Diagnostics name list indices, never a value.
func reverseProxyWriteOnlySecrets(ctx context.Context, config, plan, prior types.Object, live *api.Service, req *api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	if req.Auth == nil || config.IsUnknown() || plan.IsNull() || plan.IsUnknown() {
		return diags
	}
	create := prior.IsNull() || prior.IsUnknown()
	auth := path.Root("auth")
	if pw := req.Auth.PasswordAuth; pw != nil {
		held := live != nil && live.Auth.PasswordAuth != nil && live.Auth.PasswordAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "password_auth", "password", pw.Enabled, held, &diags); ok {
			pw.Password = secret
		}
	}
	if pin := req.Auth.PinAuth; pin != nil {
		held := live != nil && live.Auth.PinAuth != nil && live.Auth.PinAuth.Enabled
		if secret, ok := writeOnlyMethodSecret(config, plan, prior, "pin_auth", "pin", pin.Enabled, held, &diags); ok {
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
	if d := headerRepeatProblems(planned, "the plan"); d.HasError() {
		diags.Append(d...)
		return diags
	}
	liveRepeated := map[string]bool{}
	if live != nil && live.Auth.HeaderAuths != nil {
		var liveHeaders []ReverseProxyHeaderAuthModel
		for _, h := range *live.Auth.HeaderAuths {
			liveHeaders = append(liveHeaders, ReverseProxyHeaderAuthModel{Header: types.StringValue(h.Header)})
		}
		for _, name := range repeatedHeaderNames(liveHeaders) {
			liveRepeated[name] = true
		}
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
		if storedSecret(p.Value) {
			if hasWo {
				diags.AddAttributeError(at.AtName("value"), "Stored secret kept",
					fmt.Sprintf("The configuration sets value_wo for auth.header_auths[%d], but the plan keeps its stored value, which ignore_changes on "+
						"auth.header_auths or an attribute above it does. The stored value would stay in the state. Remove it from ignore_changes. "+
						"Nothing was changed.", i))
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
			if liveRepeated[http.CanonicalHeaderKey(h.Header)] {
				diags.AddAttributeError(at, "Header auth names repeat",
					fmt.Sprintf("The service on the server has more than one header auth with the name of auth.header_auths[%d] (set outside Terraform), "+
						"so the value NetBird keeps for it may be another entry's. Set a new value: change value_wo_version, or set value. "+
						"Nothing was changed.", i))
			}
			continue
		}
		if !hasWo {
			diags.AddAttributeError(at.AtName("value_wo"), "Write-only secret not matched",
				fmt.Sprintf("The update has to send the value of auth.header_auths[%d] (its value_wo_version changed, or NetBird holds no value to keep), "+
					"but the configuration holds no value_wo for a header auth of that name: ignore_changes keeps another header list or name in the plan. "+
					"Remove the header auth from ignore_changes, or keep its name and version as they are. Nothing was changed.", i))
			continue
		}
		h.Value = wo.ValueString()
	}
	return diags
}

// storedSecret reports whether a planned stored secret is one: an empty
// value is what an import reads for a header value, and "" in a request
// keeps the live secret.
func storedSecret(v types.String) bool {
	return !v.IsNull() && !v.IsUnknown() && v.ValueString() != ""
}

// repeatedHeaderNames returns the canonical header names that more than one
// of the header auths has; a name not known yet counts as none.
func repeatedHeaderNames(headers []ReverseProxyHeaderAuthModel) []string {
	count := map[string]int{}
	for _, h := range headers {
		if h.Header.IsNull() || h.Header.IsUnknown() {
			continue
		}
		count[http.CanonicalHeaderKey(h.Header.ValueString())]++
	}
	var out []string
	for name, n := range count {
		if n > 1 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// headerRepeatProblems refuses header auths whose canonical names repeat,
// naming their indices (where: "the configuration" or "the plan"), never the
// names: NetBird keeps only the last nonempty value of a name, so the
// entries cannot be kept apart.
func headerRepeatProblems(headers []ReverseProxyHeaderAuthModel, where string) diag.Diagnostics {
	var diags diag.Diagnostics
	repeated := repeatedHeaderNames(headers)
	if len(repeated) == 0 {
		return diags
	}
	var indices []string
	for i, h := range headers {
		if !h.Header.IsNull() && !h.Header.IsUnknown() && slices.Contains(repeated, http.CanonicalHeaderKey(h.Header.ValueString())) {
			indices = append(indices, fmt.Sprint(i))
		}
	}
	diags.AddAttributeError(path.Root("auth").AtName("header_auths"), "Header auth names repeat",
		fmt.Sprintf("In %s, the header auths at the indices %s share a name (header names are matched without regard to letter case). "+
			"NetBird keeps only the last nonempty value of a name, so they cannot be told apart. Give each header auth its own name.",
			where, strings.Join(indices, ", ")))
	return diags
}

// writeOnlyMethodSecret returns the secret to put in the request for a
// password or pin auth (method, with the attribute name), and whether to
// put it there. A stored secret in the plan is sent as it is; one the plan
// keeps while the configuration sets the write-only variant is refused,
// enabled or not. A disabled method carries no write-only secret. An
// enabled one NetBird does not hold needs a new secret (methodNewSecret);
// a held one sends the write-only secret when the version changed, and is
// refused when it changed without one to send.
func writeOnlyMethodSecret(config, plan, prior types.Object, method, name string, enabled, held bool, diags *diag.Diagnostics) (string, bool) {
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
	if storedSecret(stored) {
		if hasWo {
			diags.AddAttributeError(at.AtName(name), "Stored secret kept",
				fmt.Sprintf("The configuration sets %[1]s_wo, but the plan keeps the stored %[1]s, which ignore_changes on %[1]s or an attribute above it does. "+
					"The stored value would stay in the state. Remove it from ignore_changes. Nothing was changed.", name))
		}
		return "", false
	}
	if !enabled {
		return "", false
	}
	version, _ := planned[name+"_wo_version"].(types.Int64)
	var before types.Int64
	beforeObj := objectAttr(prior, method)
	if beforeObj != nil {
		before, _ = beforeObj[name+"_wo_version"].(types.Int64)
	}
	changed := !version.Equal(before)
	if !held {
		if !hasWo || (beforeObj != nil && !changed) {
			diags.AddAttributeError(at, "New secret required", methodNewSecretText(name))
			return "", false
		}
		return wo.ValueString(), true
	}
	if !changed {
		return "", false
	}
	if !hasWo {
		if !version.IsNull() {
			diags.AddAttributeError(at.AtName(name+"_wo"), "Write-only secret not matched",
				fmt.Sprintf("%[1]s_wo_version changed, but the configuration holds no %[1]s_wo to send: ignore_changes keeps another value in the plan. "+
					"Nothing was changed.", name))
		}
		return "", false
	}
	return wo.ValueString(), true
}

func methodNewSecretText(name string) string {
	return fmt.Sprintf("The %[1]s method is enabled while NetBird holds no %[1]s for it: it hashes only the secrets of enabled methods, and an "+
		"empty %[1]s would enable it without one. Set %[1]s, or set %[1]s_wo and change %[1]s_wo_version.", name)
}

// methodEnableProblems refuses, at plan, a password or pin method that the
// plan enables while the state does not hold it enabled (or the service is
// new) without a new secret: a stored one, or a write-only one whose
// version changed (any write-only one where the state has no such method).
// config is the configuration's auth, plan the plan's, prior the state's.
func methodEnableProblems(config, plan, prior types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, m := range []struct{ method, name string }{{"password_auth", "password"}, {"pin_auth", "pin"}} {
		planned := objectAttr(plan, m.method)
		if planned == nil {
			continue
		}
		enabled, _ := planned["enabled"].(types.Bool)
		if !enabled.Equal(types.BoolValue(true)) {
			continue
		}
		before := objectAttr(prior, m.method)
		if before != nil {
			wasEnabled, _ := before["enabled"].(types.Bool)
			if !wasEnabled.Equal(types.BoolValue(false)) {
				continue
			}
		}
		stored, _ := planned[m.name].(types.String)
		if storedSecret(stored) || stored.IsUnknown() {
			continue
		}
		var wo types.String
		if cfg := objectAttr(config, m.method); cfg != nil {
			wo, _ = cfg[m.name+"_wo"].(types.String)
		}
		if !wo.IsNull() {
			version, _ := planned[m.name+"_wo_version"].(types.Int64)
			var beforeVersion types.Int64
			if before != nil {
				beforeVersion, _ = before[m.name+"_wo_version"].(types.Int64)
			}
			if before == nil || version.IsUnknown() || !version.Equal(beforeVersion) {
				continue
			}
		}
		diags.AddAttributeError(path.Root("auth").AtName(m.method), "New secret required", methodNewSecretText(m.name))
	}
	return diags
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
		// An empty value is what an import reads, not a stored secret.
		var planned types.String
		diags.Append(plan.GetAttribute(ctx, at.AtName("value"), &planned)...)
		if diags.HasError() || !storedSecret(planned) {
			continue
		}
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
// names repeat (headerRepeatProblems), in the configuration's auth (or the
// plan's: where says which).
func headerAuthRepeatProblems(ctx context.Context, auth types.Object, where ...string) diag.Diagnostics {
	var headers []ReverseProxyHeaderAuthModel
	diags := headerAuthModels(ctx, auth, &headers)
	if diags.HasError() {
		return diags
	}
	w := "the configuration"
	if len(where) > 0 {
		w = where[0]
	}
	diags.Append(headerRepeatProblems(headers, w)...)
	return diags
}
