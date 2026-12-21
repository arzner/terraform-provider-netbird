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
// A secret is sent where "" would keep nothing, and on a rotation. A
// rotation is a planned version that is known, set and differs from the
// state's (for a header, the state's header auth of the same canonical
// name): the plan decides, so ignore_changes on a version keeps the secret,
// and a version removed is no rotation. A method or header NetBird does not
// hold enabled (live, the service as read just before the update; none on
// create) needs a new secret: a stored one, or the write-only one (for a
// method the state has, with a changed version); enabling it with "" is
// refused. A disabled method or header carries no write-only secret: NetBird
// hashes only enabled ones. The secret itself comes from the configuration,
// the only place write-only values are.
//
// The plan holds a header auth's version by list position, and the state
// records the plan, so the configuration's header auths have to line up
// with the plan's: the same canonical name at every index. ignore_changes on
// header names (or above them) with a list reordered or renamed breaks that,
// and is refused while the configuration's list has a write-only value or
// version; without one, nothing is taken from it.
//
// These checks depend on the state and the live service, so they run here,
// before the update is sent, and not at plan: the first plan of a -replace
// is an update plan of the current service that the replacement never
// applies. Also refused: header names that repeat in the plan or on the
// server, and a stored secret the plan keeps while the configuration sets
// its write-only variant, enabled or not. An empty stored value is a
// placeholder (an import reads one), not a stored secret. Diagnostics name
// list indices, never a value.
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
	var configured, planned, stored []ReverseProxyHeaderAuthModel
	diags.Append(headerAuthModels(ctx, config, &configured)...)
	diags.Append(headerAuthModels(ctx, plan, &planned)...)
	if !create {
		diags.Append(headerAuthModels(ctx, prior, &stored)...)
	}
	if diags.HasError() {
		return diags
	}
	// First, before any header auth is sent as "": names that repeat on
	// the server (set outside Terraform). NetBird keeps the last nonempty
	// value of a name, which may be another entry's.
	if !create && live != nil && live.Auth.HeaderAuths != nil {
		var liveHeaders []ReverseProxyHeaderAuthModel
		for _, h := range *live.Auth.HeaderAuths {
			liveHeaders = append(liveHeaders, ReverseProxyHeaderAuthModel{Header: types.StringValue(h.Header)})
		}
		if len(repeatedHeaderNames(liveHeaders)) > 0 {
			diags.AddAttributeError(auth.AtName("header_auths"), "Header auth names repeat",
				"The service on the server has more than one header auth of the same name (set outside Terraform; names are matched "+
					"without regard to letter case), so the value NetBird keeps for a name may be another entry's. Remove the repeated "+
					"header auths on the server, then run plan again. Nothing was changed.")
			return diags
		}
	}
	// The two shapes an update's header auths may have: the plan follows
	// the configuration, or keeps the state's list unchanged (unchanged in
	// the configuration, or auth.header_auths ignored as a whole). Partial
	// ignore_changes inside the list mixes the state's leaves with the
	// configuration's by position, so write-only values and versions cannot
	// be matched to the plan.
	followsConfig := headersFollowConfig(configured, planned)
	if !create && !followsConfig && !objectListAttr(plan, "header_auths").Equal(objectListAttr(prior, "header_auths")) {
		diags.AddAttributeError(auth.AtName("header_auths"), "Header auths partly ignored",
			"ignore_changes on individual header_auths fields is not supported; ignore auth.header_auths as a whole or not at all. "+
				"The plan's header auths are neither the configuration's nor the state's, so their write-only values and versions "+
				"cannot be matched. Nothing was changed.")
		return diags
	}
	if req.Auth.HeaderAuths == nil {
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
	for i := range headers {
		h := &headers[i]
		p := planned[i]
		at := auth.AtName("header_auths").AtListIndex(i)
		// The configuration's write-only value of this element, when the
		// plan follows the configuration; a list kept from the state takes
		// nothing from it.
		wo := types.StringNull()
		if followsConfig {
			wo = configured[i].ValueWo
		}
		hasWo := !wo.IsNull() && !wo.IsUnknown()
		before, inState := headerByName(stored, p.Header)
		held := liveHeaderEnabled(live, h.Header)
		if storedSecret(p.Value) && !followsConfig {
			// The state's list kept (ignored as a whole): its stored value
			// would stay in the state while the configuration's header auth
			// of that name sets value_wo, enabled or not.
			if cfg, ok := headerByName(configured, p.Header); ok && !cfg.ValueWo.IsNull() {
				diags.AddAttributeError(at.AtName("value"), "Stored secret kept",
					fmt.Sprintf("The configuration sets value_wo for the header auth kept at auth.header_auths[%d], but the plan keeps its stored "+
						"value, which ignore_changes on auth.header_auths or an attribute above it does. The stored value would stay in the state. "+
						"Remove it from ignore_changes. Nothing was changed.", i))
				continue
			}
		}
		if !h.Enabled {
			// NetBird stores a disabled header's value in plaintext: it
			// carries none.
			h.Value = ""
			continue
		}
		// Only a header auth the state has enabled may be kept with "": one
		// that is new or enabled again may already be on the server with
		// another value (set after the plan), so it carries its own.
		priorEnabled := inState && before.Enabled.Equal(types.BoolValue(true))
		if storedSecret(p.Value) {
			// A stored value is sent only when it is new: on create, for a
			// header the state does not have enabled, or changed in the
			// configuration (the plan follows it). Otherwise "" keeps what
			// NetBird has, which may have been rotated outside Terraform
			// since the state's value was written.
			switch {
			case create:
			case !followsConfig:
				if !held {
					diags.AddAttributeError(at, "New secret required",
						fmt.Sprintf("auth.header_auths[%d] is kept enabled while NetBird holds no enabled header auth of its name, and the state's "+
							"value may be stale. Set its value in the configuration without ignore_changes. Nothing was changed.", i))
					continue
				}
				h.Value = ""
			case priorEnabled && held && before.Value.Equal(p.Value):
				h.Value = ""
			}
			continue
		}
		rotate := !p.ValueWoVersion.IsNull() && !p.ValueWoVersion.IsUnknown() && (!inState || !p.ValueWoVersion.Equal(before.ValueWoVersion))
		newSecret := func() {
			diags.AddAttributeError(at, "New secret required",
				fmt.Sprintf("auth.header_auths[%d] is new or enabled again, or NetBird holds no enabled header auth of its name, so it needs a "+
					"new value: set value, or set value_wo and change value_wo_version (set one on a new header auth). An empty value would "+
					"keep whatever value the server has, or enable it without one. Nothing was changed.", i))
		}
		switch writeOnlyDecision(create, priorEnabled, held, rotate, hasWo) {
		case secretKeep:
			continue
		case secretNew:
			newSecret()
			continue
		case secretUnmatched:
			diags.AddAttributeError(at.AtName("value_wo"), "Write-only secret not matched",
				fmt.Sprintf("The update has to send the value of auth.header_auths[%d] (its value_wo_version changed), but the configuration "+
					"holds no value_wo for it. Nothing was changed.", i))
			continue
		}
		h.Value = wo.ValueString()
	}
	return diags
}

// headersFollowConfig reports whether the plan's header auths are the
// configuration's: the same number, and at every index the same values of
// every attribute but the write-only value.
func headersFollowConfig(configured, planned []ReverseProxyHeaderAuthModel) bool {
	if len(configured) != len(planned) {
		return false
	}
	for i, c := range configured {
		p := planned[i]
		if !c.Enabled.Equal(p.Enabled) || !c.Header.Equal(p.Header) || !c.Value.Equal(p.Value) || !c.ValueWoVersion.Equal(p.ValueWoVersion) {
			return false
		}
	}
	return true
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
	if storedSecret(stored) && hasWo {
		diags.AddAttributeError(at.AtName(name), "Stored secret kept",
			fmt.Sprintf("The configuration sets %[1]s_wo, but the plan keeps the stored %[1]s, which ignore_changes on %[1]s or an attribute above it does. "+
				"The stored value would stay in the state. Remove it from ignore_changes. Nothing was changed.", name))
		return "", false
	}
	if !enabled {
		// NetBird stores a disabled method's secret in plaintext: it
		// carries none.
		return "", true
	}
	if storedSecret(stored) {
		return "", false
	}
	// A rotation: the planned version known, set and changed. A version
	// removed, or kept by ignore_changes, is none.
	version, _ := planned[name+"_wo_version"].(types.Int64)
	var before types.Int64
	var priorEnabled bool
	if beforeObj := objectAttr(prior, method); beforeObj != nil {
		before, _ = beforeObj[name+"_wo_version"].(types.Int64)
		wasEnabled, _ := beforeObj["enabled"].(types.Bool)
		priorEnabled = wasEnabled.Equal(types.BoolValue(true))
	}
	rotate := !version.IsNull() && !version.IsUnknown() && !version.Equal(before)
	create := prior.IsNull() || prior.IsUnknown()
	switch writeOnlyDecision(create, priorEnabled, held, rotate, hasWo) {
	case secretKeep:
		return "", false
	case secretNew:
		diags.AddAttributeError(at, "New secret required", methodNewSecretText(name))
		return "", false
	case secretUnmatched:
		diags.AddAttributeError(at.AtName(name+"_wo"), "Write-only secret not matched",
			fmt.Sprintf("%[1]s_wo_version changed, but the configuration holds no %[1]s_wo to send: ignore_changes keeps another value in the plan. "+
				"Nothing was changed.", name))
		return "", false
	}
	return wo.ValueString(), true
}

// secretAction is what an update does with an enabled password, pin or
// header auth that has no stored secret in the plan.
type secretAction int

const (
	secretSend      secretAction = iota // send the configured write-only secret
	secretKeep                          // send "": NetBird keeps the one it has
	secretNew                           // refuse: it needs a new secret
	secretUnmatched                     // refuse: a rotation without a configured secret
)

// writeOnlyDecision is the one rule for the write-only secret of a password,
// pin or header auth that is enabled in the plan. "" keeps NetBird's secret
// only for one the state has enabled (priorEnabled), with no rotation (a
// planned version set and different from the state's), while NetBird holds
// it enabled (held). One that is new or enabled again may already be on the
// server with a secret set after the plan, so it carries its own: a
// write-only one with a rotation, any set version where the state has none.
// A create sends the configured secret.
func writeOnlyDecision(create, priorEnabled, held, rotate, hasWo bool) secretAction {
	switch {
	case create && hasWo:
		return secretSend
	case create:
		return secretNew
	case priorEnabled && !rotate && held:
		return secretKeep
	case !rotate:
		// New or enabled again without a changed version, or no longer
		// held by NetBird.
		return secretNew
	case !hasWo:
		return secretUnmatched
	}
	return secretSend
}

func methodNewSecretText(name string) string {
	return fmt.Sprintf("The %[1]s method is new or enabled again, or NetBird holds no %[1]s for it, so it needs its own %[1]s: an empty one "+
		"would keep whatever the server holds (maybe set after the plan), or enable it without one. Set %[1]s, or set %[1]s_wo and change "+
		"%[1]s_wo_version (set one on a new method). Nothing was changed.", name)
}

// methodEnableProblems refuses, at plan, a password or pin method that a new
// service enables without a secret: a stored one, or a write-only one.
// NetBird hashes only the secrets of enabled methods and requires one on
// create. config is the configuration's auth, plan the plan's. An update
// checks this against the live service before it is sent
// (writeOnlyMethodSecret).
func methodEnableProblems(config, plan types.Object) diag.Diagnostics {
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
		stored, _ := planned[m.name].(types.String)
		if storedSecret(stored) || stored.IsUnknown() {
			continue
		}
		var wo types.String
		if cfg := objectAttr(config, m.method); cfg != nil {
			wo, _ = cfg[m.name+"_wo"].(types.String)
		}
		if !wo.IsNull() {
			continue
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

// headerAuthRepeatProblems refuses header auths of the configuration whose
// canonical names repeat (headerRepeatProblems). It depends on the
// configuration alone; names that repeat only once ignore_changes merges
// stored ones into the plan are refused before the update is sent.
//
// The elements are read one by one: one not known yet (from a value known
// only at apply) is skipped rather than converted, and counts as a name not
// known yet.
func headerAuthRepeatProblems(_ context.Context, auth types.Object) diag.Diagnostics {
	list := objectListAttr(auth, "header_auths")
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	headers := make([]ReverseProxyHeaderAuthModel, 0, len(list.Elements()))
	for _, e := range list.Elements() {
		name := types.StringUnknown()
		if obj, ok := e.(types.Object); ok && !obj.IsNull() && !obj.IsUnknown() {
			if header, ok := obj.Attributes()["header"].(types.String); ok {
				name = header
			}
		}
		headers = append(headers, ReverseProxyHeaderAuthModel{Header: name})
	}
	return headerRepeatProblems(headers, "the configuration")
}
