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

// reverseProxyWriteOnlySecrets puts the secrets of a create or update
// request built from the plan (plan): the write-only ones of the
// configuration (config, the auth object of the apply's configuration, which
// ignore_changes does not touch), or "", which on an update keeps the secret
// NetBird has: a password or pin while the method is enabled before and
// after the update, a header value by its canonical header name
// (preserveExistingAuthSecrets, v0.85.2 and v0.84.1). It returns what the
// request writes (writtenSecrets), for the private state.
//
// What NetBird holds is never inferred from the plan or the state (prior,
// null on create): a refresh, ignore_changes or a left-out version can set
// any of their attributes. written, the private state's record of what this
// provider sent, decides (writeSecret): "" keeps a secret only when the
// record holds exactly the planned one (the same write-only version, or the
// same stored value) and NetBird still holds the method or header enabled
// (live, the service as read just before the update; none on create).
// Anything else sends the planned secret, or stops before the update with
// "New secret required" when there is none to send. A disabled method or
// header carries no secret: NetBird stores those in plaintext.
//
// The plan holds a header auth's version by list position, so the
// configuration's header auths have to line up with the plan's.
// ignore_changes on header names (or above them) with a list reordered or
// renamed breaks that, and is refused while the configuration's list has a
// write-only value or version; without one, nothing is taken from it.
//
// These checks depend on the state and the live service, so they run here,
// before the update is sent, and not at plan: the first plan of a -replace
// is an update plan of the current service that the replacement never
// applies. Also refused: header names that repeat in the plan or on the
// server, and a stored secret the plan keeps while the configuration sets
// its write-only variant, enabled or not. An empty stored value is a
// placeholder (an import reads one), not a stored secret. Diagnostics name
// list indices, never a value.
func reverseProxyWriteOnlySecrets(ctx context.Context, config, plan, prior types.Object, live *api.Service, written writtenSecrets, req *api.ServiceRequest) (writtenSecrets, diag.Diagnostics) {
	var diags diag.Diagnostics
	next := writtenSecrets{Headers: map[string]writtenSecret{}}
	if req.Auth == nil || config.IsUnknown() || plan.IsNull() || plan.IsUnknown() {
		return next, diags
	}
	create := prior.IsNull() || prior.IsUnknown()
	auth := path.Root("auth")
	if pw := req.Auth.PasswordAuth; pw != nil {
		held := live != nil && live.Auth.PasswordAuth != nil && live.Auth.PasswordAuth.Enabled
		if secret, rec, ok := writeOnlyMethodSecret(config, plan, prior, "password_auth", "password", pw.Enabled, held, written.Password, &diags); ok {
			pw.Password = secret
			next.Password = rec
		}
	}
	if pin := req.Auth.PinAuth; pin != nil {
		held := live != nil && live.Auth.PinAuth != nil && live.Auth.PinAuth.Enabled
		if secret, rec, ok := writeOnlyMethodSecret(config, plan, prior, "pin_auth", "pin", pin.Enabled, held, written.Pin, &diags); ok {
			pin.Pin = secret
			next.Pin = rec
		}
	}
	var configured, planned, stored []ReverseProxyHeaderAuthModel
	diags.Append(headerAuthModels(ctx, config, &configured)...)
	diags.Append(headerAuthModels(ctx, plan, &planned)...)
	if !create {
		diags.Append(headerAuthModels(ctx, prior, &stored)...)
	}
	if diags.HasError() {
		return next, diags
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
			return next, diags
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
		return next, diags
	}
	if req.Auth.HeaderAuths == nil {
		return next, diags
	}
	headers := *req.Auth.HeaderAuths
	if len(headers) != len(planned) {
		return next, diags
	}
	if d := headerRepeatProblems(planned, "the plan"); d.HasError() {
		diags.Append(d...)
		return next, diags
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
		name := http.CanonicalHeaderKey(h.Header)
		var rec *writtenSecret
		if w, ok := written.Headers[name]; ok {
			rec = &w
		}
		before, inState := headerByName(stored, p.Header)
		// A list kept from the state while the configuration's header auth
		// of that name sets value_wo (its version ignored, which looks the
		// same) is not one left out of the configuration.
		cfg, _ := headerByName(configured, p.Header)
		secret, sent, ok := writeSecret(secretWrite{
			create:       create,
			held:         liveHeaderEnabled(live, h.Header),
			priorEnabled: inState && before.Enabled.Equal(types.BoolValue(true)),
			stored:       p.Value,
			keepStored:   true,
			wo:           wo,
			configuredWo: !cfg.ValueWo.IsNull(),
			version:      p.ValueWoVersion,
			written:      rec,
		})
		if !ok {
			diags.AddAttributeError(at, "New secret required",
				fmt.Sprintf("auth.header_auths[%d] needs its value sent, but the configuration holds none to send: the provider has not sent "+
					"the planned one to NetBird (the header auth is new, was enabled again or outside Terraform, or its value_wo_version "+
					"changed), so an empty value would keep whatever value the server has, or enable it without one. Set value or "+
					"value_wo, without ignore_changes on it. Nothing was changed.", i))
			continue
		}
		h.Value = secret
		if sent != nil {
			next.Headers[name] = *sent
		}
	}
	return next, diags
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
// password or pin auth (method, with the attribute name), what NetBird holds
// for it after the write (nil for none), and whether to put it there. A
// stored secret the plan keeps while the configuration sets the write-only
// variant is refused, enabled or not. A disabled method carries no secret;
// an enabled one is decided by writeSecret, with a stored secret always sent
// as it is.
func writeOnlyMethodSecret(config, plan, prior types.Object, method, name string, enabled, held bool, written *writtenSecret, diags *diag.Diagnostics) (string, *writtenSecret, bool) {
	planned := objectAttr(plan, method)
	if planned == nil {
		return "", nil, false
	}
	at := path.Root("auth").AtName(method)
	var wo types.String
	if cfg := objectAttr(config, method); cfg != nil {
		wo, _ = cfg[name+"_wo"].(types.String)
	}
	stored, _ := planned[name].(types.String)
	if storedSecret(stored) && !wo.IsNull() {
		diags.AddAttributeError(at.AtName(name), "Stored secret kept",
			fmt.Sprintf("The configuration sets %[1]s_wo, but the plan keeps the stored %[1]s, which ignore_changes on %[1]s or an attribute above it does. "+
				"The stored value would stay in the state. Remove it from ignore_changes. Nothing was changed.", name))
		return "", nil, false
	}
	if !enabled {
		// NetBird stores a disabled method's secret in plaintext: it
		// carries none.
		return "", nil, true
	}
	version, _ := planned[name+"_wo_version"].(types.Int64)
	var priorEnabled bool
	if beforeObj := objectAttr(prior, method); beforeObj != nil {
		wasEnabled, _ := beforeObj["enabled"].(types.Bool)
		priorEnabled = wasEnabled.Equal(types.BoolValue(true))
	}
	secret, sent, ok := writeSecret(secretWrite{
		create:       prior.IsNull() || prior.IsUnknown(),
		held:         held,
		priorEnabled: priorEnabled,
		stored:       stored,
		wo:           wo,
		configuredWo: !wo.IsNull(),
		version:      version,
		written:      written,
	})
	if !ok {
		diags.AddAttributeError(at, "New secret required", methodNewSecretText(name))
		return "", nil, false
	}
	return secret, sent, true
}

// secretWrite is what decides the secret of an enabled password, pin or
// header auth in a request.
type secretWrite struct {
	create       bool
	held         bool         // NetBird holds it enabled (live, before the update)
	priorEnabled bool         // the state has it enabled
	stored       types.String // the planned stored secret
	keepStored   bool         // "" keeps an unchanged stored secret (a header value)
	wo           types.String // the configuration's write-only secret, where the plan follows it
	configuredWo bool         // the configuration sets a write-only secret for it
	version      types.Int64  // the planned write-only version
	written      *writtenSecret
}

// writeSecret is the one rule for the secret of a password, pin or header
// auth that is enabled in the request. It returns the secret to send ("" keeps
// NetBird's), what NetBird holds after the write, and false when a secret
// has to be sent and there is none.
//
// "" keeps NetBird's secret only on an update, while NetBird holds it
// enabled, and only when the private state's record (written) is exactly
// the planned secret: the same stored value (where keepStored allows it), or
// the write-only one with the same planned version. Otherwise the planned
// secret is sent: the stored one, or the configuration's write-only one,
// recorded with the planned version. Only a secret left out of the
// configuration entirely (no stored value, write-only value or version, as
// after an import) keeps NetBird's for one the state has enabled, as the
// configuration asks; there is nothing else to send.
func writeSecret(s secretWrite) (string, *writtenSecret, bool) {
	keep := func(w writtenSecret) bool { return !s.create && s.held && s.written != nil && s.written.equal(w) }
	if storedSecret(s.stored) {
		w := storedWritten(s.stored.ValueString())
		if s.keepStored && keep(w) {
			return "", &w, true
		}
		return s.stored.ValueString(), &w, true
	}
	w := writeOnlyWritten(s.version)
	switch {
	case keep(w):
		return "", &w, true
	case !s.wo.IsNull() && !s.wo.IsUnknown():
		return s.wo.ValueString(), &w, true
	case !s.create && s.version.IsNull() && !s.configuredWo && s.priorEnabled && s.held:
		return "", s.written, true
	}
	return "", nil, false
}

func methodNewSecretText(name string) string {
	return fmt.Sprintf("The %[1]s method needs its %[1]s sent, but the configuration holds none to send: the provider has not sent the "+
		"planned one to NetBird (the service or the method is new, the method was enabled again or outside Terraform, or %[1]s_wo_version "+
		"changed), so an empty one would keep whatever the server holds, or enable it without one. Set %[1]s, or %[1]s_wo with "+
		"%[1]s_wo_version, without ignore_changes on them. Nothing was changed.", name)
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
