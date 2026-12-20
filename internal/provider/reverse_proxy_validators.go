package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The checks of netbird_reverse_proxy_service that every mode shares. They
// run on the configuration as written (schema validators, ValidateConfig):
// a replacement plans its new service from it, and values ignore_changes
// keeps from state were accepted by the server already.

// nonNegativeDuration accepts a Go duration of zero or more, as NetBird
// parses request_timeout and session_idle_timeout (targetOptionsFromAPI) and
// refuses a negative one in every mode (validateTargetOptions,
// validateL4Target, v0.85.2).
type nonNegativeDuration struct{}

func (nonNegativeDuration) Description(context.Context) string {
	return "must be a Go duration (e.g. \"30s\") that is not negative"
}

func (v nonNegativeDuration) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (nonNegativeDuration) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	d, err := time.ParseDuration(req.ConfigValue.ValueString())
	switch {
	case err != nil:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid duration",
			"NetBird expects a Go duration such as \"30s\" or \"2m\".")
	case d < 0:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid duration", "NetBird refuses a negative duration.")
	}
}

// maskedPrefix accepts a CIDR prefix of either family without host bits, as
// NetBird requires for access restrictions (validateCIDRList, v0.85.2).
type maskedPrefix struct{}

func (maskedPrefix) Description(context.Context) string {
	return "must be a CIDR prefix without host bits"
}

func (v maskedPrefix) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (maskedPrefix) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid network range", fmt.Sprintf("%q is not a CIDR prefix.", value))
		return
	}
	if prefix != prefix.Masked() {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid network range",
			fmt.Sprintf("%q has host bits set; NetBird refuses it. Write %q.", value, prefix.Masked().String()))
	}
}

// countryCode accepts a country code NetBird takes (normalizeCountryList,
// v0.85.2 and v0.84.1): 2 bytes, and still 2 bytes once upper-cased.
// NetBird checks the length, upper-cases the code in place and validates the
// service again before it stores it (Manager.CreateService), so a code whose
// upper case has another length, such as "ı" (2 bytes) to "I" (1 byte), is
// refused only then. Not restricted to ASCII: NetBird does not do that
// either, and a stricter check would refuse what it stores.
type countryCode struct{}

func (countryCode) Description(context.Context) string {
	return "must be a 2-byte country code, also in upper case"
}

func (v countryCode) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (countryCode) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	if len(value) != 2 || len(strings.ToUpper(value)) != 2 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid country code",
			fmt.Sprintf("%q is not a 2-letter ISO 3166-1 alpha-2 code as NetBird reads it: 2 bytes, also once upper-cased.", value))
	}
}

// customHeadersValidator refuses custom headers NetBird refuses in every
// mode: HTTP refuses these names and values (validateCustomHeaders), every L4
// mode any custom header. It checks the configuration as written, so a map
// that ignore_changes merges from stored and configured keys is not taken
// for one; Update checks the map it would send.
type customHeadersValidator struct{}

func (customHeadersValidator) Description(context.Context) string {
	return "must hold headers NetBird accepts"
}

func (v customHeadersValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (customHeadersValidator) ValidateMap(_ context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if problem := customHeadersProblem(req.ConfigValue); problem != "" {
		resp.Diagnostics.Append(customHeaderNotUsable(req.Path, problem))
	}
}

// customHeaderNotUsable names the problem, never a header: the attribute is
// sensitive.
func customHeaderNotUsable(at path.Path, problem string) diag.Diagnostic {
	return diag.NewAttributeErrorDiagnostic(at, "Custom header not usable",
		fmt.Sprintf("NetBird refuses a custom header of this target: %s.", problem))
}

// requestHeaderProblems is the custom header check on the targets an update
// request carries, which may merge stored and configured headers
// (ignore_changes on one key).
func requestHeaderProblems(req api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	for i, t := range sentTargets(req) {
		if t.Options == nil || t.Options.CustomHeaders == nil {
			continue
		}
		elements := map[string]attr.Value{}
		for k, v := range *t.Options.CustomHeaders {
			elements[k] = types.StringValue(v)
		}
		headers, d := types.MapValue(types.StringType, elements)
		diags.Append(d...)
		if problem := customHeadersProblem(headers); problem != "" {
			diags.Append(customHeaderNotUsable(path.Root("targets").AtListIndex(i).AtName("options").AtName("custom_headers"), problem))
		}
	}
	return diags
}

// headerAuthProblems refuses an enabled header auth that NetBird refuses in
// every mode (validateHeaderAuths, v0.85.2): a missing, invalid, hop-by-hop,
// proxy-managed or Host header name, or a value longer than 4096 bytes. A
// disabled one is not checked, nor a value not known yet. Neither name nor
// value is repeated.
func headerAuthProblems(auth types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	if auth.IsNull() || auth.IsUnknown() {
		return diags
	}
	list, ok := auth.Attributes()["header_auths"].(types.List)
	if !ok || list.IsNull() || list.IsUnknown() {
		return diags
	}
	for i, e := range list.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() || !knownTrue(obj, "enabled") {
			continue
		}
		at := path.Root("auth").AtName("header_auths").AtListIndex(i)
		attrs := obj.Attributes()
		if header, ok := attrs["header"].(types.String); ok && !header.IsNull() && !header.IsUnknown() {
			if problem := headerAuthNameProblem(header.ValueString()); problem != "" {
				diags.AddAttributeError(at.AtName("header"), "Header auth not usable",
					fmt.Sprintf("NetBird refuses this header auth: %s.", problem))
			}
		}
		if value, ok := attrs["value"].(types.String); ok && !value.IsNull() && !value.IsUnknown() && len(value.ValueString()) > maxCustomHeaderValLen {
			diags.AddAttributeError(at.AtName("value"), "Header auth not usable",
				fmt.Sprintf("NetBird refuses a header auth value longer than %d bytes.", maxCustomHeaderValLen))
		}
	}
	return diags
}

func headerAuthNameProblem(name string) string {
	switch {
	case name == "":
		return "the header name is empty"
	case !customHeaderNameRe.MatchString(name):
		return "the header name is not a valid HTTP header name"
	}
	if why, refused := refusedCustomHeaders[http.CanonicalHeaderKey(name)]; refused {
		return fmt.Sprintf("the header is %s", strings.TrimSuffix(why, "; use pass_host_header"))
	}
	return ""
}

// headerAuthValueMissing refuses an enabled header auth whose configured
// value is empty on a new service: NetBird requires one on create and only
// keeps the stored one on an update (validateHeaderAuthValues, v0.85.2).
func headerAuthValueMissing(auth types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	if auth.IsNull() || auth.IsUnknown() {
		return diags
	}
	list, ok := auth.Attributes()["header_auths"].(types.List)
	if !ok || list.IsNull() || list.IsUnknown() {
		return diags
	}
	for i, e := range list.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() || !knownTrue(obj, "enabled") {
			continue
		}
		if value, ok := obj.Attributes()["value"].(types.String); ok && value.Equal(types.StringValue("")) {
			diags.AddAttributeError(path.Root("auth").AtName("header_auths").AtListIndex(i).AtName("value"), "Header auth value required",
				"NetBird needs a value for an enabled header auth of a new service.")
		}
	}
	return diags
}

// lookedUpHostProblems refuses a configured host on a peer, host or domain
// target. NetBird replaces it with the address it looks up (the peer's IP,
// the resource's address or domain) before it answers or maps the service,
// in every mode and also with direct_upstream (replaceHostByLookup, v0.85.2
// and v0.84.1), so it is never used. A target type not known yet is not
// judged.
func lookedUpHostProblems(targets types.List) diag.Diagnostics {
	var diags diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() {
		return diags
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		host, _ := attrs["host"].(types.String)
		if targetType.IsNull() || targetType.IsUnknown() || host.IsNull() || host.IsUnknown() || !serverResolvesHost(targetType.ValueString()) {
			continue
		}
		diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("host"), "Host not used",
			fmt.Sprintf("NetBird replaces the host of a %s target with the address it looks up, %s, in every mode and also with "+
				"direct_upstream, so a configured host is never used. Remove host; the state shows the address NetBird uses.",
				targetType.ValueString(), lookedUpFrom(targetType.ValueString())))
	}
	return diags
}

func lookedUpFrom(targetType string) string {
	switch targetType {
	case "peer":
		return "the peer's NetBird IP"
	case "host":
		return "the network resource's address"
	}
	return "the network resource's domain"
}

// noTargetTypeTakesHost refuses a known host on a target whose target_type is
// not known at plan time when no type takes it: a peer, host or domain
// target takes no host (lookedUpHostProblems), so only a subnet target
// could, in one of modes, the modes the service may have (as noModeAccepts
// does for an unknown mode). While one takes it the plan goes on, and the
// create or update checks the type known by then.
func noTargetTypeTakesHost(targets types.List, modes []string) diag.Diagnostics {
	var diags diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() {
		return diags
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		host, _ := attrs["host"].(types.String)
		if !targetType.IsUnknown() || host.IsNull() || host.IsUnknown() {
			continue
		}
		direct := 0
		if opts, ok := attrs["options"].(types.Object); ok {
			direct = directUpstreamOf(opts)
		}
		var refused []string
		for _, mode := range modes {
			problem := hostProblem(mode, "subnet", host.ValueString(), direct)
			if problem == "" {
				refused = nil
				break
			}
			refused = append(refused, fmt.Sprintf("%s: %s", mode, problem))
		}
		if refused == nil {
			continue
		}
		diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("host"), "No target type takes this host",
			"target_type is not known at plan time, and no type takes this host: a peer, host or domain target takes no host, "+
				"as NetBird uses the address it looks up, and a subnet target refuses this one ("+strings.Join(refused, "; ")+
				"). The create or update would fail, for a replacement after the current service is deleted.")
	}
	return diags
}

// hostKeptFromAnotherTarget warns about a host of a peer, host or domain
// target that is planned known while the target is not the current one at
// that index: only ignore_changes can keep it (the configuration takes no
// host there), and NetBird answers with the new target's address. A plan
// against the current service may be the first one of a -replace, whose
// new service takes the configuration as written, so it is a warning, and
// Update refuses the write (keptHostProblems).
func hostKeptFromAnotherTarget(targets types.List, existing []ReverseProxyServiceTargetModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() {
		return diags
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() || i >= len(existing) {
			continue
		}
		attrs := obj.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		targetID, _ := attrs["target_id"].(types.String)
		host, _ := attrs["host"].(types.String)
		if targetType.IsUnknown() || host.IsNull() || host.IsUnknown() || !serverResolvesHost(targetType.ValueString()) {
			continue
		}
		if targetType.Equal(existing[i].TargetType) && targetID.Equal(existing[i].TargetId) {
			continue
		}
		diags.AddAttributeWarning(path.Root("targets").AtListIndex(i).AtName("host"), "Host kept from another target",
			"This host is the one NetBird uses for the current target at this index, kept by ignore_changes, but the target "+
				"changes, and NetBird uses the address it looks up for the new one. An in-place update stops before sending the "+
				"update: remove this host from ignore_changes. A replacement creates the service from the configuration as written.")
	}
	return diags
}

// keptHostProblems refuses, before an update is sent, a host the plan holds
// for a peer, host or domain target that NetBird does not use for that
// target now (live): NetBird answers with the address it looks up, which
// would contradict the plan after the write. Only ignore_changes puts such a
// host in the plan.
func keptHostProblems(targets types.List, live *api.Service) diag.Diagnostics {
	var diags diag.Diagnostics
	if targets.IsNull() || targets.IsUnknown() || live == nil {
		return diags
	}
	for i, e := range targets.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		attrs := obj.Attributes()
		targetType, _ := attrs["target_type"].(types.String)
		targetID, _ := attrs["target_id"].(types.String)
		host, _ := attrs["host"].(types.String)
		if targetType.IsUnknown() || host.IsNull() || host.IsUnknown() || !serverResolvesHost(targetType.ValueString()) {
			continue
		}
		used := false
		for _, t := range live.Targets {
			if t.TargetId == targetID.ValueString() && string(t.TargetType) == targetType.ValueString() &&
				t.Host != nil && *t.Host == host.ValueString() {
				used = true
				break
			}
		}
		if !used {
			diags.AddAttributeError(path.Root("targets").AtListIndex(i).AtName("host"), "Host kept from another target",
				"The plan holds a host for this target that NetBird does not use for it: it uses the address it looks up, so "+
					"the update would contradict the plan. The host is kept by ignore_changes from another target or an earlier "+
					"address. Nothing was changed; remove this host from ignore_changes.")
		}
	}
	return diags
}
