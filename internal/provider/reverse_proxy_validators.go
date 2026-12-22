package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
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
// NetBird checks the length, then upper-cases the code in place. It checks the
// service again before it stores it only when a target blocks or bypasses
// (validateTargetAccessControl, HasTargetAccessControl). So a code whose upper
// case has another length, such as "ı" (2 bytes) to "I" (1 byte), is stored
// as "I" when every target inherits, and refused (HTTP 422) when one blocks.
// The provider refuses it either way. Not restricted to ASCII: NetBird does not do that
// either, and a stricter check would refuse what it stores. A code not in
// upper case is refused too: NetBird stores and answers with its upper case,
// so the state would not hold what the configuration says (#222).
type countryCode struct{}

func (countryCode) Description(context.Context) string {
	return "must be a 2-byte country code in upper case"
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
		return
	}
	if upper := strings.ToUpper(value); upper != value {
		resp.Diagnostics.AddAttributeError(req.Path, "Country code not in upper case",
			fmt.Sprintf("NetBird stores country codes in upper case and answers with %q for %q. Write %q.", upper, value, upper))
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
		for _, name := range []string{"value", "value_wo"} {
			if value, ok := attrs[name].(types.String); ok && !value.IsNull() && !value.IsUnknown() && len(value.ValueString()) > maxCustomHeaderValLen {
				diags.AddAttributeError(at.AtName(name), "Header auth not usable",
					fmt.Sprintf("NetBird refuses a header auth value longer than %d bytes.", maxCustomHeaderValLen))
			}
		}
	}
	return diags
}

// requestHeaderAuthProblems is headerAuthProblems on the header auths a
// create or update sends: the plan's, with the write-only values put in.
// The update sends the configuration's list or the state's, both checked
// already; this keeps a header name NetBird would refuse, and quote in its
// answer, from ever being sent. Diagnostics name list indices only.
func requestHeaderAuthProblems(req api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	if req.Auth == nil || req.Auth.HeaderAuths == nil {
		return diags
	}
	for i, h := range *req.Auth.HeaderAuths {
		if !h.Enabled {
			continue
		}
		at := path.Root("auth").AtName("header_auths").AtListIndex(i)
		if problem := headerAuthNameProblem(h.Header); problem != "" {
			diags.AddAttributeError(at.AtName("header"), "Header auth not usable",
				fmt.Sprintf("NetBird refuses the header auth at index %d as the request sends it (enabled, which ignore_changes may keep from the state): %s. Nothing was changed.", i, problem))
		}
		if len(h.Value) > maxCustomHeaderValLen {
			diags.AddAttributeError(at, "Header auth not usable",
				fmt.Sprintf("NetBird refuses the header auth at index %d as the request sends it (enabled, which ignore_changes may keep from the state): "+
					"its value is longer than %d bytes. Nothing was changed.", i, maxCustomHeaderValLen))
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
		if targetType.Equal(existing[i].TargetType) && sameText(targetID.ValueString(), existing[i].TargetId.ValueString()) {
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
// for a peer, host or domain target that NetBird will not use for it:
// NetBird answers with the address it looks up, which would contradict the
// plan after the write. Only ignore_changes puts such a host in the plan.
// The live service shows the address of a target it has; for another one,
// the address is looked up as NetBird does (lookupTargetHost, v0.85.2 and
// v0.84.1): two targets may share it. A lookup that fails refuses too, as
// nothing could be checked.
func (r *ReverseProxyService) keptHostProblems(ctx context.Context, targets types.List, live *api.Service) diag.Diagnostics {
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
		if targetType.IsUnknown() || targetID.IsUnknown() || host.IsNull() || host.IsUnknown() ||
			!serverResolvesHost(targetType.ValueString()) {
			continue
		}
		used := ""
		for _, t := range live.Targets {
			if sameText(t.TargetId, targetID.ValueString()) && string(t.TargetType) == targetType.ValueString() && t.Host != nil {
				used = *t.Host
				break
			}
		}
		at := path.Root("targets").AtListIndex(i).AtName("host")
		if used == "" {
			address, err := r.lookUpTargetHost(ctx, targetType.ValueString(), targetID.ValueString())
			if err != nil {
				diags.AddAttributeError(at, "Could not check the kept host",
					"The plan holds a host for this target, kept by ignore_changes, and NetBird uses the address it looks up "+
						"for the target instead; looking that address up failed, so the update could contradict the plan. "+
						"Nothing was changed; remove this host from ignore_changes.\n\n"+apiErrorDetail(err))
				continue
			}
			used = address
		}
		if !sameText(used, host.ValueString()) {
			diags.AddAttributeError(at, "Host kept from another target",
				"The plan holds a host for this target that NetBird does not use for it: it uses the address it looks up, so "+
					"the update would contradict the plan. The host is kept by ignore_changes from another target or an earlier "+
					"address. Nothing was changed; remove this host from ignore_changes.")
		}
	}
	return diags
}

// lookUpTargetHost is the address NetBird uses for a peer, host or domain
// target: the peer's IP, the host resource's address without its prefix
// length, or the domain resource's domain.
func (r *ReverseProxyService) lookUpTargetHost(ctx context.Context, targetType, targetID string) (string, error) {
	if targetType == "peer" {
		peer, err := r.client.Peers.Get(ctx, targetID)
		if err != nil {
			return "", err
		}
		return peer.Ip, nil
	}
	networks, err := r.client.Networks.List(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range networks {
		if !slices.Contains(n.Resources, targetID) {
			continue
		}
		res, err := r.client.Networks.Resources(n.Id).Get(ctx, targetID)
		if err != nil {
			return "", err
		}
		if targetType == "domain" {
			return res.Address, nil
		}
		if prefix, err := netip.ParsePrefix(res.Address); err == nil {
			return prefix.Addr().String(), nil
		}
		return res.Address, nil
	}
	return "", providerErrorf("no network holds the resource %s", targetID)
}

// clusterDirectUpstreamProblems refuses a cluster target whose
// direct_upstream is known not to be true: NetBird requires it in every mode
// (validateTargetReferences, v0.85.2, v0.84.1, v0.83.2) and quotes the
// target's host in its error.
func clusterDirectUpstreamProblems(targets types.List) diag.Diagnostics {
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
		if !targetType.Equal(types.StringValue("cluster")) {
			continue
		}
		direct := 0
		if opts, ok := attrs["options"].(types.Object); ok {
			direct = directUpstreamOf(opts)
		}
		if direct == 0 {
			diags.Append(clusterNeedsDirectUpstream(i))
		}
	}
	return diags
}

func clusterNeedsDirectUpstream(i int) diag.Diagnostic {
	return diag.NewAttributeErrorDiagnostic(path.Root("targets").AtListIndex(i).AtName("options").AtName("direct_upstream"),
		"Cluster target needs direct_upstream",
		"NetBird serves a cluster target only with options.direct_upstream = true, in every mode. Set it.")
}
