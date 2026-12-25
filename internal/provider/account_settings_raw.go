// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The management server builds the stored settings from the update request
// alone, so a setting missing from the request is reset. accountTerraformToAPI
// starts from the current settings, but only from the fields the compiled API
// types know: a server newer than the client library has settings this
// provider cannot even decode, and those would still be reset. The update
// therefore goes through raw JSON: the account's settings as the server sent
// them, with the typed request laid over them key by key.

// readOnlySettings are computed by the server and never read from a request.
var readOnlySettings = []string{"embedded_idp_enabled", "local_auth_disabled"}

// maxAccountsResponse bounds what is read from the accounts endpoint.
const maxAccountsResponse = 16 << 20

type rawAccount struct {
	account  api.Account
	settings map[string]json.RawMessage
}

// listAccountsRaw lists the accounts, keeping each one's settings object as
// the server sent it next to the decoded account.
func listAccountsRaw(ctx context.Context, client *netbird.Client) ([]rawAccount, error) {
	resp, err := client.NewRequest(withResponseLimit(ctx, maxAccountsResponse), http.MethodGet, "/api/accounts", nil, nil)
	if err != nil {
		return nil, err
	}
	body, err := readBody(resp)
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, withPrefix("decoding the accounts list", err)
	}
	ret := make([]rawAccount, 0, len(items))
	for _, item := range items {
		var a rawAccount
		var raw struct {
			Settings map[string]json.RawMessage `json:"settings"`
		}
		if err := json.Unmarshal(item, &a.account); err != nil {
			return nil, withPrefix("decoding an account", err)
		}
		if err := json.Unmarshal(item, &raw); err != nil {
			return nil, withPrefix("decoding an account's settings", err)
		}
		a.settings = raw.Settings
		ret = append(ret, a)
	}
	return ret, nil
}

// selectAccount returns the account with the given ID, or the only account
// the token sees when id is empty (the resource is being created).
func selectAccount(accounts []rawAccount, id string) (*rawAccount, error) {
	if id == "" {
		if len(accounts) == 0 {
			return nil, providerError("the management server lists no account for this token")
		}
		return &accounts[0], nil
	}
	for i := range accounts {
		if accounts[i].account.Id == id {
			return &accounts[i], nil
		}
	}
	return nil, providerErrorf("account %s is not among the %d accounts the management server lists", id, len(accounts))
}

// mergeSettings lays the typed request over the current raw settings. Keys the
// typed request carries replace the current ones; every other key, including
// ones the compiled API types do not know, is sent back unchanged. Where both
// sides hold an object (extra, dashboard_features) the merge recurses, so the
// object's unknown members are kept as well.
func mergeSettings(current map[string]json.RawMessage, request api.AccountRequest) (map[string]json.RawMessage, error) {
	typed, err := json.Marshal(request.Settings)
	if err != nil {
		return nil, err
	}
	var overlay map[string]json.RawMessage
	if err := json.Unmarshal(typed, &overlay); err != nil {
		return nil, err
	}
	out := maps.Clone(current)
	if out == nil {
		out = map[string]json.RawMessage{}
	}
	for _, k := range readOnlySettings {
		delete(out, k)
	}
	if err := mergeInto(out, overlay); err != nil {
		return nil, err
	}
	return out, nil
}

// mergeInto copies overlay into base key by key, recursing where both values
// are JSON objects.
func mergeInto(base, overlay map[string]json.RawMessage) error {
	for k, v := range overlay {
		cur, ok := asObject(base[k])
		top, isObj := asObject(v)
		if ok && isObj {
			if err := mergeInto(cur, top); err != nil {
				return withPrefix("merging a nested setting", err)
			}
			merged, err := json.Marshal(cur)
			if err != nil {
				return withPrefix("merging a nested setting", err)
			}
			v = merged
		}
		base[k] = v
	}
	return nil
}

// asObject decodes raw as a JSON object; ok is false for anything else.
func asObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// stateAccount returns the account a resource in state refers to: the one with
// its ID, or the first one listed when the state has no ID yet. Nil means the
// account is gone.
func stateAccount(accounts []api.Account, id string) *api.Account {
	if id == "" && len(accounts) > 0 {
		return &accounts[0]
	}
	for i := range accounts {
		if accounts[i].Id == id {
			return &accounts[i]
		}
	}
	return nil
}

// settingsBaseline is what an update was planned from: the state the plan was
// made from, the plan as Terraform sent it (ignore_changes and adopted values
// included) and the configuration.
type settingsBaseline struct {
	prior, planned, config AccountSettingsModel
	// create marks a create, which has no prior state: only sentJWT is
	// used.
	create bool
	// jwtRecord is the record of the prior state's jwt_allow_groups
	// (jwtGroupsRecord), nil without one.
	jwtRecord *jwtGroupsRecord
	// sentJWT is the jwt_allow_groups the request sent, nil when it sent
	// NetBird's list.
	sentJWT []string
	// private holds the record of NetBird's order of the group lists at the
	// refresh (id_list_order, #254).
	private privateGetter
}

// settingsListsChangedError carries the diagnostics of a group list NetBird
// holds in another order than at the refresh, or with other IDs
// (idListsChangedAfterPlan). Nothing was written when it is returned.
type settingsListsChangedError struct {
	diags diag.Diagnostics
}

func (e *settingsListsChangedError) Error() string { return diagSummaries(e.diags) }

// settingsChangedError names the settings that changed on the server after
// the plan was made. Nothing was written when it is returned.
type settingsChangedError struct {
	names []string
}

func (e *settingsChangedError) Error() string {
	return "changed on the server after the plan was made: " + strings.Join(e.names, ", ")
}

// settingsChangedSincePlan names the settings that the plan shows unchanged
// and that changed on the server after the plan was made (changedAfterPlan,
// on the account as Read maps it from the prior state). Writing the planned
// value would revert a change the plan never showed, such as a mode someone
// raised to strict; keeping the server's would end the apply with a result
// that contradicts the plan, after the other settings were written. A setting
// the plan changes to its configured value is written as the plan shows,
// whatever the server holds. A null prior value is a baseline like any other:
// the refreshed state holds what the server reported.
func settingsChangedSincePlan(ctx context.Context, base settingsBaseline, live *api.Account) ([]string, error) {
	var sch resource.SchemaResponse
	(&AccountSettings{}).Schema(ctx, resource.SchemaRequest{}, &sch)
	liveModel := base.prior
	diags := accountAPIToTerraform(ctx, live, &liveModel)
	prior := tfsdk.State{Schema: sch.Schema}
	plan := tfsdk.Plan{Schema: sch.Schema}
	config := tfsdk.Config{Schema: sch.Schema}
	liveState := tfsdk.State{Schema: sch.Schema}
	configPlan := tfsdk.Plan{Schema: sch.Schema}
	diags.Append(prior.Set(ctx, base.prior)...)
	diags.Append(plan.Set(ctx, base.planned)...)
	diags.Append(configPlan.Set(ctx, base.config)...)
	diags.Append(liveState.Set(ctx, liveModel)...)
	config.Raw = configPlan.Raw
	if diags.HasError() {
		return nil, providerError("compare the account settings with the plan: " + diagSummaries(diags))
	}
	// jwt_allow_groups stay in this comparison: jwtGroupsRequest has
	// already compared them by their bytes, and a list it lets through is
	// one this comparison accepts, since a record it trusts holds each name
	// of the state as NetBird's bytes or their NFC.
	stale, diags := changedAfterPlan(ctx, "netbird_account_settings", prior, plan, config, liveState, changedAfterPlanOptions{})
	if diags.HasError() {
		return nil, providerError("compare the account settings with the plan: " + diagSummaries(diags))
	}
	return staleNames(stale), nil
}

// writtenJWTGroups sets the state's jwt_allow_groups after a write that sent
// sent: when NetBird answered with exactly the names sent, the state keeps
// planned, as the CLI holds it, since a CLI that normalizes them otherwise
// than the provider, such as Terraform for a name OpenTofu wrote, would
// find NetBird's bytes inconsistent with the plan. Otherwise the state takes
// NetBird's answer, as a read does.
func writtenJWTGroups(ctx context.Context, private privateSetter, planned types.List, sent []string, account *api.Account, data *AccountSettingsModel) diag.Diagnostics {
	if live := liveJWTGroups(account); sent != nil && slices.Equal(live, sent) {
		data.JwtAllowGroups = planned
		return saveJWTGroupsRecord(ctx, private, live)
	}
	return readJWTGroups(ctx, private, types.ListNull(types.StringType), nil, account, data)
}

// updateAccountSettings applies the plan to the account's settings and returns
// the account as the server stored it. With a baseline (an update of settings
// in state) it first checks the settings read for the write against it, and
// returns a *settingsChangedError before anything is sent.
func updateAccountSettings(ctx context.Context, client *netbird.Client, id string, data AccountSettingsModel, base *settingsBaseline) (*api.Account, error) {
	accounts, err := listAccountsRaw(ctx, client)
	if err != nil {
		return nil, err
	}
	current, err := selectAccount(accounts, id)
	if err != nil {
		return nil, err
	}
	// jwt_allow_groups first, by their bytes: its refusals say why, and a
	// list it lets through is one NetBird holds exactly as before or as
	// planned, which the shared comparison below accepts too.
	var sent []string
	defer func() {
		if base != nil {
			base.sentJWT = sent
		}
	}()
	if base != nil && !base.create {
		// Left out of the configuration (null here), the request keeps
		// NetBird's list (accountTerraformToAPI).
		sent, err = jwtGroupsRequest(base.planned.JwtAllowGroups, base.prior.JwtAllowGroups, base.jwtRecord, liveJWTGroups(&current.account), data.JwtAllowGroups.IsNull())
	} else {
		// A create, as for a replacement, writes over the singleton.
		sent, err = jwtGroupsCreateRequest(data.JwtAllowGroups, liveJWTGroups(&current.account))
	}
	if err != nil {
		return nil, err
	}
	if sent != nil {
		l, d := types.ListValueFrom(ctx, types.StringType, sent)
		if d.HasError() {
			return nil, providerError("build jwt_allow_groups: " + diagSummaries(d))
		}
		data.JwtAllowGroups = l
	}
	if base != nil && !base.create {
		names, err := settingsChangedSincePlan(ctx, *base, &current.account)
		if err != nil {
			return nil, err
		}
		if len(names) > 0 {
			return nil, &settingsChangedError{names: names}
		}
		var d diag.Diagnostics
		if idListsChangedAfterPlan(ctx, base.private, "account settings", accountSettingsIDLists(&current.account), accountSettingsPriorIDLists(ctx, &base.prior), &d) {
			return nil, &settingsListsChangedError{diags: d}
		}
	}
	if err := checkSettingsKnown(current.settings, data); err != nil {
		return nil, err
	}
	settings, err := mergeSettings(current.settings, accountTerraformToAPI(ctx, &current.account, data))
	if err != nil {
		return nil, err
	}
	dropUnsetPqMlkemMode(settings, data)
	body, err := json.Marshal(map[string]any{"settings": settings})
	if err != nil {
		return nil, err
	}
	resp, err := client.NewRequest(withResponseLimit(ctx, maxAccountsResponse), http.MethodPut, "/api/accounts/"+url.PathEscape(current.account.Id), bytes.NewReader(body), nil)
	if err != nil {
		return nil, err
	}
	respBody, err := readBody(resp)
	if err != nil {
		return nil, err
	}
	var updated api.Account
	if err := json.Unmarshal(respBody, &updated); err != nil {
		return nil, withPrefix("decoding the updated account", err)
	}
	return &updated, nil
}

// checkSettingsKnown refuses a plan that sets a setting the management server
// does not know. An older server ignores the setting in a request and never
// reports it, so the apply would write the other settings and then end with a
// result that contradicts the plan; a server that knows the setting reports it
// for every account. The newest release comes first: it has the others too.
func checkSettingsKnown(current map[string]json.RawMessage, data AccountSettingsModel) error {
	for _, s := range []struct {
		name, since string
		planned     attr.Value
	}{
		{"peer_login_select_account_enabled", "0.86", data.PeerLoginSelectAccountEnabled},
		{"pq_mlkem_mode", "0.85", data.PqMlkemMode},
	} {
		if _, reported := current[s.name]; reported || !anySet(s.planned) {
			continue
		}
		return providerErrorf("%s needs NetBird %s or newer: the management server does not report the setting and would ignore it, so no setting was written", s.name, s.since)
	}
	return nil
}

// dropUnsetPqMlkemMode leaves pq_mlkem_mode out of the request when the plan
// does not set it. Unlike the settings the server resets when a request omits
// them, it keeps an omitted mode, inside the transaction that locks the
// settings (UpdateAccountSettings in management/server/account.go, v0.85.0).
// Sending back the mode read before the update could therefore only undo a
// change made in between.
func dropUnsetPqMlkemMode(settings map[string]json.RawMessage, data AccountSettingsModel) {
	if data.PqMlkemMode.IsNull() || data.PqMlkemMode.IsUnknown() {
		delete(settings, "pq_mlkem_mode")
	}
}

func readBody(resp *http.Response) ([]byte, error) {
	if resp.Body == nil {
		return nil, providerErrorf("empty response, HTTP status %d", resp.StatusCode)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAccountsResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAccountsResponse {
		return nil, providerErrorf("response larger than %d bytes", maxAccountsResponse)
	}
	return body, nil
}
