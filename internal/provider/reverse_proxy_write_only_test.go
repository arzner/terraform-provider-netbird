// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// woSecret is a password or pin auth for the write-only tests: the stored
// secret, the write-only one (only the configuration holds it) and its
// version.
type woSecret struct {
	enabled bool
	stored  types.String
	wo      types.String
	version types.Int64
}

// woHeader is a header auth for the write-only tests.
type woHeader struct {
	enabled bool
	header  string
	value   types.String
	wo      types.String
	version types.Int64
}

func woSecretObject(t *testing.T, kind string, s *woSecret) types.Object {
	t.Helper()
	var typ types.ObjectType
	var attrs map[string]attr.Value
	switch kind {
	case "password":
		typ = ReverseProxyPasswordAuthModel{}.TFType()
	case "pin":
		typ = ReverseProxyPinAuthModel{}.TFType()
	}
	if s == nil {
		return types.ObjectNull(typ.AttrTypes)
	}
	attrs = map[string]attr.Value{
		"enabled":            types.BoolValue(s.enabled),
		kind:                 orNullString(s.stored),
		kind + "_wo":         orNullString(s.wo),
		kind + "_wo_version": orNullInt64(s.version),
	}
	obj, d := types.ObjectValue(typ.AttrTypes, attrs)
	if d.HasError() {
		t.Fatalf("%s object: %v", kind, d)
	}
	return obj
}

func orNullString(v types.String) types.String {
	if v == (types.String{}) {
		return types.StringNull()
	}
	return v
}

func orNullInt64(v types.Int64) types.Int64 {
	if v == (types.Int64{}) {
		return types.Int64Null()
	}
	return v
}

// woAuth builds an auth object: config, plan or state.
func woAuth(t *testing.T, password, pin *woSecret, headers []woHeader) types.Object {
	t.Helper()
	headerType := ReverseProxyHeaderAuthModel{}.TFType()
	list := types.ListNull(headerType)
	if headers != nil {
		var elems []attr.Value
		for _, h := range headers {
			obj, d := types.ObjectValue(headerType.AttrTypes, map[string]attr.Value{
				"enabled":          types.BoolValue(h.enabled),
				"header":           types.StringValue(h.header),
				"value":            orNullString(h.value),
				"value_wo":         orNullString(h.wo),
				"value_wo_version": orNullInt64(h.version),
			})
			if d.HasError() {
				t.Fatalf("header object: %v", d)
			}
			elems = append(elems, obj)
		}
		var d diag.Diagnostics
		list, d = types.ListValue(headerType, elems)
		if d.HasError() {
			t.Fatalf("header list: %v", d)
		}
	}
	obj, d := types.ObjectValue(ReverseProxyServiceAuthModel{}.TFType().AttrTypes, map[string]attr.Value{
		"password_auth": woSecretObject(t, "password", password),
		"pin_auth":      woSecretObject(t, "pin", pin),
		"bearer_auth":   types.ObjectNull(ReverseProxyBearerAuthModel{}.TFType().AttrTypes),
		"link_auth":     types.ObjectNull(ReverseProxyLinkAuthModel{}.TFType().AttrTypes),
		"header_auths":  list,
	})
	if d.HasError() {
		t.Fatalf("auth object: %v", d)
	}
	return obj
}

// woPlanned is what the plan and the state hold of a configuration: the
// write-only values are null there.
func woPlanned(s *woSecret) *woSecret {
	if s == nil {
		return nil
	}
	p := *s
	p.wo = types.StringNull()
	return &p
}

func woPlannedHeaders(headers []woHeader) []woHeader {
	if headers == nil {
		return nil
	}
	out := make([]woHeader, len(headers))
	for i, h := range headers {
		h.wo = types.StringNull()
		out[i] = h
	}
	return out
}

// woRequest is the request reverseProxyServiceTerraformToAPI builds from a
// plan: the stored secrets, or "" where there is none.
func woRequest(password, pin *woSecret, headers []woHeader) api.ServiceRequest {
	auth := &api.ServiceAuthConfig{}
	if password != nil {
		auth.PasswordAuth = &api.PasswordAuthConfig{Enabled: password.enabled, Password: orNullString(password.stored).ValueString()}
	}
	if pin != nil {
		auth.PinAuth = &api.PINAuthConfig{Enabled: pin.enabled, Pin: orNullString(pin.stored).ValueString()}
	}
	if headers != nil {
		var hs []api.HeaderAuthConfig
		for _, h := range headers {
			hs = append(hs, api.HeaderAuthConfig{Enabled: h.enabled, Header: h.header, Value: orNullString(h.value).ValueString()})
		}
		auth.HeaderAuths = &hs
	}
	return api.ServiceRequest{Auth: auth}
}

type sentSecrets struct {
	password, pin string
	headers       []string
}

func sentOf(req api.ServiceRequest) sentSecrets {
	var s sentSecrets
	if req.Auth.PasswordAuth != nil {
		s.password = req.Auth.PasswordAuth.Password
	}
	if req.Auth.PinAuth != nil {
		s.pin = req.Auth.PinAuth.Pin
	}
	if req.Auth.HeaderAuths != nil {
		for _, h := range *req.Auth.HeaderAuths {
			s.headers = append(s.headers, h.Value)
		}
	}
	return s
}

// Test_reverseProxyWriteOnlySecrets: every create and update sends the
// configured secret of each enabled password, pin and header auth (the
// planned stored one, the configured write-only one, or the configured
// stored one), whatever the versions say; a disabled one sends "". Header
// auths take theirs from the configuration's of the same canonical name. An
// enabled one without a secret, a stored secret kept while its write-only
// variant is set, and names that repeat are refused, naming indices only.
func Test_reverseProxyWriteOnlySecrets(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	live := &api.Service{Auth: api.ServiceAuthConfig{
		PasswordAuth: &api.PasswordAuthConfig{Enabled: true},
		HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Old"}},
	}}
	type auth struct {
		password, pin *woSecret
		headers       []woHeader
	}
	for name, tc := range map[string]struct {
		config    auth
		planned   *auth        // default: the configuration's, without write-only values
		prior     *auth        // the state's; default: the plan's
		live      *api.Service // default: live; create: none
		create    bool
		legacy    bool              // a state without a record of the header values sent
		sent      headerValueHashes // the record; default: the state's stored values, unless legacy
		wantError string
		want      sentSecrets
	}{
		"create": {
			create: true,
			config: auth{
				password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)},
				pin:      &woSecret{enabled: true, stored: s("123456")},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(1)}, {enabled: true, header: "X-Old", value: s("old-value")}},
			},
			want: sentSecrets{password: "new-password", pin: "123456", headers: []string{"key-value", "old-value"}},
		},
		"update, nothing changed but the name": {
			// No keep: the configured secrets are sent again.
			config: auth{
				password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)},
				pin:      &woSecret{enabled: true, wo: s("654321"), version: v(3)},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(1)}, {enabled: true, header: "X-Old", value: s("old-value")}},
			},
			want: sentSecrets{password: "new-password", pin: "654321", headers: []string{"key-value", "old-value"}},
		},
		"disabled": {
			config: auth{
				password: &woSecret{enabled: false, stored: s("old-password")},
				pin:      &woSecret{enabled: false, wo: s("654321"), version: v(1)},
				headers:  []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}, {enabled: false, header: "X-Old", wo: s("b-value"), version: v(1)}},
			},
			want: sentSecrets{headers: []string{"", ""}},
		},
		"whole list ignored": {
			// The plan keeps the state's list; each row takes its secret
			// from the configuration's of the same name, or keeps its
			// planned stored one.
			config:  auth{headers: []woHeader{{enabled: true, header: "x-old", wo: s("b-value"), version: v(2)}, {enabled: true, header: "X-Key", value: s("new-value")}}},
			planned: &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			want:    sentSecrets{headers: []string{"a-value", "b-value"}},
		},
		"legacy state, whole list ignored, values swapped": {
			// v0.2.0 restored the stored values by position: the state's
			// X-Key may hold X-Old's value. The configuration pairs them
			// otherwise, so nothing proves the planned values.
			legacy:    true,
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", value: s("b-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("b-value")}, {enabled: true, header: "X-Old", value: s("a-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"legacy state, whole list ignored, name not configured": {
			legacy:    true,
			config:    auth{headers: []woHeader{{enabled: true, header: "X-New", value: s("a-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"legacy state, whole list ignored, values as configured": {
			legacy:  true,
			config:  auth{headers: []woHeader{{enabled: true, header: "x-old", value: s("b-value")}, {enabled: true, header: "X-Key", value: s("a-value")}}},
			planned: &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", value: s("b-value")}}},
			want:    sentSecrets{headers: []string{"a-value", "b-value"}},
		},
		"legacy state, disabled row differs": {
			// Not sent now, but a record of it would trust the state's
			// value after the header auth is enabled outside Terraform.
			legacy:    true,
			config:    auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("b-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"legacy state, disabled row as configured": {
			legacy:  true,
			config:  auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			planned: &auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"recorded, disabled row differs": {
			config:  auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			planned: &auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("b-value")}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"recorded, values swapped by a v0.2.0 refresh": {
			// v0.2.0 keeps the private state: the record names the values
			// this version sent, which the refreshed state no longer pairs.
			sent:      headerValueHashes{"X-Key": headerValueHash("a-value"), "X-Old": headerValueHash("b-value")},
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}, {enabled: true, header: "X-Old", value: s("new-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("b-value")}, {enabled: true, header: "X-Old", value: s("a-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"recorded, disabled row swapped": {
			sent:      headerValueHashes{"X-Key": headerValueHash("a-value"), "X-Old": headerValueHash("b-value")},
			config:    auth{headers: []woHeader{{header: "X-Key", value: s("new-value")}}},
			planned:   &auth{headers: []woHeader{{header: "X-Key", value: s("b-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"recorded, name not recorded": {
			sent:      headerValueHashes{"X-Old": headerValueHash("a-value")},
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			wantError: "Header auth value not confirmed",
		},
		"recorded, by canonical NFC name": {
			sent:    headerValueHashes{"X-Key": headerValueHash("a-value")},
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}}},
			planned: &auth{headers: []woHeader{{enabled: true, header: "x-\u212Aey", value: s("a-value")}}},
			want:    sentSecrets{headers: []string{"a-value"}},
		},
		"recorded, value as configured needs no record": {
			sent:    headerValueHashes{"X-Key": headerValueHash("other-value")},
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			planned: &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			want:    sentSecrets{headers: []string{"a-value"}},
		},
		"legacy state, plan follows the configuration": {
			legacy: true,
			config: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}, {enabled: true, header: "X-Old", wo: s("b-value"), version: v(1)}}},
			want:   sentSecrets{headers: []string{"new-value", "b-value"}},
		},
		"planned name not configured": {
			// ignore_changes on a header name: the plan keeps X-Old, which
			// the configuration has no value for.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-value"), version: v(1)}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Secret required",
		},
		"stored password ignored, configured": {
			// ignore_changes on the password with none in the state (an
			// import): the configured one is sent.
			config:  auth{password: &woSecret{enabled: true, stored: s("new-password")}},
			planned: &auth{password: &woSecret{enabled: true}},
			want:    sentSecrets{password: "new-password"},
		},
		"stored password changed but ignored": {
			// ignore_changes keeps the state's stored password: that one
			// is sent, not the configuration's new one.
			config:  auth{password: &woSecret{enabled: true, stored: s("new-password")}},
			planned: &auth{password: &woSecret{enabled: true, stored: s("old-password")}},
			want:    sentSecrets{password: "old-password"},
		},
		"header write-only value unknown": {
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: types.StringUnknown(), version: v(1)}}},
			wantError: "Secret required",
		},
		"password without a secret": {
			config:    auth{password: &woSecret{enabled: true}},
			wantError: "Secret required",
		},
		"write-only value unknown": {
			config:    auth{password: &woSecret{enabled: true, wo: types.StringUnknown(), version: v(1)}},
			wantError: "Secret required",
		},
		"header without a secret": {
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			wantError: "Secret required",
		},
		"stored password kept by ignore_changes": {
			config:    auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned:   &auth{password: &woSecret{enabled: true, stored: s("old-password"), version: v(1)}},
			wantError: "Stored secret kept",
		},
		"stored password of a disabled method kept": {
			config:    auth{password: &woSecret{enabled: false, wo: s("new-password"), version: v(1)}},
			planned:   &auth{password: &woSecret{enabled: false, stored: s("old-password"), version: v(1)}},
			wantError: "Stored secret kept",
		},
		"stored header value kept by ignore_changes": {
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			wantError: "Stored secret kept",
		},
		"empty planned stored value": {
			// An empty stored value (a state from an earlier provider
			// version) is no secret: the configured one is sent.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned: &auth{password: &woSecret{enabled: true, stored: s(""), version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", value: s(""), version: v(1)}}},
			want:    sentSecrets{password: "new-password", headers: []string{"new-value"}},
		},
		"partly ignored": {
			// ignore_changes on each header name, values swapped in the
			// configuration: the plan pairs X-Key with X-Old's value.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Old", value: s("a-value")}, {enabled: true, header: "X-Key", value: s("b-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", value: s("b-value")}}},
			prior:     &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("b-value")}, {enabled: true, header: "X-Old", value: s("a-value")}}},
			wantError: "Header auths partly ignored",
		},
		"names repeat in the plan": {
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Other", value: s("b-value")}}},
			planned:   &auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "x-key", value: s("b-value")}}},
			wantError: "Header auth names repeat",
		},
		"names repeat on the server": {
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", wo: s("a-value"), version: v(1)}}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Sensitive-Name"}, {Enabled: false, Header: "x-sensitive-name"}}}},
			wantError: "Header auth names repeat",
		},
	} {
		t.Run(name, func(t *testing.T) {
			planned := auth{password: woPlanned(tc.config.password), pin: woPlanned(tc.config.pin), headers: woPlannedHeaders(tc.config.headers)}
			if tc.planned != nil {
				planned = *tc.planned
			}
			config := woAuth(t, tc.config.password, tc.config.pin, tc.config.headers)
			plan := woAuth(t, planned.password, planned.pin, planned.headers)
			l := live
			if tc.live != nil {
				l = tc.live
			}
			if tc.create {
				l = nil
			}
			prior := plan
			if tc.prior != nil {
				prior = woAuth(t, tc.prior.password, tc.prior.pin, tc.prior.headers)
			}
			if tc.create {
				prior = types.ObjectNull(prior.AttributeTypes(context.Background()))
			}
			req := woRequest(planned.password, planned.pin, planned.headers)
			sent := tc.sent
			if sent == nil && !tc.legacy {
				var d diag.Diagnostics
				if sent, d = sentHeaderValues(context.Background(), prior); d.HasError() {
					t.Fatal(d)
				}
			}
			d := reverseProxyWriteOnlySecrets(context.Background(), config, plan, prior, l, sent, &req)
			text := diagText(d)
			for _, secret := range []string{"a-value", "b-value", "new-value", "old-value", "key-value", "new-password", "old-password", "123456", "654321"} {
				if strings.Contains(text, secret) {
					t.Fatalf("a diagnostic holds a secret: %s", text)
				}
			}
			for _, header := range []string{"X-Key", "x-key", "X-Old", "X-New", "X-Other", "X-Sensitive-Name", "x-sensitive-name"} {
				if strings.Contains(text, header) {
					t.Fatalf("a diagnostic holds the header name %s: %s", header, text)
				}
			}
			if tc.wantError != "" {
				if !d.HasError() || !strings.Contains(text, tc.wantError) {
					t.Fatalf("expected an error %q, found %s", tc.wantError, text)
				}
				return
			}
			if d.HasError() {
				t.Fatalf("unexpected diagnostics: %s", text)
			}
			if got := sentOf(req); !reflect.DeepEqual(got, tc.want) {
				// The values are test secrets.
				t.Errorf("expected %+v, found %+v", tc.want, got)
			}
		})
	}
}

// Test_preserveAuthSecrets_writeOnlyVersions: NetBird returns neither the
// secrets nor their versions, so a read keeps the versions the state holds;
// a header keeps the version at its index, as it keeps its value.
func Test_preserveAuthSecrets_writeOnlyVersions(t *testing.T) {
	v := types.Int64Value
	prior := woAuth(t, &woSecret{enabled: true, version: v(3)}, &woSecret{enabled: true, version: v(4)},
		[]woHeader{{enabled: true, header: "X-A", version: v(5)}, {enabled: true, header: "X-B", value: types.StringValue("b")}})
	read := woAuth(t, &woSecret{enabled: true}, &woSecret{enabled: true},
		[]woHeader{{enabled: true, header: "X-A", value: types.StringValue("")}, {enabled: true, header: "X-B", value: types.StringValue("")}})
	got, d := preserveAuthSecrets(prior, read)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !got.Equal(prior) {
		t.Errorf("expected the prior auth\n%v\nfound\n%v", prior, got)
	}
}

// Test_withoutWriteOnlyAttrs_dataSourceAuth: the resource's auth, without
// its write-only attributes and versions, has the type of the data source's
// auth, which reads the resource's mapping (a mismatch fails the read with
// a value conversion error).
func Test_withoutWriteOnlyAttrs_dataSourceAuth(t *testing.T) {
	ctx := context.Background()
	d := &ReverseProxyServiceDataSource{}
	var resp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &resp)
	want := resp.Schema.Attributes["auth"].GetType()
	auth := woAuth(t, &woSecret{enabled: true, version: types.Int64Value(1)}, nil,
		[]woHeader{{enabled: true, header: "X-Key", version: types.Int64Value(1)}})
	got, diags := withoutWriteOnlyAttrs(auth)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if !got.Type(ctx).Equal(want) {
		t.Errorf("expected the data source's auth type\n%v\nfound\n%v", want, got.Type(ctx))
	}
	null, _ := withoutWriteOnlyAttrs(types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes))
	if !null.Type(ctx).Equal(want) || !null.IsNull() {
		t.Errorf("a null auth: expected a null of the data source's type, found %v", null)
	}
}

// Test_preserveAuthSecrets_headersByName: a refresh restores each header
// auth's value and version from the state's header auth of the same
// canonical name, also when the server lists them in another order. A name
// that repeats, on the server or in the state, gets nothing: which entry is
// which cannot be told, so the next apply has to supply the secrets.
func Test_preserveAuthSecrets_headersByName(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	prior := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "X-A", version: v(1)},
		{enabled: true, header: "X-B", value: s("b-value")},
		{enabled: true, header: "X-Dup", value: s("first")},
		{enabled: false, header: "x-dup", value: s("second")},
	})
	// The server lists the duplicates the other way round.
	read := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "x-b", value: s("")},
		{enabled: false, header: "x-dup", value: s("")},
		{enabled: true, header: "X-A", value: s("")},
		{enabled: true, header: "X-Dup", value: s("")},
		{enabled: true, header: "X-New", value: s("")},
	})
	got, d := preserveAuthSecrets(prior, read)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	want := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "x-b", value: s("b-value")},
		{enabled: false, header: "x-dup", value: s("")},
		{enabled: true, header: "X-A", version: v(1)},
		{enabled: true, header: "X-Dup", value: s("")},
		{enabled: true, header: "X-New", value: s("")},
	})
	if !got.Equal(want) {
		t.Errorf("expected\n%v\nfound\n%v", want, got)
	}
	// Duplicates only on the server (set outside Terraform): the state's
	// one entry of the name cannot be told which of them it is.
	unique := woAuth(t, nil, nil, []woHeader{{enabled: true, header: "X-Dup", value: s("first"), version: v(1)}})
	serverDup := woAuth(t, nil, nil, []woHeader{{enabled: true, header: "x-dup", value: s("")}, {enabled: true, header: "X-Dup", value: s("")}})
	got, _ = preserveAuthSecrets(unique, serverDup)
	if !got.Equal(serverDup) {
		t.Errorf("expected nothing assigned to a name only the server repeats, found\n%v", got)
	}
	// A name the state repeats is not assigned either.
	single := woAuth(t, nil, nil, []woHeader{{enabled: true, header: "X-Dup", value: s("")}})
	got, _ = preserveAuthSecrets(prior, single)
	if !got.Equal(single) {
		t.Errorf("expected nothing assigned to a name the state repeats, found\n%v", got)
	}
}

// Test_preserveAuthSecrets_headersByNFC: NetBird answers a header auth
// name in the bytes it was given, the state holds it in NFC: a name with a
// Kelvin sign (U+212A, NFC: ASCII K) keeps the state's value and version on
// refresh. A server row in each form of one name is a repeated name and gets
// nothing.
func Test_preserveAuthSecrets_headersByNFC(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	const kelvin = "X-\u212Aey"
	prior := woAuth(t, nil, nil, []woHeader{{enabled: false, header: "X-Key", version: v(1)}})
	read := woAuth(t, nil, nil, []woHeader{{enabled: false, header: kelvin, value: s("")}})
	got, d := preserveAuthSecrets(prior, read)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	want := woAuth(t, nil, nil, []woHeader{{enabled: false, header: kelvin, version: v(1)}})
	if !got.Equal(want) {
		t.Errorf("expected\n%v\nfound\n%v", want, got)
	}
	both := woAuth(t, nil, nil, []woHeader{{enabled: false, header: kelvin, value: s("")}, {enabled: true, header: "X-Key", value: s("")}})
	got, _ = preserveAuthSecrets(prior, both)
	if !got.Equal(both) {
		t.Errorf("expected nothing assigned to a name the server holds in two forms, found\n%v", got)
	}
}

// Test_methodSecretMissing: an enabled password or pin method needs a
// secret in the configuration, stored or write-only (also one not known
// yet), since every write sends it.
func Test_methodSecretMissing(t *testing.T) {
	s := types.StringValue
	for name, tc := range map[string]struct {
		config  *woSecret
		refused bool
	}{
		"enabled, no secret":          {config: &woSecret{enabled: true}, refused: true},
		"enabled, stored":             {config: &woSecret{enabled: true, stored: s("pw")}},
		"enabled, write-only":         {config: &woSecret{enabled: true, wo: s("pw")}},
		"enabled, write-only unknown": {config: &woSecret{enabled: true, wo: types.StringUnknown()}},
		"enabled, stored unknown":     {config: &woSecret{enabled: true, stored: types.StringUnknown()}},
		"disabled":                    {config: &woSecret{enabled: false}},
	} {
		t.Run(name, func(t *testing.T) {
			d := methodSecretMissing(woAuth(t, tc.config, tc.config, nil))
			if d.HasError() != tc.refused {
				t.Errorf("expected refused %v, found %s", tc.refused, diagText(d))
			}
			if tc.refused && d.ErrorsCount() != 2 {
				t.Errorf("expected the password and the pin refused, found %s", diagText(d))
			}
		})
	}
}

// Test_headerAuthRepeatProblems: header auths whose names repeat (without
// regard to letter case) are refused at plan, write-only, stored, enabled or
// not: NetBird keeps only the last nonempty value of a name. The check runs
// on the configuration; the names stay out of the text.
func Test_headerAuthRepeatProblems(t *testing.T) {
	s := types.StringValue
	for name, tc := range map[string]struct {
		headers []woHeader
		refused bool
	}{
		"write-only repeated": {headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a")}, {enabled: true, header: "x-key", value: s("b")}}, refused: true},
		"unknown write-only":  {headers: []woHeader{{enabled: true, header: "X-Key", wo: types.StringUnknown()}, {enabled: true, header: "X-KEY", wo: s("b")}}, refused: true},
		"stored repeated":     {headers: []woHeader{{enabled: true, header: "X-Key", value: s("a")}, {enabled: true, header: "x-key", value: s("b")}}, refused: true},
		"disabled repeated":   {headers: []woHeader{{enabled: true, header: "X-Key", value: s("a")}, {enabled: false, header: "X-KEY", value: s("b")}}, refused: true},
		"unknown name":        {headers: []woHeader{{enabled: true, header: "X-Key", value: s("a")}, {enabled: true, header: "", value: s("b")}}},
		"write-only distinct": {headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a")}, {enabled: true, header: "X-Other", wo: s("b")}}},
	} {
		t.Run(name, func(t *testing.T) {
			d := headerAuthRepeatProblems(context.Background(), woAuth(t, nil, nil, tc.headers))
			if d.HasError() != tc.refused {
				t.Errorf("expected refused %v, found %s", tc.refused, diagText(d))
			}
			if text := diagText(d); strings.Contains(strings.ToLower(text), "x-key") {
				t.Errorf("a diagnostic holds the header name: %s", text)
			}
		})
	}
}

// Test_preserveAuthSecrets_emptyHeaderList: a configured header_auths = []
// stays [] when NetBird returns none, as it is planned.
func Test_preserveAuthSecrets_emptyHeaderList(t *testing.T) {
	empty := woAuth(t, nil, nil, []woHeader{})
	none := woAuth(t, nil, nil, nil)
	got, d := preserveAuthSecrets(empty, none)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !got.Equal(empty) {
		t.Errorf("expected header_auths = [] kept, found %v", got)
	}
	// Left out, it stays null.
	if got, _ := preserveAuthSecrets(none, none); !got.Equal(none) {
		t.Errorf("expected null kept, found %v", got)
	}
}

// Test_headerValuesSent: a write records, for each header auth with a
// stored value, enabled or disabled, its name (canonical, in NFC) and the
// SHA-256 of the value; write-only values are not recorded. The record
// round-trips through the private state, and a missing record or the earlier
// "true" confirms nothing.
func Test_headerValuesSent(t *testing.T) {
	ctx := context.Background()
	s := types.StringValue
	v := types.Int64Value
	plan := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "x-a", value: s("a-value")},
		{header: "X-\u212Aey", value: s("b-value")},
		{enabled: true, header: "X-Wo", wo: s("wo-value"), version: v(1)},
	})
	got, d := sentHeaderValues(ctx, plan)
	if d.HasError() {
		t.Fatal(d)
	}
	want := headerValueHashes{"X-A": headerValueHash("a-value"), "X-Key": headerValueHash("b-value")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected %v, found %v", want, got)
	}
	if headerValueHash("a-value") != fmt.Sprintf("%x", sha256.Sum256([]byte("a-value"))) {
		t.Error("expected the hex SHA-256 of the value")
	}
	private := fakePrivate{}
	if d := recordHeaderValuesSent(ctx, plan, private); d.HasError() {
		t.Fatal(d)
	}
	raw, _ := private.GetKey(ctx, headerValuesSentKey)
	for _, secret := range []string{"a-value", "b-value", "wo-value"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the record holds a value: %s", raw)
		}
	}
	read := headerValuesSent(ctx, private)
	if !reflect.DeepEqual(read, want) {
		t.Errorf("expected %v read back, found %v", want, read)
	}
	if !read.confirms(s("X-A"), s("a-value")) || read.confirms(s("X-A"), s("b-value")) || read.confirms(s("X-B"), s("a-value")) {
		t.Error("expected only the recorded value confirmed under its name")
	}
	if read.confirms(s("X-Wo"), s("wo-value")) {
		t.Error("expected a write-only value not confirmed")
	}
	if got := headerValuesSent(ctx, fakePrivate{}); got.confirms(s("X-A"), s("a-value")) {
		t.Error("expected nothing confirmed without a record")
	}
	legacy := fakePrivate{}
	_ = legacy.SetKey(ctx, headerValuesSentKey, []byte("true"))
	if got := headerValuesSent(ctx, legacy); got.confirms(s("X-A"), s("a-value")) {
		t.Error("expected nothing confirmed by the earlier \"true\"")
	}
	// A later write replaces the record: a header auth removed is gone.
	if d := recordHeaderValuesSent(ctx, woAuth(t, nil, nil, []woHeader{{enabled: true, header: "X-A", value: s("c-value")}}), private); d.HasError() {
		t.Fatal(d)
	}
	if got := headerValuesSent(ctx, private); !reflect.DeepEqual(got, headerValueHashes{"X-A": headerValueHash("c-value")}) {
		t.Errorf("expected the record replaced, found %v", got)
	}
}
