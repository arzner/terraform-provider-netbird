// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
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

// Test_reverseProxyWriteOnlySecrets: a write-only secret is sent on create,
// on an update that changes its version, and on an update where NetBird
// holds none to keep (the method or the header was not enabled); otherwise
// the request carries "", and NetBird keeps the one it has
// (preserveExistingAuthSecrets, v0.85.2 and v0.84.1). Header auths are
// matched by canonical header name, as NetBird matches them.
func Test_reverseProxyWriteOnlySecrets(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	liveAll := &api.Service{Auth: api.ServiceAuthConfig{
		PasswordAuth: &api.PasswordAuthConfig{Enabled: true},
		PinAuth:      &api.PINAuthConfig{Enabled: true},
		HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Other"}, {Enabled: true, Header: "X-Key"}},
	}}
	for name, tc := range map[string]struct {
		config struct {
			password, pin *woSecret
			headers       []woHeader
		}
		prior struct {
			password, pin *woSecret
			headers       []woHeader
		}
		create  bool
		live    *api.Service
		planned []woHeader // the plan's headers, when they differ from the configuration's
		want    sentSecrets
	}{
		"create": {
			create: true,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-1"), version: v(1)},
				pin:      &woSecret{enabled: true, wo: s("123456")},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-1"), version: v(1)}, {enabled: true, header: "X-Stored", value: s("stored-1")}},
			},
			want: sentSecrets{password: "password-1", pin: "123456", headers: []string{"header-1", "stored-1"}},
		},
		"create, method disabled": {
			create: true,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: false, wo: s("password-1")},
				headers:  []woHeader{{enabled: false, header: "X-Key", wo: s("header-1")}},
			},
			want: sentSecrets{headers: []string{""}},
		},
		"update, same versions": {
			live: liveAll,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-2"), version: v(1)},
				pin:      &woSecret{enabled: true, wo: s("654321")},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-2"), version: v(1)}},
			},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, version: v(1)},
				pin:      &woSecret{enabled: true},
				headers:  []woHeader{{enabled: true, header: "X-Other", value: s("other")}, {enabled: true, header: "x-key", version: v(1)}},
			},
			want: sentSecrets{headers: []string{""}},
		},
		"update, versions changed": {
			live: liveAll,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-2"), version: v(2)},
				pin:      &woSecret{enabled: true, wo: s("654321"), version: v(1)},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-2"), version: v(2)}, {enabled: true, header: "X-Other", wo: s("other-2"), version: v(1)}},
			},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, version: v(1)},
				pin:      &woSecret{enabled: true},
				headers:  []woHeader{{enabled: true, header: "X-Other", version: v(1)}, {enabled: true, header: "X-Key", version: v(1)}},
			},
			// X-Other keeps its version, though it moved.
			want: sentSecrets{password: "password-2", pin: "654321", headers: []string{"header-2", ""}},
		},
		"update, from the stored secret": {
			live: liveAll,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-2"), version: v(1)},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-2"), version: v(1)}},
			},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, stored: s("password-1")},
				headers:  []woHeader{{enabled: true, header: "X-Key", value: s("header-1")}},
			},
			want: sentSecrets{password: "password-2", headers: []string{"header-2"}},
		},
		"update, nothing held": {
			// The methods and the header were disabled or absent on the
			// server: there is nothing to keep, so the secret is sent
			// whatever the version.
			live: &api.Service{Auth: api.ServiceAuthConfig{
				PasswordAuth: &api.PasswordAuthConfig{Enabled: false},
				HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}},
			}},
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-2"), version: v(1)},
				pin:      &woSecret{enabled: true, wo: s("654321"), version: v(1)},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-2"), version: v(1)}, {enabled: true, header: "X-New", wo: s("new-1"), version: v(1)}},
			},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: false, version: v(1)},
				pin:      &woSecret{enabled: true, version: v(1)},
				headers:  []woHeader{{enabled: false, header: "X-Key", version: v(1)}, {enabled: true, header: "X-New", version: v(1)}},
			},
			want: sentSecrets{password: "password-2", pin: "654321", headers: []string{"header-2", "new-1"}},
		},
		"update, plan keeps other headers": {
			// ignore_changes keeps the stored list: the configuration's
			// element at that index is another header, whose secret is not
			// sent for this one.
			live: liveAll,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-1"), version: v(1)}},
			},
			planned: []woHeader{{enabled: true, header: "X-Key", value: s("kept")}},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				headers: []woHeader{{enabled: true, header: "X-Key", value: s("kept")}},
			},
			want: sentSecrets{headers: []string{"kept"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := woAuth(t, tc.config.password, tc.config.pin, tc.config.headers)
			plannedHeaders := woPlannedHeaders(tc.config.headers)
			if tc.planned != nil {
				plannedHeaders = tc.planned
			}
			plan := woAuth(t, woPlanned(tc.config.password), woPlanned(tc.config.pin), plannedHeaders)
			prior := types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes)
			if !tc.create {
				prior = woAuth(t, tc.prior.password, tc.prior.pin, tc.prior.headers)
			}
			req := woRequest(woPlanned(tc.config.password), woPlanned(tc.config.pin), plannedHeaders)
			d := reverseProxyWriteOnlySecrets(context.Background(), config, plan, prior, tc.live, &req)
			if d.HasError() {
				t.Fatalf("unexpected diagnostics: %v", d)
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
// canonical name, also when the server lists them in another order; a name
// that repeats is matched occurrence by occurrence.
func Test_preserveAuthSecrets_headersByName(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	prior := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "X-A", version: v(1)},
		{enabled: true, header: "X-B", value: s("b-value")},
		{enabled: true, header: "X-Dup", value: s("first")},
		{enabled: true, header: "x-dup", value: s("second")},
	})
	read := woAuth(t, nil, nil, []woHeader{
		{enabled: true, header: "x-b", value: s("")},
		{enabled: true, header: "X-Dup", value: s("")},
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
		{enabled: true, header: "X-Dup", value: s("first")},
		{enabled: true, header: "X-A", version: v(1)},
		{enabled: true, header: "X-Dup", value: s("second")},
		{enabled: true, header: "X-New", value: s("")},
	})
	if !got.Equal(want) {
		t.Errorf("expected\n%v\nfound\n%v", want, got)
	}
}

// Test_reverseProxyWriteOnlySecrets_refused: before the update, a write-only
// rotation or keep that cannot be matched by canonical header name is
// refused rather than guessed. The configuration is the apply's, which
// ignore_changes does not touch, so it can differ from the plan.
func Test_reverseProxyWriteOnlySecrets_refused(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	live := &api.Service{Auth: api.ServiceAuthConfig{
		PasswordAuth: &api.PasswordAuthConfig{Enabled: true},
		HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Old"}},
	}}
	type auth struct {
		password *woSecret
		headers  []woHeader
	}
	for name, tc := range map[string]struct {
		config, planned, prior auth
		create                 bool
		wantError              string // empty: no error
		want                   sentSecrets
	}{
		"repeated header names": {
			// NetBird keeps both values by the same name, so neither can be
			// kept apart.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a-value")}, {enabled: true, header: "x-key", wo: s("b-value")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "x-key"}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "x-key"}}},
			wantError: "Header auth names repeat",
		},
		"repeated header names on create": {
			create:    true,
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a-value")}, {enabled: true, header: "x-key", value: s("b-value")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "x-key", value: s("b-value")}}},
			wantError: "Header auth names repeat",
		},
		"rename hidden by ignore_changes": {
			// ignore_changes on the header name: the plan keeps X-Old with
			// the new version, the configuration's secret is X-New's.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-value"), version: v(2)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(2)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Write-only secret not matched",
		},
		"stored value kept by an ignored ancestor": {
			// ignore_changes on auth.header_auths: the plan keeps the
			// stored value while the configuration moved to value_wo.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			wantError: "Stored secret kept",
		},
		"stored password kept by an ignored ancestor": {
			config:    auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned:   auth{password: &woSecret{enabled: true, stored: s("old-password")}},
			prior:     auth{password: &woSecret{enabled: true, stored: s("old-password")}},
			wantError: "Stored secret kept",
		},
		"password rotation without the secret": {
			config:    auth{password: &woSecret{enabled: true}},
			planned:   auth{password: &woSecret{enabled: true, version: v(2)}},
			prior:     auth{password: &woSecret{enabled: true, version: v(1)}},
			wantError: "Write-only secret not matched",
		},
		"ignored list kept": {
			// ignore_changes on auth.header_auths with nothing to rotate:
			// the plan's header keeps its value, matched by name.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Other", wo: s("other-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"matched by name, not index": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Old", wo: s("old-value"), version: v(1)}, {enabled: true, header: "X-Key", wo: s("key-value"), version: v(2)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(2)}, {enabled: true, header: "X-Old", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}, {enabled: true, header: "X-Old", version: v(1)}}},
			want:    sentSecrets{headers: []string{"key-value", ""}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := woAuth(t, tc.config.password, nil, tc.config.headers)
			plan := woAuth(t, tc.planned.password, nil, tc.planned.headers)
			prior := types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes)
			l := live
			if !tc.create {
				prior = woAuth(t, tc.prior.password, nil, tc.prior.headers)
			} else {
				l = nil
			}
			req := woRequest(tc.planned.password, nil, tc.planned.headers)
			d := reverseProxyWriteOnlySecrets(context.Background(), config, plan, prior, l, &req)
			text := diagText(d)
			for _, secret := range []string{"a-value", "b-value", "new-value", "old-value", "new-password", "old-password", "key-value", "other-value"} {
				if strings.Contains(text, secret) {
					t.Fatalf("a diagnostic holds a secret: %s", text)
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
				t.Errorf("expected %+v, found %+v", tc.want, got)
			}
		})
	}
}

// Test_headerAuthRepeatProblems: a configuration whose header auth names
// repeat (without regard to letter case) is refused at plan when one of them
// is write-only; with stored values only, each is sent and kept apart.
func Test_headerAuthRepeatProblems(t *testing.T) {
	s := types.StringValue
	for name, tc := range map[string]struct {
		headers []woHeader
		refused bool
	}{
		"write-only repeated": {headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a")}, {enabled: true, header: "x-key", value: s("b")}}, refused: true},
		"unknown write-only":  {headers: []woHeader{{enabled: true, header: "X-Key", wo: types.StringUnknown()}, {enabled: true, header: "X-KEY", wo: s("b")}}, refused: true},
		"stored repeated":     {headers: []woHeader{{enabled: true, header: "X-Key", value: s("a")}, {enabled: true, header: "x-key", value: s("b")}}},
		"write-only distinct": {headers: []woHeader{{enabled: true, header: "X-Key", wo: s("a")}, {enabled: true, header: "X-Other", wo: s("b")}}},
	} {
		t.Run(name, func(t *testing.T) {
			d := headerAuthRepeatProblems(context.Background(), woAuth(t, nil, nil, tc.headers))
			if d.HasError() != tc.refused {
				t.Errorf("expected refused %v, found %s", tc.refused, diagText(d))
			}
		})
	}
}
