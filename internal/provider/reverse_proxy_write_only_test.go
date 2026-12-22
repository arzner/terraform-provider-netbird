// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"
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

// writtenAsState is the private state's record when this provider wrote
// what the state (prior) shows: every enabled method and header auth, stored
// or write-only with the state's version.
func writtenAsState(t *testing.T, prior types.Object) writtenSecrets {
	t.Helper()
	w := writtenSecrets{Headers: map[string]writtenSecret{}}
	of := func(stored types.String, version types.Int64) *writtenSecret {
		if storedSecret(stored) {
			r := storedWritten(stored.ValueString())
			return &r
		}
		r := writeOnlyWritten(version)
		return &r
	}
	for _, m := range []struct{ method, name string }{{"password_auth", "password"}, {"pin_auth", "pin"}} {
		attrs := objectAttr(prior, m.method)
		if enabled, _ := attrs["enabled"].(types.Bool); !enabled.Equal(types.BoolValue(true)) {
			continue
		}
		stored, _ := attrs[m.name].(types.String)
		version, _ := attrs[m.name+"_wo_version"].(types.Int64)
		if m.name == "password" {
			w.Password = of(stored, version)
		} else {
			w.Pin = of(stored, version)
		}
	}
	var headers []ReverseProxyHeaderAuthModel
	if d := headerAuthModels(context.Background(), prior, &headers); d.HasError() {
		t.Fatalf("headers: %v", d)
	}
	for _, h := range headers {
		if h.Enabled.ValueBool() {
			w.Headers[http.CanonicalHeaderKey(h.Header.ValueString())] = *of(h.Value, h.ValueWoVersion)
		}
	}
	return w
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
		"update, methods disabled with stored secrets": {
			// NetBird stores a disabled method's secret in plaintext: none
			// is sent.
			live: liveAll,
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: false, stored: s("password-1")},
				pin:      &woSecret{enabled: false, stored: s("123456")},
			},
			prior: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, stored: s("password-1")},
				pin:      &woSecret{enabled: false, stored: s("123456")},
			},
			want: sentSecrets{},
		},
		"update, nothing held": {
			// The methods and the headers were disabled or absent on the
			// server: there is nothing to keep. Enabled again, each needs a
			// new version.
			live: &api.Service{Auth: api.ServiceAuthConfig{
				PasswordAuth: &api.PasswordAuthConfig{Enabled: false},
				HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}},
			}},
			config: struct {
				password, pin *woSecret
				headers       []woHeader
			}{
				password: &woSecret{enabled: true, wo: s("password-2"), version: v(2)},
				pin:      &woSecret{enabled: true, wo: s("654321"), version: v(2)},
				headers:  []woHeader{{enabled: true, header: "X-Key", wo: s("header-2"), version: v(2)}, {enabled: true, header: "X-New", wo: s("new-1"), version: v(2)}},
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
			_, d := reverseProxyWriteOnlySecrets(context.Background(), config, plan, prior, tc.live, writtenAsState(t, prior), &req)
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

// Test_methodEnableProblems: a new service that enables a password or pin
// method must carry a secret, stored or write-only; enabling it with "" is
// refused at plan.
func Test_methodEnableProblems(t *testing.T) {
	s := types.StringValue
	for name, tc := range map[string]struct {
		config  *woSecret
		refused bool
	}{
		"enabled, no secret":          {config: &woSecret{enabled: true}, refused: true},
		"enabled, stored empty":       {config: &woSecret{enabled: true, stored: s("")}, refused: true},
		"enabled, stored":             {config: &woSecret{enabled: true, stored: s("pw")}},
		"enabled, write-only":         {config: &woSecret{enabled: true, wo: s("pw")}},
		"enabled, write-only unknown": {config: &woSecret{enabled: true, wo: types.StringUnknown()}},
		"enabled, stored unknown":     {config: &woSecret{enabled: true, stored: types.StringUnknown()}},
		"disabled":                    {config: &woSecret{enabled: false}},
	} {
		t.Run(name, func(t *testing.T) {
			d := methodEnableProblems(woAuth(t, tc.config, nil, nil), woAuth(t, woPlanned(tc.config), nil, nil))
			if d.HasError() != tc.refused {
				t.Errorf("expected refused %v, found %s", tc.refused, diagText(d))
			}
			if d.HasError() && !strings.Contains(diagText(d), "New secret required") {
				t.Errorf("unexpected diagnostic %s", diagText(d))
			}
		})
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
		live                   *api.Service    // default: live
		written                *writtenSecrets // default: writtenAsState(prior)
		wantError              string          // empty: no error
		want                   sentSecrets
		wantWritten            *writtenSecrets // checked when set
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
			// X-New's version. The plan holds the versions by position, so
			// the names have to line up.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-value"), version: v(2)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(2)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Header auths partly ignored",
		},
		"rename hidden by ignore_changes, nothing held": {
			// The same while NetBird holds no enabled X-Old.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-value"), version: v(2)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(2)}}},
			prior:     auth{headers: []woHeader{{enabled: false, header: "X-Old", version: v(1)}}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Old"}}}},
			wantError: "Header auths partly ignored",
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
			// The planned version is not the recorded one, and the
			// configuration holds no password to send.
			config:    auth{password: &woSecret{enabled: true}},
			planned:   auth{password: &woSecret{enabled: true, version: v(2)}},
			prior:     auth{password: &woSecret{enabled: true, version: v(1)}},
			wantError: "New secret required",
		},
		"repeated stored header names": {
			// NetBird keeps only the last nonempty value of a name: a
			// repeated name has no meaning, stored or not.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", value: s("a-value")}, {enabled: false, header: "x-sensitive-name", value: s("b-value")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", value: s("a-value")}, {enabled: false, header: "x-sensitive-name", value: s("b-value")}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", value: s("a-value")}}},
			wantError: "Header auth names repeat",
		},
		"repeated names on the server": {
			// Set outside Terraform: a keep would get the last value of
			// the name, which may be the other entry's.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", wo: s("a-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", version: v(1)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Sensitive-Name", version: v(1)}}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Sensitive-Name"}, {Enabled: false, Header: "x-sensitive-name"}}}},
			wantError: "Header auth names repeat",
		},
		"stored password of a disabled method kept": {
			// Disabled does not exempt a method: the stored password would
			// stay in the state.
			config:    auth{password: &woSecret{enabled: false, wo: s("new-password"), version: v(1)}},
			planned:   auth{password: &woSecret{enabled: false, stored: s("old-password")}},
			prior:     auth{password: &woSecret{enabled: false, stored: s("old-password")}},
			wantError: "Stored secret kept",
		},
		"method enabled again without a new secret": {
			// NetBird holds no secret of a disabled method: enabling it with
			// "" would enable it without one.
			config:    auth{password: &woSecret{enabled: true}},
			planned:   auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:     auth{password: &woSecret{enabled: false, version: v(1)}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{Enabled: false}}},
			wantError: "New secret required",
		},
		"method enabled again with an unchanged version": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned: auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:   auth{password: &woSecret{enabled: false, version: v(1)}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{Enabled: false}}},
			want:    sentSecrets{password: "new-password"},
		},
		"method enabled again with a new version": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(2)}},
			planned: auth{password: &woSecret{enabled: true, version: v(2)}},
			prior:   auth{password: &woSecret{enabled: false, version: v(1)}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{Enabled: false}}},
			want:    sentSecrets{password: "new-password"},
		},
		"created enabled without a secret": {
			create:    true,
			config:    auth{password: &woSecret{enabled: true}},
			planned:   auth{password: &woSecret{enabled: true}},
			wantError: "New secret required",
		},
		"imported, then write-only": {
			// An import records nothing: the configured value_wo is sent,
			// though the version is the plan's first.
			config:      auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned:     auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:       auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			written:     &writtenSecrets{},
			want:        sentSecrets{headers: []string{"new-value"}},
			wantWritten: &writtenSecrets{Headers: map[string]writtenSecret{"X-Key": writeOnlyWritten(v(1))}},
		},
		"ignored list kept": {
			// ignore_changes on auth.header_auths as a whole: the plan is
			// the state's list, which keeps its values; nothing is taken
			// from the configuration's.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Other", wo: s("other-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"stored values swapped under ignored names": {
			// ignore_changes on each header_auths[*].header while the
			// configuration moved to stored values in the other order: the
			// plan pairs A with B's value. Refused.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Old", value: s("b-value")}, {enabled: true, header: "X-Key", value: s("a-value")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("b-value")}, {enabled: true, header: "X-Old", value: s("a-value")}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}, {enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Header auths partly ignored",
		},
		"reorder under ignored versions": {
			// ignore_changes on each value_wo_version with the list
			// reordered: the names line up, the versions are the state's
			// by position. Refused.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Old", wo: s("b-value"), version: v(2)}, {enabled: true, header: "X-Key", wo: s("a-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(1)}, {enabled: true, header: "X-Key", version: v(2)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}, {enabled: true, header: "X-Old", version: v(2)}}},
			wantError: "Header auths partly ignored",
		},
		"header enabled again with the same version": {
			// Disabled, the header has no record: the configured value is
			// sent, whatever the version.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: false, header: "X-Key", version: v(1)}}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}}}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"header enabled again with a new version": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(2)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(2)}}},
			prior:   auth{headers: []woHeader{{enabled: false, header: "X-Key", version: v(1)}}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}}}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"header gone from the server, same version": {
			// NetBird holds none to keep: the configured one is sent.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"unchanged list keeps the live value": {
			// A rename: the plan keeps the stored value, which NetBird may
			// hold rotated since (outside Terraform). "" keeps it.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"whole list ignored keeps the live value": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("old-value")}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"stored value changed in the configuration": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}, {enabled: true, header: "X-Old", value: s("old-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("new-value")}, {enabled: true, header: "X-Old", value: s("old-value")}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Old", value: s("old-value")}, {enabled: true, header: "X-Key", value: s("a-value")}}},
			want:    sentSecrets{headers: []string{"new-value", ""}},
		},
		"whole list ignored, configuration reordered": {
			// Matched by name: X-Key is stored in the configuration too.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Old", wo: s("b-value"), version: v(1)}, {enabled: true, header: "X-Key", value: s("a-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			want:    sentSecrets{headers: []string{"", ""}},
		},
		"whole list ignored, stored value moved to value_wo": {
			// X-Key's stored value would stay in the state while the
			// configuration sets its value_wo.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Old", value: s("b-value")}, {enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Stored secret kept",
		},
		"disabled stored header sends nothing": {
			// NetBird stores a disabled header's value in plaintext: its
			// request value is always "".
			config:  auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("old-value")}}},
			planned: auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("old-value")}}},
			prior:   auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("old-value")}}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"disabled write-only header sends nothing": {
			config:  auth{headers: []woHeader{{enabled: false, header: "X-Key", wo: s("new-value"), version: v(2)}}},
			planned: auth{headers: []woHeader{{enabled: false, header: "X-Key", version: v(2)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"server repeats a kept stored name while another rotates": {
			// A second enabled x-key appeared on the server: "" for X-Key
			// would keep the last nonempty value of the name.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", wo: s("new-value"), version: v(2)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(2)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Old", version: v(1)}}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Old"}, {Enabled: true, Header: "x-key"}}}},
			wantError: "Header auth names repeat",
		},
		"password enabled again, same version, enabled on the server": {
			// Enabled on the server after the plan, maybe with another
			// password: the state has it disabled, so there is no record,
			// and the configured one is sent.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned: auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:   auth{password: &woSecret{enabled: false, version: v(1)}},
			want:    sentSecrets{password: "new-password"},
		},
		"new password without a version, on the server": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password")}},
			planned: auth{password: &woSecret{enabled: true}},
			prior:   auth{},
			want:    sentSecrets{password: "new-password"},
		},
		"new password without a version": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password")}},
			planned: auth{password: &woSecret{enabled: true}},
			prior:   auth{},
			live:    &api.Service{Auth: api.ServiceAuthConfig{}},
			want:    sentSecrets{password: "new-password"},
		},
		"new password with a version, on the server": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned: auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:   auth{},
			want:    sentSecrets{password: "new-password"},
		},
		"password enabled again with a stored one, on the server": {
			config:  auth{password: &woSecret{enabled: true, stored: s("new-password")}},
			planned: auth{password: &woSecret{enabled: true, stored: s("new-password")}},
			prior:   auth{password: &woSecret{enabled: false, stored: s("new-password")}},
			want:    sentSecrets{password: "new-password"},
		},
		"ignored list, configuration without write-only values": {
			// Nothing is taken from the configuration's list: the plan's
			// stored values and versions are sent as they are.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Other", value: s("other-value")}, {enabled: true, header: "X-New", value: s("new-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"reorder hidden by ignore_changes": {
			// ignore_changes on each header_auths[*].header with the list
			// reordered: the plan keeps the stored names, but takes the
			// versions by position, so X-Key's element carries X-Old's
			// bump, and the state would record it so. Refused.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Old", wo: s("new-value"), version: v(2)}, {enabled: true, header: "X-Key", wo: s("key-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(2)}, {enabled: true, header: "X-Old", version: v(1)}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}, {enabled: true, header: "X-Old", version: v(1)}}},
			wantError: "Header auths partly ignored",
		},
		"version removed keeps the header value": {
			// value_wo and its version replaced by value = "": a version
			// going to null is no rotation, and "" keeps the live value.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"repeated names in the plan only": {
			// auth.header_auths ignored as a whole while the state holds a
			// name twice (read from the server): the request would send it
			// twice.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "X-Other", value: s("b-value")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "x-key", value: s("b-value")}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}, {enabled: true, header: "x-key", value: s("b-value")}}},
			wantError: "Header auth names repeat",
		},
		"password placeholder is not a stored value": {
			// password = "" kept the server's password; ignore_changes on
			// it keeps "" in the plan while the configuration moves to
			// password_wo with a new version.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(2)}},
			planned: auth{password: &woSecret{enabled: true, stored: s(""), version: v(2)}},
			prior:   auth{password: &woSecret{enabled: true, stored: s(""), version: v(1)}},
			want:    sentSecrets{password: "new-password"},
		},
		"matched by name, not index": {
			// The list reordered in the configuration, and so in the plan:
			// the versions are compared with the state's by name.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(2)}, {enabled: true, header: "X-Old", wo: s("old-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(2)}, {enabled: true, header: "X-Old", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Old", version: v(1)}, {enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{"key-value", ""}},
		},
		"ignored header version": {
			// ignore_changes on value_wo_version: the plan keeps 1, so
			// nothing rotates, whatever the configuration's version.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(2)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			want:    sentSecrets{headers: []string{""}},
		},
		"password version removed": {
			// The record holds version 1, the plan none: what NetBird holds
			// is not proven to be the planned one, so it is sent.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password")}},
			planned: auth{password: &woSecret{enabled: true}},
			prior:   auth{password: &woSecret{enabled: true, version: v(1)}},
			want:    sentSecrets{password: "new-password"},
		},
		"password version ignored": {
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(2)}},
			planned: auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:   auth{password: &woSecret{enabled: true, version: v(1)}},
		},
		"header added, live one not kept": {
			// A header the state does not have, with value = "", while the
			// service on the server has one enabled header of that name
			// (added after the plan): a keep would leave whatever value the
			// server has. Only a header enabled in the state is kept.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			prior:     auth{headers: []woHeader{}},
			wantError: "New secret required",
		},
		"header enabled again with its stored value, enabled on the server": {
			// Enabled on the server after the plan, maybe with another
			// value: the enable sends the configured one.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			prior:   auth{headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			want:    sentSecrets{headers: []string{"a-value"}},
		},
		"new write-only header without a version, on the server": {
			// Enabled on the server, with no record: sent.
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key"}}},
			prior:   auth{headers: []woHeader{}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"new write-only header without a version": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-New", wo: s("new-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-New"}}},
			prior:   auth{headers: []woHeader{}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"new write-only header with a version, on the server": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("new-value"), version: v(1)}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:   auth{headers: []woHeader{}},
			want:    sentSecrets{headers: []string{"new-value"}},
		},
		"disabled password sends nothing": {
			// NetBird stores a disabled method's secret in plaintext.
			config:  auth{password: &woSecret{enabled: false, stored: s("old-password")}},
			planned: auth{password: &woSecret{enabled: false, stored: s("old-password")}},
			prior:   auth{password: &woSecret{enabled: false, stored: s("old-password")}},
		},
		"disabled password moved from write-only to stored": {
			config:  auth{password: &woSecret{enabled: false, stored: s("new-password")}},
			planned: auth{password: &woSecret{enabled: false, stored: s("new-password")}},
			prior:   auth{password: &woSecret{enabled: false, version: v(1)}},
		},
		"enabled outside, refreshed as enabled": {
			// A refresh made the state show the method and the header enabled
			// (NetBird holds secrets set outside Terraform), with the same
			// version as the configuration: no record, so the configured
			// ones are sent.
			config:      auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(1)}}},
			planned:     auth{password: &woSecret{enabled: true, version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			prior:       auth{password: &woSecret{enabled: true, version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", version: v(1)}}},
			written:     &writtenSecrets{},
			want:        sentSecrets{password: "new-password", headers: []string{"key-value"}},
			wantWritten: &writtenSecrets{Password: ptr(writeOnlyWritten(v(1))), Headers: map[string]writtenSecret{"X-Key": writeOnlyWritten(v(1))}},
		},
		"enabled outside, version ignored": {
			// ignore_changes on the version keeps the null a refresh read:
			// no record matches, so the configured password is sent,
			// recorded without a version.
			config:      auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned:     auth{password: &woSecret{enabled: true}},
			prior:       auth{password: &woSecret{enabled: true}},
			written:     &writtenSecrets{},
			want:        sentSecrets{password: "new-password"},
			wantWritten: &writtenSecrets{Password: ptr(writeOnlyWritten(types.Int64Null()))},
		},
		"enabled outside, header version ignored": {
			// The same for a header auth: the plan keeps the state's list,
			// so nothing is taken from the configuration, whose value_wo
			// for the name says it is not left out. Refused.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", wo: s("key-value"), version: v(1)}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key"}}},
			prior:     auth{headers: []woHeader{{enabled: true, header: "X-Key"}}},
			written:   &writtenSecrets{},
			wantError: "New secret required",
		},
		"recorded, version ignored": {
			// The same once recorded: kept.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned: auth{password: &woSecret{enabled: true}},
			prior:   auth{password: &woSecret{enabled: true}},
			written: &writtenSecrets{Password: ptr(writeOnlyWritten(types.Int64Null()))},
		},
		"back to write-only from a stored password": {
			// The stored password kept the write-only version 1 (ignored):
			// the record is the stored one, so the configured write-only
			// password is sent although the version is 1 again.
			config:      auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned:     auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:       auth{password: &woSecret{enabled: true, stored: s("old-password"), version: v(1)}},
			want:        sentSecrets{password: "new-password"},
			wantWritten: &writtenSecrets{Password: ptr(writeOnlyWritten(v(1)))},
		},
		"stored header, recorded as another value": {
			// The record is of another stored value: the planned one is
			// sent.
			config:      auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			planned:     auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			prior:       auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			written:     &writtenSecrets{Headers: map[string]writtenSecret{"X-Key": storedWritten("b-value")}},
			want:        sentSecrets{headers: []string{"a-value"}},
			wantWritten: &writtenSecrets{Headers: map[string]writtenSecret{"X-Key": storedWritten("a-value")}},
		},
		"stored header, recorded as write-only": {
			config:  auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			planned: auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			prior:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			written: &writtenSecrets{Headers: map[string]writtenSecret{"X-Key": writeOnlyWritten(types.Int64Null())}},
			want:    sentSecrets{headers: []string{"a-value"}},
		},
		"recorded, not held": {
			// Recorded, but NetBird no longer holds it enabled (disabled
			// after the last refresh): sent.
			config:  auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}},
			planned: auth{password: &woSecret{enabled: true, version: v(1)}},
			prior:   auth{password: &woSecret{enabled: true, version: v(1)}},
			live:    &api.Service{Auth: api.ServiceAuthConfig{PasswordAuth: &api.PasswordAuthConfig{Enabled: false}}},
			want:    sentSecrets{password: "new-password"},
		},
		"recorded, kept": {
			config:      auth{password: &woSecret{enabled: true, wo: s("new-password"), version: v(1)}, headers: []woHeader{{enabled: true, header: "x-key", wo: s("key-value"), version: v(3)}}},
			planned:     auth{password: &woSecret{enabled: true, version: v(1)}, headers: []woHeader{{enabled: true, header: "x-key", version: v(3)}}},
			prior:       auth{password: &woSecret{enabled: true, version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", version: v(3)}}},
			want:        sentSecrets{headers: []string{""}},
			wantWritten: &writtenSecrets{Password: ptr(writeOnlyWritten(v(1))), Headers: map[string]writtenSecret{"X-Key": writeOnlyWritten(v(3))}},
		},
		"left out of the configuration, recorded": {
			// No secret configured at all (as after an import): NetBird
			// keeps its own, and the record stays.
			config:      auth{password: &woSecret{enabled: true}},
			planned:     auth{password: &woSecret{enabled: true}},
			prior:       auth{password: &woSecret{enabled: true}},
			written:     &writtenSecrets{Password: ptr(writeOnlyWritten(v(4)))},
			wantWritten: &writtenSecrets{Password: ptr(writeOnlyWritten(v(4)))},
		},
		"left out of the configuration, disabled in the state": {
			config:    auth{password: &woSecret{enabled: true}},
			planned:   auth{password: &woSecret{enabled: true}},
			prior:     auth{password: &woSecret{enabled: false}},
			wantError: "New secret required",
		},
		"disabled drops the record": {
			config:      auth{password: &woSecret{enabled: false, wo: s("new-password"), version: v(1)}, headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			planned:     auth{password: &woSecret{enabled: false, version: v(1)}, headers: []woHeader{{enabled: false, header: "X-Key", value: s("a-value")}}},
			prior:       auth{password: &woSecret{enabled: true, version: v(1)}, headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			want:        sentSecrets{headers: []string{""}},
			wantWritten: &writtenSecrets{},
		},
		"stored password, recorded": {
			// A stored password or pin is sent on every update, recorded or
			// not (#220); a stored header value is kept while recorded.
			config:      auth{password: &woSecret{enabled: true, stored: s("old-password")}, headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			planned:     auth{password: &woSecret{enabled: true, stored: s("old-password")}, headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			prior:       auth{password: &woSecret{enabled: true, stored: s("old-password")}, headers: []woHeader{{enabled: true, header: "X-Key", value: s("a-value")}}},
			want:        sentSecrets{password: "old-password", headers: []string{""}},
			wantWritten: &writtenSecrets{Password: ptr(storedWritten("old-password")), Headers: map[string]writtenSecret{"X-Key": storedWritten("a-value")}},
		},
		"header added, none live": {
			// "" would enable it without a value.
			config:    auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			planned:   auth{headers: []woHeader{{enabled: true, header: "X-Key", value: s("")}}},
			prior:     auth{headers: []woHeader{}},
			live:      &api.Service{Auth: api.ServiceAuthConfig{HeaderAuths: &[]api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}}}},
			wantError: "New secret required",
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := woAuth(t, tc.config.password, nil, tc.config.headers)
			plan := woAuth(t, tc.planned.password, nil, tc.planned.headers)
			prior := types.ObjectNull(ReverseProxyServiceAuthModel{}.TFType().AttrTypes)
			l := live
			if tc.live != nil {
				l = tc.live
			}
			if !tc.create {
				prior = woAuth(t, tc.prior.password, nil, tc.prior.headers)
			} else {
				l = nil
			}
			req := woRequest(tc.planned.password, nil, tc.planned.headers)
			written := writtenAsState(t, prior)
			if tc.written != nil {
				written = *tc.written
			}
			next, d := reverseProxyWriteOnlySecrets(context.Background(), config, plan, prior, l, written, &req)
			text := diagText(d)
			for _, secret := range []string{"a-value", "b-value", "new-value", "old-value", "new-password", "old-password", "key-value", "other-value"} {
				if strings.Contains(text, secret) {
					t.Fatalf("a diagnostic holds a secret: %s", text)
				}
			}
			// Header names may come from sensitive values too: diagnostics
			// name list indices only.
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
				t.Errorf("expected %+v, found %+v", tc.want, got)
			}
			if tc.wantWritten != nil {
				if tc.wantWritten.Headers == nil {
					tc.wantWritten.Headers = map[string]writtenSecret{}
				}
				if !reflect.DeepEqual(next, *tc.wantWritten) {
					t.Errorf("expected the record %+v, found %+v", *tc.wantWritten, next)
				}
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

// Test_headerAuthsChangedSincePlan: each header auth of the state or the
// plan is compared with the server's by name (exact, since NetBird keeps
// the spelling) and enabled, also while another one changes: the server's
// has to be the state's or the plan's. One the plan removes may be gone
// already; one the plan adds may not be there yet.
func Test_headerAuthsChangedSincePlan(t *testing.T) {
	v := types.Int64Value
	state := []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other", version: v(1)}}
	for name, tc := range map[string]struct {
		state   []woHeader // default: state
		plan    []woHeader // default: the state's
		live    []api.HeaderAuthConfig
		read    []string // the names as the last read answered them
		changed bool
	}{
		"same":             {live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}}},
		"case-only rename": {live: []api.HeaderAuthConfig{{Enabled: true, Header: "x-key"}, {Enabled: true, Header: "X-Other"}}, changed: true},
		"disabled":         {live: []api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}}, changed: true},
		"added":            {live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}, {Enabled: true, Header: "X-New"}}, changed: true},
		"removed":          {live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Other"}}, changed: true},
		"all removed":      {changed: true},
		"reordered":        {live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Other"}, {Enabled: true, Header: "X-Key"}}},
		"disabled while another rotates": {
			plan:    []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other", version: v(2)}},
			live:    []api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}},
			changed: true,
		},
		"live as planned": {
			plan: []woHeader{{enabled: false, header: "X-Key"}, {enabled: true, header: "X-Other", version: v(1)}},
			live: []api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}},
		},
		"removed by the plan, gone": {
			plan: []woHeader{{enabled: true, header: "X-Other", version: v(1)}},
			live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Other"}},
		},
		"removed by the plan, changed": {
			plan:    []woHeader{{enabled: true, header: "X-Other", version: v(1)}},
			live:    []api.HeaderAuthConfig{{Enabled: false, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}},
			changed: true,
		},
		"removed by the plan, read unnormalized": {
			// NetBird keeps the name's bytes as set outside Terraform; the
			// state holds them normalized (NFC).
			state: []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other"}, {enabled: false, header: "X-caf\u00e9"}},
			plan:  []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other"}},
			live:  []api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}, {Enabled: false, Header: "X-cafe\u0301"}},
			read:  []string{"X-Key", "X-Other", "X-cafe\u0301"},
		},
		"unnormalized name not read": {
			// Not as the last read answered it: renamed since.
			state:   []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other"}, {enabled: false, header: "X-caf\u00e9"}},
			plan:    []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other"}},
			live:    []api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}, {Enabled: false, Header: "X-cafe\u0301"}},
			read:    []string{"X-Key", "X-Other", "X-caf\u00e9"},
			changed: true,
		},
		"added by the plan, not yet live": {
			plan: []woHeader{{enabled: true, header: "X-Key"}, {enabled: true, header: "X-Other", version: v(1)}, {enabled: true, header: "X-New"}},
			live: []api.HeaderAuthConfig{{Enabled: true, Header: "X-Key"}, {Enabled: true, Header: "X-Other"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			live := &api.Service{}
			if tc.live != nil {
				live.Auth.HeaderAuths = &tc.live
			}
			prior := state
			if tc.state != nil {
				prior = tc.state
			}
			plan := prior
			if tc.plan != nil {
				plan = tc.plan
			}
			got := headerAuthsChangedSincePlan(woAuth(t, nil, nil, prior), woAuth(t, nil, nil, plan), live, tc.read)
			if (len(got) > 0) != tc.changed {
				t.Errorf("expected changed %v, found %v", tc.changed, got)
			}
			for _, line := range got {
				for _, n := range []string{"x-key", "x-other", "x-new"} {
					if strings.Contains(strings.ToLower(line), n) {
						t.Errorf("a line holds a header name: %s", line)
					}
				}
			}
		})
	}
}

// Test_readWrittenSecrets: a refresh drops the record of a method or header
// auth NetBird no longer holds enabled (or holds twice), and reads one NetBird
// holds enabled without a record with no secret and no version: the next
// plan sets the configured one, and the update sends it. One recorded keeps
// what the state has.
func Test_readWrittenSecrets(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	auth := woAuth(t,
		&woSecret{enabled: true, stored: s("pw"), version: v(1)},
		&woSecret{enabled: true, version: v(1)},
		[]woHeader{
			{enabled: true, header: "X-Wo", version: v(1)},
			{enabled: true, header: "X-Stored", value: s("stored")},
			{enabled: true, header: "X-Kept", value: s("kept"), version: v(1)},
			{enabled: false, header: "X-Off", value: s("off"), version: v(1)},
		})
	svc := &api.Service{Auth: api.ServiceAuthConfig{
		PasswordAuth: &api.PasswordAuthConfig{Enabled: true},
		PinAuth:      &api.PINAuthConfig{Enabled: true},
		HeaderAuths: &[]api.HeaderAuthConfig{
			{Enabled: true, Header: "X-Wo"}, {Enabled: true, Header: "X-Stored"}, {Enabled: true, Header: "X-Kept"}, {Enabled: false, Header: "X-Off"},
		},
	}}
	written := writtenSecrets{
		Pin: ptr(writeOnlyWritten(v(1))),
		Headers: map[string]writtenSecret{
			"X-Kept": storedWritten("kept"),
			"X-Off":  storedWritten("off"),
			"X-Gone": storedWritten("gone"),
		},
	}
	got, next, d := readWrittenSecrets(context.Background(), svc, auth, written)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	want := woAuth(t,
		&woSecret{enabled: true},
		&woSecret{enabled: true, version: v(1)},
		[]woHeader{
			{enabled: true, header: "X-Wo"},
			{enabled: true, header: "X-Stored"},
			{enabled: true, header: "X-Kept", value: s("kept"), version: v(1)},
			{enabled: false, header: "X-Off", value: s("off"), version: v(1)},
		})
	if !got.Equal(want) {
		t.Errorf("expected\n%v\nfound\n%v", want, got)
	}
	wantNext := writtenSecrets{Pin: ptr(writeOnlyWritten(v(1))), Headers: map[string]writtenSecret{"X-Kept": storedWritten("kept")}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("expected the record %+v, found %+v", wantNext, next)
	}
	// Disabled or gone on the server: the records are dropped, the state's
	// values kept.
	off := &api.Service{Auth: api.ServiceAuthConfig{
		PasswordAuth: &api.PasswordAuthConfig{Enabled: false},
		HeaderAuths:  &[]api.HeaderAuthConfig{{Enabled: true, Header: "X-Kept"}, {Enabled: true, Header: "x-kept"}},
	}}
	stateOff := woAuth(t, &woSecret{enabled: false, stored: s("pw")}, nil, []woHeader{{enabled: true, header: "X-Kept", value: s("kept")}, {enabled: true, header: "x-kept", value: s("kept")}})
	got, next, _ = readWrittenSecrets(context.Background(), off, stateOff,
		writtenSecrets{Password: ptr(storedWritten("pw")), Pin: ptr(writeOnlyWritten(v(1))), Headers: map[string]writtenSecret{"X-Kept": storedWritten("kept")}})
	if next.Password != nil || next.Pin != nil || len(next.Headers) != 0 {
		t.Errorf("expected every record dropped, found %+v", next)
	}
	if pw := objectAttr(got, "password_auth"); !pw["password"].Equal(s("pw")) {
		t.Errorf("expected the disabled password kept in the state, found %v", pw["password"])
	}
}

// Test_loadWrittenSecrets: a state from before the record takes the stored
// secrets of enabled methods and header auths as written, as the provider
// that wrote it sent every stored secret; a record, also an empty one, is
// read as it is.
func Test_loadWrittenSecrets(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	prior := woAuth(t,
		&woSecret{enabled: true, stored: s("pw")},
		&woSecret{enabled: false, stored: s("123456")},
		[]woHeader{
			{enabled: true, header: "X-Stored", value: s("stored")},
			{enabled: true, header: "X-Empty", value: s("")},
			{enabled: true, header: "X-Wo", version: v(1)},
			{enabled: false, header: "X-Off", value: s("off")},
		})
	got := loadWrittenSecrets(context.Background(), fakePrivate{}, prior)
	want := writtenSecrets{Password: ptr(storedWritten("pw")), Headers: map[string]writtenSecret{"X-Stored": storedWritten("stored")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected %+v, found %+v", want, got)
	}
	if got := loadWrittenSecrets(context.Background(), fakePrivate{writtenSecretsKey: []byte("{}")}, prior); got.Password != nil || len(got.Headers) != 0 {
		t.Errorf("expected the empty record, found %+v", got)
	}
}

type fakePrivate map[string][]byte

func (f fakePrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return f[key], nil
}

// Test_unsentWriteOnlySecrets: an enabled method or header auth whose
// write-only secret the configuration sets is unsent while the record does
// not hold it at the planned version; a stored secret, a disabled one, or
// one recorded at the planned version is not.
func Test_unsentWriteOnlySecrets(t *testing.T) {
	v := types.Int64Value
	s := types.StringValue
	config := woAuth(t,
		&woSecret{enabled: true, wo: s("pw"), version: v(1)},
		&woSecret{enabled: false, wo: s("123456"), version: v(1)},
		[]woHeader{
			{enabled: true, header: "X-Wo", wo: s("key"), version: v(1)},
			{enabled: true, header: "X-Stored", value: s("stored")},
			{enabled: true, header: "X-Recorded", wo: s("rec"), version: v(2)},
		})
	plan := woAuth(t,
		&woSecret{enabled: true},
		&woSecret{enabled: false, version: v(1)},
		[]woHeader{
			{enabled: true, header: "X-Wo"},
			{enabled: true, header: "X-Stored", value: s("stored")},
			{enabled: true, header: "x-recorded", version: v(2)},
		})
	got := unsentWriteOnlySecrets(context.Background(), config, plan, writtenSecrets{
		Password: ptr(writeOnlyWritten(v(1))),
		Headers:  map[string]writtenSecret{"X-Recorded": writeOnlyWritten(v(2)), "X-Wo": writeOnlyWritten(v(1))},
	})
	want := []string{`auth.password_auth`, `auth.header_auths[0]`}
	var paths []string
	for _, p := range got {
		paths = append(paths, p.String())
	}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("expected %v, found %v", want, paths)
	}
	// Recorded at the planned versions: nothing.
	if got := unsentWriteOnlySecrets(context.Background(), config, plan, writtenSecrets{
		Password: ptr(writeOnlyWritten(types.Int64Null())),
		Headers:  map[string]writtenSecret{"X-Recorded": writeOnlyWritten(v(2)), "X-Wo": writeOnlyWritten(types.Int64Null())},
	}); len(got) != 0 {
		t.Errorf("expected nothing unsent, found %v", got)
	}
}
