// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_answeredHeaderNames: a planned header name (NFC, as Terraform keeps
// it) is sent as NetBird answered it when exactly one answered name has it
// as its NFC form; several are refused by index, without a name.
func Test_answeredHeaderNames(t *testing.T) {
	const kelvin, cafe = "X-\u212Aey", "X-cafe\u0301"
	for name, tc := range map[string]struct {
		answered []string
		planned  []string
		want     []string
		refused  bool
	}{
		"Kelvin sign":        {answered: []string{kelvin}, planned: []string{"X-Key"}, want: []string{kelvin}},
		"not NFC":            {answered: []string{cafe, "X-Other"}, planned: []string{"X-Other", "X-caf\u00e9"}, want: []string{"X-Other", cafe}},
		"ASCII":              {answered: []string{"X-Key"}, planned: []string{"X-Key"}, want: []string{"X-Key"}},
		"not answered":       {answered: []string{kelvin}, planned: []string{"X-New"}, want: []string{"X-New"}},
		"none answered":      {planned: []string{"X-Key"}, want: []string{"X-Key"}},
		"answered twice":     {answered: []string{kelvin, kelvin}, planned: []string{"X-Key"}, want: []string{kelvin}},
		"two with that form": {answered: []string{kelvin, "X-Key"}, planned: []string{"X-Other", "X-Key"}, refused: true},
		"case is a new name": {answered: []string{kelvin}, planned: []string{"x-key"}, want: []string{"x-key"}},
	} {
		t.Run(name, func(t *testing.T) {
			var answered []any
			for _, h := range tc.answered {
				answered = append(answered, map[string]any{"enabled": false, "header": h})
			}
			read := map[string]any{"auth": map[string]any{"header_auths": answered}}
			var headers []api.HeaderAuthConfig
			for _, h := range tc.planned {
				headers = append(headers, api.HeaderAuthConfig{Header: h})
			}
			req := api.ServiceRequest{Auth: &api.ServiceAuthConfig{HeaderAuths: &headers}}
			d := answeredHeaderNames(read, &req)
			text := diagText(d)
			if d.HasError() != tc.refused || tc.refused && !strings.Contains(text, "Header name not representable") {
				t.Fatalf("expected refused %v, found %s", tc.refused, text)
			}
			if tc.refused {
				if !strings.Contains(text, "auth.header_auths[1]") || strings.Contains(text, "Key") || strings.Contains(text, "\u212A") {
					t.Errorf("expected index 1 only, found %s", text)
				}
				return
			}
			var got []string
			for _, h := range *req.Auth.HeaderAuths {
				got = append(got, h.Header)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Errorf("expected %q, found %q", tc.want, got)
			}
		})
	}
}
