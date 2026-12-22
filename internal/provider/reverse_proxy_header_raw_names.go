// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// answeredHeaderNames puts back into an update request (req) the names of
// disabled header auths as NetBird answered them in read, the service the
// private state records (serviceReadKey). Terraform keeps every string of a
// state in NFC, while NetBird keeps the bytes it was given: a name set
// outside Terraform (for example with U+212A KELVIN SIGN, whose NFC form is
// an ASCII K) would otherwise be renamed by every update that keeps it.
// NetBird refuses an enabled header auth whose name is not an HTTP token, so
// only a disabled one can have such a name, and an enabled one is sent as
// planned. A planned disabled name that is the NFC form of exactly one
// answered name is sent as that name; one that is the NFC form of several is
// refused before the write ("Header name not representable"), naming its
// index only, since the state cannot tell which one it stands for.
//
// It returns, for each name it replaced, the planned name it stands for: the
// answer to the write holds the replaced name, and the state keeps the
// planned one (restorePlannedHeaderNames).
func answeredHeaderNames(read map[string]any, req *api.ServiceRequest) (map[string]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	planned := map[string]string{}
	if req.Auth == nil || req.Auth.HeaderAuths == nil {
		return planned, diags
	}
	byNFC := map[string][]string{}
	auth, _ := read["auth"].(map[string]any)
	answered, _ := auth["header_auths"].([]any)
	for _, h := range answered {
		h, _ := h.(map[string]any)
		name, ok := h["header"].(string)
		if !ok {
			continue
		}
		key := norm.NFC.String(name)
		if !containsString(byNFC[key], name) {
			byNFC[key] = append(byNFC[key], name)
		}
	}
	headers := *req.Auth.HeaderAuths
	for i := range headers {
		if headers[i].Enabled {
			continue
		}
		switch raw := byNFC[headers[i].Header]; len(raw) {
		case 0:
		case 1:
			if raw[0] != headers[i].Header {
				planned[raw[0]] = headers[i].Header
				headers[i].Header = raw[0]
			}
		default:
			diags.AddAttributeError(path.Root("auth").AtName("header_auths").AtListIndex(i).AtName("header"), "Header name not representable",
				fmt.Sprintf("NetBird holds more than one header auth whose name has the same Unicode normal form C as auth.header_auths[%d], "+
					"which is how Terraform stores it, so the update cannot tell which one it is. Rename or remove those header auths "+
					"on the server, then run plan again. Nothing was changed.", i))
		}
	}
	return planned, diags
}

// restorePlannedHeaderNames returns svc, the answer to a write, with each
// header auth name that answeredHeaderNames replaced in the request put back
// to the planned name it stands for, so the state is matched with the plan
// row by row: the planned name, its value and its version. svc itself, which
// the record compares, is not changed.
func restorePlannedHeaderNames(svc *api.Service, planned map[string]string) *api.Service {
	if svc == nil || len(planned) == 0 || svc.Auth.HeaderAuths == nil {
		return svc
	}
	out := *svc
	headers := slices.Clone(*svc.Auth.HeaderAuths)
	for i := range headers {
		if name, ok := planned[headers[i].Header]; ok {
			headers[i].Header = name
		}
	}
	out.Auth.HeaderAuths = &headers
	return &out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
