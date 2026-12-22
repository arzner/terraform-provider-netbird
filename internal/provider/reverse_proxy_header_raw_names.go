// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// answeredHeaderNames puts back into an update request (req) the header auth
// names as NetBird answered them in read, the service the private state
// records (serviceReadKey). Terraform keeps every string of a state in NFC,
// while NetBird keeps the bytes it was given: a name set outside Terraform
// (for example with U+212A KELVIN SIGN, whose NFC form is an ASCII K) would
// otherwise be renamed by every update that keeps it. A planned name that is
// the NFC form of exactly one answered name is sent as that name; one that
// is the NFC form of several is refused before the write ("Header name not
// representable"), naming its index only, since the state cannot tell which
// one it stands for.
func answeredHeaderNames(read map[string]any, req *api.ServiceRequest) diag.Diagnostics {
	var diags diag.Diagnostics
	if req.Auth == nil || req.Auth.HeaderAuths == nil {
		return diags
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
		switch raw := byNFC[headers[i].Header]; len(raw) {
		case 0:
		case 1:
			headers[i].Header = raw[0]
		default:
			diags.AddAttributeError(path.Root("auth").AtName("header_auths").AtListIndex(i).AtName("header"), "Header name not representable",
				fmt.Sprintf("NetBird holds more than one header auth whose name has the same Unicode normal form C as auth.header_auths[%d], "+
					"which is how Terraform stores it, so the update cannot tell which one it is. Rename or remove those header auths "+
					"on the server, then run plan again. Nothing was changed.", i))
		}
	}
	return diags
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
