// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// writeOnlySecret returns the secret a create or update request carries.
//
// A secret set in its stored attribute (stored, from the plan) is sent as
// before. Otherwise the secret comes from its write-only attribute (wo),
// which is null in every plan and state, so it is read from the
// configuration, and only when send is set: on create, and on an update
// whose *_wo_version changed. The version is the only change the provider can
// see, since neither the plan nor the state holds the value nor does NetBird
// return it. A null result means the request leaves the secret out, which
// keeps the one NetBird has.
func writeOnlySecret(ctx context.Context, config tfsdk.Config, wo path.Path, stored types.String, send bool) (types.String, diag.Diagnostics) {
	if !stored.IsNull() || !send {
		return stored, nil
	}
	var secret types.String
	diags := config.GetAttribute(ctx, wo, &secret)
	return secret, diags
}
