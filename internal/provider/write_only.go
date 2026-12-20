// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// writeOnlyVersionChanged reports whether an update sends the write-only
// secret again: its *_wo_version is set and differs from the state. A version
// removed from the configuration (known to null) sends nothing: left out, the
// secret is sent only on create, and NetBird keeps the one it has, which may
// have been rotated since.
func writeOnlyVersionChanged(plan, state types.Int64) bool {
	return !plan.IsNull() && !plan.Equal(state)
}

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

// refuseStoredKept refuses a plan that keeps the stored secret (stored)
// while the configuration sets its write-only variant (wo). The
// configuration cannot set both, so only ignore_changes on the stored
// attribute keeps it: the old secret would then stay in the state, and
// writeOnlySecret would send it, not the write-only one, on the next
// version bump.
func refuseStoredKept(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan, stored, wo path.Path, diags *diag.Diagnostics) {
	if plan.Raw.IsNull() {
		return
	}
	var woValue, planned types.String
	diags.Append(config.GetAttribute(ctx, wo, &woValue)...)
	diags.Append(plan.GetAttribute(ctx, stored, &planned)...)
	// Only both known and set: complementary conditionals known only at
	// apply may leave either unknown, and the apply sets one of them.
	if diags.HasError() || woValue.IsNull() || woValue.IsUnknown() || planned.IsNull() || planned.IsUnknown() {
		return
	}
	diags.AddAttributeError(stored, "Stored secret kept",
		fmt.Sprintf("%[2]s is set, but the plan keeps %[1]s in the state, which only ignore_changes on %[1]s does. "+
			"The old value would stay in the state and be sent again on the next version bump. "+
			"Remove %[1]s from ignore_changes, so that the update removes it from the state.", stored, wo))
}
