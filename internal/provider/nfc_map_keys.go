// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"golang.org/x/text/unicode/norm"
)

// checkNFCKeys refuses a map NetBird returned with two keys that differ only in
// Unicode normalization, such as a precomposed and a decomposed accent. NetBird
// stores keys as written, but Terraform holds every string in NFC, so the state
// can keep only one of the two and which one wins would depend on map order.
// The error names the attribute but not the key: keys are operator-typed and
// the diagnostic should not echo them.
func checkNFCKeys[V any](attribute string, m map[string]V) diag.Diagnostics {
	seen := make(map[string]struct{}, len(m))
	for k := range m {
		c := norm.NFC.String(k)
		if _, ok := seen[c]; ok {
			var ret diag.Diagnostics
			ret.AddError("Ambiguous "+attribute+" keys in NetBird",
				fmt.Sprintf("NetBird holds two %s keys that differ only in Unicode normalization (for example a precomposed "+
					"and a decomposed accent). Terraform stores strings in NFC form, so the state cannot hold both, and the "+
					"provider does not pick one. Rename or remove one of the two keys in NetBird.", attribute))
			return ret
		}
		seen[c] = struct{}{}
	}
	return nil
}

// uniqueModelIDs refuses a models list that repeats an id. NetBird accepts the
// list, but routing (providerModelIDs) and pricing (the synthesizer's pricing
// table) both keep only the first model with an id, so the later entries have
// no effect, and the provider could not pair them with what the server returns.
// Ids are compared in NFC, the form Terraform sends them in.
type uniqueModelIDs struct{}

func (uniqueModelIDs) Description(context.Context) string {
	return "each model id appears once"
}

func (v uniqueModelIDs) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (uniqueModelIDs) ValidateList(_ context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	first := map[string]int{}
	for i, e := range req.ConfigValue.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue
		}
		id, ok := obj.Attributes()["id"].(types.String)
		if !ok || id.IsNull() || id.IsUnknown() {
			continue
		}
		c := norm.NFC.String(id.ValueString())
		if j, ok := first[c]; ok {
			resp.Diagnostics.AddAttributeError(req.Path.AtListIndex(i).AtName("id"), "Duplicate model id",
				fmt.Sprintf("Model %d repeats the id of model %d. NetBird routes and prices only the first model with an id "+
					"and ignores the others, so each id must appear once.", i, j))
			continue
		}
		first[c] = i
	}
}

// uniqueModelIDsIn reports whether no two models share an id (in NFC, as the
// state holds them). Models sharing one, created outside Terraform, are not
// alike: NetBird uses the first, so their order is kept as the server has it
// rather than sorted by content.
func uniqueModelIDsIn(models []api.AgentNetworkProviderModel) bool {
	seen := make(map[string]struct{}, len(models))
	for _, m := range models {
		c := norm.NFC.String(m.Id)
		if _, ok := seen[c]; ok {
			return false
		}
		seen[c] = struct{}{}
	}
	return true
}
