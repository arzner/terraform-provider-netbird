// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// createRefused reports whether a failed create is NetBird's refusal, so
// nothing was created: a 4xx answer or a denial. After any other failure,
// such as a 5xx answer, a lost connection or an answer the provider could
// not read, the credential may exist.
func createRefused(err error) bool {
	var apiErr *netbird.APIError
	var denial netbirdDenial
	return errors.As(err, &denial) || errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
}

// mayExistWarning says that a create whose credential the provider cannot
// identify may have left one behind, and how to find it: by the configured
// name, since the ID is unknown. The name itself is not shown: it may come
// from a sensitive variable.
func mayExistWarning(diags *diag.Diagnostics, kind, noun, list, expiry string) {
	diags.AddWarning(kind+" may exist",
		fmt.Sprintf("The create may have succeeded without the provider learning the ID, so a %s with the configured name may exist until it expires after %s. "+
			"Check %s for one with that name and delete it.", noun, expiry, list))
}

// errorOutcome describes a failed cleanup call for a warning: the HTTP status
// when NetBird answered, the API client's own description of a request that
// failed otherwise (which quotes nothing), or fixed text. It never quotes
// NetBird's message, which may repeat what the request carried.
func errorOutcome(err error) string {
	var apiErr *netbird.APIError
	var denial netbirdDenial
	var reqErr requestError
	switch {
	case errors.As(err, &apiErr):
		return fmt.Sprintf("HTTP %d", apiErr.StatusCode)
	case errors.As(err, &denial):
		return "HTTP 403"
	case isOutermost(err, &reqErr):
		return reqErr.msg
	default:
		return "the request did not complete"
	}
}
