// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// checkToken asks the Management API for the token's account before any
// resource runs. NetBird answers every request of a revoked PAT with 404, and
// every request of another account's token with 404 for this account's
// objects; reads and deletes would take those as objects already gone and
// empty the state while everything stays on the server. An empty accountID
// skips the account comparison.
func checkToken(ctx context.Context, client *netbird.Client, managementURL, accountID string) diag.Diagnostics {
	var diags diag.Diagnostics
	accounts, err := client.Accounts.List(ctx)
	var apiErr *netbird.APIError
	switch {
	case err == nil:
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusNotFound):
		// The server's message is left out: for a revoked PAT it names the
		// token's hash.
		diags.AddError("Invalid NetBird token", fmt.Sprintf(
			"The Management API at %s rejected the token (HTTP %d) when the provider asked for its account. "+
				"The token is invalid, expired or revoked, or management_url does not point at the NetBird "+
				"Management API. The provider stops here because NetBird answers every request of such a "+
				"token with an error that reads and deletes would take as objects removed outside Terraform.",
			managementURL, apiErr.StatusCode))
		return diags
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden:
		// The server authenticated the token; its role only may not read the
		// account, which the resources it can manage do not need.
		if accountID == "" {
			return diags
		}
		diags.AddError("Cannot check account_id", fmt.Sprintf(
			"The token is valid, but its role may not read the account (GET /api/accounts answered HTTP 403), "+
				"so the provider cannot confirm that it belongs to account %q. Use a token whose role can read "+
				"the account, or remove account_id.", accountID))
		return diags
	default:
		diags.AddError("Cannot check the NetBird token",
			fmt.Sprintf("Asking the Management API at %s for the token's account failed: %s", managementURL, err))
		return diags
	}
	if accountID == "" {
		return diags
	}
	if len(accounts) != 1 {
		diags.AddError("Cannot check account_id", fmt.Sprintf(
			"The Management API returned %d accounts for the token, expected exactly one.", len(accounts)))
		return diags
	}
	if accounts[0].Id != accountID {
		diags.AddError("Wrong NetBird account", fmt.Sprintf(
			"The Management API reports account %q for the token, but account_id (or NB_ACCOUNT_ID) is "+
				"%q. The provider stops before it reads or changes anything in the other account.",
			accounts[0].Id, accountID))
	}
	return diags
}
