// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// startupCheckTimeout bounds the startup check, which has no other deadline
// than Terraform's own cancellation.
var startupCheckTimeout = time.Minute

// checkToken asks the Management API for the token's account before any
// resource runs. NetBird answers every request of a revoked PAT with 404, and
// every request of another account's token with 404 for this account's
// objects; reads and deletes would take those as objects already gone and
// empty the state while everything stays on the server. An empty accountID
// skips the account comparison.
func checkToken(ctx context.Context, client *netbird.Client, managementURL, accountID string) diag.Diagnostics {
	var diags diag.Diagnostics
	endpoint := endpointForDiagnostics(managementURL)
	ctx, cancel := context.WithTimeout(ctx, startupCheckTimeout)
	defer cancel()
	accounts, err := client.Accounts.List(ctx)
	// The server's message is never repeated: for a revoked PAT it names the
	// token's hash, and a proxy in front of the server may echo anything.
	var apiErr *netbird.APIError
	// Decided by the API client on NetBird's message as sent, before it was
	// made printable, which a configured secret can change.
	var denial netbirdDenial
	switch {
	case err == nil:
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusNotFound):
		diags.AddError("Invalid NetBird token", fmt.Sprintf(
			"The Management API at %s rejected the token (HTTP %d) when the provider asked for its account. "+
				"The token is invalid, expired or revoked, or management_url does not point at the NetBird "+
				"Management API. The provider stops here, before a refresh or destroy takes such answers as "+
				"objects removed outside Terraform.",
			endpoint, apiErr.StatusCode))
		return diags
	case errors.As(err, &denial):
		// The server accepted the token and denied the read; the role may not
		// read the account, or the user is blocked. The objects the token can
		// manage still answer as they are.
		if accountID == "" {
			return diags
		}
		diags.AddError("Cannot check account_id", fmt.Sprintf(
			"The Management API at %s accepted the token but denied reading its account (HTTP 403), so the "+
				"provider cannot confirm that the token belongs to the account in account_id (or "+
				"NB_ACCOUNT_ID). The token's role may not read the account, or its user is blocked.", endpoint))
		return diags
	case errors.As(err, &apiErr):
		diags.AddError("Cannot check the NetBird token", fmt.Sprintf(
			"The Management API at %s answered HTTP %d when the provider asked for the token's account.",
			endpoint, apiErr.StatusCode))
		return diags
	default:
		// Transport and decoding errors can quote a redirect target or a value
		// from the answer, so they are reported by kind only.
		diags.AddError("Cannot check the NetBird token", fmt.Sprintf(
			"Asking the Management API at %s for the token's account failed: %s.", endpoint, failureKind(err)))
		return diags
	}
	// Both server lines answer with exactly the token's account; anything else
	// is not the NetBird Management API, which would answer later requests
	// with errors of its own.
	if len(accounts) != 1 || accounts[0].Id == "" {
		diags.AddError("Unexpected answer from the NetBird Management API", fmt.Sprintf(
			"The Management API at %s returned %d accounts for the token, expected exactly one with an ID. "+
				"Check that management_url points at the NetBird Management API.", endpoint, len(accounts)))
		return diags
	}
	// Neither ID is repeated: a secret put into the wrong variable, or sent
	// back by whatever answers at management_url, would end up in the output.
	if accountID != "" && accounts[0].Id != accountID {
		diags.AddError("Wrong NetBird account",
			"The Management API reports another account for the token than the one in account_id (or "+
				"NB_ACCOUNT_ID). The provider stops before it reads or changes anything in the other account.")
	}
	return diags
}

// isNetBirdDenial tells the Management API's own refusal to read the account
// from a 403 of something in front of it, which says nothing about the token.
// The messages are those of status.NewPermissionDeniedError and its siblings,
// the same in v0.84 and v0.83.
func isNetBirdDenial(message string) bool {
	switch message {
	case netbirdPermissionDenied, "user is blocked", "user is pending approval":
		return true
	}
	return strings.HasPrefix(message, "failed to validate user permissions: ")
}

// failureKind describes a failed request without the error's text.
func failureKind(err error) string {
	var urlErr *url.Error
	var reqErr requestError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &urlErr) && urlErr.Timeout():
		return "the request timed out"
	case untrustedCertificate(err):
		return "the server's certificate is not trusted; for a server behind a private CA, set ca_certificate (or NB_CA_CERTIFICATE)"
	case errors.As(err, &reqErr):
		// The API client's own words, which quote nothing (apiClient.Do).
		return reqErr.msg
	case errors.As(err, &urlErr):
		return "the request did not reach the server or was redirected where it could not follow"
	default:
		return "its answer could not be read as a list of accounts"
	}
}

// endpointForDiagnostics is the scheme and host of the management URL, without
// credentials, path or query a URL may carry.
func endpointForDiagnostics(managementURL string) string {
	u, err := url.Parse(managementURL)
	if err != nil || u.Host == "" {
		return "the configured management_url"
	}
	return u.Scheme + "://" + u.Host
}
