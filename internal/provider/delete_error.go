// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"net/http"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// deleteError returns the error a Delete reports, or nil when the server
// answers that the object is already gone: a delete has reached its goal when
// the object no longer exists, however it went.
func deleteError(err error) error {
	if netbird.IsNotFound(err) {
		return nil
	}
	return err
}

// groupDeleteError is deleteError for groups. The server joins the errors of
// a group delete and answers 400 with the first one, so a group that is
// already gone answers 400, not 404 (v0.84.1, v0.83.2). A 400 counts as gone
// when the group's own lookup answers 404; any other 400 stands.
func groupDeleteError(ctx context.Context, client *netbird.Client, id string, err error) error {
	if !isStatus(err, http.StatusBadRequest) {
		return deleteError(err)
	}
	if _, lerr := client.Groups.Get(ctx, id); netbird.IsNotFound(lerr) {
		return nil
	}
	return err
}

// isStatus reports whether err is an API error with the given HTTP status.
func isStatus(err error, code int) bool {
	var apiErr *netbird.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}
