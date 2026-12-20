// Copyright (c) HashiCorp, Inc.

package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// addAPIError reports a failed Management API call: summary names the
// operation, the detail is apiErrorDetail's.
func addAPIError(diags *diag.Diagnostics, summary string, err error) {
	diags.AddError(summary, apiErrorDetail(err))
}

// apiErrorDetail describes the error of a Management API call for a
// diagnostic. Errors whose text the provider controls are shown as they are:
// the API client's (requestError, netbirdDenial, safeError), NetBird's error
// answers (*netbird.APIError, whose message the API client already checked),
// the refusal while the configuration is unknown, and the provider's own
// (providerError, prefixedError). Any other error, from decoding an answer
// (a time or JSON value quoted whole) to a type the provider does not know,
// is replaced by a fixed text: an answer can hold anything a server or a
// gateway put into it, a credential or a signed URL included.
func apiErrorDetail(err error) string {
	var reqErr requestError
	var denial netbirdDenial
	var safe safeError
	var apiErr *netbird.APIError
	var own providerError
	var prefixed prefixedError
	switch {
	case err == nil:
		return ""
	case isOutermost(err, &prefixed):
		return prefixed.prefix + ": " + apiErrorDetail(prefixed.err)
	case isOutermost(err, &reqErr), isOutermost(err, &denial), isOutermost(err, &safe),
		isOutermost(err, &apiErr), isOutermost(err, &own), err == errProviderConfigUnknown: //nolint:errorlint // the sentinel itself, unwrapped
		return err.Error()
	case isDecodeError(err):
		return "The Management API answered, but the answer holds a value of a form the provider cannot read. " +
			"The value is not shown: a server or a gateway may have put anything there."
	default:
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return "The request to the Management API did not complete. The error is not shown, since it quotes the request."
		}
		return "The request to the Management API failed with an error the provider does not show, since it may quote the answer."
	}
}

// isOutermost reports whether err itself, not an error it wraps, is of
// target's type: a wrapping error of another type could add text that is not
// checked. It stores err in target like errors.As.
func isOutermost[T error](err error, target *T) bool {
	t, ok := err.(T) //nolint:errorlint // the outermost error on purpose
	if ok {
		*target = t
	}
	return ok
}

// isDecodeError reports an error from reading an answer: Go's messages quote
// the value they could not read.
func isDecodeError(err error) bool {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	var parse *time.ParseError
	return errors.As(err, &syntax) || errors.As(err, &typ) || errors.As(err, &parse)
}

// providerError is a message the provider writes itself; it may name what
// the server reported, such as a flag or an ID, but never quotes an error or
// an answer.
type providerError string

func (e providerError) Error() string { return string(e) }

// providerErrorf formats a providerError. It takes no error to wrap: wrap one
// with prefixedError.
func providerErrorf(format string, args ...any) error {
	for _, a := range args {
		if _, ok := a.(error); ok {
			panic("providerErrorf formats no error; use prefixedError")
		}
	}
	return providerError(fmt.Sprintf(format, args...))
}

// prefixedError puts what the provider was doing in front of an error. Its
// text quotes err whole, but apiErrorDetail shows err as it shows any other.
type prefixedError struct {
	prefix string
	err    error
}

func (e prefixedError) Error() string { return e.prefix + ": " + e.err.Error() }
func (e prefixedError) Unwrap() error { return e.err }

// withPrefix wraps err in a prefixedError, keeping nil.
func withPrefix(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return prefixedError{prefix: prefix, err: err}
}
