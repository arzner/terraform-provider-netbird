// Package rawerrors holds the cases Test_rawErrorCheck expects the check of
// Test_noRawErrorsInDiagnostics to find, each marked "want", and the ones it
// must let pass.
package rawerrors

import (
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

func apiErrorDetail(error) string { return "" }

func cases(d *diag.Diagnostics, err error, readErr error) {
	d.AddError("x", err.Error())     // want
	d.AddError("x", fmt.Sprint(err)) // want
	d.AddError("x", fmt.Sprintf("failed: %s",
		err)) // want
	d.AddError("x", fmt.Sprint(errors.Join(err, readErr))) // want
	d.AddError("x", fmt.Sprintf("%v", readErr))            // want

	// Passing errors on unformatted is fine, also joined.
	d.AddError("x", apiErrorDetail(errors.Join(err, readErr)))
	d.AddError("x", apiErrorDetail(err))
	// A string or a number is not an error.
	d.AddError("x", fmt.Sprintf("%s: %d", "name", 1))
	// Marked as an error the provider makes from configuration.
	d.AddError("x", err.Error())           // not an API error: a fixture
	d.AddError("x", fmt.Sprintf("bad: %v", // not an API error: a fixture
		err))
}
