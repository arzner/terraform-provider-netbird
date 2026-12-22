// Copyright (c) HashiCorp, Inc.

package provider

import (
	"slices"
	"strings"
)

// acceptedStrings is a rule for a string checked at the final plan rather
// than with a validator: the values it accepts, and whether in any case.
// Test_SpecConformance compares the same table with the spec's enum.
type acceptedStrings struct {
	values   []string
	foldCase bool
}

// accepts reports whether the rule accepts v.
func (a acceptedStrings) accepts(v string) bool {
	if a.foldCase {
		return slices.ContainsFunc(a.values, func(s string) bool { return strings.EqualFold(s, v) })
	}
	return slices.Contains(a.values, v)
}
