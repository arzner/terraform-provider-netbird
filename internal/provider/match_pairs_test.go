package provider

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// matchPairs compares each expected value (pairs[name][0]) with the one the
// server holds (pairs[name][1]). Either side may be a pointer, which is
// compared by the value it points to; a nil pointer or an untyped nil stands
// for an absent value.
func matchPairs(pairs map[string][]any) error {
	for name, p := range pairs {
		want, wantSet := pointee(p[0])
		got, gotSet := pointee(p[1])
		switch {
		case !wantSet && !gotSet:
		case !wantSet:
			return fmt.Errorf("Mismatch, expected field %s to be nil, found %v", name, got)
		case !gotSet:
			return fmt.Errorf("Mismatch, expected field %s to be %v, found nil", name, want)
		case !reflect.DeepEqual(want, got):
			return fmt.Errorf("Mismatch, expected field %s to be %v, found %v", name, want, got)
		}
	}
	return nil
}

// pointee returns what v points to when it is a pointer, v itself otherwise,
// and whether there is a value at all.
func pointee(v any) (any, bool) {
	r := reflect.ValueOf(v)
	switch {
	case !r.IsValid():
		return nil, false
	case r.Kind() != reflect.Pointer:
		return v, true
	case r.IsNil():
		return nil, false
	default:
		return r.Elem().Interface(), true
	}
}

func Test_matchPairs(t *testing.T) {
	ptr := func(s string) *string { return &s }
	var nilStr *string
	cases := []struct {
		name string
		want any
		got  any
		err  string // "" expects a match
	}{
		{name: "plain values", want: "a", got: "a"},
		{name: "plain values differ", want: "a", got: "b", err: "expected field f to be a, found b"},
		{name: "plain value and pointer", want: "a", got: ptr("a")},
		{name: "plain value and other pointer", want: "a", got: ptr("b"), err: "to be a, found b"},
		// The case the helper used to get wrong: it compared the pointee of
		// the second pointer with the first pointer itself.
		{name: "two pointers", want: ptr("a"), got: ptr("a")},
		{name: "two pointers differ", want: ptr("a"), got: ptr("b"), err: "to be a, found b"},
		{name: "untyped nil and nil pointer", want: nil, got: nilStr},
		{name: "two nil pointers", want: nilStr, got: nilStr},
		{name: "untyped nil and pointer", want: nil, got: ptr("a"), err: "to be nil, found a"},
		{name: "nil pointer and pointer", want: nilStr, got: ptr("a"), err: "to be nil, found a"},
		{name: "pointer and nil pointer", want: ptr("a"), got: nilStr, err: "to be a, found nil"},
		{name: "plain value and nil pointer", want: "a", got: nilStr, err: "to be a, found nil"},
		{name: "slices", want: []string{"x"}, got: []string{"x"}},
		{name: "slices differ", want: []string{"x"}, got: []string{"y"}, err: "to be [x], found [y]"},
		{name: "types differ", want: 1, got: int64(1), err: "to be 1, found 1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := matchPairs(map[string][]any{"f": {c.want, c.got}})
			switch {
			case c.err == "" && err != nil:
				t.Fatalf("expected a match, found %v", err)
			case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
				t.Fatalf("expected an error with %q, found %v", c.err, err)
			}
		})
	}
}
