package service

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorContract(t *testing.T) {
	t.Parallel()

	base := errors.New("boom")
	cases := []struct {
		name string
		kind Kind
		hint string
	}{
		{name: "internal", kind: KindInternal},
		{name: "usage", kind: KindUsage},
		{name: "unreachable", kind: KindUnreachable, hint: "start the service"},
		{name: "data", kind: KindData, hint: "run as root"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			se := &Error{Kind: tc.kind, Hint: tc.hint, Err: base}
			wrapped := fmt.Errorf("outer: %w", se)

			var got *Error
			if !errors.As(wrapped, &got) {
				t.Fatalf("errors.As did not find *Error")
			}
			if got.Kind != tc.kind {
				t.Fatalf("Kind = %v, want %v", got.Kind, tc.kind)
			}
			if got.Hint != tc.hint {
				t.Fatalf("Hint = %q, want %q", got.Hint, tc.hint)
			}
			if !errors.Is(wrapped, base) {
				t.Fatalf("errors.Is did not unwrap base error")
			}
			if got.Error() != "boom" {
				t.Fatalf("Error() = %q, want %q", got.Error(), "boom")
			}
			if !errors.Is(got.Unwrap(), base) {
				t.Fatalf("Unwrap() = %v, want %v", got.Unwrap(), base)
			}
		})
	}
}
