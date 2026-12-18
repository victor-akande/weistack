// Package service installs, upgrades, verifies and removes WeiStack as a
// system service on Linux (systemd) and macOS (launchd).
package service

// Kind classifies a service error onto WeiStack's CLI exit codes.
type Kind int

const (
	// KindInternal maps to exit 1.
	KindInternal Kind = iota
	// KindUsage maps to exit 2.
	KindUsage
	// KindUnreachable maps to exit 3.
	KindUnreachable
	// KindData maps to exit 5.
	KindData
)

// Error is the error contract returned by internal/service to internal/app.
type Error struct {
	Kind Kind
	Hint string // printed as "hint: ..." when not empty
	Err  error
}

// Error returns the underlying error message.
func (e *Error) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
