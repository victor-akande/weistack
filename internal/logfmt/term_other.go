//go:build !unix && !windows

package logfmt

import "io"

// TerminalWidth returns the width in columns of w when it is a terminal,
// or 0 when the width is unknown.
func TerminalWidth(io.Writer) int { return 0 }
