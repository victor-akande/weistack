//go:build !unix && !windows

package app

import "io"

func osTerminalWidth(io.Writer) int { return 0 }
