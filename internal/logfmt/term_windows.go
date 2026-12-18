//go:build windows

package logfmt

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// TerminalWidth returns the width in columns of w when it is a terminal,
// or 0 when the width is unknown.
func TerminalWidth(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info); err != nil {
		return 0
	}
	cols := int(info.Window.Right-info.Window.Left) + 1
	if cols <= 0 {
		return 0
	}
	return cols
}
