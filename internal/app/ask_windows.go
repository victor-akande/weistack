package app

import (
	"os"

	"golang.org/x/sys/windows"
)

// dropTyped discards what was typed and not read yet, if f is a console.
func dropTyped(f *os.File) error {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return nil //nolint:nilerr // not a console: a pipe's answer is read as it is
	}
	return windows.FlushConsoleInputBuffer(h)
}
