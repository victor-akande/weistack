//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"os"

	"golang.org/x/sys/unix"
)

// dropTyped discards what was typed and not read yet, if f is a terminal.
func dropTyped(f *os.File) error {
	fd := int(f.Fd()) //nolint:gosec // a file descriptor fits
	if _, err := unix.IoctlGetTermios(fd, unix.TIOCGETA); err != nil {
		return nil //nolint:nilerr // not a terminal: a pipe's answer is read as it is
	}
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH)
}
