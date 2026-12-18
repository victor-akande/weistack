//go:build linux

package app

import "golang.org/x/sys/unix"

func noDump() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
