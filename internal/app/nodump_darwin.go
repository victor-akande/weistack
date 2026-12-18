//go:build darwin

package app

import "golang.org/x/sys/unix"

func noDump() error {
	return unix.PtraceDenyAttach()
}
