//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package app

import "os"

func dropTyped(*os.File) error { return nil }
