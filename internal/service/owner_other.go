//go:build !unix

package service

import (
	"errors"
	"io/fs"
)

var errUnsupportedPlatform = errors.New("weistack service supports Linux (systemd) and macOS (launchd)")

func lstatMeta(string) (FileMeta, error) {
	return FileMeta{}, &Error{Kind: KindData, Err: errUnsupportedPlatform}
}

func statMeta(string) (FileMeta, error) {
	return FileMeta{}, &Error{Kind: KindData, Err: errUnsupportedPlatform}
}

func readServiceFile(string, uint32) ([]byte, error) {
	return nil, &Error{Kind: KindData, Err: errUnsupportedPlatform}
}

func euid() int {
	return -1
}

func chown(string, int, int) error {
	return &Error{Kind: KindData, Err: errUnsupportedPlatform}
}

func writeExclusiveFile(string, []byte, fs.FileMode, int, int) error {
	return &Error{Kind: KindData, Err: errUnsupportedPlatform}
}
