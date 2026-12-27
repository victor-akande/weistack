//go:build !windows

package audit

import (
	"testing"

	"golang.org/x/sys/unix"
)

// A program that is being started has a copy of every open file until it
// runs. The copy does not keep the log's lock.
func TestCloseReleasesTheLockAtOnce(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	fd, err := unix.Dup(int(l.lock.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	open(t, opts)
}
