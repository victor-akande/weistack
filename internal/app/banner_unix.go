//go:build unix

package app

import (
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

func osTerminalWidth(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	fd := f.Fd()
	if fd > math.MaxInt {
		return 0
	}
	ws, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 {
		return 0
	}
	return int(ws.Col)
}
