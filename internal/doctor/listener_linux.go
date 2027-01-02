package doctor

import (
	"net"
	"syscall"
)

// listenerOf is the user who listens at the other end of a Unix socket, or
// -1. The kernel says it, so it counts also for a socket without a file.
func listenerOf(conn net.Conn) int64 {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return -1
	}
	uid := int64(-1)
	_ = raw.Control(func(fd uintptr) {
		if c, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int64(c.Uid)
		}
	})
	return uid
}
