//go:build !linux

package doctor

import "net"

// listenerOf is -1: only Linux has sockets without a file, which need it.
func listenerOf(net.Conn) int64 { return -1 }
