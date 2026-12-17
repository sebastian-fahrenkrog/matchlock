//go:build linux

package net

import (
	"net"

	"golang.org/x/sys/unix"
)

// unsentBytes returns the bytes in the socket's send queue (not yet sent or
// not yet acknowledged).
func unsentBytes(tc *net.TCPConn) (int, bool) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, false
	}
	n, gerr := 0, error(nil)
	if err := raw.Control(func(fd uintptr) {
		n, gerr = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
	}); err != nil || gerr != nil {
		return 0, false
	}
	return n, true
}
