//go:build !darwin && !linux

package net

import "net"

// unsentBytes is not available on this platform.
func unsentBytes(*net.TCPConn) (int, bool) { return 0, false }
