package net

import (
	"net"
	"time"
)

// abortDrainLimit bounds how long abortConn waits for sent data to be
// acknowledged before it resets the connection.
const abortDrainLimit = time.Second

// abortConn ends a connection so the peer sees an error instead of an orderly
// end: a TCP reset. It is used where the end of the connection is the only
// frame of a body (a response to an HTTP/1.0 client) and the body was broken
// off; an orderly close would make the short body look complete.
//
// The reset is sent only once the data already written has been acknowledged
// (bounded by abortDrainLimit): a reset that overtakes data still queued is
// dropped by some stacks (macOS loses it about every second time), and the
// peer would then wait for more instead of failing.
//
// conn must be the raw connection to the guest, not a TLS layer over it, so no
// close_notify goes out either.
func abortConn(conn net.Conn) {
	if a, ok := conn.(interface{ Abort() }); ok {
		a.Abort()
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		waitUntilSent(tc, abortDrainLimit)
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

// waitUntilSent polls until the socket has no unacknowledged data left or the
// limit has passed. Where the queue cannot be read it returns at once.
func waitUntilSent(tc *net.TCPConn, limit time.Duration) {
	deadline := time.Now().Add(limit)
	for {
		n, ok := unsentBytes(tc)
		if !ok || n == 0 || time.Now().After(deadline) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}
