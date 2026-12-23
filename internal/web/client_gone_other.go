//go:build !linux && !darwin && !freebsd

package web

import "syscall"

// peerClosed cannot look at a connection without reading from it here, so a
// read whose client left runs to its deadline.
func peerClosed(syscall.RawConn) bool { return false }
