//go:build linux || darwin || freebsd

package web

import (
	"errors"
	"syscall"
)

// peerClosed reports whether the other side has closed the connection. It
// peeks: bytes that wait there, such as a pipelined request, stay unread and
// mean that the connection is open.
//
// Two cases cannot be told apart this way. A client that closes only its
// sending side and still reads counts as gone, so it gets no result. A client
// that leaves after a pipelined request counts as there, so its read runs to the
// deadline. Browsers and nginx do neither.
func peerClosed(conn syscall.RawConn) bool {
	closed := false

	// Control and not Read: Read refuses once a read deadline has passed.
	err := conn.Control(func(fd uintptr) {
		var buf [1]byte

		n, _, err := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)

		switch {
		case err == nil:
			closed = n == 0
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
		default:
			closed = true
		}
	})

	return err == nil && closed
}
