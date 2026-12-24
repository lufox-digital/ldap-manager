package web

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// clientGoneInterval is how often a running read checks its client. It is the
// longest time that a read nobody waits for keeps its slot.
const clientGoneInterval = 100 * time.Millisecond

// errClientGone is the cause of a context that ended because the client closed
// the connection before the answer.
var errClientGone = errors.New("the client closed the connection")

// withClient returns a context that ends with errClientGone as its cause when
// the client on conn closes the connection.
//
// Fiber does not report this: the request context lives until the handler
// returns, and fasthttp does not read from the connection meanwhile. The
// connection is therefore looked at here, without taking a byte from it. A
// connection without a file descriptor (app.Test) and an operating system
// without the check never count as closed, so the read runs to its deadline.
func withClient(ctx context.Context, conn net.Conn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	stop := func() { cancel(context.Canceled) }

	withDescriptor, ok := conn.(syscall.Conn)
	if !ok {
		return ctx, stop
	}

	raw, err := withDescriptor.SyscallConn()
	if err != nil {
		return ctx, stop
	}

	go func() {
		ticker := time.NewTicker(clientGoneInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if peerClosed(raw) {
					cancel(errClientGone)

					return
				}
			}
		}
	}()

	return ctx, stop
}

// endedEarly is the error of a read that ended without a result: errClientGone
// when ctx ended because its client left, else otherwise.
func endedEarly(ctx context.Context, otherwise error) error {
	if errors.Is(context.Cause(ctx), errClientGone) {
		return errClientGone
	}

	return otherwise
}
