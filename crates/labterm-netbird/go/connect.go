package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// connectAttempt bounds one TCP connect inside the tunnel. The userspace
// stack (gVisor, for NetBird and Tailscale alike) retransmits an unanswered
// SYN after 1s, 3s, 7s, 15s and 31s. Right after a node starts, or once a
// route arrives, the path to the peer is often not up for the first SYN, so
// one long connect answers only at the next retransmit: a path that is up
// after 16s misses a 20s deadline. Fresh connects every few seconds send a
// SYN at least every 2s instead. 3s still leaves room for a slow relayed
// round trip. A var so tests can shorten it.
var connectAttempt = 3 * time.Second

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// connect dials addr with dial, starting over each connectAttempt until it
// connects, fails for another reason than a timeout, or ctx ends. Only TCP:
// other networks (DNS over UDP, ping) handle their own retries.
func connect(ctx context.Context, dial dialFunc, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return dial(ctx, network, addr)
	}
	for {
		attempt, cancel := context.WithTimeout(ctx, connectAttempt)
		conn, err := dial(attempt, network, addr)
		cancel()
		if err == nil || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
			return conn, err
		}
	}
}
