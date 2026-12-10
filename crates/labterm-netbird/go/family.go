package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// family is the host's IP version setting, as the Rust side passes it to
// tnb_dial_family: which address families a name may connect over, and in
// what order. Same meaning as labterm_core::ssh::IpVersion.
type family int

const (
	famAuto    family = 0 // both, IPv6 first (RFC 8305)
	famPrefer4 family = 1 // both, IPv4 first
	famPrefer6 family = 2 // both, IPv6 first
	famOnly4   family = 4
	famOnly6   family = 6
)

type familyKey struct{}

// withFamily carries the setting down to nbDial without changing the
// backend interface.
func withFamily(ctx context.Context, f family) context.Context {
	return context.WithValue(ctx, familyKey{}, f)
}

func familyOf(ctx context.Context) family {
	if f, ok := ctx.Value(familyKey{}).(family); ok {
		return f
	}
	return famAuto
}

// arrange keeps the addresses the setting allows, without duplicates, and
// interleaves the families with the preferred one first, each family in
// the order the nameserver gave.
func arrange(ips []netip.Addr, f family) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() {
			if f != famOnly6 {
				v4 = append(v4, ip)
			}
		} else if f != famOnly4 {
			v6 = append(v6, ip)
		}
	}
	first, second := v6, v4
	if f == famPrefer4 {
		first, second = v4, v6
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	for i := 0; i < len(first) || i < len(second); i++ {
		if i < len(first) {
			out = append(out, first[i])
		}
		if i < len(second) {
			out = append(out, second[i])
		}
	}
	return out
}

// attemptDelay is how long one address runs on its own before the next one
// starts (RFC 8305's Connection Attempt Delay). A var so tests can shorten it.
var attemptDelay = 250 * time.Millisecond

type raced struct {
	i    int
	conn net.Conn
	err  error
}

// race connects to the first of targets that answers: it starts them in
// order, the next one after attemptDelay or as soon as one fails, and
// cancels the rest once one connects. Each attempt is a connect (with its
// own SYN retries) until ctx ends. The error is the last one seen.
func race(ctx context.Context, dial dialFunc, network string, targets []string) (net.Conn, int, error) {
	if len(targets) == 0 {
		return nil, -1, errors.New("no address to connect to")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan raced, len(targets))
	start := func(i int) {
		go func() {
			conn, err := connect(ctx, dial, network, targets[i])
			results <- raced{i, conn, err}
		}()
	}
	next, running := 1, 1
	start(0)
	timer := time.NewTimer(attemptDelay)
	defer timer.Stop()
	var lastErr error
	for running > 0 || next < len(targets) {
		if running == 0 {
			start(next)
			next++
			running++
			timer.Reset(attemptDelay)
			continue
		}
		var tick <-chan time.Time
		if next < len(targets) {
			tick = timer.C
		}
		select {
		case r := <-results:
			running--
			if r.err == nil {
				// Close the losers that still connect after the cancel.
				go func(left int) {
					for ; left > 0; left-- {
						if l := <-results; l.conn != nil {
							l.conn.Close()
						}
					}
				}(running)
				return r.conn, r.i, nil
			}
			lastErr = r.err
			if next < len(targets) && ctx.Err() == nil {
				start(next)
				next++
				running++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(attemptDelay)
			}
		case <-tick:
			start(next)
			next++
			running++
			timer.Reset(attemptDelay)
		}
		if ctx.Err() != nil && running == 0 {
			break
		}
	}
	return nil, -1, lastErr
}

// splitHosts turns the host argument of a dial into the addresses to try:
// one name or IP, or a host's main address and its extra ones separated by
// commas (no name or IP holds a comma). Empty entries and IP literals of a
// family the setting excludes are dropped; names stay, their lookup filters
// by family. The order is kept: main address first.
func splitHosts(host string, f family) []string {
	var out []string
	for _, h := range strings.Split(host, ",") {
		h = strings.TrimSpace(h)
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		if h == "" {
			continue
		}
		if ip, err := netip.ParseAddr(h); err == nil {
			ip = ip.Unmap()
			if (f == famOnly4 && !ip.Is4()) || (f == famOnly6 && !ip.Is6()) {
				continue
			}
		}
		out = append(out, h)
	}
	return out
}
