package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"tailscale.com/tailcfg"
)

// The reachability badge asks often and for many hosts, so it must not look
// like an attack to the host: it only pings through the tunnel and never
// opens a connection to the host's server. A firewall such as CrowdSec
// counts SSH connections that close before logging in and bans the source,
// which for a VPN peer cuts the whole network.

// pingTimeout bounds one address's ping, so a second address still gets a
// turn.
const pingTimeout = 2 * time.Second

// reachOut is what tnb_reach found.
type reachOut struct {
	// Address is the address that answered the ping.
	Address string `json:"remote,omitempty"`
	Ms      int64  `json:"connect_ms"`
	Error   string `json:"error,omitempty"`
	// Unsupported: this network can't ping this host (a Tailscale name),
	// so nothing was checked.
	Unsupported bool `json:"unsupported,omitempty"`
}

func reachHost(n *node, host string, timeout time.Duration) reachOut {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	started := time.Now()
	out := func(addr netip.Addr, err error) reachOut {
		r := reachOut{Ms: time.Since(started).Milliseconds()}
		if err != nil {
			r.Error = "no answer to ping: " + err.Error()
		} else {
			r.Address = addr.String()
		}
		return r
	}
	switch b := n.client.(type) {
	case nbNode:
		ips, err := nbResolve(ctx, b, host)
		if err != nil {
			return out(netip.Addr{}, err)
		}
		for _, ip := range ips {
			pctx, pcancel := context.WithTimeout(ctx, pingTimeout)
			err = nbPing(pctx, b, ip)
			pcancel()
			if err == nil {
				return out(ip, nil)
			}
			if ctx.Err() != nil {
				break
			}
		}
		return out(netip.Addr{}, err)
	case *tsNode:
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return reachOut{Unsupported: true}
		}
		_, err = b.lc.Ping(ctx, ip, tailcfg.PingICMP)
		return out(ip, err)
	default:
		return reachOut{Unsupported: true}
	}
}

// nbPing sends one ICMP echo to ip through the tunnel and waits for the
// reply.
func nbPing(ctx context.Context, b nbNode, ip netip.Addr) error {
	network, proto := "ping4", 1
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if ip.Is6() && !ip.Is4In6() {
		network, proto, typ = "ping6", 58, ipv6.ICMPTypeEchoRequest
	}
	conn, err := b.c.Dial(ctx, network, ip.Unmap().String())
	if err != nil {
		return err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	msg := icmp.Message{Type: typ, Body: &icmp.Echo{ID: 0x4c54, Seq: 1, Data: []byte("labterm")}}
	raw, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	if _, err := conn.Write(raw); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		reply, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		if reply.Type == ipv4.ICMPTypeEchoReply || reply.Type == ipv6.ICMPTypeEchoReply {
			return nil
		}
	}
}

// nbResolve finds host's addresses the way a dial would (nameserver group
// through the tunnel, search domains for short names, else NetBird's own
// resolver), without connecting.
func nbResolve(ctx context.Context, b nbNode, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	name := strings.TrimSuffix(host, ".")
	names := []string{host}
	if !strings.Contains(name, ".") && !strings.HasSuffix(host, ".") {
		names = nil
		for _, d := range b.searchDomains(ctx) {
			names = append(names, name+"."+d)
		}
		names = append(names, host)
	}
	var lastErr error = errors.New("no address")
	for _, nm := range names {
		if servers := tunnelServers(b.c, nm); len(servers.servers) > 0 {
			if ips, _, err := tunnelLookup(ctx, b.c.Dial, nm, servers.servers); err == nil && len(ips) > 0 {
				return ips, nil
			} else if err != nil {
				lastErr = err
			}
		}
		ips, err := netbirdLookup(ctx, b, nm)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return nil, lastErr
}

// netbirdLookup asks NetBird's own resolver, which listens on the second
// last address of the network (100.64.255.254 in 100.64.0.0/16).
func netbirdLookup(ctx context.Context, b nbNode, name string) ([]netip.Addr, error) {
	st, err := b.c.Status()
	if err != nil {
		return nil, err
	}
	dnsIP, ok := netbirdDNSIP(st.LocalPeerState.IP)
	if !ok {
		return nil, errors.New("no NetBird address yet")
	}
	ips, _, err := tunnelLookup(ctx, b.c.Dial, name, []netip.AddrPort{netip.AddrPortFrom(dnsIP, 53)})
	return ips, err
}

func netbirdDNSIP(local string) (netip.Addr, bool) {
	p, err := netip.ParsePrefix(local)
	if err != nil || !p.Addr().Is4() {
		return netip.Addr{}, false
	}
	p = p.Masked()
	b := p.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (uint32(1) << (32 - p.Bits())) - 1 // broadcast
	v--
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// tnb_reach pings host through the network (port is unused: nothing
// connects to the host's server) and returns a JSON reachOut. Free with
// tnb_free.
//
//export tnb_reach
func tnb_reach(h C.uintptr_t, host *C.char, port C.int, timeoutMs C.int) *C.char {
	n, ok := lookup(h)
	if !ok {
		out, _ := json.Marshal(reachOut{Error: "node is not running"})
		return cstr(string(out))
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = port
	out, _ := json.Marshal(reachHost(n, C.GoString(host), timeout))
	return cstr(string(out))
}
