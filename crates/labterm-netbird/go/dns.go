package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/netbirdio/netbird/client/embed"
	log "github.com/sirupsen/logrus"
)

// NetBird's own resolver answers peer names, but in netstack mode it asks
// the nameserver groups' upstream servers over the host network: a
// nameserver that is only reachable through a NetBird route (a home
// firewall's LAN address) never answers. So for names a nameserver group
// covers, Labterm asks that group's servers itself, through the tunnel, and
// leaves everything else (and every failure) to NetBird's resolver. Nothing
// here touches the system's DNS.

// dnsTimeout bounds one lookup; a failed lookup falls back to NetBird.
const dnsTimeout = 3 * time.Second

// dnsSettle is how long after start a lookup waits for the nameserver
// groups and routes to show up: the first sync lands in the status a moment
// after the client is up, and a host opened right away would miss them.
const dnsSettle = 5 * time.Second

// nsGroup is one nameserver group as the client applied it: Domains is
// empty for a primary group (all names).
type nsGroup struct {
	Servers []netip.AddrPort
	Domains []string
}

// tunnelPrefixes are the networks a dial reaches through NetBird: the
// overlay and every route a connected peer serves (an exit node's default
// route included). Peers come as IP and routes, already filtered to
// connected ones.
func tunnelPrefixes(localIP string, peers [][]string) []netip.Prefix {
	var out []netip.Prefix
	if p, err := netip.ParsePrefix(localIP); err == nil {
		out = append(out, p.Masked())
	}
	for _, p := range peers {
		for i, r := range p {
			if i == 0 {
				if a, err := netip.ParseAddr(r); err == nil {
					out = append(out, netip.PrefixFrom(a, a.BitLen()))
				}
				continue
			}
			// Domain routes are names, not prefixes: skip them.
			if pr, err := netip.ParsePrefix(r); err == nil {
				out = append(out, pr.Masked())
			}
		}
	}
	return out
}

func inTunnel(a netip.Addr, prefixes []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// underDomain reports whether name is domain or a name below it.
func underDomain(name, domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" {
		return false
	}
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// pickServers returns the tunnel-reachable servers of the group that
// answers name: the group with the longest matching domain, else the
// primary groups. Peer names and names whose group has no server inside
// the tunnel get none: NetBird resolves those. matched reports that a group
// covers name.
//
// The peer domain can be a parent of a nameserver group's domain (peers
// under example.com, a home DNS for local.example.com). NetBird's own
// client asks its peer zone first and goes on to the match domain when the
// name is no peer, so here only actual peer names (peers, lowercased FQDNs
// without the final dot) stay with NetBird. Other names in the peer domain
// use a group only when one names a domain that covers them, never a
// primary group, which NetBird doesn't ask for its own zone either.
func pickServers(name, peerDomain string, peers map[string]bool, groups []nsGroup, tunnel []netip.Prefix) (servers []netip.AddrPort, matched bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !strings.Contains(name, ".") {
		return nil, false
	}
	inPeerZone := underDomain(name, peerDomain)
	if inPeerZone && (peers[name] || name == strings.TrimSuffix(strings.ToLower(peerDomain), ".")) {
		return nil, false
	}
	best, bestLen := -1, 0
	for i, g := range groups {
		for _, d := range g.Domains {
			if underDomain(name, d) && len(d) > bestLen {
				best, bestLen = i, len(d)
			}
		}
	}
	var chosen []nsGroup
	if best >= 0 {
		chosen = groups[best : best+1]
	} else if !inPeerZone {
		for _, g := range groups {
			if len(g.Domains) == 0 {
				chosen = append(chosen, g)
			}
		}
	}
	for _, g := range chosen {
		for _, s := range g.Servers {
			if inTunnel(s.Addr(), tunnel) {
				servers = append(servers, s)
			}
		}
	}
	return servers, len(chosen) > 0
}

// peerDomain is the account's DNS domain, from this peer's FQDN.
func peerDomain(fqdn string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	if _, d, ok := strings.Cut(fqdn, "."); ok {
		return strings.ToLower(d)
	}
	return ""
}

// tunnelLookup asks servers for name's A and AAAA records over dial (UDP
// through the tunnel), both at once. IPv4 answers come first; the dial
// puts them in the order the host's IP version setting wants.
func tunnelLookup(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), name string, servers []netip.AddrPort) ([]netip.Addr, netip.AddrPort, error) {
	fq := dns.Fqdn(name)
	var lastErr error
	for _, s := range servers {
		type answer struct {
			addrs []netip.Addr
			err   error
		}
		qtypes := []uint16{dns.TypeA, dns.TypeAAAA}
		answers := make([]answer, len(qtypes))
		var wg sync.WaitGroup
		for i, qt := range qtypes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				addrs, err := exchange(ctx, dial, s, fq, qt)
				answers[i] = answer{addrs, err}
			}()
		}
		wg.Wait()
		ok := false
		var all []netip.Addr
		for _, a := range answers {
			if a.err != nil {
				lastErr = a.err
				continue
			}
			ok = true
			all = append(all, a.addrs...)
		}
		if len(all) > 0 {
			return all, s, nil
		}
		if ok {
			return nil, s, fmt.Errorf("%s: no address", name)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no nameserver")
	}
	return nil, netip.AddrPort{}, lastErr
}

func exchange(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), server netip.AddrPort, fq string, qt uint16) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	raw, err := dial(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	}
	co := &dns.Conn{Conn: raw}
	m := new(dns.Msg)
	m.SetQuestion(fq, qt)
	if err := co.WriteMsg(m); err != nil {
		return nil, err
	}
	r, err := co.ReadMsg()
	if err != nil {
		return nil, err
	}
	if r.Id != m.Id {
		return nil, errors.New("dns: id mismatch")
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("dns: %s", dns.RcodeToString[r.Rcode])
	}
	var out []netip.Addr
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if a, ok := netip.AddrFromSlice(v.A); ok {
				out = append(out, a.Unmap())
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(v.AAAA); ok {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// dnsPeerWait is how long after start a lookup keeps waiting while the
// peer that routes to the group's nameserver is still connecting. On a
// slow network (or with lazy connections, where a routing peer stays idle
// until traffic arrives) that takes longer than [dnsSettle].
const dnsPeerWait = 15 * time.Second

// nsPick is what the status says about the servers for one name.
type nsPick struct {
	// servers are reachable through a connected peer (or the overlay).
	servers []netip.AddrPort
	// pending are only behind a peer that isn't connected yet: the dial
	// through the tunnel may still reach them (it wakes an idle peer).
	pending []netip.AddrPort
	// matched: a nameserver group covers the name.
	matched bool
	// groups is how many nameserver groups the client applied so far.
	groups int
}

// waiting reports whether the status may still be missing what this name
// needs: no groups yet (the first sync), or a covering group whose servers
// aren't reachable yet.
func (p nsPick) waiting() bool {
	return len(p.servers) == 0 && (p.groups == 0 || p.matched)
}

// tunnelServers reads the client's status and picks the servers for host.
func tunnelServers(c *embed.Client, host string) nsPick {
	st, err := c.Status()
	if err != nil {
		return nsPick{}
	}
	// FullStatus lives in an internal package: copy out what is needed.
	groups := make([]nsGroup, 0, len(st.NSGroupStates))
	for _, g := range st.NSGroupStates {
		groups = append(groups, nsGroup{Servers: g.Servers, Domains: g.Domains})
	}
	var connected, all [][]string
	peers := map[string]bool{}
	for i := range st.Peers {
		p := &st.Peers[i]
		if f := strings.TrimSuffix(strings.ToLower(p.FQDN), "."); f != "" {
			peers[f] = true
		}
		row := []string{p.IP}
		for r := range p.GetRoutes() {
			row = append(row, r)
		}
		all = append(all, row)
		if p.ConnStatus.String() == "Connected" {
			connected = append(connected, row)
		}
	}
	if f := strings.TrimSuffix(strings.ToLower(st.LocalPeerState.FQDN), "."); f != "" {
		peers[f] = true
	}
	return pickFor(host, peerDomain(st.LocalPeerState.FQDN), peers, st.LocalPeerState.IP, groups, connected, all)
}

// pickFor is [tunnelServers] without the client: peers are the peer FQDNs,
// connected and all are peers as IP and routes (see [tunnelPrefixes]).
func pickFor(host, domain string, peers map[string]bool, localIP string, groups []nsGroup, connected, all [][]string) nsPick {
	out := nsPick{groups: len(groups)}
	out.servers, out.matched = pickServers(host, domain, peers, groups, tunnelPrefixes(localIP, connected))
	if out.matched && len(out.servers) == 0 {
		out.pending, _ = pickServers(host, domain, peers, groups, tunnelPrefixes(localIP, all))
	}
	return out
}

// dialTrace records how a dial found its address, for the connection test.
type dialTrace struct {
	// Name is the name that resolved (a short name under its search domain).
	Name string `json:"name,omitempty"`
	// Via: "address" (no lookup), "nameserver" (a nameserver group through
	// the tunnel), "netbird" (NetBird's resolver: peer names, servers outside
	// the network) or "tailscale" (MagicDNS, split DNS).
	Via string `json:"via"`
	// Server is the nameserver that answered, for "nameserver".
	Server string `json:"server,omitempty"`
}

func (t *dialTrace) set(name, via, server string) {
	if t != nil {
		*t = dialTrace{Name: name, Via: via, Server: server}
	}
}

// nbDial dials addr in the NetBird network, resolving a name through the
// nameserver group that covers it when NetBird itself cannot reach it. A
// single-label name ("nas") is tried under each of the network's search
// domains, as NetBird's own client does. tr, when set, learns how.
func nbDial(ctx context.Context, b nbNode, network, addr string, tr *dialTrace) (net.Conn, error) {
	c := b.c
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return connect(ctx, c.Dial, network, addr)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		tr.set(host, "address", "")
		conn, err := connect(ctx, c.Dial, network, addr)
		return conn, explainDial(c, addr, err)
	}
	name := strings.TrimSuffix(host, ".")
	if strings.Contains(name, ".") || strings.HasSuffix(host, ".") {
		return dialName(ctx, b, network, host, port, tr)
	}
	var firstErr error
	for _, d := range b.searchDomains(ctx) {
		conn, err := dialName(ctx, b, network, name+"."+d, port, tr)
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			return nil, firstErr
		}
	}
	// No search domain answered: let NetBird try the bare name.
	tr.set(host, "netbird", "")
	conn, err := connect(ctx, c.Dial, network, addr)
	if err != nil && firstErr != nil {
		return nil, firstErr
	}
	return conn, err
}

// dialName resolves one name (through a nameserver group in the tunnel, or
// NetBird's resolver) and dials it.
func dialName(ctx context.Context, b nbNode, network, host, port string, tr *dialTrace) (net.Conn, error) {
	c := b.c
	addr := net.JoinHostPort(host, port)
	pick := tunnelServers(c, host)
	for pick.waiting() {
		limit := dnsSettle
		if len(pick.pending) > 0 {
			limit = dnsPeerWait
		}
		if time.Since(b.started) >= limit {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		pick = tunnelServers(c, host)
	}
	servers := pick.servers
	if len(servers) == 0 {
		// Still connecting: ask through the tunnel anyway, the packets
		// wake the routing peer. NetBird's resolver would ask over the
		// host network, where a LAN-only nameserver never answers.
		servers = pick.pending
	}
	if len(servers) == 0 {
		tr.set(host, "netbird", "")
		conn, err := connect(ctx, c.Dial, network, addr)
		if err != nil && pick.matched {
			return nil, fmt.Errorf("%w (the nameserver group for this name has no server inside the network, so NetBird asked it over this computer's own network)", err)
		}
		return conn, err
	}
	ips, server, err := tunnelLookup(ctx, c.Dial, host, servers)
	if err != nil && len(pick.servers) == 0 && ctx.Err() == nil {
		// The first packets may only have woken the peer: ask once more.
		ips, server, err = tunnelLookup(ctx, c.Dial, host, servers)
	}
	if err != nil {
		log.Debugf("labterm dns: %s through the tunnel: %v; using NetBird's resolver", host, err)
		tr.set(host, "netbird", "")
		conn, nerr := connect(ctx, c.Dial, network, addr)
		if nerr != nil {
			return nil, fmt.Errorf("%w (asking %s through the network first: %v)", nerr, joinServers(servers), err)
		}
		return conn, nil
	}
	tr.set(host, "nameserver", server.String())
	ips = arrange(ips, familyOf(ctx))
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s has no address of the IP version this host is set to", host)
	}
	targets := make([]string, len(ips))
	for i, ip := range ips {
		targets[i] = net.JoinHostPort(ip.String(), port)
	}
	conn, won, derr := race(ctx, c.Dial, network, targets)
	if derr == nil {
		if len(targets) > 1 {
			log.Debugf("labterm dial: %s answered on address %d of %d", host, won+1, len(targets))
		}
		return conn, nil
	}
	return nil, explainDial(c, targets[len(targets)-1], derr)
}

func joinServers(s []netip.AddrPort) string {
	out := make([]string, len(s))
	for i, a := range s {
		out[i] = a.String()
	}
	return strings.Join(out, ", ")
}
