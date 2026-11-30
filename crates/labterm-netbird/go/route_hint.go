package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/netbirdio/netbird/client/embed"
)

// routePeer is one peer as the route hint needs it.
type routePeer struct {
	Name      string
	IP        string
	Connected bool
	// Routes this device reaches through the peer: the routes NetBird
	// distributed to this peer and selected (an exit node only once it is
	// applied).
	Routes []string
}

// routeHint says why an address may be out of reach through the network,
// or "" when a connected peer routes to it. A dial that fails for an
// address no route covers would otherwise only say "timeout".
func routeHint(a netip.Addr, localIP string, peers []routePeer) string {
	a = a.Unmap()
	if p, err := netip.ParsePrefix(localIP); err == nil && p.Masked().Contains(a) {
		return ""
	}
	var waiting []string
	for _, p := range peers {
		covered := false
		if ip, err := netip.ParseAddr(p.IP); err == nil && ip == a {
			covered = true
		}
		for _, r := range p.Routes {
			if pr, err := netip.ParsePrefix(r); err == nil && pr.Masked().Contains(a) {
				covered = true
			}
		}
		if !covered {
			continue
		}
		if p.Connected {
			return ""
		}
		waiting = append(waiting, p.Name)
	}
	if len(waiting) > 0 {
		return fmt.Sprintf("the peer that routes to %s (%s) isn't connected", a, strings.Join(waiting, ", "))
	}
	return fmt.Sprintf("no NetBird route on this device covers %s: check that this peer is in the route's distribution groups, and for an exit node that it is applied automatically", a)
}

// statusPeers reads the peers and their routes from the client.
func statusPeers(c *embed.Client) (string, []routePeer, bool) {
	st, err := c.Status()
	if err != nil {
		return "", nil, false
	}
	peers := make([]routePeer, 0, len(st.Peers))
	for i := range st.Peers {
		p := &st.Peers[i]
		rp := routePeer{Name: p.FQDN, IP: p.IP, Connected: p.ConnStatus.String() == "Connected"}
		for r := range p.GetRoutes() {
			rp.Routes = append(rp.Routes, r)
		}
		peers = append(peers, rp)
	}
	return st.LocalPeerState.IP, peers, true
}

// explainDial adds the route hint to a failed dial of addr ("ip:port").
func explainDial(c *embed.Client, addr string, err error) error {
	if err == nil {
		return nil
	}
	host, _, serr := net.SplitHostPort(addr)
	if serr != nil {
		return err
	}
	a, perr := netip.ParseAddr(host)
	if perr != nil {
		return err
	}
	local, peers, ok := statusPeers(c)
	if !ok {
		return err
	}
	if hint := routeHint(a, local, peers); hint != "" {
		return fmt.Errorf("%w (%s)", err, hint)
	}
	return err
}
