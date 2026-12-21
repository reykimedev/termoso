package main

import (
	"net/netip"
	"testing"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestPickServers(t *testing.T) {
	lan := netip.MustParseAddrPort("192.0.2.1:53")
	outside := netip.MustParseAddrPort("198.51.100.53:53")
	overlay := netip.MustParseAddrPort("100.64.0.9:53")
	tunnel := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	groups := []nsGroup{
		{Servers: []netip.AddrPort{outside}},
		{Servers: []netip.AddrPort{lan}, Domains: []string{"home.example.com"}},
		{Servers: []netip.AddrPort{overlay}, Domains: []string{"lab.home.example.com"}},
		{Servers: []netip.AddrPort{outside}, Domains: []string{"public.example.com"}},
	}
	cases := []struct {
		name string
		want []netip.AddrPort
	}{
		{"nas.home.example.com", []netip.AddrPort{lan}},
		{"NAS.Home.Example.com.", []netip.AddrPort{lan}},
		{"home.example.com", []netip.AddrPort{lan}},
		{"pve.lab.home.example.com", []netip.AddrPort{overlay}},
		{"nothome.example.com", nil}, // primary only, and it is outside the tunnel
		{"www.public.example.com", nil},
		{"peer.netbird.example", nil}, // peer names stay with NetBird
		{"nas", nil},
	}
	for _, c := range cases {
		got, _ := pickServers(c.name, "netbird.example", nil, groups, tunnel)
		if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	// A primary group inside the tunnel answers everything else.
	primary := append([]nsGroup{{Servers: []netip.AddrPort{lan}}}, groups[1:]...)
	if got, matched := pickServers("www.example.org", "netbird.example", nil, primary, tunnel); len(got) != 1 || got[0] != lan || !matched {
		t.Errorf("primary: got %v", got)
	}
	// Covered by a group whose server isn't reachable (yet): matched, so a
	// fresh client waits for the route.
	if got, matched := pickServers("www.public.example.com", "netbird.example", nil, groups, tunnel); got != nil || !matched {
		t.Errorf("unreachable group: got %v %v", got, matched)
	}
	if _, matched := pickServers("peer.netbird.example", "netbird.example", nil, groups, tunnel); matched {
		t.Error("peer names must not match")
	}
}

func TestPickForPendingPeer(t *testing.T) {
	ns := netip.MustParseAddrPort("192.0.2.53:53")
	groups := []nsGroup{{Servers: []netip.AddrPort{ns}, Domains: []string{"home.example.com"}}}
	router := []string{"100.64.0.7", "192.0.2.0/24"}
	// The routing peer is still connecting (or idle): the server is
	// pending, and the lookup keeps waiting for it.
	p := pickFor("nas.home.example.com", "netbird.example", nil, "100.64.3.4/16", groups, nil, [][]string{router})
	if len(p.servers) != 0 || len(p.pending) != 1 || p.pending[0] != ns || !p.waiting() {
		t.Errorf("connecting: %+v", p)
	}
	p = pickFor("nas.home.example.com", "netbird.example", nil, "100.64.3.4/16", groups, [][]string{router}, [][]string{router})
	if len(p.servers) != 1 || len(p.pending) != 0 || p.waiting() {
		t.Errorf("connected: %+v", p)
	}
	// No route to the server at all: nothing pending, nothing to wait for
	// once the first sync is in.
	p = pickFor("nas.home.example.com", "netbird.example", nil, "100.64.3.4/16", groups, nil, [][]string{{"100.64.0.7"}})
	if len(p.pending) != 0 || !p.matched {
		t.Errorf("no route: %+v", p)
	}
	// Before the first sync there are no groups: wait.
	if p := pickFor("nas.home.example.com", "netbird.example", nil, "100.64.3.4/16", nil, nil, nil); !p.waiting() {
		t.Error("no groups yet should wait")
	}
	// A name no group covers doesn't wait.
	if p := pickFor("www.example.org", "netbird.example", nil, "100.64.3.4/16", groups, nil, nil); p.waiting() {
		t.Error("uncovered name should not wait")
	}
}

func TestPeerDomain(t *testing.T) {
	if d := peerDomain("laptop.NetBird.example."); d != "netbird.example" {
		t.Errorf("got %q", d)
	}
	if d := peerDomain(""); d != "" {
		t.Errorf("got %q", d)
	}
}

func TestTunnelPrefixes(t *testing.T) {
	got := tunnelPrefixes("100.64.3.4/16", [][]string{{"100.64.0.7", "192.0.2.0/24", "nas.example.com"}})
	want := []string{"100.64.0.0/16", "100.64.0.7/32", "192.0.2.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}

func TestSearchList(t *testing.T) {
	cfg := &mgmProto.DNSConfig{
		CustomZones: []*mgmProto.CustomZone{
			{Domain: "netbird.example."},
			{Domain: "zone.example.com.", SearchDomainDisabled: true},
			{Domain: "lab.example.com."},
		},
		NameServerGroups: []*mgmProto.NameServerGroup{
			{Domains: []string{"home.example.com"}, SearchDomainsEnabled: true},
			{Domains: []string{"office.example.com"}},
		},
	}
	got := searchList("netbird.example", cfg)
	want := []string{"netbird.example", "lab.example.com", "home.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNetbirdDNSIP(t *testing.T) {
	for in, want := range map[string]string{
		"100.112.0.70/16": "100.112.255.254",
		"100.64.3.4/10":   "100.127.255.254",
	} {
		got, ok := netbirdDNSIP(in)
		if !ok || got.String() != want {
			t.Errorf("%s: got %v, want %s", in, got, want)
		}
	}
}

// The account's peer domain is a parent of the home DNS's domain: names
// under the home domain go to the home DNS through the tunnel, as NetBird's
// own client does, and only real peer names stay with NetBird.
func TestPickServersPeerDomainParent(t *testing.T) {
	home := netip.MustParseAddrPort("192.0.2.53:53")
	outside := netip.MustParseAddrPort("198.51.100.53:53")
	tunnel := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	groups := []nsGroup{
		{Servers: []netip.AddrPort{home}},
		{Servers: []netip.AddrPort{home}, Domains: []string{"local.example.com"}},
		{Servers: []netip.AddrPort{outside}, Domains: []string{"example.org"}},
	}
	peers := map[string]bool{"laptop.example.com": true, "router.local.example.com": true}
	cases := []struct {
		name    string
		want    []netip.AddrPort
		matched bool
	}{
		{"nas.local.example.com", []netip.AddrPort{home}, true},
		{"primary.docker.local.example.com.", []netip.AddrPort{home}, true},
		{"laptop.example.com", nil, false},       // a peer
		{"router.local.example.com", nil, false}, // a peer, even under the home domain
		{"example.com", nil, false},              // the peer zone itself
		{"other.example.com", nil, false},        // peer zone, no group names it: NetBird
		{"www.example.net", []netip.AddrPort{home}, true},
	}
	for _, c := range cases {
		got, matched := pickServers(c.name, "example.com", peers, groups, tunnel)
		if matched != c.matched || len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s: got %v %v, want %v %v", c.name, got, matched, c.want, c.matched)
		}
	}
}
