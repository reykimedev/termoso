package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRouteHint(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.10")
	router := routePeer{Name: "gw.netbird.example", IP: "100.64.0.7", Connected: true, Routes: []string{"192.0.2.0/24"}}
	if h := routeHint(a, "100.64.3.4/16", []routePeer{router}); h != "" {
		t.Errorf("routed: %q", h)
	}
	exit := routePeer{Name: "exit.netbird.example", IP: "100.64.0.8", Connected: true, Routes: []string{"0.0.0.0/0"}}
	if h := routeHint(a, "100.64.3.4/16", []routePeer{exit}); h != "" {
		t.Errorf("exit node: %q", h)
	}
	if h := routeHint(netip.MustParseAddr("100.64.0.9"), "100.64.3.4/16", nil); h != "" {
		t.Errorf("overlay: %q", h)
	}
	idle := router
	idle.Connected = false
	if h := routeHint(a, "100.64.3.4/16", []routePeer{idle}); !strings.Contains(h, "isn't connected") {
		t.Errorf("idle router: %q", h)
	}
	if h := routeHint(a, "100.64.3.4/16", []routePeer{{Name: "x", IP: "100.64.0.9", Connected: true}}); !strings.Contains(h, "no NetBird route") {
		t.Errorf("no route: %q", h)
	}
}
