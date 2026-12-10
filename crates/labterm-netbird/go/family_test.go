package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func TestArrangeInterleavesPreferredFamilyFirst(t *testing.T) {
	// A records first, as tunnelLookup returns them, with a duplicate.
	in := addrs("192.0.2.1", "192.0.2.2", "2001:db8::1", "192.0.2.1", "2001:db8::2")
	cases := []struct {
		f    family
		want []netip.Addr
	}{
		{famAuto, addrs("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2")},
		{famPrefer6, addrs("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2")},
		{famPrefer4, addrs("192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2")},
		{famOnly4, addrs("192.0.2.1", "192.0.2.2")},
		{famOnly6, addrs("2001:db8::1", "2001:db8::2")},
	}
	for _, c := range cases {
		if got := arrange(in, c.f); !reflect.DeepEqual(got, c.want) {
			t.Errorf("family %d: got %v, want %v", c.f, got, c.want)
		}
	}
}

func TestFamilyTravelsInContext(t *testing.T) {
	if familyOf(context.Background()) != famAuto {
		t.Fatal("no family should be Auto")
	}
	if familyOf(withFamily(context.Background(), famOnly6)) != famOnly6 {
		t.Fatal("family lost")
	}
}

// fakeDial: "silent" hosts never answer, "refused" ones fail at once,
// the rest connect.
func fakeDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	switch host {
	case "2001:db8::dead":
		<-ctx.Done()
		return nil, ctx.Err()
	case "2001:db8::bad", "192.0.2.66":
		return nil, syscall.ECONNREFUSED
	}
	c, _ := net.Pipe()
	return c, nil
}

func shortRace(t *testing.T) {
	old := attemptDelay
	attemptDelay = 30 * time.Millisecond
	t.Cleanup(func() { attemptDelay = old })
	shortAttempts(t)
}

func TestRaceSilentFirstFallsBackAfterDelay(t *testing.T) {
	shortRace(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, i, err := race(ctx, fakeDial, "tcp", []string{"[2001:db8::dead]:22", "192.0.2.7:22"})
	if err != nil || i != 1 {
		t.Fatalf("got %d, %v", i, err)
	}
	conn.Close()
	if d := time.Since(start); d < attemptDelay || d > time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestRaceRefusedStartsNextAtOnce(t *testing.T) {
	old := attemptDelay
	attemptDelay = time.Hour
	t.Cleanup(func() { attemptDelay = old })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, i, err := race(ctx, fakeDial, "tcp", []string{"[2001:db8::bad]:22", "192.0.2.7:22"})
	if err != nil || i != 1 {
		t.Fatalf("got %d, %v", i, err)
	}
	conn.Close()
}

func TestRaceAllFailingReturnsLastError(t *testing.T) {
	shortRace(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, err := race(ctx, fakeDial, "tcp", []string{"[2001:db8::bad]:22", "192.0.2.66:22"})
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("got %v", err)
	}
}

func TestRaceSilentEverywhereEndsWithDeadline(t *testing.T) {
	shortRace(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, err := race(ctx, fakeDial, "tcp", []string{"[2001:db8::dead]:22", "[2001:db8::dead]:23"})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestSplitHostsKeepsOrderAndDropsExcludedLiterals(t *testing.T) {
	got := splitHosts("nas.example.com, [2001:db8::7],192.0.2.7,,", famAuto)
	want := []string{"nas.example.com", "2001:db8::7", "192.0.2.7"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("auto: got %v, want %v", got, want)
	}
	got = splitHosts("nas.example.com,2001:db8::7,192.0.2.7", famOnly4)
	want = []string{"nas.example.com", "192.0.2.7"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("only4: got %v, want %v", got, want)
	}
	if got := splitHosts("192.0.2.7", famOnly6); len(got) != 0 {
		t.Fatalf("only6 on an IPv4 literal: got %v", got)
	}
}
