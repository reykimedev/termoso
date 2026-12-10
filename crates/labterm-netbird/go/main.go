// Command labterm-netbird is the embedded VPN client of Labterm (NetBird, and
// Tailscale through tsnet in tailscale.go), built
// as a C shared library (`-buildmode=c-shared`) and loaded by the
// labterm-netbird crate. It runs NetBird in userspace (netstack): no TUN
// device, no VpnService and no other app. A dial hands back one end of a
// Unix socket pair (dial_unix.go) or, on Windows, a connection handle the
// Rust side reads and writes (conn.go). Either way the Rust side sees a plain
// stream and the SSH session stays end-to-end on top of it.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime/cgo"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/netbirdio/netbird/client/embed"
)

// startOptions is the JSON the Rust side passes to tnb_start.
type startOptions struct {
	// "netbird" (or empty) or "tailscale".
	Provider string `json:"provider,omitempty"`
	// Management server (NetBird) or control server (Tailscale, Headscale).
	ManagementURL string `json:"management_url"`
	SetupKey      string `json:"setup_key"`
	// WireGuard private key of this device's peer from an earlier start;
	// tried first so the phone keeps one peer instead of registering anew.
	PrivateKey string `json:"private_key"`
	DeviceName string `json:"device_name"`
	// The identity provider's refresh token from the last SSO sign-in: when
	// the peer's login expired, it renews the login (renew.go) instead of
	// failing with "sign-in needed".
	RefreshToken string `json:"refresh_token,omitempty"`
	LogLevel     string `json:"log_level"`
	TimeoutMs    int    `json:"timeout_ms"`
	// Tailscale only: a writable app directory, and the network's id.
	DataDir   string `json:"data_dir,omitempty"`
	NetworkID string `json:"network_id,omitempty"`
}

type startResult struct {
	PrivateKey string `json:"private_key"`
	// Registered is true when this start used the setup key (a new peer).
	Registered bool `json:"registered"`
	// Renewed is true when the login had expired and the refresh token
	// renewed it; RefreshToken is then the one to keep.
	Renewed      bool   `json:"renewed,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	// Login deadline a renewal returned (unix seconds); kept by the node.
	expiresAt int64
}

// backend is one running network: NetBird's embed client or a tsnet node.
type backend interface {
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Stop(ctx context.Context) error
	Status() (statusOut, error)
}

type nbNode struct {
	c       *embed.Client
	started time.Time
	// The SSO login's deadline (unix seconds) from the last renewal; the
	// server's syncs say it too (renew.go).
	deadline *atomic.Int64
}

func (b nbNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nbDial(ctx, b, network, addr, nil)
}

func (b nbNode) Stop(ctx context.Context) error {
	dropSearchCache(b.c)
	return b.c.Stop(ctx)
}

func (b nbNode) Status() (statusOut, error) { return nbStatus(b.c) }

type node struct {
	client backend
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

func cstr(s string) *C.char { return C.CString(s) }

// live holds the handles of running nodes: a call with a stopped handle
// (a status poll racing a stop) must fail, not panic in cgo.Handle.Value.
var (
	liveMu sync.Mutex
	live   = map[C.uintptr_t]bool{}
)

func newClient(o startOptions, privateKey, setupKey string) (*embed.Client, error) {
	level := o.LogLevel
	if level == "" {
		level = "warn"
	}
	return embed.New(embed.Options{
		DeviceName:    o.DeviceName,
		SetupKey:      setupKey,
		PrivateKey:    privateKey,
		ManagementURL: o.ManagementURL,
		LogOutput:     hostLog,
		LogLevel:      level,
		// A terminal only dials out: nobody on the network may open
		// connections to the phone, and it must never route for others.
		BlockInbound:   true,
		BlockLANAccess: true,
		// Keep everything in memory: the peer key comes from and goes back
		// to Labterm's encrypted device store.
		ConfigPath: "",
		StatePath:  "",
	})
}

func start(o startOptions) (*embed.Client, startResult, error) {
	timeout := time.Duration(o.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	try := func(privateKey, setupKey string) (*embed.Client, error) {
		c, err := newClient(o, privateKey, setupKey)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := c.Start(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}
	if o.PrivateKey != "" {
		c, err := try(o.PrivateKey, "")
		if err == nil {
			return c, startResult{PrivateKey: o.PrivateKey}, nil
		}
		if o.RefreshToken != "" && loginNeeded(err) {
			// The login expired: renew it with the saved sign-in and
			// start again with the same peer key.
			r, rerr := reauthorize(o, o.PrivateKey)
			if rerr != nil {
				return nil, startResult{}, fmt.Errorf("login expired; %w", rerr)
			}
			c, err := try(o.PrivateKey, "")
			if err != nil {
				return nil, startResult{}, err
			}
			return c, startResult{
				PrivateKey:   o.PrivateKey,
				Renewed:      true,
				RefreshToken: r.refresh,
				expiresAt:    unixOrZero(r.deadline),
			}, nil
		}
		if o.SetupKey == "" {
			return nil, startResult{}, err
		}
		// The peer is gone (ephemeral key expired, removed in the
		// dashboard): register again with the setup key below.
	}
	if o.SetupKey == "" {
		return nil, startResult{}, errors.New("no setup key")
	}
	c, err := try("", o.SetupKey)
	if err != nil {
		return nil, startResult{}, err
	}
	cfg, err := c.GetConfig()
	if err != nil {
		_ = c.Stop(context.Background())
		return nil, startResult{}, err
	}
	return c, startResult{PrivateKey: cfg.PrivateKey, Registered: true}, nil
}

// tnb_start starts a node. On success it stores the handle in *handle and
// returns a JSON startResult; on failure *handle stays 0 and the returned
// string is the error. Free the string with tnb_free.
//
//export tnb_start
func tnb_start(optsJSON *C.char, handle *C.uintptr_t) *C.char {
	*handle = 0
	var o startOptions
	if err := json.Unmarshal([]byte(C.GoString(optsJSON)), &o); err != nil {
		return cstr("bad options: " + err.Error())
	}
	var c backend
	var res startResult
	var err error
	if o.Provider == providerTailscale {
		timeout := time.Duration(o.TimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		c, res, err = startTailscale(o, timeout)
	} else {
		var nb *embed.Client
		nb, res, err = start(o)
		d := &atomic.Int64{}
		d.Store(res.expiresAt)
		c = nbNode{c: nb, started: time.Now(), deadline: d}
	}
	if err != nil {
		return cstr(err.Error())
	}
	out, _ := json.Marshal(res)
	n := &node{client: c, conns: map[net.Conn]struct{}{}}
	*handle = C.uintptr_t(cgo.NewHandle(n))
	liveMu.Lock()
	live[*handle] = true
	liveMu.Unlock()
	return cstr(string(out))
}

func lookup(h C.uintptr_t) (*node, bool) {
	liveMu.Lock()
	defer liveMu.Unlock()
	if h == 0 || !live[h] {
		return nil, false
	}
	n, ok := cgo.Handle(h).Value().(*node)
	return n, ok
}

// dialRemote opens host:port inside the node's network and tracks the
// connection, so tnb_stop closes it.
func dialRemote(n *node, host string, port int, timeoutMs int, fam family) (net.Conn, error) {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(withFamily(context.Background(), fam), timeout)
	defer cancel()
	hosts := splitHosts(host, fam)
	if len(hosts) == 0 {
		return nil, errors.New("none of this host's addresses is of the IP version it is set to")
	}
	var remote net.Conn
	var err error
	if len(hosts) == 1 {
		remote, err = n.client.Dial(ctx, "tcp", net.JoinHostPort(hosts[0], strconv.Itoa(port)))
	} else {
		// A host with extra addresses: race them as for one name's IPs;
		// each name still races its own IPs inside its dial.
		targets := make([]string, len(hosts))
		for i, h := range hosts {
			targets[i] = net.JoinHostPort(h, strconv.Itoa(port))
		}
		remote, _, err = race(ctx, n.client.Dial, "tcp", targets)
	}
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.conns[remote] = struct{}{}
	n.mu.Unlock()
	return remote, nil
}

func untrack(n *node, remote net.Conn) {
	n.mu.Lock()
	delete(n.conns, remote)
	n.mu.Unlock()
}

// tnb_stop closes every connection of the node, stops it and frees the
// handle.
//
//export tnb_stop
func tnb_stop(h C.uintptr_t) {
	n, ok := lookup(h)
	if !ok {
		return
	}
	liveMu.Lock()
	delete(live, h)
	liveMu.Unlock()
	n.mu.Lock()
	for c := range n.conns {
		c.Close()
	}
	n.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = n.client.Stop(ctx)
	cgo.Handle(h).Delete()
}

// tnb_free frees a string returned by this library.
//
//export tnb_free
func tnb_free(s *C.char) {
	C.free(unsafe.Pointer(s))
}

func main() {}
