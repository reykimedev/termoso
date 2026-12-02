package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Sign-in dials the management server before any embed.New; on Android
// that dial needs netstack mode or it waits for a socket protector.
func TestNetstackModeIsSetAtLoad(t *testing.T) {
	if !netstack.IsEnabled() {
		t.Fatal("netstack mode not enabled at load")
	}
}

func TestIsAccount(t *testing.T) {
	for _, c := range []struct {
		account string
		claims  tokenClaims
		want    bool
	}{
		{"", tokenClaims{}, true},
		{"mke-adm", tokenClaims{PreferredUsername: "MKE-adm"}, true},
		{" mke-adm ", tokenClaims{Email: "mke-adm@example.com"}, true},
		{"mke-adm@example.com", tokenClaims{Email: "Mke-Adm@example.com"}, true},
		{"mke-adm", tokenClaims{PreferredUsername: "mke", Email: "mke@example.com"}, false},
		{"mke-adm", tokenClaims{Email: "mke-adm.example.com"}, false},
		{"mke-adm", tokenClaims{}, false},
	} {
		if got := isAccount(c.account, c.claims); got != c.want {
			t.Errorf("isAccount(%q, %+v) = %v", c.account, c.claims, got)
		}
	}
}

func TestProbeNamesTheFailingStep(t *testing.T) {
	ctx := context.Background()
	// Nothing listening.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	if err := probe(ctx, addr, false); err == nil || !strings.Contains(err.Error(), "cannot reach") {
		t.Errorf("closed port: %v", err)
	}
	// TLS without HTTP/2, like a proxy that only serves the dashboard.
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.EnableHTTP2 = false
	srv.StartTLS()
	defer srv.Close()
	err := probe(ctx, srv.Listener.Addr().String(), true)
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		// Self-signed: the handshake fails first, which names TLS.
		t.Errorf("self-signed TLS: %v", err)
	}
}

// freePort returns a localhost port nothing listens on right now.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return port
}

func testFlow(redirects ...string) flowConfig {
	return flowConfig{
		ClientID:      "netbird-client",
		AuthEndpoint:  "https://idp.example.com/authorize",
		TokenEndpoint: "https://idp.example.com/token",
		RedirectURLs:  redirects,
	}
}

func testPending(t *testing.T, catch bool, redirects ...string) (*pendingLogin, string) {
	t.Helper()
	key, _ := wgtypes.GeneratePrivateKey()
	p, authURL, err := newPendingLogin(loginOptions{CatchRedirect: catch}, key, testFlow(redirects...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	return p, authURL
}

func listening(port string) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// eventually waits up to 3 s for cond.
func eventually(cond func() bool) bool {
	for i := 0; i < 60; i++ {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func gotCode(p *pendingLogin) string {
	select {
	case c := <-p.codes:
		return c
	case <-time.After(200 * time.Millisecond):
		return ""
	}
}

// In the app's own web view nothing listens on localhost: no other app
// can reach the sign-in, and NetBird's own app finds its port free.
func TestCatchRedirectOpensNoPort(t *testing.T) {
	port := freePort(t)
	redirect := "http://localhost:" + port + "/"
	p, authURL := testPending(t, true, "https://idp.example.com/cb", redirect)
	if listening(port) {
		t.Fatal("something listens on the redirect port")
	}
	u, _ := url.Parse(authURL)
	if got := u.Query().Get("redirect_uri"); got != redirect {
		t.Fatalf("redirect_uri = %q", got)
	}
	state := u.Query().Get("state")
	for _, raw := range []string{
		"https://idp.example.com/cb?code=x&state=" + state,
		"http://localhost:1/?code=x&state=" + state,
		"http://localhost:" + port + "/other?code=x&state=" + state,
		"http://evil.example.com:" + port + "/?code=x&state=" + state,
	} {
		if p.redirectTo(raw) {
			t.Errorf("took %s", raw)
		}
	}
	// The redirect itself, with a foreign state: taken (never loaded) but
	// it does not count.
	if !p.redirectTo("http://localhost:" + port + "/?code=forged&state=nope") {
		t.Fatal("redirect with a wrong state was not taken")
	}
	if c := gotCode(p); c != "" {
		t.Fatalf("code with a wrong state got through: %q", c)
	}
	if !p.redirectTo("http://127.0.0.1:" + port + "?code=good&state=" + state) {
		t.Fatal("redirect not taken")
	}
	if c := gotCode(p); c != "good" {
		t.Fatalf("code = %q", c)
	}
	if listening(port) {
		t.Fatal("something listens on the redirect port")
	}
}

// The listener for a browser outside the app: loopback only, GET only,
// loopback Host only, this sign-in's state only, one callback.
func TestListenerOnlyTakesItsOwnCallback(t *testing.T) {
	port := freePort(t)
	p, authURL := testPending(t, false, "http://localhost:"+port+"/")
	state := func() string { u, _ := url.Parse(authURL); return u.Query().Get("state") }()
	p.mu.Lock()
	for _, l := range p.listeners {
		if ip := l.Addr().(*net.TCPAddr).IP; !ip.IsLoopback() {
			t.Errorf("listens on %s", ip)
		}
	}
	p.mu.Unlock()
	base := "http://127.0.0.1:" + port + "/"
	do := func(method, target, host string) int {
		req, _ := http.NewRequest(method, target, nil)
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := do(http.MethodPost, base+"?code=x&state="+state, ""); c != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", c)
	}
	if c := do(http.MethodGet, base+"?code=x&state="+state, "rebind.example.com:"+port); c != http.StatusBadRequest {
		t.Errorf("foreign Host: %d", c)
	}
	if c := do(http.MethodGet, base+"?code=x&state=nope", ""); c != http.StatusBadRequest {
		t.Errorf("wrong state: %d", c)
	}
	if c := gotCode(p); c != "" {
		t.Fatalf("code got through: %q", c)
	}
	if c := do(http.MethodGet, base+"?code=good&state="+state, "localhost:"+port); c != http.StatusOK {
		t.Errorf("callback: %d", c)
	}
	if c := gotCode(p); c != "good" {
		t.Fatalf("code = %q", c)
	}
	if !eventually(func() bool { return !listening(port) }) {
		t.Fatal("listener still open after the callback")
	}
}

// A sign-in nobody finishes or cancels (the app went away) frees its port.
func TestAbandonedSignInFreesItsPort(t *testing.T) {
	old := loginLifetime
	loginLifetime = 200 * time.Millisecond
	defer func() { loginLifetime = old }()
	port := freePort(t)
	p, _ := testPending(t, false, "http://localhost:"+port+"/")
	if !listening(port) {
		t.Fatal("not listening")
	}
	if !eventually(func() bool { return !listening(port) }) {
		t.Fatal("listener still open after the sign-in's lifetime")
	}
	if _, err := finishLogin(p, time.Second); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("finish after expiry: %v", err)
	}
}

// Moving to a browser outside the app starts the listener then, on the
// first free port of the server's list, and the page names that port.
func TestListenLaterTakesAFreePort(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	_, busyPort, _ := net.SplitHostPort(busy.Addr().String())
	port := freePort(t)
	p, _ := testPending(t, true, "http://localhost:"+busyPort+"/", "http://localhost:"+port+"/")
	if listening(port) {
		t.Fatal("listening before listen")
	}
	authURL, err := p.listen()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	if got := u.Query().Get("redirect_uri"); got != "http://localhost:"+port+"/" {
		t.Fatalf("redirect_uri = %q", got)
	}
	if !listening(port) {
		t.Fatal("not listening after listen")
	}
	p.close()
	if !eventually(func() bool { return !listening(port) }) {
		t.Fatal("listener still open after close")
	}
	if _, err := p.listen(); err == nil {
		t.Fatal("listen after close")
	}
}
