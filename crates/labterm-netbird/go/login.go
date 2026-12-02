package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"golang.org/x/oauth2"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// SSO sign-in: each person joins a network as their own peer by signing in
// at the identity provider the NetBird server is set up with (Authentik, …),
// so NetBird's users, groups and policies decide who gets in. The flow is
// the one NetBird's own apps use: authorization code with PKCE and a
// http://localhost:<port> redirect URL from the server's settings. The token
// only registers (or re-authorizes) this device's WireGuard key; later
// starts log in with that key alone. When the server's login expiry comes,
// the provider's refresh token renews the login without the browser
// (renew.go).
//
// The redirect reaches Labterm one of two ways:
//   - catch_redirect: the app shows the sign-in page in its own private web
//     view and hands the redirect URL over (tnb_login_redirect) before the
//     web view loads it. Nothing listens on localhost at all, so no other
//     app can talk to this sign-in, and the port stays free for NetBird's own
//     app on the same device.
//   - otherwise (or after tnb_login_listen): a listener on 127.0.0.1 and ::1
//     for a browser outside the app. It takes only GET requests for a
//     loopback Host on its port, only this sign-in's state, closes after the
//     first valid callback, and goes with the sign-in at the latest after
//     loginLifetime even if nobody finishes or cancels it.

type loginOptions struct {
	// "netbird" (or empty) or "tailscale" (tailscale.go).
	Provider      string `json:"provider,omitempty"`
	ManagementURL string `json:"management_url"`
	// The device's peer key from an earlier start; empty registers a new
	// peer. Signing in again with the same key keeps one peer per phone.
	PrivateKey string `json:"private_key"`
	DeviceName string `json:"device_name"`
	// The identity provider account to sign in as (mke-adm rather than
	// mke); empty = whoever signs in.
	Account string `json:"account"`
	// Where the browser goes once it handed over the code (an app link
	// that brings Labterm back to the front); empty shows a page instead.
	ReturnURL string `json:"return_url,omitempty"`
	// The app catches the redirect in its own web view: don't listen.
	CatchRedirect bool `json:"catch_redirect,omitempty"`
	// Tailscale only, as in startOptions.
	DataDir   string `json:"data_dir,omitempty"`
	NetworkID string `json:"network_id,omitempty"`
}

// signIn is a sign-in in progress: NetBird's PKCE flow or Tailscale's.
type signIn interface {
	finish(timeout time.Duration) (loginResult, error)
	// abort makes a waiting finish return err.
	abort(err error)
	// cancel frees a sign-in nobody waits for.
	cancel()
	waiting() bool
	// redirectTo takes a URL the app's web view is about to load; true
	// when it is this sign-in's redirect (the web view must not load it).
	redirectTo(raw string) bool
	// listen switches to a browser outside the app: it starts the
	// localhost listener and returns the sign-in page to open there.
	listen() (string, error)
}

func (p *pendingLogin) finish(timeout time.Duration) (loginResult, error) {
	p.finishing.Store(true)
	return finishLogin(p, timeout)
}

func (p *pendingLogin) abort(err error) {
	select {
	case p.errs <- err:
	default:
	}
}

func (p *pendingLogin) cancel() { p.close() }

func (p *pendingLogin) waiting() bool { return p.finishing.Load() }

func (l *tsLogin) waiting() bool { return l.waitingFlag.Load() }

type loginBegin struct {
	AuthURL string `json:"auth_url"`
	// With catch_redirect: the redirect URL the app's web view must hand
	// over instead of loading (tnb_login_redirect); empty otherwise.
	RedirectURL string `json:"redirect_url,omitempty"`
	// How long each step took, for the log ("probe 120ms, ...").
	Timings string `json:"timings,omitempty"`
}

type loginResult struct {
	PrivateKey string `json:"private_key"`
	Email      string `json:"email,omitempty"`
	// The identity provider's refresh token, kept device-local so the login
	// renews without the browser (renew.go); empty when it sent none.
	RefreshToken string `json:"refresh_token,omitempty"`
	Timings      string `json:"timings,omitempty"`
}

// steps records how long each step of a sign-in took.
type steps struct {
	last time.Time
	out  []string
}

func newSteps() *steps { return &steps{last: time.Now()} }

func (s *steps) done(name string) {
	now := time.Now()
	s.out = append(s.out, fmt.Sprintf("%s %s", name, now.Sub(s.last).Round(time.Millisecond)))
	s.last = now
}

func (s *steps) String() string { return strings.Join(s.out, ", ") }

// How long a sign-in lives at most, finished or not: then its listener
// closes and a waiting finish fails. Longer than the app's own wait (5
// minutes) so that one ends first with its own message. A var for tests.
var loginLifetime = 10 * time.Minute

// flowConfig is what the management server says about its SSO.
type flowConfig struct {
	ClientID      string
	ClientSecret  string
	AuthEndpoint  string
	TokenEndpoint string
	Scope         string
	Audience      string
	RedirectURLs  []string
	UseIDToken    bool
}

type pendingLogin struct {
	opts     loginOptions
	key      wgtypes.Key
	useID    bool
	state    string
	verifier string
	params   []oauth2.AuthCodeOption
	// The server's http://localhost:<port> redirect URLs, in its order.
	redirects []string
	codes     chan string
	errs      chan error
	// Step timings of beginLogin, for the log.
	timings string
	once    sync.Once
	expiry  *time.Timer
	// Set while tnb_login_finish waits; otherwise a cancel closes the
	// listener itself, so an abandoned sign-in never keeps its port.
	finishing atomic.Bool
	// A callback with this sign-in's state came: later ones are ignored.
	called atomic.Bool

	mu sync.Mutex
	// oauth.RedirectURL is the redirect in use, redirect its parsed form.
	oauth    oauth2.Config
	redirect *url.URL
	// The listener's server and sockets; nil while catching the redirect
	// in the app or once closed.
	server    *http.Server
	listeners []net.Listener
	closed    bool
}

// Sign-ins in progress by handle. A map rather than cgo.Handle so a late
// cancel for a finished sign-in is a no-op instead of a crash.
var (
	loginsMu  sync.Mutex
	logins    = map[uint64]signIn{}
	nextLogin uint64
)

func (p *pendingLogin) close() {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		if p.expiry != nil {
			p.expiry.Stop()
		}
		p.mu.Unlock()
		p.stopListening()
	})
}

// stopListening closes the localhost listener, if one is open.
func (p *pendingLogin) stopListening() {
	p.mu.Lock()
	srv, ls := p.server, p.listeners
	p.server, p.listeners = nil, nil
	p.mu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	for _, l := range ls {
		l.Close()
	}
}

// expire ends a sign-in that outlived loginLifetime: nobody finished or
// cancelled it (the app went away), so its port must not stay taken.
func (p *pendingLogin) expire() {
	p.abort(errors.New("sign-in timed out"))
	p.close()
	loginsMu.Lock()
	defer loginsMu.Unlock()
	for h, l := range logins {
		if l == signIn(p) && !p.waiting() {
			delete(logins, h)
		}
	}
}

// mgmAddr turns a management URL into the host:port and TLS flag the gRPC
// client wants.
func mgmAddr(raw string) (string, bool, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, err
	}
	tls := u.Scheme == "https"
	if !tls && u.Scheme != "http" {
		return "", false, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if !tls {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port), tls, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// The library only ever runs NetBird in userspace, so say so before any
// dial, not just when embed.New runs. On Android, NetBird's dialer otherwise
// expects a VpnService socket protector that this app never sets, and every
// dial to the management server fails until the 30 s deadline: sign-in on a
// fresh start hit exactly that, while setup-key starts (embed.New first)
// worked.
func init() {
	_ = os.Setenv(netstack.EnvUseNetstackMode, "true")
	_ = os.Setenv(netstack.EnvSkipProxy, "true")
}

func mgmClient(ctx context.Context, o loginOptions, key wgtypes.Key, st *steps) (*mgm.GrpcClient, error) {
	addr, tls, err := mgmAddr(o.ManagementURL)
	if err != nil {
		return nil, fmt.Errorf("management URL: %w", err)
	}
	if err := probe(ctx, addr, tls); err != nil {
		return nil, err
	}
	st.done("probe")
	c, err := mgm.NewClient(ctx, addr, key, tls)
	if err == nil {
		st.done("grpc connect")
	}
	return c, err
}

// probe checks the management address the way gRPC will use it. NetBird's
// client dials with retries until a deadline and then only says "context
// deadline exceeded"; this names the step that fails (name, port, TLS,
// HTTP/2) so a wrong URL or proxy setup is visible.
func probe(ctx context.Context, addr string, useTLS bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot reach the management server at %s: %w", addr, err)
	}
	defer conn.Close()
	if !useTLS {
		return nil
	}
	host, _, _ := net.SplitHostPort(addr)
	roots, _ := x509.SystemCertPool()
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots, NextProtos: []string{"h2"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS with the management server at %s failed: %w", addr, err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		return fmt.Errorf("the server at %s does not offer HTTP/2, which NetBird's gRPC needs: "+
			"check the management URL and port, or that the reverse proxy passes gRPC through", addr)
	}
	return nil
}

func beginLogin(o loginOptions) (*pendingLogin, string, error) {
	st := newSteps()
	var key wgtypes.Key
	var err error
	if o.PrivateKey != "" {
		key, err = wgtypes.ParseKey(o.PrivateKey)
	} else {
		key, err = wgtypes.GeneratePrivateKey()
	}
	if err != nil {
		return nil, "", fmt.Errorf("peer key: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mgmClient(ctx, o, key, st)
	if err != nil {
		return nil, "", err
	}
	defer client.Close()
	flow, err := client.GetPKCEAuthorizationFlow(false)
	if err != nil {
		return nil, "", fmt.Errorf("this NetBird server has no SSO sign-in: %w", err)
	}
	st.done("sso settings")
	cfg := flow.GetProviderConfig()
	if cfg.GetAuthorizationEndpoint() == "" || cfg.GetTokenEndpoint() == "" || cfg.GetClientID() == "" {
		return nil, "", errors.New("this NetBird server's SSO settings are incomplete")
	}

	p, authURL, err := newPendingLogin(o, key, flowConfig{
		ClientID:      cfg.GetClientID(),
		ClientSecret:  cfg.GetClientSecret(), //nolint:staticcheck
		AuthEndpoint:  cfg.GetAuthorizationEndpoint(),
		TokenEndpoint: cfg.GetTokenEndpoint(),
		Scope:         cfg.GetScope(),
		Audience:      cfg.GetAudience(),
		RedirectURLs:  cfg.GetRedirectURLs(),
		UseIDToken:    cfg.GetUseIDToken(),
	})
	if err != nil {
		return nil, "", err
	}
	if o.CatchRedirect {
		st.done("prepare")
	} else {
		st.done("listen")
	}
	p.timings = st.String()
	return p, authURL, nil
}

// newPendingLogin prepares the PKCE flow for fc. With o.CatchRedirect it
// opens nothing; otherwise it starts the localhost listener.
func newPendingLogin(o loginOptions, key wgtypes.Key, fc flowConfig) (*pendingLogin, string, error) {
	var redirects []string
	for _, r := range fc.RedirectURLs {
		if u, err := url.Parse(r); err == nil && loopbackRedirect(u) {
			redirects = append(redirects, r)
		}
	}
	if len(redirects) == 0 {
		return nil, "", fmt.Errorf("the NetBird server lists no http://localhost:<port> redirect URL "+
			"for sign-in (it sent: %q); add http://localhost:53000 to its PKCE settings",
			fc.RedirectURLs)
	}
	state, err := randomHex(24)
	if err != nil {
		return nil, "", err
	}
	verifier, err := randomHex(64)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	p := &pendingLogin{
		opts: o,
		key:  key,
		oauth: oauth2.Config{
			ClientID:     fc.ClientID,
			ClientSecret: fc.ClientSecret,
			Endpoint: oauth2.Endpoint{
				AuthURL:  fc.AuthEndpoint,
				TokenURL: fc.TokenEndpoint,
			},
			Scopes: withOfflineAccess(scopes(fc.Scope), fc.AuthEndpoint),
		},
		useID:     fc.UseIDToken,
		state:     state,
		verifier:  verifier,
		redirects: redirects,
		codes:     make(chan string, 1),
		errs:      make(chan error, 1),
	}
	p.params = []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("code_challenge", challenge),
	}
	if fc.Audience != "" {
		p.params = append(p.params, oauth2.SetAuthURLParam("audience", fc.Audience))
	}
	if isGoogle(fc.AuthEndpoint) {
		p.params = append(p.params, oauth2.AccessTypeOffline)
	}
	if a := strings.TrimSpace(o.Account); a != "" {
		// Ask for this user, not whoever the browser is signed in as.
		p.params = append(p.params,
			oauth2.SetAuthURLParam("login_hint", a),
			oauth2.SetAuthURLParam("prompt", "login"))
	}

	var authURL string
	if o.CatchRedirect {
		// Nothing listens, so any port of the server's list will do.
		p.useRedirect(redirects[0])
		authURL = p.authURL()
	} else if authURL, err = p.listen(); err != nil {
		return nil, "", err
	}
	p.mu.Lock()
	p.expiry = time.AfterFunc(loginLifetime, p.expire)
	p.mu.Unlock()
	return p, authURL, nil
}

// loopbackRedirect reports whether u is a redirect URL the app can serve
// or catch: http on localhost or 127.0.0.1 with an explicit port.
func loopbackRedirect(u *url.URL) bool {
	if u.Scheme != "http" || u.Port() == "" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1"
}

func loopbackName(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func (p *pendingLogin) useRedirect(r string) {
	u, _ := url.Parse(r)
	p.oauth.RedirectURL = r
	p.redirect = u
}

func (p *pendingLogin) authURL() string {
	return p.oauth.AuthCodeURL(p.state, p.params...)
}

func (p *pendingLogin) callbackPath() string {
	if p.redirect.Path == "" {
		return "/"
	}
	return p.redirect.Path
}

// isCallback reports whether u is this sign-in's redirect: http, a
// loopback name, the redirect's port and path.
func (p *pendingLogin) isCallback(u *url.URL) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := u.Path
	if path == "" {
		path = "/"
	}
	return u.Scheme == "http" && loopbackName(u.Hostname()) &&
		u.Port() == p.redirect.Port() && path == p.callbackPath()
}

// deliver passes a callback's result to finish. It returns false when the
// state is not this sign-in's (nothing happens then): without that check
// anything that can reach the callback could end this sign-in with an
// error, or slip in a code of its own.
func (p *pendingLogin) deliver(q url.Values) (bool, string) {
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1 {
		return false, ""
	}
	if p.called.Swap(true) {
		return true, "Signed in. You can go back to Labterm."
	}
	// One callback per sign-in: the listener has done its job.
	go p.stopListening()
	var err error
	switch {
	case q.Get("error") != "":
		err = fmt.Errorf("sign-in failed: %s %s", q.Get("error"), q.Get("error_description"))
	case q.Get("code") == "":
		err = errors.New("sign-in failed: no code")
	}
	if err != nil {
		select {
		case p.errs <- err:
		default:
		}
		return true, "Sign-in failed. Go back to Labterm and try again."
	}
	select {
	case p.codes <- q.Get("code"):
	default:
	}
	return true, "Signed in. You can go back to Labterm."
}

// redirectTo is tnb_login_redirect: the app's web view is about to load
// raw. The callback is taken here and never loaded, so it never leaves
// the app.
func (p *pendingLogin) redirectTo(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !p.isCallback(u) {
		return false
	}
	p.deliver(u.Query())
	return true
}

// listen starts the localhost listener on the first of the server's
// redirect ports that is free, as NetBird's own client does, and returns
// the sign-in page for that redirect. It binds 127.0.0.1 and ::1 only,
// never all interfaces.
func (p *pendingLogin) listen() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.called.Load() {
		return "", errors.New("this sign-in is over: start it again")
	}
	if p.server != nil {
		return p.authURL(), nil
	}
	var listener net.Listener
	var busy []string
	for _, r := range p.redirects {
		u, _ := url.Parse(r)
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", u.Port()))
		if err != nil {
			busy = append(busy, u.Port())
			continue
		}
		listener = l
		p.useRedirect(r)
		break
	}
	if listener == nil {
		return "", fmt.Errorf("localhost port %s for the sign-in is in use on this device "+
			"(another app, or an unfinished sign-in): close it or restart Labterm", strings.Join(busy, ", "))
	}
	p.listeners = []net.Listener{listener}
	// Browsers may try [::1] first for "localhost".
	if l6, err := net.Listen("tcp", net.JoinHostPort("::1", listenerPort(listener))); err == nil {
		p.listeners = append(p.listeners, l6)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(p.callbackPath(), p.serveCallback)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	p.server = srv
	for _, l := range p.listeners {
		go func(l net.Listener) { _ = srv.Serve(l) }(l)
	}
	return p.authURL(), nil
}

func (p *pendingLogin) serveCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Only a browser that asked for localhost itself: a web page that
	// points its own name at 127.0.0.1 (DNS rebinding) sends that name.
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || !loopbackName(strings.Trim(host, "[]")) || port != p.redirect.Port() {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	ok, msg := p.deliver(r.URL.Query())
	if !ok {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	if p.opts.ReturnURL != "" {
		http.Redirect(w, r, p.opts.ReturnURL, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, page(msg))
}

func listenerPort(l net.Listener) string {
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func scopes(s string) []string {
	if f := strings.Fields(s); len(f) > 0 {
		return f
	}
	return []string{"openid"}
}

// withOfflineAccess adds the scope that makes the identity provider hand
// out a refresh token (Authentik, Keycloak, Zitadel, Entra, Dex, Okta),
// so the login can renew itself. Google refuses the scope and wants
// access_type=offline instead (see beginLogin).
func withOfflineAccess(s []string, authEndpoint string) []string {
	if isGoogle(authEndpoint) {
		return s
	}
	for _, v := range s {
		if v == "offline_access" {
			return s
		}
	}
	return append(s, "offline_access")
}

func isGoogle(authEndpoint string) bool {
	u, err := url.Parse(authEndpoint)
	return err == nil && strings.EqualFold(u.Hostname(), "accounts.google.com")
}

func page(msg string) string {
	return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Labterm</title><p style="font:16px system-ui;margin:2em">` + msg + `</p>`
}

func finishLogin(p *pendingLogin, timeout time.Duration) (loginResult, error) {
	defer p.close()
	st := newSteps()
	var code string
	select {
	case code = <-p.codes:
	case err := <-p.errs:
		return loginResult{}, err
	case <-time.After(timeout):
		return loginResult{}, errors.New("sign-in timed out")
	}
	st.done("browser")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p.mu.Lock()
	oc := p.oauth
	p.mu.Unlock()
	tok, err := oc.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", p.verifier))
	if err != nil {
		return loginResult{}, fmt.Errorf("sign-in: %w", err)
	}
	st.done("token")
	claims := idClaims(tok)
	if !isAccount(p.opts.Account, claims) {
		// Checked before Register so the wrong user never gets this peer.
		who := claims.PreferredUsername
		if who == "" {
			who = claims.Email
		}
		if who == "" {
			who = "someone else"
		}
		return loginResult{}, fmt.Errorf("signed in as %s, but this network uses the account %s",
			who, strings.TrimSpace(p.opts.Account))
	}
	jwt := tok.AccessToken
	if p.useID {
		id, _ := tok.Extra("id_token").(string)
		if id == "" {
			return loginResult{}, errors.New("sign-in: the identity provider sent no ID token")
		}
		jwt = id
	}

	client, err := mgmClient(ctx, p.opts, p.key, st)
	if err != nil {
		return loginResult{}, err
	}
	defer client.Close()
	// nolint:staticcheck
	info := system.GetInfo(context.WithValue(ctx, system.DeviceNameCtxKey, p.opts.DeviceName))
	// Register both enrolls a new key and re-authorizes one whose login
	// expired; the server ties the peer to the signed-in user.
	if _, err := client.Register("", jwt, info, nil, nil); err != nil {
		return loginResult{}, fmt.Errorf("netbird: %w", err)
	}
	st.done("register")
	return loginResult{
		PrivateKey:   p.key.String(),
		Email:        claims.Email,
		RefreshToken: tok.RefreshToken,
		Timings:      st.String(),
	}, nil
}

type tokenClaims struct {
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
}

// idClaims reads the ID token that came straight from the token endpoint.
// Its signature is not checked here: the management server checks the
// token it is given, and these claims only show who signed in and catch
// the wrong account before registering.
func idClaims(tok *oauth2.Token) tokenClaims {
	var claims tokenClaims
	id, _ := tok.Extra("id_token").(string)
	parts := strings.Split(id, ".")
	if len(parts) != 3 {
		return claims
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims
	}
	_ = json.Unmarshal(raw, &claims)
	return claims
}

// isAccount is the rule of labterm-oidc-cert's ProviderConfig::is_account:
// preferred_username, email, or the email's local part, ignoring case.
// The local part matches any domain; it only guards against signing in
// as the wrong account, and the management server decides who gets in.
func isAccount(account string, c tokenClaims) bool {
	want := strings.ToLower(strings.TrimSpace(account))
	if want == "" {
		return true
	}
	email := strings.ToLower(c.Email)
	if strings.ToLower(c.PreferredUsername) == want || email == want {
		return true
	}
	local, _, found := strings.Cut(email, "@")
	return found && local == want
}

// tnb_login_begin starts an SSO sign-in. On success it stores the handle in
// *handle and returns a JSON loginBegin with the URL to open in a browser;
// on failure *handle stays 0 and the string is the error. Free with tnb_free.
//
//export tnb_login_begin
func tnb_login_begin(optsJSON *C.char, handle *C.uintptr_t) *C.char {
	*handle = 0
	var o loginOptions
	if err := json.Unmarshal([]byte(C.GoString(optsJSON)), &o); err != nil {
		return cstr("bad options: " + err.Error())
	}
	var p signIn
	var out []byte
	if o.Provider == providerTailscale {
		l, authURL, err := beginTsLogin(o)
		if err != nil {
			return cstr(err.Error())
		}
		p = l
		out, _ = json.Marshal(loginBegin{AuthURL: authURL})
	} else {
		nb, authURL, err := beginLogin(o)
		if err != nil {
			return cstr(err.Error())
		}
		p = nb
		b := loginBegin{AuthURL: authURL, Timings: nb.timings}
		if o.CatchRedirect {
			b.RedirectURL = nb.oauth.RedirectURL
		}
		out, _ = json.Marshal(b)
	}
	loginsMu.Lock()
	nextLogin++
	logins[nextLogin] = p
	*handle = C.uintptr_t(nextLogin)
	loginsMu.Unlock()
	return cstr(string(out))
}

func takeLogin(h C.uintptr_t, remove bool) signIn {
	loginsMu.Lock()
	defer loginsMu.Unlock()
	p := logins[uint64(h)]
	if remove {
		delete(logins, uint64(h))
	}
	return p
}

// tnb_login_finish waits for the browser to come back, registers the peer
// and frees the handle. *ok is 1 when the result is a JSON loginResult and
// 0 when it is an error.
//
//export tnb_login_finish
func tnb_login_finish(h C.uintptr_t, timeoutMs C.int, ok *C.int) *C.char {
	*ok = 0
	p := takeLogin(h, false)
	if p == nil {
		return cstr("no sign-in")
	}
	defer takeLogin(h, true)
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	res, err := p.finish(timeout)
	if err != nil {
		return cstr(err.Error())
	}
	out, _ := json.Marshal(res)
	*ok = 1
	return cstr(string(out))
}

// tnb_login_cancel stops a sign-in that tnb_login_finish is waiting for.
//
//export tnb_login_cancel
func tnb_login_cancel(h C.uintptr_t) {
	p := takeLogin(h, false)
	if p == nil {
		return
	}
	p.abort(errors.New("sign-in cancelled"))
	if !p.waiting() {
		takeLogin(h, true)
		p.cancel()
	}
}

// tnb_login_redirect hands over a URL the app's own sign-in web view is
// about to load. It returns 1 when that is the sign-in's redirect (the web
// view must not load it: the sign-in took it) and 0 otherwise.
//
//export tnb_login_redirect
func tnb_login_redirect(h C.uintptr_t, rawURL *C.char) C.int {
	p := takeLogin(h, false)
	if p == nil || !p.redirectTo(C.GoString(rawURL)) {
		return 0
	}
	return 1
}

// tnb_login_listen moves a sign-in to a browser outside the app: it starts
// the localhost listener (if not yet) and returns a JSON loginBegin with
// the page to open there. *ok is 0 when the result is an error.
//
//export tnb_login_listen
func tnb_login_listen(h C.uintptr_t, ok *C.int) *C.char {
	*ok = 0
	p := takeLogin(h, false)
	if p == nil {
		return cstr("no sign-in")
	}
	authURL, err := p.listen()
	if err != nil {
		return cstr(err.Error())
	}
	out, _ := json.Marshal(loginBegin{AuthURL: authURL})
	*ok = 1
	return cstr(string(out))
}
