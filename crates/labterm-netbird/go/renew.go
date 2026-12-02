package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"golang.org/x/oauth2"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Renewing an SSO login without the browser. A sign-in keeps the identity
// provider's refresh token (Labterm stores it next to the peer key,
// device-local and encrypted). With it the library gets a fresh token from
// the provider and hands it to the management server, which extends the
// peer's login: ahead of the deadline while the peer runs (tnb_extend), or
// at the next start once the login already expired (start in main.go).
// Only when the provider refuses the refresh token does the user have to
// sign in again.

// errSignInExpired starts the error when the identity provider no longer
// accepts the saved refresh token (revoked, expired, user disabled). The
// Rust side looks for it to drop the token and ask for a sign-in.
const errSignInExpired = "saved sign-in expired"

// loginNeeded reports whether a key-only start failed because the server
// wants a new SSO login: the peer's login expired (NetBird then tries to
// register again and, with neither setup key nor token, says "no sso
// information provided") or the server refused the key outright.
func loginNeeded(err error) bool {
	if err == nil {
		return false
	}
	e := strings.ToLower(err.Error())
	for _, m := range []string{
		"no sso information provided",
		"peer login has expired",
		"permissiondenied",
		"permission denied",
	} {
		if strings.Contains(e, m) {
			return true
		}
	}
	return false
}

// freshToken trades the refresh token for a new token at the identity
// provider the management server names. It returns the JWT the server
// wants (ID or access token, as the server's PKCE settings say) and the
// refresh token to keep: a new one when the provider rotates them.
func freshToken(ctx context.Context, client *mgm.GrpcClient, refresh string) (jwt, next string, err error) {
	flow, err := client.GetPKCEAuthorizationFlow(false)
	if err != nil {
		return "", "", fmt.Errorf("this NetBird server has no SSO sign-in: %w", err)
	}
	cfg := flow.GetProviderConfig()
	if cfg.GetTokenEndpoint() == "" || cfg.GetClientID() == "" {
		return "", "", errors.New("this NetBird server's SSO settings are incomplete")
	}
	oc := oauth2.Config{
		ClientID:     cfg.GetClientID(),
		ClientSecret: cfg.GetClientSecret(), //nolint:staticcheck
		Endpoint:     oauth2.Endpoint{TokenURL: cfg.GetTokenEndpoint()},
		Scopes:       scopes(cfg.GetScope()),
	}
	return refreshWith(ctx, oc, cfg.GetUseIDToken(), refresh)
}

func refreshWith(ctx context.Context, oc oauth2.Config, useID bool, refresh string) (jwt, next string, err error) {
	tok, err := oc.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && refused(re.ErrorCode) {
			return "", "", fmt.Errorf("%s at the identity provider: %s", errSignInExpired, re.ErrorDescription)
		}
		return "", "", fmt.Errorf("renewing the sign-in: %w", err)
	}
	jwt = tok.AccessToken
	if useID {
		id, _ := tok.Extra("id_token").(string)
		if id == "" {
			return "", "", errors.New("renewing the sign-in: the identity provider sent no ID token")
		}
		jwt = id
	}
	next = tok.RefreshToken
	if next == "" {
		next = refresh
	}
	return jwt, next, nil
}

// refused reports whether a token endpoint error means the refresh token
// will never work again (revoked, expired, client changed), rather than a
// passing outage. Dex says invalid_request for a used-up token.
func refused(code string) bool {
	switch code {
	case "invalid_grant", "invalid_request", "invalid_client", "unauthorized_client":
		return true
	}
	return false
}

// renewal is the outcome of a renewal: the refresh token to keep and the
// login's new deadline (zero = none or unknown).
type renewal struct {
	refresh  string
	deadline time.Time
}

func deadlineOf(ts *timestamppb.Timestamp) time.Time {
	if ts == nil || (ts.GetSeconds() == 0 && ts.GetNanos() == 0) {
		return time.Time{}
	}
	return ts.AsTime()
}

// reauthorize renews an expired login: a fresh token from the provider,
// then Register, which re-authorizes the existing peer key for the user.
func reauthorize(o startOptions, privateKey string) (renewal, error) {
	key, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return renewal{}, fmt.Errorf("peer key: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mgmClient(ctx, loginOptions{ManagementURL: o.ManagementURL}, key, newSteps())
	if err != nil {
		return renewal{}, err
	}
	defer client.Close()
	jwt, next, err := freshToken(ctx, client, o.RefreshToken)
	if err != nil {
		return renewal{}, err
	}
	// nolint:staticcheck
	info := system.GetInfo(context.WithValue(ctx, system.DeviceNameCtxKey, o.DeviceName))
	resp, err := client.Register("", jwt, info, nil, nil)
	if err != nil {
		return renewal{}, fmt.Errorf("renewing the login: %w", err)
	}
	return renewal{refresh: next, deadline: deadlineOf(resp.GetSessionExpiresAt())}, nil
}

// extendOptions is the JSON the Rust side passes to tnb_extend.
type extendOptions struct {
	ManagementURL string `json:"management_url"`
	RefreshToken  string `json:"refresh_token"`
	DeviceName    string `json:"device_name"`
	// Extend once less than this is left before the deadline.
	MarginSecs int `json:"margin_secs"`
}

type extendResult struct {
	// True when the login was extended just now.
	Extended bool `json:"extended"`
	// The refresh token to keep (rotated or the same); set when Extended.
	RefreshToken string `json:"refresh_token,omitempty"`
	// Unix seconds of the login's deadline; 0 = none known (expiry off,
	// or the server has not said yet).
	ExpiresAt int64 `json:"expires_at"`
}

// due reports whether a login with this deadline should be extended now.
func due(deadline, now time.Time, margin time.Duration) bool {
	return !deadline.IsZero() && deadline.Sub(now) <= margin
}

// currentDeadline is the node's login deadline: the latest one the server
// sent in a sync (it carries it on every snapshot; zero there means expiry
// is off), else the one a renewal returned.
func (b nbNode) currentDeadline() time.Time {
	if resp, err := b.c.GetLatestSyncResponse(); err == nil && resp != nil {
		if ts := resp.GetSessionExpiresAt(); ts != nil {
			d := deadlineOf(ts)
			b.deadline.Store(unixOrZero(d))
			return d
		}
	}
	if s := b.deadline.Load(); s > 0 {
		return time.Unix(s, 0)
	}
	return time.Time{}
}

func extend(b nbNode, o extendOptions) (extendResult, error) {
	margin := time.Duration(o.MarginSecs) * time.Second
	if margin <= 0 {
		margin = 30 * time.Minute
	}
	deadline := b.currentDeadline()
	if !due(deadline, time.Now(), margin) || o.RefreshToken == "" {
		return extendResult{ExpiresAt: unixOrZero(deadline)}, nil
	}
	cfg, err := b.c.GetConfig()
	if err != nil {
		return extendResult{}, err
	}
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return extendResult{}, fmt.Errorf("peer key: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mgmClient(ctx, loginOptions{ManagementURL: o.ManagementURL}, key, newSteps())
	if err != nil {
		return extendResult{}, err
	}
	defer client.Close()
	jwt, next, err := freshToken(ctx, client, o.RefreshToken)
	if err != nil {
		return extendResult{}, err
	}
	// nolint:staticcheck
	info := system.GetInfo(context.WithValue(ctx, system.DeviceNameCtxKey, o.DeviceName))
	resp, err := client.ExtendAuthSession(info, jwt)
	if err != nil {
		return extendResult{}, fmt.Errorf("extending the login: %w", err)
	}
	d := deadlineOf(resp.GetSessionExpiresAt())
	b.deadline.Store(unixOrZero(d))
	return extendResult{Extended: true, RefreshToken: next, ExpiresAt: unixOrZero(d)}, nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// tnb_extend renews the running node's SSO login when its deadline is
// near (see extendOptions.MarginSecs), using the saved refresh token. *ok
// is 1 when the result is a JSON extendResult and 0 when it is an error.
// A Tailscale node has no such login: the result says nothing to do.
//
//export tnb_extend
func tnb_extend(h C.uintptr_t, optsJSON *C.char, ok *C.int) *C.char {
	*ok = 0
	var o extendOptions
	if err := json.Unmarshal([]byte(C.GoString(optsJSON)), &o); err != nil {
		return cstr("bad options: " + err.Error())
	}
	n, found := lookup(h)
	if !found {
		return cstr("node not running")
	}
	b, isNB := n.client.(nbNode)
	var res extendResult
	if isNB {
		var err error
		if res, err = extend(b, o); err != nil {
			return cstr(err.Error())
		}
	}
	out, _ := json.Marshal(res)
	*ok = 1
	return cstr(string(out))
}
