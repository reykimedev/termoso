package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestLoginNeeded(t *testing.T) {
	for _, c := range []struct {
		err  string
		want bool
	}{
		// What a key-only start says once the login expired (Android
		// report, NetBird v0.83).
		{"login: rpc error: code = InvalidArgument desc = invalid setup-key or no sso information provided, err: invalid UUID length: 0", true},
		{"login: rpc error: code = PermissionDenied desc = peer login has expired, please log in once more", true},
		{"cannot reach the management server at vpn.example.com:443: dial tcp: i/o timeout", false},
		{"context deadline exceeded", false},
	} {
		if got := loginNeeded(errors.New(c.err)); got != c.want {
			t.Errorf("loginNeeded(%q) = %v, want %v", c.err, got, c.want)
		}
	}
	if loginNeeded(nil) {
		t.Error("nil error needs a login")
	}
}

func TestDue(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	m := 30 * time.Minute
	if due(time.Time{}, now, m) {
		t.Error("no deadline is never due")
	}
	if due(now.Add(2*time.Hour), now, m) {
		t.Error("two hours left is not due")
	}
	if !due(now.Add(10*time.Minute), now, m) {
		t.Error("ten minutes left is due")
	}
	if !due(now.Add(-time.Minute), now, m) {
		t.Error("an expired login is due")
	}
}

func TestDeadlineOf(t *testing.T) {
	if !deadlineOf(nil).IsZero() {
		t.Error("nil deadline")
	}
	if !deadlineOf(&timestamppb.Timestamp{}).IsZero() {
		t.Error("zero timestamp means expiry off")
	}
	want := time.Unix(1_800_000_000, 0)
	if got := deadlineOf(timestamppb.New(want)); !got.Equal(want) {
		t.Errorf("deadline %v, want %v", got, want)
	}
}

func TestWithOfflineAccess(t *testing.T) {
	got := withOfflineAccess([]string{"openid", "profile"}, "https://auth.example.com/application/o/authorize/")
	if strings.Join(got, " ") != "openid profile offline_access" {
		t.Errorf("scopes %v", got)
	}
	got = withOfflineAccess([]string{"openid", "offline_access"}, "https://auth.example.com/authorize")
	if strings.Join(got, " ") != "openid offline_access" {
		t.Errorf("added twice: %v", got)
	}
	got = withOfflineAccess([]string{"openid"}, "https://accounts.google.com/o/oauth2/v2/auth")
	if strings.Join(got, " ") != "openid" {
		t.Errorf("google refuses offline_access: %v", got)
	}
}

// tokenServer answers refresh grants: "good" gets new tokens (rotated),
// "keep" new tokens without a new refresh token, anything else
// invalid_grant.
func tokenServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("grant_type %q", r.Form.Get("grant_type"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("refresh_token") {
		case "good":
			_, _ = w.Write([]byte(`{"access_token":"at","id_token":"idt","refresh_token":"rotated","token_type":"Bearer","expires_in":300}`))
		case "keep":
			_, _ = w.Write([]byte(`{"access_token":"at","id_token":"idt","token_type":"Bearer","expires_in":300}`))
		case "busy":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Token is not valid"}`))
		}
	}))
}

func TestRefreshWith(t *testing.T) {
	srv := tokenServer(t)
	defer srv.Close()
	oc := oauth2.Config{ClientID: "netbird", Endpoint: oauth2.Endpoint{TokenURL: srv.URL}}
	ctx := context.Background()

	jwt, next, err := refreshWith(ctx, oc, true, "good")
	if err != nil || jwt != "idt" || next != "rotated" {
		t.Fatalf("id token: %q %q %v", jwt, next, err)
	}
	jwt, next, err = refreshWith(ctx, oc, false, "keep")
	if err != nil || jwt != "at" || next != "keep" {
		t.Fatalf("access token, refresh token kept: %q %q %v", jwt, next, err)
	}
	_, _, err = refreshWith(ctx, oc, true, "revoked")
	if err == nil || !strings.HasPrefix(err.Error(), errSignInExpired) {
		t.Fatalf("revoked refresh token: %v", err)
	}
	_, _, err = refreshWith(ctx, oc, true, "busy")
	if err == nil || strings.Contains(err.Error(), errSignInExpired) {
		t.Fatalf("provider busy is not a refusal: %v", err)
	}
}

func TestRefreshWithProviderDown(t *testing.T) {
	srv := tokenServer(t)
	srv.Close()
	oc := oauth2.Config{ClientID: "netbird", Endpoint: oauth2.Endpoint{TokenURL: srv.URL}}
	_, _, err := refreshWith(context.Background(), oc, true, "good")
	// Not the provider refusing the token: the token stays.
	if err == nil || strings.Contains(err.Error(), errSignInExpired) {
		t.Fatalf("unreachable provider: %v", err)
	}
}
