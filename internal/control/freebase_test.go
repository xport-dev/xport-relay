package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/session"
)

// freeBaseServer serves the control handler with a free_base configured
// and an identity injected the way the auth middleware would.
func freeBaseServer(t *testing.T, claims *auth.Claims) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "https://{name}.xport.free", nil, nil, nil, SessionLimits{}, nil)
	var handler http.Handler = h
	if claims != nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), claims)))
		})
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, reg
}

func registerURL(t *testing.T, srv *httptest.Server, name string) string {
	t.Helper()
	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: name, Target: "http://localhost:3000"})
	return readMsg[registeredMsg](t, conn).URL
}

func TestFreeBaseAnonymous(t *testing.T) {
	srv, _ := freeBaseServer(t, &auth.Claims{Valid: true, Anonymous: true})
	if url := registerURL(t, srv, ""); !strings.HasSuffix(url, ".xport.free") {
		t.Errorf("anonymous url = %q, want the free domain", url)
	}
}

func TestFreeBaseFreePlan(t *testing.T) {
	srv, _ := freeBaseServer(t, &auth.Claims{Valid: true, UserID: 7, Plan: "free"})
	if url := registerURL(t, srv, "demo"); url != "https://demo.xport.free" {
		t.Errorf("free-plan url = %q, want the free domain", url)
	}
}

func TestFreeBaseProPlan(t *testing.T) {
	srv, _ := freeBaseServer(t, &auth.Claims{Valid: true, UserID: 7, Plan: "pro"})
	if url := registerURL(t, srv, "demo"); url != "https://demo.xport.sh" {
		t.Errorf("pro url = %q, want the paid domain", url)
	}
}

func TestFreeBaseTeamScope(t *testing.T) {
	srv, _ := freeBaseServer(t, &auth.Claims{Valid: true, UserID: 7, Plan: "team", Scopes: []string{"vanity"}})
	if url := registerURL(t, srv, "demo"); url != "https://demo.xport.sh" {
		t.Errorf("team url = %q, want the paid domain", url)
	}
}

// Token-mode claims (no identity) are the self-hoster opt-out: every
// session keeps the public base regardless of free_base.
func TestFreeBaseTokenMode(t *testing.T) {
	srv, _ := freeBaseServer(t, &auth.Claims{Valid: true})
	if url := registerURL(t, srv, "demo"); url != "https://demo.xport.sh" {
		t.Errorf("token-mode url = %q, want the public base", url)
	}
}

// Without a configured free_base every tier is served from public_base.
func TestFreeBaseUnsetFallsBack(t *testing.T) {
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := &auth.Claims{Valid: true, Anonymous: true}
		h.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), claims)))
	}))
	t.Cleanup(srv.Close)
	if url := registerURL(t, srv, ""); !strings.HasSuffix(url, ".xport.sh") {
		t.Errorf("unset free_base url = %q, want the public base", url)
	}
}

// The stamped PublicURL must reach the registry snapshot — the session
// reporter prefers it over the default base template.
func TestFreeBaseStampedOnSession(t *testing.T) {
	srv, reg := freeBaseServer(t, &auth.Claims{Valid: true, UserID: 7, Plan: "free"})
	if url := registerURL(t, srv, "demo"); url != "https://demo.xport.free" {
		t.Fatalf("register url = %q", url)
	}
	snap := reg.Snapshot()["demo"]
	if snap.PublicURL != "https://demo.xport.free" {
		t.Errorf("snapshot PublicURL = %q", snap.PublicURL)
	}
}
