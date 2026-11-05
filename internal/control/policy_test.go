// Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
// SPDX-License-Identifier: BUSL-1.1

package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/session"
)

// newPolicyServer builds a control server with a hosted-tier name
// policy and returns it together with a wrapper that injects the given
// claims into each request (as auth.Middleware would).
func newPolicyServer(t *testing.T, policy *names.Policy) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", policy, nil, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, reg
}

// withClaimsServer starts a wrapper server that injects the given
// claims into each request (as auth.Middleware would) and returns it.
// The wrapper is closed with the test.
func withClaimsServer(t *testing.T, srv *httptest.Server, claims *auth.Claims) *httptest.Server {
	t.Helper()
	wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.Config.Handler.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), claims)))
	}))
	t.Cleanup(wrapped.Close)
	return wrapped
}

func enforcedPolicy() *names.Policy {
	return &names.Policy{
		Store:         names.NewMemStore(),
		Blocked:       names.BlockedSet(nil),
		AnonRandomLen: 20,
		FreeLimit:     2,
		ProLimit:      4,
	}
}

func anon() *auth.Claims { return &auth.Claims{Valid: true, Anonymous: true, Plan: "free"} }

func user(id int64, plan string, scopes ...string) *auth.Claims {
	return &auth.Claims{Valid: true, UserID: id, Plan: plan, Scopes: scopes}
}

func TestPolicyAnonymousLongRandom(t *testing.T) {
	srv, reg := newPolicyServer(t, enforcedPolicy())
	conn := dial(t, withClaimsServer(t, srv, anon()))

	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000"})
	got := readMsg[registeredMsg](t, conn)
	if len(got.Name) != 20 {
		t.Errorf("anonymous name = %q, want 20 chars", got.Name)
	}
	if _, ok := reg.Lookup(got.Name); !ok {
		t.Error("anonymous session not in registry")
	}
}

func TestPolicyAnonymousCustomNameRejected(t *testing.T) {
	srv, reg := newPolicyServer(t, enforcedPolicy())
	conn := dial(t, withClaimsServer(t, srv, anon()))

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "demo", Target: "http://localhost:3000"})
	got := readMsg[errorMsg](t, conn)
	if !strings.Contains(got.Error, "xport login") {
		t.Errorf("error = %q, want a login hint", got.Error)
	}
	if reg.Len() != 0 {
		t.Error("registry must stay empty after rejected register")
	}
}

func TestPolicyAuthedUserClaimsName(t *testing.T) {
	p := enforcedPolicy()
	srv, _ := newPolicyServer(t, p)
	conn := dial(t, withClaimsServer(t, srv, user(1, "free")))

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "cli-demo", Target: "http://localhost:3000"})
	got := readMsg[registeredMsg](t, conn)
	if got.Name != "cli-demo" {
		t.Errorf("name = %q", got.Name)
	}
	if _, ok := p.Store.Owner("cli-demo"); !ok {
		t.Error("name not reserved in store")
	}
}

func TestPolicySecondUserBlockedFromName(t *testing.T) {
	p := enforcedPolicy()
	srv, _ := newPolicyServer(t, p)
	c1 := dial(t, withClaimsServer(t, srv, user(1, "free")))
	writeMsg(t, c1, registerMsg{Type: msgRegister, Name: "mine", Target: "http://a"})
	readMsg[registeredMsg](t, c1)

	c2 := dial(t, withClaimsServer(t, srv, user(2, "pro", "vanity")))
	writeMsg(t, c2, registerMsg{Type: msgRegister, Name: "mine", Target: "http://b"})
	got := readMsg[errorMsg](t, c2)
	if !strings.Contains(got.Error, "reserved by another account") {
		t.Errorf("error = %q", got.Error)
	}
}

func TestPolicyBlockedName(t *testing.T) {
	srv, _ := newPolicyServer(t, enforcedPolicy())
	conn := dial(t, withClaimsServer(t, srv, user(1, "free")))

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "paypal", Target: "http://a"})
	got := readMsg[errorMsg](t, conn)
	if !strings.Contains(got.Error, "blocked") {
		t.Errorf("error = %q, want blocked", got.Error)
	}
}

func TestPolicyFixedNameAutoAssigned(t *testing.T) {
	p := enforcedPolicy()
	srv, _ := newPolicyServer(t, p)
	c := &auth.Claims{Valid: true, UserID: 5, Plan: "pro", Scopes: []string{"vanity"}, FixedName: "acme"}
	conn := dial(t, withClaimsServer(t, srv, c))

	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000"})
	got := readMsg[registeredMsg](t, conn)
	if got.Name != "acme" {
		t.Errorf("name = %q, want fixed name acme", got.Name)
	}
}

func TestPolicyFreeLimitReached(t *testing.T) {
	p := enforcedPolicy() // FreeLimit 2
	srv, _ := newPolicyServer(t, p)
	for _, name := range []string{"l1", "l2"} {
		c := dial(t, withClaimsServer(t, srv, user(1, "free")))
		writeMsg(t, c, registerMsg{Type: msgRegister, Name: name, Target: "http://a"})
		readMsg[registeredMsg](t, c)
		c.Close(websocket.StatusNormalClosure, "done")
	}
	c := dial(t, withClaimsServer(t, srv, user(1, "free")))
	writeMsg(t, c, registerMsg{Type: msgRegister, Name: "l3", Target: "http://a"})
	got := readMsg[errorMsg](t, c)
	if !strings.Contains(got.Error, "limit reached") {
		t.Errorf("error = %q, want limit reached", got.Error)
	}
}
