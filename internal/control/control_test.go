package control

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/session"
)

func newTestServer(t *testing.T) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, reg
}

func dial(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	conn, _, err := websocket.Dial(context.Background(), url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close(websocket.StatusNormalClosure, "test done") })
	return conn
}

func readMsg[V any](t *testing.T, conn *websocket.Conn) V {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var v V
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return v
}

func writeMsg(t *testing.T, conn *websocket.Conn, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, data); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestRegisterFlow(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000", Expires: "30m"})
	got := readMsg[registeredMsg](t, conn)

	if got.Type != msgRegistered {
		t.Errorf("type = %q, want registered", got.Type)
	}
	if len(got.Name) != 5 {
		t.Errorf("name = %q, want random 5-char id", got.Name)
	}
	if got.URL != "https://"+got.Name+".xport.sh" {
		t.Errorf("url = %q", got.URL)
	}
	sess, ok := reg.Lookup(got.Name)
	if !ok {
		t.Fatal("session not in registry after register")
	}
	if got.DataToken == "" || got.DataToken != sess.DataToken {
		t.Errorf("data_token = %q, want the session's data token", got.DataToken)
	}
}

func TestRegisterCustomName(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "demo", Target: "http://localhost:3000"})
	got := readMsg[registeredMsg](t, conn)
	if got.Name != "demo" || got.URL != "https://demo.xport.sh" {
		t.Errorf("name/url = %q / %q", got.Name, got.URL)
	}
	if _, ok := reg.Lookup("demo"); !ok {
		t.Error("demo not in registry")
	}
}

func TestRegisterInvalidExpires(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Expires: "nonsense"})
	got := readMsg[errorMsg](t, conn)
	if got.Type != msgError || !strings.Contains(got.Error, "expires") {
		t.Errorf("error msg = %+v", got)
	}
	if reg.Len() != 0 {
		t.Error("registry should be empty after failed register")
	}
}

func TestRegisterExpiresTooLong(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Expires: "48h"})
	got := readMsg[errorMsg](t, conn)
	if got.Type != msgError || !strings.Contains(got.Error, "maximum") {
		t.Errorf("error msg = %+v, want a maximum-lifetime error", got)
	}
	if reg.Len() != 0 {
		t.Error("registry should be empty after rejected register")
	}
}

func TestRegisterExpiresAtCap(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Expires: "24h"})
	got := readMsg[registeredMsg](t, conn)
	if got.Type != msgRegistered {
		t.Errorf("type = %q, want registered (cap itself is allowed)", got.Type)
	}
	if _, ok := reg.Lookup(got.Name); !ok {
		t.Error("session not in registry after register at cap")
	}
}

// newPlanTestServer builds a handler with the production tier caps
// (anon 4 h, free 24 h, pro/team 30 d) wrapped in middleware that
// injects fixed claims (nil claims = anonymous).
func newPlanTestServer(t *testing.T, claims *auth.Claims) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, 24*time.Hour, 720*time.Hour, 24*time.Hour, 4*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(auth.Middleware(&fakeValidator{claims: claims}, h))
	t.Cleanup(srv.Close)
	return srv, reg
}

// registerExpires is a small helper: register with the given lifetime
// and return whether the relay accepted it.
func registerExpires(t *testing.T, srv *httptest.Server, expires string) bool {
	t.Helper()
	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000", Expires: expires})
	got := readMsg[typedMsg](t, conn)
	return got.Type == msgRegistered
}

func TestTierCapsAnon(t *testing.T) {
	// Both anonymous shapes: no claims at all (token mode) and the
	// introspected production shape {Anonymous: true, Plan: "free"}.
	shapes := map[string]*auth.Claims{
		"no-claims":    nil,
		"introspected": {Valid: true, Anonymous: true, Plan: "free"},
	}
	for name, claims := range shapes {
		srv, _ := newPlanTestServer(t, claims)
		if !registerExpires(t, srv, "3h") {
			t.Errorf("%s: 3h below cap must register", name)
		}
		if !registerExpires(t, srv, "4h") {
			t.Errorf("%s: 4h at cap must register", name)
		}
		if registerExpires(t, srv, "5h") {
			t.Errorf("%s: 5h above cap must be rejected", name)
		}
		if registerExpires(t, srv, "24h") {
			t.Errorf("%s: 24h far above cap must be rejected", name)
		}
	}
}

func TestTierCapsUnknownPlan(t *testing.T) {
	srv, _ := newPlanTestServer(t, &auth.Claims{Valid: true, Plan: "mystery"})
	if registerExpires(t, srv, "5h") {
		t.Error("unknown plan must fall back to the anonymous cap")
	}
	if !registerExpires(t, srv, "3h") {
		t.Error("unknown plan below the anon cap must register")
	}
}

func TestTierCapsFree(t *testing.T) {
	srv, _ := newPlanTestServer(t, &auth.Claims{Plan: "free"})
	if !registerExpires(t, srv, "24h") {
		t.Error("free 24h at cap must register")
	}
	if registerExpires(t, srv, "25h") {
		t.Error("free 25h above cap must be rejected")
	}
}

func TestTierCapsPaid(t *testing.T) {
	for _, plan := range []string{"pro", "team"} {
		srv, _ := newPlanTestServer(t, &auth.Claims{Plan: plan})
		if !registerExpires(t, srv, "720h") {
			t.Errorf("%s 720h at cap must register", plan)
		}
		if registerExpires(t, srv, "721h") {
			t.Errorf("%s 721h above cap must be rejected", plan)
		}
	}
}

func TestTierCapsEnterprise(t *testing.T) {
	srv, _ := newPlanTestServer(t, &auth.Claims{Plan: "enterprise"})
	if !registerExpires(t, srv, "8760h") {
		t.Error("enterprise 8760h (365 days) at cap must register")
	}
	if registerExpires(t, srv, "8761h") {
		t.Error("enterprise above the 365-day cap must be rejected")
	}
}

func TestTierCapsClampDefaultTTL(t *testing.T) {
	// The default lifetime (24 h) must be clamped to the anon cap when
	// the client does not request an explicit lifetime.
	srv, _ := newPlanTestServer(t, nil)
	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000"})
	got := readMsg[registeredMsg](t, conn)
	if got.Type != msgRegistered {
		t.Fatalf("anonymous register without expires = %q, want registered", got.Type)
	}
	if got.ExpiresAt.Sub(time.Now()) > 5*time.Hour {
		t.Errorf("anonymous default lifetime was not clamped to the 4 h cap: expires_at %s", got.ExpiresAt)
	}
}

func TestRegisterIdleTimeout(t *testing.T) {
	prev := registerTimeout
	registerTimeout = 100 * time.Millisecond
	t.Cleanup(func() { registerTimeout = prev })

	srv, reg := newTestServer(t)
	conn := dial(t, srv)
	// Never send a register message: the server must close the socket
	// rather than leave it open indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := conn.Read(ctx); err == nil {
		t.Error("expected connection to be closed after register timeout")
	}
	if reg.Len() != 0 {
		t.Error("registry should be empty after idle pre-register socket")
	}
}

func TestRegisterDuplicateName(t *testing.T) {
	srv, _ := newTestServer(t)
	conn1 := dial(t, srv)
	writeMsg(t, conn1, registerMsg{Type: msgRegister, Name: "demo"})
	_ = readMsg[registeredMsg](t, conn1)

	conn2 := dial(t, srv)
	writeMsg(t, conn2, registerMsg{Type: msgRegister, Name: "demo"})
	got := readMsg[errorMsg](t, conn2)
	if got.Type != msgError {
		t.Errorf("expected error for duplicate name, got %+v", got)
	}
}

func TestPingPong(t *testing.T) {
	srv, _ := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister})
	_ = readMsg[registeredMsg](t, conn)

	writeMsg(t, conn, typedMsg{Type: msgPing})
	got := readMsg[typedMsg](t, conn)
	if got.Type != msgPong {
		t.Errorf("type = %q, want pong", got.Type)
	}
}

// waitGone polls the registry until the session disappears or the
// deadline passes, avoiding fixed sleeps that race slow CI runners.
func waitGone(t *testing.T, reg *session.Registry, name string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := reg.Lookup(name); !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("session %q still registered", name)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCloseUnregisters(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "temp"})
	got := readMsg[registeredMsg](t, conn)

	writeMsg(t, conn, typedMsg{Type: msgClose})
	waitGone(t, reg, got.Name)
}

func TestDisconnectUnregisters(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "dropme"})
	got := readMsg[registeredMsg](t, conn)

	conn.Close(websocket.StatusNormalClosure, "gone")
	waitGone(t, reg, got.Name)
}
