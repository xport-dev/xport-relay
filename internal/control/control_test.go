package control

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/session"
)

func newTestServer(t *testing.T) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, nil)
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
	if _, ok := reg.Lookup(got.Name); !ok {
		t.Error("session not in registry after register")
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
