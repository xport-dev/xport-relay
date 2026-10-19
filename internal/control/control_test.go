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
	h := New(reg, time.Hour, "https://{name}.xport.sh", nil)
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

func TestCloseUnregisters(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "temp"})
	got := readMsg[registeredMsg](t, conn)

	writeMsg(t, conn, typedMsg{Type: msgClose})
	time.Sleep(50 * time.Millisecond) // let the server process the close

	if _, ok := reg.Lookup(got.Name); ok {
		t.Error("session still registered after close message")
	}
}

func TestDisconnectUnregisters(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Name: "dropme"})
	got := readMsg[registeredMsg](t, conn)

	conn.Close(websocket.StatusNormalClosure, "gone")
	time.Sleep(50 * time.Millisecond)

	if _, ok := reg.Lookup(got.Name); ok {
		t.Error("session still registered after disconnect")
	}
}
