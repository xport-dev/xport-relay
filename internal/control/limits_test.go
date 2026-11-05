package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/session"
)

// newLimitServer builds a control server with the given tier limits and
// fixed claims (nil claims = token mode, no middleware).
func newLimitServer(t *testing.T, claims *auth.Claims, limits SessionLimits) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, limits, nil)
	var srv *httptest.Server
	if claims != nil {
		srv = httptest.NewServer(auth.Middleware(&fakeValidator{claims: claims}, h))
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, reg
}

// dialAs dials the control server presenting the given X-Forwarded-For
// IP (empty = plain peer address).
func dialAs(t *testing.T, srv *httptest.Server, xff string) *websocket.Conn {
	t.Helper()
	url := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	opts := &websocket.DialOptions{}
	if xff != "" {
		opts.HTTPHeader = http.Header{"X-Forwarded-For": []string{xff}}
	}
	conn, _, err := websocket.Dial(context.Background(), url, opts)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close(websocket.StatusNormalClosure, "test done") })
	return conn
}

func TestAnonLimitPerIP(t *testing.T) {
	anon := &auth.Claims{Valid: true, Anonymous: true, Plan: "free"}
	srv, reg := newLimitServer(t, anon, SessionLimits{Anon: 2})

	// Two sessions from the same IP are fine.
	c1 := dialAs(t, srv, "9.9.9.9")
	writeMsg(t, c1, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
	if got := readMsg[registeredMsg](t, c1); got.Type != msgRegistered {
		t.Fatalf("first register: %+v", got)
	}
	c2 := dialAs(t, srv, "9.9.9.9")
	writeMsg(t, c2, registerMsg{Type: msgRegister, Target: "http://localhost:2"})
	if got := readMsg[registeredMsg](t, c2); got.Type != msgRegistered {
		t.Fatalf("second register: %+v", got)
	}

	// The third from the same IP hits the cap.
	c3 := dialAs(t, srv, "9.9.9.9")
	writeMsg(t, c3, registerMsg{Type: msgRegister, Target: "http://localhost:3"})
	got := readMsg[errorMsg](t, c3)
	if got.Type != msgError || !strings.Contains(got.Error, "active share limit") {
		t.Fatalf("third same-IP register: %+v", got)
	}
	if n := reg.Len(); n != 2 {
		t.Errorf("registry len = %d, want 2 (rejected register must not occupy a slot)", n)
	}

	// A different IP is independent.
	c4 := dialAs(t, srv, "8.8.8.8")
	writeMsg(t, c4, registerMsg{Type: msgRegister, Target: "http://localhost:4"})
	if got := readMsg[registeredMsg](t, c4); got.Type != msgRegistered {
		t.Fatalf("other-IP register: %+v", got)
	}
}

func TestFreeLimitPerUser(t *testing.T) {
	free := &auth.Claims{Valid: true, UserID: 7, Plan: "free"}
	srv, _ := newLimitServer(t, free, SessionLimits{Free: 2})

	for i := 0; i < 2; i++ {
		c := dial(t, srv)
		writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
		if got := readMsg[registeredMsg](t, c); got.Type != msgRegistered {
			t.Fatalf("register %d: %+v", i, got)
		}
	}
	c := dial(t, srv)
	writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:3"})
	got := readMsg[errorMsg](t, c)
	if got.Type != msgError || !strings.Contains(got.Error, "limit 2") {
		t.Fatalf("third register: %+v", got)
	}
}

func TestProLimitPerUser(t *testing.T) {
	pro := &auth.Claims{Valid: true, UserID: 9, Plan: "pro"}
	srv, _ := newLimitServer(t, pro, SessionLimits{Pro: 3})

	for i := 0; i < 3; i++ {
		c := dial(t, srv)
		writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
		if got := readMsg[registeredMsg](t, c); got.Type != msgRegistered {
			t.Fatalf("register %d: %+v", i, got)
		}
	}
	c := dial(t, srv)
	writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:4"})
	got := readMsg[errorMsg](t, c)
	if got.Type != msgError || !strings.Contains(got.Error, "active share limit") {
		t.Fatalf("fourth register: %+v", got)
	}
}

func TestTeamCountsAsPro(t *testing.T) {
	team := &auth.Claims{Valid: true, UserID: 11, Plan: "team"}
	srv, _ := newLimitServer(t, team, SessionLimits{Pro: 1})

	c1 := dial(t, srv)
	writeMsg(t, c1, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
	if got := readMsg[registeredMsg](t, c1); got.Type != msgRegistered {
		t.Fatalf("first register: %+v", got)
	}
	c2 := dial(t, srv)
	writeMsg(t, c2, registerMsg{Type: msgRegister, Target: "http://localhost:2"})
	if got := readMsg[errorMsg](t, c2); got.Type != msgError {
		t.Fatalf("team plan must use the pro cap, got: %+v", got)
	}
}

func TestEnterpriseNeverCapped(t *testing.T) {
	ent := &auth.Claims{Valid: true, UserID: 13, Plan: "enterprise"}
	srv, _ := newLimitServer(t, ent, SessionLimits{Anon: 1, Free: 1, Pro: 1})

	for i := 0; i < 5; i++ {
		c := dial(t, srv)
		writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
		if got := readMsg[registeredMsg](t, c); got.Type != msgRegistered {
			t.Fatalf("enterprise register %d: %+v", i, got)
		}
	}
}

func TestTokenModeIgnoresLimits(t *testing.T) {
	// nil claims = token mode / self-hosting: the operator decides, the
	// relay does not enforce (consistent with the name policy).
	srv, _ := newLimitServer(t, nil, SessionLimits{Anon: 1})

	c1 := dial(t, srv)
	writeMsg(t, c1, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
	if got := readMsg[registeredMsg](t, c1); got.Type != msgRegistered {
		t.Fatalf("first register: %+v", got)
	}
	c2 := dial(t, srv)
	writeMsg(t, c2, registerMsg{Type: msgRegister, Target: "http://localhost:2"})
	if got := readMsg[registeredMsg](t, c2); got.Type != msgRegistered {
		t.Fatalf("token mode must ignore limits, got: %+v", got)
	}
}

func TestUnknownPlanGetsAnonCap(t *testing.T) {
	mystery := &auth.Claims{Valid: true, UserID: 15, Plan: "mystery"}
	srv, _ := newLimitServer(t, mystery, SessionLimits{Anon: 1})

	c1 := dial(t, srv)
	writeMsg(t, c1, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
	if got := readMsg[registeredMsg](t, c1); got.Type != msgRegistered {
		t.Fatalf("first register: %+v", got)
	}
	c2 := dial(t, srv)
	writeMsg(t, c2, registerMsg{Type: msgRegister, Target: "http://localhost:2"})
	if got := readMsg[errorMsg](t, c2); got.Type != msgError {
		t.Fatalf("unknown plan must fall back to the anon cap, got: %+v", got)
	}
}

func TestZeroLimitsMeanUnlimited(t *testing.T) {
	free := &auth.Claims{Valid: true, UserID: 7, Plan: "free"}
	srv, _ := newLimitServer(t, free, SessionLimits{})

	for i := 0; i < 4; i++ {
		c := dial(t, srv)
		writeMsg(t, c, registerMsg{Type: msgRegister, Target: "http://localhost:1"})
		if got := readMsg[registeredMsg](t, c); got.Type != msgRegistered {
			t.Fatalf("register %d with zero limits: %+v", i, got)
		}
	}
}
