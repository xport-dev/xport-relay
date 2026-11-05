// TCP session registration: mode validation, entitlement gating, and
// the listener lifecycle behind the registered reply.
package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/tcpplane"
)

// tcpTestServer serves the control handler with an optional identity
// injected (the way the auth middleware would) and an optional TCP
// manager.
func tcpTestServer(t *testing.T, claims *auth.Claims, tcp *tcpplane.Manager) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, tcp, SessionLimits{}, nil)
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

func tcpManager(t *testing.T) *tcpplane.Manager {
	t.Helper()
	m := tcpplane.New(true, "127.0.0.1", 24100, 24110, "tcp.xport.test", nil)
	if m == nil {
		t.Fatal("manager is nil")
	}
	return m
}

// registerTCP sends a tcp register and returns the reply as a generic
// map so both registered and error shapes are inspectable.
func registerTCP(t *testing.T, srv *httptest.Server, reg registerMsg) map[string]any {
	t.Helper()
	conn := dial(t, srv)
	reg.Type = msgRegister
	reg.Mode = "tcp"
	writeMsg(t, conn, reg)
	return readMsg[map[string]any](t, conn)
}

func TestTCPRejectedWithoutManager(t *testing.T) {
	srv, reg := tcpTestServer(t, nil, nil)

	got := registerTCP(t, srv, registerMsg{Target: "localhost:5432"})
	if got["type"] != msgError || !strings.Contains(got["error"].(string), "not available") {
		t.Errorf("reply = %v, want tcp-unavailable error", got)
	}
	if reg.Len() != 0 {
		t.Error("registry must stay empty after rejected tcp register")
	}
}

func TestTCPRejectsHTTPOnlyFields(t *testing.T) {
	cases := []struct {
		name string
		reg  registerMsg
		want string
	}{
		{"password", registerMsg{Target: "localhost:5432", Password: "s3cret"}, "not supported"},
		{"domain", registerMsg{Target: "localhost:5432", Domain: "share.acme.com"}, "not supported"},
		{"policy", registerMsg{Target: "localhost:5432", Policy: []byte(`{"on_http_request":[]}`)}, "not supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := tcpTestServer(t, nil, tcpManager(t))
			got := registerTCP(t, srv, tc.reg)
			if got["type"] != msgError || !strings.Contains(got["error"].(string), tc.want) {
				t.Errorf("reply = %v, want %q error", got, tc.want)
			}
		})
	}
}

func TestTCPRejectsInvalidTarget(t *testing.T) {
	srv, _ := tcpTestServer(t, nil, tcpManager(t))

	got := registerTCP(t, srv, registerMsg{Target: "localhost"})
	if got["type"] != msgError || !strings.Contains(got["error"].(string), "invalid") {
		t.Errorf("reply = %v, want invalid-target error", got)
	}
}

func TestTCPRejectsInvalidMode(t *testing.T) {
	srv, _ := tcpTestServer(t, nil, tcpManager(t))

	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: msgRegister, Mode: "udp", Target: "localhost:5432"})
	got := readMsg[errorMsg](t, conn)
	if got.Type != msgError || !strings.Contains(got.Error, `invalid "mode"`) {
		t.Errorf("reply = %+v, want invalid-mode error", got)
	}
}

func TestTCPGatingClaims(t *testing.T) {
	anon := &auth.Claims{Valid: true, Anonymous: true, Plan: "free"}
	free := &auth.Claims{Valid: true, UserID: 7, Plan: "free"}
	pro := &auth.Claims{Valid: true, UserID: 8, Plan: "pro"}
	vanityScope := &auth.Claims{Valid: true, UserID: 9, Scopes: []string{"vanity"}}

	cases := []struct {
		name   string
		claims *auth.Claims
		wantOK bool
	}{
		{"anonymous rejected", anon, false},
		{"free rejected", free, false},
		{"pro allowed", pro, true},
		{"vanity scope allowed", vanityScope, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := tcpManager(t)
			srv, _ := tcpTestServer(t, tc.claims, mgr)
			got := registerTCP(t, srv, registerMsg{Target: "localhost:5432"})
			if tc.wantOK {
				if got["type"] != msgRegistered {
					t.Fatalf("reply = %v, want registered", got)
				}
				if url, _ := got["url"].(string); !strings.HasPrefix(url, "tcp://tcp.xport.test:") {
					t.Errorf("url = %v, want tcp://tcp.xport.test:<port>", got["url"])
				}
				if mgr.Ports() != 1 {
					t.Errorf("Ports() = %d, want 1", mgr.Ports())
				}
				return
			}
			if got["type"] != msgError || !strings.Contains(got["error"].(string), "Pro or Team") {
				t.Errorf("reply = %v, want plan-gating error", got)
			}
		})
	}
}

func TestTCPTokenModeAllowed(t *testing.T) {
	// No claims (token mode, self-hosting): TCP is the operator's own
	// decision and must be free.
	mgr := tcpManager(t)
	srv, reg := tcpTestServer(t, nil, mgr)

	got := registerTCP(t, srv, registerMsg{Target: "localhost:5432", Name: "rawdb"})
	if got["type"] != msgRegistered {
		t.Fatalf("reply = %v, want registered", got)
	}
	sess, ok := reg.Lookup("rawdb")
	if !ok || sess.Mode != session.ModeTCP {
		t.Errorf("session mode = %q, want tcp", sess.Mode)
	}
}

func TestTCPPortReleasedOnClose(t *testing.T) {
	mgr := tcpManager(t)
	srv, reg := tcpTestServer(t, nil, mgr)

	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: msgRegister, Mode: "tcp", Target: "localhost:5432", Name: "bye"})
	_ = readMsg[registeredMsg](t, conn)
	if mgr.Ports() != 1 {
		t.Fatalf("Ports() = %d, want 1", mgr.Ports())
	}

	writeMsg(t, conn, typedMsg{Type: msgClose})
	waitGone(t, reg, "bye")
	deadline := time.Now().Add(2 * time.Second)
	for mgr.Ports() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("tcp port not released after close")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
