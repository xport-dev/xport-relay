package control

import (
	"context"
	"encoding/json"

	"github.com/coder/websocket"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/domains"
	"xport.dev/relay/internal/session"
)

func newDomainServer(t *testing.T, claims *auth.Claims, src domains.Source) (*session.Registry, *httptest.Server) {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, src, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(auth.Middleware(&fakeValidator{claims: claims}, h))
	t.Cleanup(srv.Close)
	return reg, srv
}

func registerDomain(t *testing.T, srv *httptest.Server, domain string) map[string]any {
	t.Helper()
	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: "register", Domain: domain})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return msg
}

func TestRegisterWithOwnedDomain(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	reg, srv := newDomainServer(t, claims, domains.Map{"share.acme.com": 7})

	msg := registerDomain(t, srv, "share.acme.com")
	if msg["type"] != "registered" {
		t.Fatalf("unexpected reply %v", msg)
	}
	if msg["url"] != "https://share.acme.com" {
		t.Fatalf("url = %v, want the custom domain", msg["url"])
	}
	sess, ok := reg.Lookup(msg["name"].(string))
	if !ok || sess.Domain != "share.acme.com" {
		t.Fatalf("session not indexed by domain: %v", ok)
	}
}

func TestRegisterDomainNormalization(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	reg, srv := newDomainServer(t, claims, domains.Map{"share.acme.com": 7})

	msg := registerDomain(t, srv, "SHARE.Acme.COM.")
	sess, _ := reg.Lookup(msg["name"].(string))
	if sess.Domain != "share.acme.com" {
		t.Fatalf("domain not normalized: %q", sess.Domain)
	}
}

func TestRegisterForeignDomainRejected(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	_, srv := newDomainServer(t, claims, domains.Map{"share.acme.com": 9})

	msg := registerDomain(t, srv, "share.acme.com")
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "not verified") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterDomainRequiresIdentity(t *testing.T) {
	_, srv := newDomainServer(t, &auth.Claims{Valid: true, Anonymous: true, Plan: "free"}, domains.Map{"share.acme.com": 7})

	msg := registerDomain(t, srv, "share.acme.com")
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "xport login") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterDomainDisabledWithoutSource(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	_, srv := newDomainServer(t, claims, nil)

	msg := registerDomain(t, srv, "share.acme.com")
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "not available") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterInvalidDomainFormat(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	_, srv := newDomainServer(t, claims, domains.Map{"share.acme.com": 7})

	msg := registerDomain(t, srv, "not_a_domain")
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "invalid domain") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterDomainAlreadyInUse(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	_, srv := newDomainServer(t, claims, domains.Map{"share.acme.com": 7, "other.acme.com": 7})

	if msg := registerDomain(t, srv, "share.acme.com"); msg["type"] != "registered" {
		t.Fatalf("first register failed: %v", msg)
	}
	// First session still holds the domain: a second register must fail
	// even for the same owner.
	msg := registerDomain(t, srv, "share.acme.com")
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "already in use") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterRejectsInvalidPolicy(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	_, srv := newDomainServer(t, claims, nil)

	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: "register", Policy: []byte(`{"on_http_request":[{"expressions":["1 +"],"actions":[{"type":"deny"}]}]}`)})

	msg := readReply(t, conn)
	if msg["type"] != "error" || !strings.Contains(msg["error"].(string), "rule") {
		t.Fatalf("unexpected reply %v", msg)
	}
}

func TestRegisterAcceptsValidPolicy(t *testing.T) {
	claims := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	reg, srv := newDomainServer(t, claims, nil)

	conn := dial(t, srv)
	writeMsg(t, conn, registerMsg{Type: "register", Name: "pol", Policy: []byte(`{"on_http_request":[{"expressions":["req.URL.Path.startsWith('/admin')"],"actions":[{"type":"deny"}]}]}`)})
	msg := readMsg[registeredMsg](t, conn)
	if msg.Name != "pol" {
		t.Fatalf("name = %q", msg.Name)
	}
	sess, ok := reg.Lookup("pol")
	if !ok || sess.Policy == nil || len(sess.Policy.Request) != 1 {
		t.Fatalf("policy not attached: %v", ok)
	}
}

// readReply reads one JSON message into a generic map.
func readReply(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatal(err)
	}
	return msg
}
