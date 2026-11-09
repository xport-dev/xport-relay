package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/session"
)

// fakeValidator returns fixed claims without any token checking.
type fakeValidator struct{ claims *auth.Claims }

func (f *fakeValidator) Validate(*http.Request) (*auth.Claims, error) {
	return f.claims, nil
}

func newBrandingServer(t *testing.T, claims *auth.Claims) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, nil, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(auth.Middleware(&fakeValidator{claims: claims}, h))
	t.Cleanup(srv.Close)
	return srv
}

func TestRegisterForwardsBranding(t *testing.T) {
	claims := &auth.Claims{
		Valid:    true,
		UserID:   7,
		Plan:     "pro",
		Branding: &auth.Branding{Name: "Acme", LogoURL: "https://app.xport.dev/storage/branding/7/logo.png", Accent: "#16a34a"},
	}
	conn := dial(t, newBrandingServer(t, claims))
	writeMsg(t, conn, registerMsg{Type: "register"})

	got := readMsg[registeredMsg](t, conn)
	if got.Branding == nil {
		t.Fatal("registered message must carry the claims' branding")
	}
	if got.Branding.Name != "Acme" || got.Branding.Accent != "#16a34a" || !strings.HasSuffix(got.Branding.LogoURL, "logo.png") {
		t.Fatalf("unexpected branding %+v", got.Branding)
	}
}

func TestRegisterOmitsBrandingWithoutClaims(t *testing.T) {
	conn := dial(t, newBrandingServer(t, &auth.Claims{Valid: true}))
	writeMsg(t, conn, registerMsg{Type: "register"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(data), `"branding"`) {
		t.Fatalf("branding must be omitted, got %s", data)
	}
	var got registeredMsg
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Name == "" || got.URL == "" {
		t.Fatalf("register reply incomplete: %+v", got)
	}
}

func TestRegisterReplyCarriesPlan(t *testing.T) {
	pro := &auth.Claims{Valid: true, UserID: 7, Plan: "pro"}
	conn := dial(t, newBrandingServer(t, pro))
	writeMsg(t, conn, registerMsg{Type: "register"})
	got := readMsg[registeredMsg](t, conn)
	if got.Plan != "pro" {
		t.Fatalf("plan = %q, want pro", got.Plan)
	}

	// Claims without a plan and anonymous sessions both report "free".
	free := &auth.Claims{Valid: true, UserID: 8}
	conn = dial(t, newBrandingServer(t, free))
	writeMsg(t, conn, registerMsg{Type: "register"})
	if got := readMsg[registeredMsg](t, conn); got.Plan != "free" {
		t.Fatalf("plan = %q, want free for plan-less claims", got.Plan)
	}

	anon := &auth.Claims{Valid: true, Anonymous: true, Plan: "free"}
	conn = dial(t, newBrandingServer(t, anon))
	writeMsg(t, conn, registerMsg{Type: "register"})
	if got := readMsg[registeredMsg](t, conn); got.Plan != "free" {
		t.Fatalf("plan = %q, want free for anonymous", got.Plan)
	}
}
