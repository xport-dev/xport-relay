package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/config"
)

// startServer starts a Server on an ephemeral port and returns it once
// listening.
func startServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 0
	srv := New(cfg, nil)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(context.Background()) }()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.Addr() == "" {
		t.Fatal("server did not start listening")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-errCh
	})
	return srv
}

func get(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestHealthOK(t *testing.T) {
	srv := startServer(t, config.Default())

	resp := get(t, fmt.Sprintf("http://%s/healthz", srv.Addr()), "")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `"status":"ok"`) {
		t.Errorf("body = %s", body)
	}
}

func TestProtectedRouteRequiresToken(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.Token = "relay-secret"
	srv := startServer(t, cfg)

	resp := get(t, fmt.Sprintf("http://%s/v1/tunnels", srv.Addr()), "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

func TestProtectedRouteAcceptsToken(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.Token = "relay-secret"
	srv := startServer(t, cfg)

	resp := get(t, fmt.Sprintf("http://%s/v1/tunnels", srv.Addr()), "relay-secret")
	if resp.StatusCode == http.StatusUnauthorized {
		t.Errorf("authed request got 401")
	}
}

func TestShutdownStopsServer(t *testing.T) {
	srv := startServer(t, config.Default())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}
