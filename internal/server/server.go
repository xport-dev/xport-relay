// Package server implements the relay's HTTP server: routing, health
// endpoint, TLS, and graceful shutdown.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/config"
)

// Server wraps the relay's HTTP listener.
type Server struct {
	cfg *config.Config
	log *slog.Logger
	srv *http.Server
	ln  net.Listener
}

// New builds a Server from configuration. It does not start listening.
func New(cfg *config.Config, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler)

	// Everything outside /healthz requires the client token.
	api := http.NewServeMux()
	mux.Handle("/", auth.Middleware(cfg.Auth.Token, api))

	return &Server{
		cfg: cfg,
		log: log,
		srv: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		},
	}
}

// Addr returns the address the server is listening on once started.
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// ListenAndServe binds the configured address and serves until Shutdown
// is called or the context is cancelled. It returns http.ErrServerClosed
// on graceful stop.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", s.cfg.Server.Host, s.cfg.Server.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", addr, err)
	}
	s.ln = ln
	s.log.Info("relay listening", "addr", ln.Addr().String(), "tls", s.cfg.TLS.CertFile != "")

	errCh := make(chan error, 1)
	go func() {
		if s.cfg.TLS.CertFile != "" {
			errCh <- s.srv.ServeTLS(ln, s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		} else {
			errCh <- s.srv.Serve(ln)
		}
	}()

	select {
	case <-ctx.Done():
		return s.Shutdown(context.Background())
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return fmt.Errorf("serving: %w", err)
	}
}

// Shutdown gracefully stops the server, waiting for in-flight requests.
func (s *Server) Shutdown(ctx context.Context) error {
	s.log.Info("relay shutting down")
	return s.srv.Shutdown(ctx)
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
