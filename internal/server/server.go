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
	"strings"
	"sync"
	"time"

	"xport.dev/relay/internal/admin"
	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/config"
	"xport.dev/relay/internal/control"
	"xport.dev/relay/internal/dataplane"
	"xport.dev/relay/internal/domains"
	"xport.dev/relay/internal/inbox"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/report"
	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/tcpplane"
)

// Server wraps the relay's HTTP listener.
type Server struct {
	cfg      *config.Config
	log      *slog.Logger
	srv      *http.Server
	mu       sync.Mutex // guards ln (set once listening, read by Addr)
	ln       net.Listener
	registry *session.Registry
	reporter *report.Reporter
	inbox    *inbox.Handler // nil when device-to-device is disabled
}

// validator builds the auth.Validator matching the configured mode.
func validator(cfg *config.Config, log *slog.Logger) auth.Validator {
	switch cfg.Auth.Mode {
	case "oauth":
		if cfg.Auth.IntrospectURL == "" {
			log.Warn("auth.mode is oauth but auth.introspect_url is empty: refusing unauthenticated mode, falling back to token mode")
			break
		}
		log.Info("client authentication via OAuth introspection", "url", cfg.Auth.IntrospectURL, "cache_ttl", cfg.Auth.CacheTTL)
		ov := auth.NewOAuthValidator(cfg.Auth.IntrospectURL, cfg.Auth.CacheTTL)
		ov.AllowAnonymous = cfg.Auth.AllowAnonymous
		ov.Log = log
		return ov
	case "token":
	default:
		log.Warn("unknown auth.mode, using token mode", "mode", cfg.Auth.Mode)
	}
	if cfg.Auth.Token == "" {
		log.Warn("auth.token is empty: client-facing endpoints are unauthenticated; set auth.token before exposing this relay")
	}
	return &auth.TokenValidator{Token: cfg.Auth.Token}
}

// New builds a Server from configuration. It does not start listening.
func New(cfg *config.Config, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	registry := session.NewRegistry()
	plane := dataplane.New(registry, log, dataplane.Security{
		CookieScopeDowngrade: cfg.Security.CookieScopeDowngrade,
		SharedSuffixes:       cfg.Security.SharedSuffixes,
	})
	if cfg.Security.CookieScopeDowngrade && len(cfg.Security.SharedSuffixes) > 0 {
		log.Info("cookie scope downgrade enabled", "suffixes", cfg.Security.SharedSuffixes)
	}
	reportToken := cfg.Report.Token
	if reportToken == "" {
		reportToken = cfg.Internal.Token
	}
	reporter := report.New(registry, cfg.Report.URL, reportToken, cfg.Server.PublicBase, cfg.TCP.PublicHost, log)
	if cfg.Report.URL == "" {
		log.Info("session reporting disabled (report.url not set)")
	}
	if cfg.Report.Interval > 0 {
		reporter.Interval = cfg.Report.Interval
	}
	if cfg.Report.FlushEvery > 0 {
		reporter.FlushEvery = cfg.Report.FlushEvery
	}
	// Session drops (stop, disconnect, expiry, cleanup) report their
	// ended event immediately — the periodic diff stays as the backstop.
	registry.OnDrop(reporter.NotifyDrop)
	v := validator(cfg, log)
	store := nameStore(cfg, log)
	policy := namePolicy(cfg, store, log)
	domainsSource := domainSource(cfg, log)
	tcpMgr := tcpplane.New(cfg.TCP.Enabled, cfg.TCP.Host, cfg.TCP.PortMin, cfg.TCP.PortMax, cfg.TCP.PublicHost, log)
	if tcpMgr == nil {
		log.Info("tcp tunnels disabled (tcp.enabled not set)")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler)

	// Client-facing API: control and data channels (authenticated).
	api := http.NewServeMux()
	api.Handle("/v1/control", control.New(registry, cfg.Limits.SessionTTL, cfg.Limits.MaxSessionTTL, cfg.Limits.FreeMaxSessionTTL, cfg.Limits.AnonMaxSessionTTL, cfg.Limits.EnterpriseMaxSessionTTL, cfg.Server.PublicBase, cfg.Server.FreeBase, policy, domainsSource, tcpMgr, control.SessionLimits{Anon: cfg.Limits.MaxSessionsAnon, Free: cfg.Limits.MaxSessionsFree, Pro: cfg.Limits.MaxSessionsPro}, log))
	api.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	var inboxStore *inbox.Store
	var inboxHandler *inbox.Handler
	if cfg.Storage.InboxDir != "" {
		store, err := inbox.Open(cfg.Storage.InboxDir)
		if err != nil {
			log.Error("inbox unavailable, device-to-device disabled", "dir", cfg.Storage.InboxDir, "err", err)
		} else {
			resolver := inboxResolver(cfg, log)
			if resolver == nil {
				log.Error("inbox requires a device resolver (account URL + internal token); device-to-device disabled")
			} else {
				inboxStore = store
				inboxHandler = inbox.NewHandler(api, store, resolver, cfg.Limits.InboxTTL, cfg.Limits.InboxMaxFile, cfg.Limits.InboxMaxPending, log)
				log.Info("device-to-device inbox enabled", "dir", cfg.Storage.InboxDir, "ttl", cfg.Limits.InboxTTL, "max_file", cfg.Limits.InboxMaxFile)
			}
		}
	}
	mux.Handle("/v1/", auth.Middleware(v, api))

	// Internal API for the account website (names management). Mounted
	// only when the shared token is configured; unreachable otherwise.
	if cfg.Internal.Token != "" {
		adminHandler := admin.New(store, policy.Blocked, cfg.Internal.Token, registry.ClaimedDomains)
		adminHandler.SetInbox(inboxStore)
		mux.Handle("/internal/v1/", http.StripPrefix("/internal/v1", adminHandler))
	} else {
		log.Info("internal API disabled (internal.token not set)")
	}

	// Everything else is public tunneled traffic.
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))

	return &Server{
		cfg:      cfg,
		log:      log,
		registry: registry,
		reporter: reporter,
		inbox:    inboxHandler,
		srv: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			// ReadTimeout stays unset on purpose: it bounds reading the
			// whole request body, which cut off visitor uploads (receive
			// shares, inbox) on slow links after 60 s. Slow-header
			// attacks are covered by ReadHeaderTimeout.
			// IdleTimeout reaps keep-alive connections that go quiet.
			IdleTimeout: 90 * time.Second,
			// WriteTimeout stays unset on purpose: tunneled responses
			// stream for arbitrarily long (large downloads, SSE).
			MaxHeaderBytes: 1 << 20, // 1 MiB
		},
	}
}

// domainSource builds the BYOD ownership source: a polling web source
// when configured, nil (feature disabled) otherwise.
func domainSource(cfg *config.Config, log *slog.Logger) domains.Source {
	if cfg.Domains.URL == "" {
		log.Info("custom domains (BYOD) disabled (domains.url not set)")
		return nil
	}
	token := cfg.Domains.Token
	if token == "" {
		token = cfg.Internal.Token
	}
	return domains.NewWebSource(cfg.Domains.URL, token, cfg.Domains.CacheTTL)
}

// inboxResolver builds the device ownership lookup for the inbox, or nil
// when the deployment cannot resolve devices (token mode without an
// account server). The account URL defaults to the introspection base.
func inboxResolver(cfg *config.Config, log *slog.Logger) inbox.Resolver {
	if cfg.Auth.Mode != "oauth" {
		return nil
	}
	base := cfg.Inbox.AccountURL
	if base == "" {
		base = strings.TrimSuffix(cfg.Auth.IntrospectURL, "/oauth/introspect")
	}
	if base == "" || cfg.Internal.Token == "" {
		return nil
	}
	return inbox.NewWebResolver(base, cfg.Internal.Token, 60*time.Second)
}

// nameStore opens the reservation store: the configured JSON file when
// set, an in-memory store otherwise. A missing or unreadable names file
// falls back to memory so the relay always starts.
func nameStore(cfg *config.Config, log *slog.Logger) names.Store {
	if cfg.Storage.NamesFile == "" {
		return names.NewMemStore()
	}
	fs, err := names.OpenFile(cfg.Storage.NamesFile)
	if err != nil {
		log.Error("names file unusable, falling back to in-memory reservations", "path", cfg.Storage.NamesFile, "err", err)
		return names.NewMemStore()
	}
	log.Info("name reservations persisted", "path", cfg.Storage.NamesFile)
	return fs
}

// namePolicy builds the hosted-tier name policy on top of store. Token
// mode (no identities) uses the same code path but opts out of
// enforcement.
func namePolicy(cfg *config.Config, store names.Store, log *slog.Logger) *names.Policy {
	if cfg.Auth.Mode == "oauth" {
		log.Info("name policy enforced", "anon_random_length", cfg.Names.AnonRandomLen, "free_limit", cfg.Names.FreeLimit, "pro_limit", cfg.Names.ProLimit, "extra_blocked", len(cfg.Names.Blocked))
	}
	return &names.Policy{
		Store:         store,
		Blocked:       names.BlockedSet(cfg.Names.Blocked),
		AnonRandomLen: cfg.Names.AnonRandomLen,
		FreeLimit:     cfg.Names.FreeLimit,
		ProLimit:      cfg.Names.ProLimit,
	}
}

// Registry exposes the session registry for tests and future data-plane
// handlers.
func (s *Server) Registry() *session.Registry {
	return s.registry
}

// Addr returns the address the server is listening on once started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.log.Info("relay listening", "addr", ln.Addr().String(), "tls", s.cfg.TLS.CertFile != "")

	stopCleanup := s.startCleanup(ctx)
	defer stopCleanup()

	go s.reporter.Run(ctx)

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

// startCleanup periodically reaps expired sessions until the context
// ends; the returned func stops the loop.
func (s *Server) startCleanup(ctx context.Context) func() {
	interval := s.cfg.Limits.CleanupInterval
	if interval <= 0 {
		interval = time.Minute
	}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				for _, name := range s.registry.Cleanup() {
					s.log.Info("session expired", "name", name)
				}
				if s.inbox != nil {
					s.inbox.Reap()
				}
			}
		}
	}()
	return func() { close(done) }
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
