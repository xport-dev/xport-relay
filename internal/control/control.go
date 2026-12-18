// Package control implements the WebSocket control plane: clients
// register tunnel sessions here and keep the connection alive with
// heartbeats. Authentication happens at HTTP level (bearer token on the
// upgrade request), enforced by middleware outside this package.
package control

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/domains"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/tcpplane"
)

// readIdleTimeout closes the connection when no message arrives within
// this window — the client must send pings more often than that.
const readIdleTimeout = 60 * time.Second

// registerTimeout bounds how long the control socket may sit idle
// waiting for the first message: it must be a register, immediately.
// It is the default snapshotted into each Handler at construction; the
// var exists so tests can shorten it before building the handler.
var registerTimeout = 30 * time.Second

// Handler serves the control WebSocket endpoint.
type Handler struct {
	registry         *session.Registry
	defaultTTL       time.Duration
	maxTTL           time.Duration
	freeMaxTTL       time.Duration
	enterpriseMaxTTL time.Duration
	anonMaxTTL       time.Duration
	registerTimeout  time.Duration
	publicBase       string
	freeBase         string
	policy           *names.Policy
	domains          domains.Source
	tcp              *tcpplane.Manager
	limits           SessionLimits
	log              *slog.Logger
}

// SessionLimits caps the number of concurrent sessions per client tier.
// Non-positive values mean unlimited. Enterprise plans are never capped.
type SessionLimits struct {
	Anon int // per client IP (anonymous and unknown-plan sessions)
	Free int // per account (registered free plan)
	Pro  int // per account (pro/team)
}

// limitFor resolves the concurrent-session cap for the client's tier.
// Token-mode clients (no claims) opt out — self-hosters decide their own
// policy via the configuration, consistent with the name policy.
func (h *Handler) limitFor(claims *auth.Claims) int {
	if claims == nil {
		return 0
	}
	var n int
	if claims.Anonymous {
		n = h.limits.Anon
	} else {
		switch claims.Plan {
		case "enterprise":
			return 0 // never capped
		case "pro", "team":
			n = h.limits.Pro
		case "free":
			n = h.limits.Free
		default:
			n = h.limits.Anon // unknown plan: most restrictive cap
		}
	}
	if n < 0 {
		return 0
	}
	return n
}

// countFor returns how many live sessions the client already holds: per
// account for registered plans, per resolved client IP for anonymous
// (and token-mode, should a self-hoster enable limits) sessions.
func (h *Handler) countFor(claims *auth.Claims, r *http.Request) int {
	if claims != nil && !claims.Anonymous && claims.UserID != 0 {
		return h.registry.CountByUser(claims.UserID)
	}
	return h.registry.CountByIP(policy.ClientIP(r))
}

// capFor returns the maximum allowed session lifetime for the client's
// tier. Anonymous clients — either no claims at all (token mode) or
// the introspected shape {Anonymous: true, Plan: "free"} — get
// anonMaxTTL; the registered free plan gets freeMaxTTL; pro/team get
// the full maxTTL; enterprise gets enterpriseMaxTTL (one year by
// default, <= 0 removes the cap entirely). Unknown plans fall back to
// the anonymous cap, the most restrictive setting. Non-positive tier
// caps fall back to maxTTL so a misconfiguration cannot make a tier
// unusable.
func (h *Handler) capFor(claims *auth.Claims) time.Duration {
	fallback := func(v time.Duration) time.Duration {
		if v > 0 {
			return v
		}
		return h.maxTTL
	}
	if claims == nil || claims.Anonymous {
		return fallback(h.anonMaxTTL)
	}
	switch claims.Plan {
	case "enterprise":
		if h.enterpriseMaxTTL > 0 {
			return h.enterpriseMaxTTL
		}
		return 0
	case "pro", "team":
		return h.maxTTL
	case "free":
		return fallback(h.freeMaxTTL)
	default:
		return fallback(h.anonMaxTTL)
	}
}

// New builds a Handler. publicBase is the URL template advertised to
// clients, e.g. "https://{name}.xport.sh"; freeBase (may be empty)
// serves anonymous and free-tier sessions on a separate domain, e.g.
// "https://{name}.xport.free". Session lifetimes are capped per tier
// (see capFor); non-positive tier caps fall back to maxTTL, and
// maxTTL itself is the pro/team ceiling; enterprise gets
// enterpriseMaxTTL (<= 0 removes the cap entirely). limits caps the
// number of concurrent sessions per tier (see limitFor; non-positive
// is unlimited, enterprise is never capped). policy decides
// name entitlements; nil keeps the legacy everything-allowed
// behaviour. domains resolves custom-domain (BYOD) ownership; nil
// disables custom domains. tcp is the TCP listener pool; nil rejects
// tcp registrations.
func New(reg *session.Registry, defaultTTL, maxTTL, freeMaxTTL, anonMaxTTL, enterpriseMaxTTL time.Duration, publicBase, freeBase string, policy *names.Policy, domainsSource domains.Source, tcp *tcpplane.Manager, limits SessionLimits, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	if policy == nil {
		policy = &names.Policy{Store: names.NewMemStore()}
	}
	rt := registerTimeout
	if rt <= 0 {
		rt = 30 * time.Second
	}
	return &Handler{
		registry:         reg,
		defaultTTL:       defaultTTL,
		maxTTL:           maxTTL,
		freeMaxTTL:       freeMaxTTL,
		anonMaxTTL:       anonMaxTTL,
		enterpriseMaxTTL: enterpriseMaxTTL,
		registerTimeout:  rt,
		publicBase:       publicBase,
		freeBase:         freeBase,
		policy:           policy,
		domains:          domainsSource,
		tcp:              tcp,
		limits:           limits,
		log:              log,
	}
}

// Control message types exchanged as JSON text frames.
const (
	msgRegister   = "register"
	msgRegistered = "registered"
	msgPing       = "ping"
	msgPong       = "pong"
	msgError      = "error"
	msgClose      = "close"
)

type registerMsg struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Target   string `json:"target"`
	Expires  string `json:"expires"`
	Password string `json:"password"`
	// Mode selects the session mode: absent/"http" (default) or "tcp"
	// (raw byte streams on a dedicated relay TCP port, RFC-0001 5.4).
	Mode string `json:"mode,omitempty"`
	// Domain requests serving an exact custom domain (BYOD) in
	// addition to the regular {name} host. Ownership is verified
	// against the account server's verified-domain list.
	Domain string `json:"domain"`
	// Policy carries a traffic policy (JSON, ngrok-style). The relay
	// compiles it at register and rejects invalid policies.
	Policy json.RawMessage `json:"policy,omitempty"`
	// Label is an optional human title for the share (file name, folder
	// name, "File request", …), shown in the dashboard. Sanitized and
	// length-capped by the relay; purely cosmetic, never routed on.
	Label string `json:"label,omitempty"`
	// Kind is the share kind for the dashboard badge (file, folder,
	// receive, paste, secret, …). Sanitized to a short token by the
	// relay; purely cosmetic, never routed on.
	Kind string `json:"kind,omitempty"`
}

type registeredMsg struct {
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	// Plan is the account plan behind the session token (pro, team,
	// enterprise, …). Always set — anonymous and free-tier tokens get
	// "free" — so clients can gate plan-gated features (e.g. local
	// branding overrides) without a second round-trip.
	Plan string `json:"plan,omitempty"`
	// Branding forwards the account's white-label values so the client
	// can render branded share pages. Absent for anonymous and
	// token-mode clients (omitempty).
	Branding *auth.Branding `json:"branding,omitempty"`
	// DataToken is the per-session secret the client must send as
	// X-Data-Token on every /v1/data connection.
	DataToken string `json:"data_token"`
}

type errorMsg struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

type typedMsg struct {
	Type string `json:"type"`
}

// ServeHTTP upgrades the request to WebSocket and serves one control
// session until the client closes or the connection idles out.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// The CLI opens a headerless WebSocket (no Origin), and in
		// production TLS is terminated at the gateway in front of the
		// relay, so the origin check has nothing meaningful to verify.
		InsecureSkipVerify: true,
	})
	if err != nil {
		h.log.Debug("control upgrade failed", "err", err)
		return
	}
	defer conn.Close(websocket.StatusInternalError, "session ended")

	ctx := r.Context()

	// First message must be register; an unauthenticated socket may not
	// idle here forever (registerTimeout).
	regCtx, cancel := context.WithTimeout(ctx, h.registerTimeout)
	var reg registerMsg
	err = readJSON(regCtx, conn, &reg)
	cancel()
	if err != nil || reg.Type != msgRegister {
		_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: "first message must be register"})
		conn.Close(websocket.StatusPolicyViolation, "expected register")
		return
	}

	ttl := h.defaultTTL
	requested := reg.Expires != ""
	if requested {
		d, err := time.ParseDuration(reg.Expires)
		if err != nil || d <= 0 {
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: `invalid "expires" (e.g. "30m", "2h")`})
			conn.Close(websocket.StatusPolicyViolation, "invalid expires")
			return
		}
		ttl = d
	}
	// Tier caps: explicit requests above the cap are rejected with a
	// clear message; a default lifetime above the cap is clamped
	// silently — a first-time anonymous user must not get an error for
	// omitting --expires. Enterprise carries no cap at all.
	if cap := h.capFor(auth.ClaimsFrom(ctx)); cap > 0 && ttl > cap {
		if requested {
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: fmt.Sprintf(`"expires" exceeds the maximum allowed lifetime of %s`, cap)})
			conn.Close(websocket.StatusPolicyViolation, "expires too long")
			return
		}
		ttl = cap
	}

	// Concurrent-session limits per tier: anonymous sessions count per
	// resolved client IP, registered plans per account. The check runs
	// before registration, so a rejected attempt never occupies a slot.
	claims := auth.ClaimsFrom(ctx)
	if limit := h.limitFor(claims); limit > 0 {
		if n := h.countFor(claims, r); n >= limit {
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: fmt.Sprintf("active share limit reached for your plan (limit %d) — stop a share or upgrade", limit)})
			conn.Close(websocket.StatusPolicyViolation, "session limit reached")
			return
		}
	}

	sess, err := h.register(r, reg, ttl)
	if err != nil {
		_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: err.Error()})
		conn.Close(websocket.StatusPolicyViolation, "register failed")
		return
	}

	// A TCP session gets its listener before the reply so the advertised
	// address is final. A failed allocation unregisters the session.
	// The advertised address depends on the client's tier: anonymous and
	// free-tier sessions are served from freeBase when configured, paid
	// (vanity) and token-mode sessions from publicBase. BYOD domains and
	// TCP addresses override either way.
	url := h.urlFor(claims, sess.Name)
	if sess.Mode == session.ModeTCP {
		addr, port, err := h.tcp.Allocate(sess)
		if err != nil {
			h.registry.Unregister(sess.Name)
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: err.Error()})
			conn.Close(websocket.StatusInternalError, "tcp allocation failed")
			return
		}
		h.registry.Update(sess.Name, func(s *session.Session) { s.TCPPort = port })
		url = "tcp://" + addr
	}
	if sess.Domain != "" {
		url = "https://" + sess.Domain
	}
	// Stamp owner and advertised URL under the registry lock: Snapshot
	// runs on the reporter's goroutine and races with bare field writes.
	h.registry.Update(sess.Name, func(s *session.Session) { s.PublicURL = url })
	h.log.Info("session registered", "name", sess.Name, "mode", sess.Mode, "expires_at", sess.ExpiresAt)

	var branding *auth.Branding
	plan := "free"
	if claims != nil {
		branding = claims.Branding
		if claims.Plan != "" {
			plan = claims.Plan
		}
		uid := claims.UserID
		h.registry.Update(sess.Name, func(s *session.Session) { s.UserID = uid })
	}
	if claims == nil || claims.Anonymous {
		// Stamping key for the per-IP concurrent-session limit.
		ip := policy.ClientIP(r)
		h.registry.Update(sess.Name, func(s *session.Session) { s.IP = ip })
	}
	if err := writeJSON(ctx, conn, registeredMsg{
		Type:      msgRegistered,
		Name:      sess.Name,
		URL:       url,
		ExpiresAt: sess.ExpiresAt,
		Plan:      plan,
		Branding:  branding,
		DataToken: sess.DataToken,
	}); err != nil {
		h.registry.Unregister(sess.Name)
		return
	}

	h.heartbeatLoop(ctx, conn, sess)
}

// heartbeatLoop answers pings with pongs and unregisters the session
// when the connection ends or idles out.
func (h *Handler) heartbeatLoop(ctx context.Context, conn *websocket.Conn, sess *session.Session) {
	unregistered := false
	defer func() {
		if !unregistered {
			h.registry.Unregister(sess.Name)
			h.log.Info("session ended", "name", sess.Name)
		}
	}()

	for {
		readCtx, cancel := context.WithTimeout(ctx, readIdleTimeout)
		var msg typedMsg
		err := readJSON(readCtx, conn, &msg)
		cancel()
		if err != nil {
			return
		}

		switch msg.Type {
		case msgPing:
			if err := writeJSON(ctx, conn, typedMsg{Type: msgPong}); err != nil {
				return
			}
		case msgClose:
			unregistered = true
			h.registry.Unregister(sess.Name)
			h.log.Info("session closed by client", "name", sess.Name)
			conn.Close(websocket.StatusNormalClosure, "bye")
			return
		default:
			// Unknown messages are ignored; the heartbeat keeps the
			// connection honest.
		}
	}
}

// urlFor renders the session's advertised URL. Anonymous and free-tier
// (non-vanity) identities are served from freeBase when the relay
// configures one; paid, token-mode and self-hosted clients keep
// publicBase.
func (h *Handler) urlFor(claims *auth.Claims, name string) string {
	base := h.publicBase
	if h.freeBase != "" && claims != nil &&
		(claims.Anonymous || (claims.UserID != 0 && !names.HasVanity(claims))) {
		base = h.freeBase
	}
	return strings.ReplaceAll(base, "{name}", name)
}

func readJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	_, data, err := conn.Read(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, data)
}
