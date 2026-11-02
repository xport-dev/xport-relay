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
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/domains"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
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
	registry        *session.Registry
	defaultTTL      time.Duration
	maxTTL          time.Duration
	registerTimeout time.Duration
	publicBase      string
	policy          *names.Policy
	domains         domains.Source
	log             *slog.Logger
}

// New builds a Handler. publicBase is the URL template advertised to
// clients, e.g. "https://{name}.xport.sh". Register requests asking for
// a lifetime beyond maxTTL are rejected. policy decides name
// entitlements; nil keeps the legacy everything-allowed behaviour.
// domains resolves custom-domain (BYOD) ownership; nil disables custom
// domains.
func New(reg *session.Registry, defaultTTL, maxTTL time.Duration, publicBase string, policy *names.Policy, domainsSource domains.Source, log *slog.Logger) *Handler {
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
		registry:        reg,
		defaultTTL:      defaultTTL,
		maxTTL:          maxTTL,
		registerTimeout: rt,
		publicBase:      publicBase,
		policy:          policy,
		domains:         domainsSource,
		log:             log,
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
	// Domain requests serving an exact custom domain (BYOD) in
	// addition to the regular {name} host. Ownership is verified
	// against the account server's verified-domain list.
	Domain string `json:"domain"`
	// Policy carries a traffic policy (JSON, ngrok-style). The relay
	// compiles it at register and rejects invalid policies.
	Policy json.RawMessage `json:"policy,omitempty"`
}

type registeredMsg struct {
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	// Branding forwards the account's white-label values so the client
	// can render branded share pages. Absent for anonymous and
	// token-mode clients (omitempty).
	Branding *auth.Branding `json:"branding,omitempty"`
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
	if reg.Expires != "" {
		d, err := time.ParseDuration(reg.Expires)
		if err != nil || d <= 0 {
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: `invalid "expires" (e.g. "30m", "2h")`})
			conn.Close(websocket.StatusPolicyViolation, "invalid expires")
			return
		}
		if d > h.maxTTL {
			_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: fmt.Sprintf(`"expires" exceeds the maximum allowed lifetime of %s`, h.maxTTL)})
			conn.Close(websocket.StatusPolicyViolation, "expires too long")
			return
		}
		ttl = d
	}

	sess, err := h.register(r, reg, ttl)
	if err != nil {
		_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: err.Error()})
		conn.Close(websocket.StatusPolicyViolation, "register failed")
		return
	}
	h.log.Info("session registered", "name", sess.Name, "expires_at", sess.ExpiresAt)

	var branding *auth.Branding
	if claims := auth.ClaimsFrom(r.Context()); claims != nil {
		branding = claims.Branding
	}
	url := h.urlFor(sess.Name)
	if sess.Domain != "" {
		url = "https://" + sess.Domain
	}
	if err := writeJSON(ctx, conn, registeredMsg{
		Type:      msgRegistered,
		Name:      sess.Name,
		URL:       url,
		ExpiresAt: sess.ExpiresAt,
		Branding:  branding,
	}); err != nil {
		h.registry.Unregister(sess.Name)
		return
	}

	h.heartbeatLoop(ctx, conn, sess)
}

// register resolves the name entitlement through the policy (which may
// reject, pick the user's fixed name, or shorten/lengthen the random
// assignment), verifies custom-domain ownership, and then registers
// the session.
func (h *Handler) register(r *http.Request, reg registerMsg, ttl time.Duration) (*session.Session, error) {
	domain, err := h.claimDomain(auth.ClaimsFrom(r.Context()), reg.Domain)
	if err != nil {
		return nil, err
	}
	pol, err := policy.Parse(reg.Policy)
	if err != nil {
		return nil, err
	}
	dec, err := h.policy.Decide(auth.ClaimsFrom(r.Context()), reg.Name)
	if err != nil {
		return nil, err
	}
	return h.registry.Register(dec.Name, reg.Target, reg.Password, ttl, h.defaultTTL, dec.RandomLen, domain, pol)
}

var domainFormat = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)

// claimDomain validates a requested custom domain and proves the
// authenticated client owns it. An empty request yields "". Anonymous
// clients and relays without a domains source cannot use BYOD.
func (h *Handler) claimDomain(claims *auth.Claims, domain string) (string, error) {
	if domain == "" {
		return "", nil
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if !domainFormat.MatchString(domain) {
		return "", fmt.Errorf("invalid domain %q (e.g. share.acme.com)", domain)
	}
	if claims == nil || claims.Anonymous || claims.UserID == 0 {
		return "", fmt.Errorf("custom domains require `xport login`")
	}
	if h.domains == nil {
		return "", fmt.Errorf("custom domains are not available on this relay")
	}
	owner, ok := h.domains.Owner(domain)
	if !ok || owner != claims.UserID {
		return "", fmt.Errorf("domain %s is not verified for your account (add it in the dashboard first)", domain)
	}
	return domain, nil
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

func (h *Handler) urlFor(name string) string {
	return strings.ReplaceAll(h.publicBase, "{name}", name)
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
