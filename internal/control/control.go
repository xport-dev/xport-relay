// Package control implements the WebSocket control plane: clients
// register tunnel sessions here and keep the connection alive with
// heartbeats. Authentication happens at HTTP level (bearer token on the
// upgrade request), enforced by middleware outside this package.
package control

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/session"
)

// readIdleTimeout closes the connection when no message arrives within
// this window — the client must send pings more often than that.
const readIdleTimeout = 60 * time.Second

// Handler serves the control WebSocket endpoint.
type Handler struct {
	registry   *session.Registry
	defaultTTL time.Duration
	publicBase string
	log        *slog.Logger
}

// New builds a Handler. publicBase is the URL template advertised to
// clients, e.g. "https://{name}.xport.sh".
func New(reg *session.Registry, defaultTTL time.Duration, publicBase string, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{registry: reg, defaultTTL: defaultTTL, publicBase: publicBase, log: log}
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
}

type registeredMsg struct {
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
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
		// CLI clients do not send an Origin header.
		InsecureSkipVerify: true,
	})
	if err != nil {
		h.log.Debug("control upgrade failed", "err", err)
		return
	}
	defer conn.Close(websocket.StatusInternalError, "session ended")

	ctx := r.Context()

	// First message must be register.
	var reg registerMsg
	if err := readJSON(ctx, conn, &reg); err != nil || reg.Type != msgRegister {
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
		ttl = d
	}

	sess, err := h.registry.Register(reg.Name, reg.Target, reg.Password, ttl, h.defaultTTL)
	if err != nil {
		_ = writeJSON(ctx, conn, errorMsg{Type: msgError, Error: err.Error()})
		conn.Close(websocket.StatusPolicyViolation, "register failed")
		return
	}
	h.log.Info("session registered", "name", sess.Name, "expires_at", sess.ExpiresAt)

	if err := writeJSON(ctx, conn, registeredMsg{
		Type:      msgRegistered,
		Name:      sess.Name,
		URL:       h.urlFor(sess.Name),
		ExpiresAt: sess.ExpiresAt,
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
