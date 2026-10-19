// Package dataplane bridges public HTTP requests to standing client
// data connections, per the tunnel protocol spec: the relay serializes
// the incoming request, the client replays it to the local target and
// returns the raw response bytes.
package dataplane

import (
	"bufio"
	"context"
	"crypto/subtle"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/wsio"
)

// acquireTimeout is how long a public request waits for a client data
// connection before giving up.
const acquireTimeout = 10 * time.Second

// Plane wires the session registry to HTTP handlers.
type Plane struct {
	registry *session.Registry
	log      *slog.Logger
}

// New builds a Plane.
func New(reg *session.Registry, log *slog.Logger) *Plane {
	if log == nil {
		log = slog.Default()
	}
	return &Plane{registry: reg, log: log}
}

// DataHandler accepts standing data connections from clients: the
// WebSocket is queued on the named session until a public request
// consumes it.
func (p *Plane) DataHandler(w http.ResponseWriter, r *http.Request) {
	name := r.Header.Get("X-Session-Name")
	if name == "" {
		http.Error(w, `{"error":"missing X-Session-Name"}`, http.StatusBadRequest)
		return
	}
	sess, ok := p.registry.Lookup(name)
	if !ok {
		http.Error(w, `{"error":"unknown or expired session"}`, http.StatusNotFound)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		p.log.Debug("data upgrade failed", "name", name, "err", err)
		return
	}

	// The connection outlives this HTTP handler (it is consumed later by
	// the public side), so it must not die with the request context.
	streamCtx := context.WithoutCancel(r.Context())
	stream := wsio.NewStream(streamCtx, conn)
	if !sess.QueueData(streamCtx, stream) {
		conn.Close(websocket.StatusTryAgainLater, "session saturated or gone")
		return
	}
	p.log.Debug("data connection queued", "name", name)
	// The connection is owned by the consumer from here on; do not close.
}

// PublicHandler serves tunneled traffic. The session name is the first
// DNS label of the Host header.
func (p *Plane) PublicHandler(w http.ResponseWriter, r *http.Request) {
	name := hostLabel(r.Host)
	sess, ok := p.registry.Lookup(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !passwordOK(sess, r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="xport"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	conn, err := sess.AcquireData(r.Context(), acquireTimeout)
	if err != nil {
		p.log.Warn("no data connection for session", "name", name, "err", err)
		http.Error(w, "client unreachable", http.StatusBadGateway)
		return
	}

	if err := serveRequest(w, r, conn); err != nil {
		p.log.Warn("tunnel error", "name", name, "err", err)
	}
}

// serveRequest forwards one request over conn and copies the response
// back. The connection is one-shot and closed afterwards.
func serveRequest(w http.ResponseWriter, r *http.Request, conn session.DataConn) error {
	defer conn.Close()

	if err := writeRequest(conn, r); err != nil {
		http.Error(w, "client unreachable", http.StatusBadGateway)
		return err
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), r)
	if err != nil {
		http.Error(w, "client did not answer", http.StatusBadGateway)
		return err
	}
	defer resp.Body.Close()

	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, err = io.Copy(w, resp.Body)
	return err
}

// writeRequest serializes r as an HTTP/1.1 request with Connection:
// close, so the target answers with a self-terminating response.
func writeRequest(conn session.DataConn, r *http.Request) error {
	out := &http.Request{
		Method: r.Method,
		URL:    r.URL,
		Proto:  "HTTP/1.1",
		Header: r.Header.Clone(),
		Body:   r.Body,
		Host:   r.Host,
		Close:  true,
	}
	out.Header.Set("Connection", "close")
	out.RequestURI = ""

	bw := bufio.NewWriter(conn)
	if err := out.Write(bw); err != nil {
		return err
	}
	return bw.Flush()
}

// passwordOK checks the session password (HTTP Basic auth) when one was
// set at registration.
func passwordOK(sess *session.Session, r *http.Request) bool {
	if sess.Password == "" {
		return true
	}
	user, pass, ok := r.BasicAuth()
	_ = user // the username is ignored; the password is the shared secret
	return ok && subtle.ConstantTimeCompare([]byte(pass), []byte(sess.Password)) == 1
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		dst[k] = vv
	}
}

// hostLabel extracts the first DNS label from a Host header value,
// stripping any port.
func hostLabel(hostport string) string {
	host := hostport
	if i := strings.LastIndex(hostport, ":"); i > -1 && !strings.Contains(hostport[i:], "]") {
		host = hostport[:i]
	}
	if i := strings.Index(host, "."); i > -1 {
		host = host[:i]
	}
	return strings.ToLower(host)
}
