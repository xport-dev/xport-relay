// Package dataplane bridges public HTTP requests to standing client
// data connections, per the tunnel protocol spec: the relay serializes
// the incoming request, the client replays it to the local target and
// returns the raw response bytes.
package dataplane

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/wsio"
)

// acquireTimeout is how long a public request waits for a client data
// connection before giving up.
const acquireTimeout = 10 * time.Second

// errConnDead marks a data connection that died before the tunneled
// request went out: the request was never delivered, so picking a fresh
// standing connection and retrying is safe — but only for requests
// without a body, whose delivery is idempotent (see serve).
var errConnDead = errors.New("data connection died before delivering the request")

// errResponseStreamed marks a failure after the response status and
// headers already reached the public client: no error page can be
// written anymore without corrupting the reply.
var errResponseStreamed = errors.New("response already streaming to client")

// maxServeAttempts bounds how often one public request is re-dispatched
// onto fresh data connections. The expected retry case is a pool of
// silently dead connections (one network drop kills all of them); eight
// attempts drain the whole client pool plus margin without letting a
// pathological session spin forever.
const maxServeAttempts = 8

// queueWaitTimeout is how long a client data connection waits to be
// queued on a saturated session before the relay turns it away. Without
// this bound the queue wait would never fire and one handler goroutine
// would leak per oversubscribed request. It is the default snapshotted
// into each Plane at construction; the var exists so tests can shorten
// it before building the plane.
var queueWaitTimeout = 30 * time.Second

// Plane wires the session registry to HTTP handlers.
type Plane struct {
	registry  *session.Registry
	queueWait time.Duration
	sec       Security
	log       *slog.Logger
}

// New builds a Plane. An optional Security argument enables response
// hardening (cookie scoping) on shared multi-tenant suffixes.
func New(reg *session.Registry, log *slog.Logger, sec ...Security) *Plane {
	if log == nil {
		log = slog.Default()
	}
	qw := queueWaitTimeout
	if qw <= 0 {
		qw = 30 * time.Second
	}
	p := &Plane{registry: reg, queueWait: qw, log: log}
	if len(sec) > 0 {
		p.sec = sec[0]
	}
	return p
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
	// The session name is public (it is the subdomain), so it cannot
	// authorize anything by itself: only the client that registered the
	// session knows its data token. Without this check anyone could
	// queue connections on a foreign session and receive its visitors'
	// requests (cookies, credentials, uploads).
	if !sess.CheckDataToken(r.Header.Get("X-Data-Token")) {
		http.Error(w, `{"error":"invalid data token for session"}`, http.StatusForbidden)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// The CLI opens a headerless WebSocket (no Origin), and in
		// production TLS is terminated at the gateway in front of the
		// relay, so the origin check has nothing meaningful to verify.
		InsecureSkipVerify: true,
	})
	if err != nil {
		p.log.Debug("data upgrade failed", "name", name, "err", err)
		return
	}

	// The connection outlives this HTTP handler (it is consumed later by
	// the public side), so the stream context must not die with the
	// request context. The queue wait, however, is bounded: without a
	// deadline a saturated session would park this handler forever.
	streamCtx := context.WithoutCancel(r.Context())
	stream := wsio.NewStream(streamCtx, conn)
	queueCtx, cancel := context.WithTimeout(streamCtx, p.queueWait)
	defer cancel()
	if !sess.QueueData(queueCtx, stream) {
		conn.Close(websocket.StatusTryAgainLater, "session saturated or gone")
		return
	}
	p.log.Debug("data connection queued", "name", name)
	// The connection is owned by the consumer from here on; do not close.
	// There is deliberately no keepalive: coder/websocket only processes
	// pongs while the application reads, and this queue never does — so
	// pings would time out against live peers and constantly close good
	// connections (the churn that poisoned the pool in the first place).
	// Dead connections are detected where it matters: the write fails
	// with errConnDead and the request is re-dispatched onto a fresh
	// connection (see serve); the client renews its pool on a bounded
	// schedule (standingRefresh) so corpses never linger for long.
}

// PublicHandler serves tunneled traffic. A custom domain (BYOD) is
// matched exactly against the registry; everything else routes by the
// first DNS label of the Host header.
func (p *Plane) PublicHandler(w http.ResponseWriter, r *http.Request) {
	if sess, ok := p.registry.LookupDomain(r.Host); ok {
		p.serve("domain "+sess.Domain, sess, w, r)
		return
	}
	name := hostLabel(r.Host)
	sess, ok := p.registry.Lookup(name)
	if !ok {
		renderNotFound(w, r)
		return
	}
	p.serve(name, sess, w, r)
}

// serve forwards one public request into a session. The traffic policy
// runs first: it may answer the request itself (deny, redirect, rate
// limit, auth) or let it through to the client.
func (p *Plane) serve(name string, sess *session.Session, w http.ResponseWriter, r *http.Request) {
	if sess.Policy != nil && sess.Policy.RunRequest(w, r, p.log.Warn) {
		return
	}
	if !passwordOK(sess, r) {
		p.log.Warn("session auth failed", "name", name, "remote", r.RemoteAddr)
		w.Header().Set("WWW-Authenticate", `Basic realm="xport"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	conn, err := sess.AcquireData(r.Context(), acquireTimeout)
	if err != nil {
		p.log.Warn("no data connection for session", "name", name, "err", err)
		renderBadGateway(w, r)
		return
	}

	err = serveRequest(w, r, conn, sess, p.sec)
	for attempts := 1; errors.Is(err, errConnDead) && r.Body == http.NoBody && attempts < maxServeAttempts; attempts++ {
		// The standing connection the relay picked had silently died
		// (laptop sleep, network change) before the request reached it.
		// Corpses arrive in batches — one network drop kills the whole
		// pool at once — so keep draining the queue until a live
		// connection answers instead of retrying just once. A dead pick
		// fails instantly, and the acquire wait (bounded by
		// acquireTimeout) covers the client's reconnect window.
		//
		// Only requests without a body are retried: Request.Write consumes
		// and closes the body on every attempt, so a bodied request cannot
		// be re-delivered — retrying would resend headers with a truncated
		// body and burn the client's whole connection pool in a tight loop.
		if r.Context().Err() != nil {
			break
		}
		var err2 error
		conn, err2 = sess.AcquireData(r.Context(), acquireTimeout)
		if err2 != nil {
			break // err stays errConnDead → 502 below
		}
		err = serveRequest(w, r, conn, sess, p.sec)
	}
	if err != nil {
		p.log.Warn("tunnel error", "name", name, "err", err)
		if !errors.Is(err, errResponseStreamed) {
			renderBadGateway(w, r)
		}
	}
}

// serveRequest forwards one request over conn and copies the response
// back. The connection is one-shot and closed afterwards. The traffic
// policy's response phase mutates the upstream response in place before
// it reaches the client; Security hardening (cookie scoping) runs last
// so policy- and backend-set cookies are both covered.
//
// Errors wrap errConnDead whenever no response bytes have reached the
// visitor yet (the request never reached the client, or the client
// recycled the connection before answering — safe for the caller to
// retry on a fresh connection) and errResponseStreamed when the reply
// already started (the caller must not write an error page).
func serveRequest(w http.ResponseWriter, r *http.Request, conn session.DataConn, sess *session.Session, sec Security) error {
	defer conn.Close()

	// Count what this request relays for the session's transfer
	// statistics: response bytes delivered to the visitor, request body
	// bytes received from them.
	var outBytes, inBytes int64
	defer func() {
		if outBytes > 0 || inBytes > 0 {
			sess.AddBytes(outBytes, inBytes)
		}
	}()
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countingReadCloser{ReadCloser: r.Body, n: &inBytes}
	}

	if err := writeRequest(conn, r); err != nil {
		return fmt.Errorf("%w: %v", errConnDead, err)
	}
	resp, err := readFinalResponse(bufio.NewReader(conn), r)
	if err != nil {
		// No response bytes started, so the caller can safely re-dispatch
		// onto a fresh connection. This is the recycle race: the client
		// renews its standing connections on a timer and the one we picked
		// may already be closing — the write above succeeded into a socket
		// nobody reads anymore and the close frame lands here.
		return fmt.Errorf("client did not answer: %w: %v", errConnDead, err)
	}
	defer resp.Body.Close()

	if sess.Policy != nil {
		sess.Policy.RunResponse(resp, r, func(string, ...any) {})
	}

	// The tunnel framing is hop-by-hop: response headers that govern
	// connection management must not leak to the public client.
	for _, h := range hopByHopHeaders {
		resp.Header.Del(h)
	}
	sec.hardenResponse(r.Host, resp)
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	n, err := io.Copy(w, resp.Body)
	outBytes += n
	if err != nil {
		return fmt.Errorf("%w: %v", errResponseStreamed, err)
	}
	return nil
}

// maxInterimResponses bounds how many 1xx responses are skipped before
// the final one, so a misbehaving target cannot keep a request busy
// with an endless stream of interim responses.
const maxInterimResponses = 16

// readFinalResponse reads the target's response, skipping interim 1xx
// responses (100 Continue, 102 Processing, 103 Early Hints). The client
// relays those lines verbatim; taken as the final response they would
// make the relay answer the visitor with an empty 1xx/200 and drop the
// real status and body. The visitor side needs none of them: the
// request body was already sent in full, and net/http answers a
// visitor's Expect: 100-continue itself when the body is read.
// 101 Switching Protocols is final and returned as is.
func readFinalResponse(br *bufio.Reader, r *http.Request) (*http.Response, error) {
	for range maxInterimResponses {
		resp, err := http.ReadResponse(br, r)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		resp.Body.Close()
	}
	return nil, fmt.Errorf("more than %d interim responses", maxInterimResponses)
}

// countingReadCloser wraps a visitor request body so its bytes count
// towards the session's transfer statistics.
type countingReadCloser struct {
	io.ReadCloser
	n *int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	read, err := c.ReadCloser.Read(p)
	atomic.AddInt64(c.n, int64(read))
	return read, err
}

// writeRequest serializes r as an HTTP/1.1 request with Connection:
// close, so the target answers with a self-terminating response. The
// resolved visitor IP (CF-Connecting-IP, else first X-Forwarded-For,
// else the peer — see policy.ClientIP) is written as X-Real-IP and
// X-Forwarded-For so the target can see who is actually visiting;
// without it every tunneled request would look like localhost. This
// trusts the edge: self-hosters without a sanitizing edge must treat
// incoming X-Forwarded-For as spoofable, same as any reverse proxy.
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
	visitorIP := policy.ClientIP(r)
	out.Header.Set("X-Real-IP", visitorIP)
	out.Header.Set("X-Forwarded-For", visitorIP)
	out.RequestURI = ""

	bw := bufio.NewWriter(conn)
	if err := out.Write(bw); err != nil {
		return err
	}
	return bw.Flush()
}

// passwordOK checks the session password (HTTP Basic auth) when one was
// set at registration. Wrong attempts count toward a per-session
// brute-force lockout (see the session package).
func passwordOK(sess *session.Session, r *http.Request) bool {
	if sess.Password == "" {
		return true
	}
	user, pass, ok := r.BasicAuth()
	_ = user // the username is ignored; the password is the shared secret
	return ok && sess.PasswordOK(pass)
}

// hopByHopHeaders are stripped from tunneled responses: they describe
// the client-relay connection, not the relay-public one.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		dst[k] = vv
	}
}

// hostLabel extracts the first DNS label from a Host header value,
// stripping any port. IPv6 literals — bracketed ("[::1]:8080") or raw
// ("2001:db8::1") — are never tunnel hosts and yield an empty label, so
// they fall through to the 404 path.
func hostLabel(hostport string) string {
	switch {
	case strings.HasPrefix(hostport, "["):
		return ""
	case strings.Count(hostport, ":") > 1:
		// Raw IPv6 literal; its colons make any port ambiguous.
		return ""
	case strings.Contains(hostport, ":"):
		hostport = hostport[:strings.LastIndex(hostport, ":")]
	}
	if i := strings.Index(hostport, "."); i > -1 {
		hostport = hostport[:i]
	}
	return strings.ToLower(hostport)
}
