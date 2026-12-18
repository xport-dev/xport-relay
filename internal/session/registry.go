// Package session tracks active tunnel sessions: name assignment,
// expiry, and lookup. All state is in-memory; a relay restart drops
// every session.
package session

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xport.dev/relay/internal/policy"
)

// ErrNameTaken is returned when a requested name is already registered.
var ErrNameTaken = errors.New("name already taken")

// ErrDomainTaken is returned when a requested custom domain is already
// served by another session.
var ErrDomainTaken = errors.New("domain already in use")

// ErrInvalidName is returned when a requested name has an invalid format.
var ErrInvalidName = errors.New("invalid name")

// Session describes one registered tunnel.
type Session struct {
	Name      string
	Target    string
	Password  string
	CreatedAt time.Time
	ExpiresAt time.Time
	// Domain is the custom (BYOD) host this session serves, if any —
	// normalized lowercase, no trailing dot.
	Domain string

	// Policy is the session's traffic policy, if any. Evaluated by the
	// data plane before (and after) tunneling.
	Policy *policy.Policy

	// Mode is the session's data-plane framing (ModeHTTP or ModeTCP).
	// Empty means ModeHTTP.
	Mode string

	// UserID is the owning account (0 for anonymous and token mode).
	// Set via Registry.Update after registration.
	UserID int64

	// IP is the client's resolved IP at registration time (CF-Connecting-IP,
	// else first X-Forwarded-For entry, else the peer). Stamped by the
	// control plane for anonymous/token-mode sessions; it is the counting
	// key for per-IP concurrent-session limits.
	IP string

	// TCPPort is the allocated public TCP port for TCP sessions (0 = n/a).
	TCPPort int

	// PublicURL is the address advertised to the client at register time
	// (tier-based base, BYOD host, or tcp:// address). Stamped via
	// Registry.Update and consumed by the session reporter so the
	// dashboard shows the URL the client actually got.
	PublicURL string

	// Label is an optional human title for the share (file name, folder
	// name, "File request", …) sent by the client at register time,
	// sanitized and capped by the control plane. Purely cosmetic: the
	// dashboard shows it, the data plane never routes on it.
	Label string

	// Kind is the share kind for the dashboard badge (file, folder,
	// receive, paste, secret, …), sanitized to a short token by the
	// control plane. Purely cosmetic, never routed on.
	Kind string

	// DataToken is a random per-session secret handed to the
	// registering client in the "registered" reply. Data connections
	// must present it (X-Data-Token): the session name is public (it is
	// the subdomain), so without this binding any client could queue
	// data connections on a foreign session and receive its visitors'
	// requests. Immutable after Register.
	DataToken string

	// bytesOut/bytesIn count the relayed payload — response bytes
	// delivered to visitors, request bytes received from them — for the
	// transfer statistics. Atomic because the data plane writes from
	// many goroutines at once.
	bytesOut atomic.Int64
	bytesIn  atomic.Int64

	pending   chan DataConn
	auth      auth
	hooksMu   sync.Mutex
	hooks     []func()
	hooksOnce sync.Once
}

// AddBytes adds relayed payload to the session's transfer counters.
func (s *Session) AddBytes(out, in int64) {
	s.bytesOut.Add(out)
	s.bytesIn.Add(in)
}

// Bytes returns the relayed payload counters: out is what the session
// served to visitors, in what it received from them.
func (s *Session) Bytes() (out, in int64) {
	return s.bytesOut.Load(), s.bytesIn.Load()
}

// Registry stores sessions by name and by custom domain.
type Registry struct {
	mu       sync.Mutex
	sessions map[string]*Session
	byDomain map[string]*Session
	// onDrop receives a snapshot every time a session leaves the
	// registry (unregister, expiry reaping, cleanup). It runs AFTER the
	// registry lock is released and must not call back into the
	// registry. Set once at startup, before serving (server wiring);
	// nil means no notification (tests, self-host reporting off).
	onDrop func(Snapshot)
}

// OnDrop registers f to be called with a snapshot whenever a session is
// dropped from the registry — explicit unregister, expiry reaping, or
// cleanup all count. f runs after the lock is released, so it may take
// its own locks (the reporter uses this for prompt ended events).
func (r *Registry) OnDrop(f func(Snapshot)) {
	r.onDrop = f
}

// dropLocked removes the session from the maps; the caller MUST still
// run finalizeDrop after releasing the lock.
func (r *Registry) dropLocked(s *Session) {
	delete(r.sessions, s.Name)
	delete(r.byDomain, s.Domain)
}

// finalizeDrop closes the session's data connections and notifies the
// drop listener. Runs after the registry lock is released: the session
// is already unmapped, so no Update can race with the snapshot reads.
func (r *Registry) finalizeDrop(s *Session) {
	s.DropAllData()
	if r.onDrop != nil {
		r.onDrop(snapshotOf(s))
	}
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{sessions: map[string]*Session{}, byDomain: map[string]*Session{}}
}

// Register creates a session. An empty name gets a random ID of
// randomLen characters (values <= 0 fall back to the legacy 5).
// ttl overrides the registry default when positive. An empty domain
// leaves the session on its regular {name}.xport.sh host; a non-empty
// domain additionally serves that exact host (BYOD).
func (r *Registry) Register(name, target, password string, ttl, defaultTTL time.Duration, randomLen int, domain string, pol *policy.Policy) (*Session, error) {
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if randomLen <= 0 {
		randomLen = 5
	}
	domain = normalizeDomain(domain)

	r.mu.Lock()
	defer r.mu.Unlock()

	if name == "" {
		name = r.randomNameLocked(randomLen)
	} else {
		if err := ValidateName(name); err != nil {
			return nil, err
		}
		if _, taken := r.sessions[name]; taken {
			return nil, fmt.Errorf("%w: %s", ErrNameTaken, name)
		}
	}
	if domain != "" {
		if _, taken := r.byDomain[domain]; taken {
			return nil, fmt.Errorf("%w: %s", ErrDomainTaken, domain)
		}
	}

	now := time.Now()
	s := &Session{
		Name:      name,
		Target:    target,
		Password:  password,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		Domain:    domain,
		Policy:    pol,
		DataToken: rand.Text(),
	}
	s.initPending()
	s.auth.initAuth()
	r.sessions[name] = s
	if domain != "" {
		r.byDomain[domain] = s
	}
	return s, nil
}

// CheckDataToken reports, in constant time, whether tok is the
// session's data-connection secret.
func (s *Session) CheckDataToken(tok string) bool {
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.DataToken)) == 1
}

// normalizeDomain lowercases and trims a custom domain. Invalid values
// are rejected by the control plane before they reach the registry.
func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// Update applies fn to the named live session under the registry lock.
// All post-registration field mutation (mode, TCP port, owner, stamped
// public URL) must go through here: the session reporter snapshots
// sessions from its own goroutine, and unsynchronized writes race with
// those reads.
func (r *Registry) Update(name string, fn func(*Session)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[name]; ok {
		fn(s)
	}
}

// Lookup returns the session for name, or false if it is unknown or
// expired (expired sessions are deleted on sight).
func (r *Registry) Lookup(name string) (*Session, bool) {
	r.mu.Lock()
	s, ok := r.sessions[name]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	if time.Now().After(s.ExpiresAt) {
		r.dropLocked(s)
		r.mu.Unlock()
		r.finalizeDrop(s)
		return nil, false
	}
	r.mu.Unlock()
	return s, true
}

// LookupDomain returns the session serving the exact host (custom
// domain), or false. The host may include a port.
func (r *Registry) LookupDomain(hostport string) (*Session, bool) {
	host := hostOnly(hostport)
	if host == "" {
		return nil, false
	}
	r.mu.Lock()
	s, ok := r.byDomain[host]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	if time.Now().After(s.ExpiresAt) {
		r.dropLocked(s)
		r.mu.Unlock()
		r.finalizeDrop(s)
		return nil, false
	}
	r.mu.Unlock()
	return s, true
}

// Unregister removes a session. Returns false if it did not exist.
func (r *Registry) Unregister(name string) bool {
	r.mu.Lock()
	s, ok := r.sessions[name]
	if !ok {
		r.mu.Unlock()
		return false
	}
	r.dropLocked(s)
	r.mu.Unlock()
	r.finalizeDrop(s)
	return true
}

// Cleanup deletes all expired sessions and returns their names.
func (r *Registry) Cleanup() []string {
	r.mu.Lock()
	now := time.Now()
	var removed []string
	var dropped []*Session
	for name, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			r.dropLocked(s)
			dropped = append(dropped, s)
			removed = append(removed, name)
		}
	}
	r.mu.Unlock()
	for _, s := range dropped {
		r.finalizeDrop(s)
	}
	return removed
}

// ClaimedDomains returns the custom domains of live sessions, sorted —
// the account server's certificate manager turns them into certificates.
// Expired sessions are reaped on sight like everywhere else.
func (r *Registry) ClaimedDomains() []string {
	r.mu.Lock()
	now := time.Now()
	var out []string
	var dropped []*Session
	for _, s := range r.sessions {
		if s.Domain == "" {
			continue
		}
		if now.After(s.ExpiresAt) {
			r.dropLocked(s)
			dropped = append(dropped, s)
			continue
		}
		out = append(out, s.Domain)
	}
	r.mu.Unlock()
	for _, s := range dropped {
		r.finalizeDrop(s)
	}
	slices.Sort(out)
	return out
}

// Len returns the number of live sessions (for metrics and tests).
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// CountByUser returns how many live sessions belong to userID. Expired
// sessions are reaped on sight, like everywhere else.
func (r *Registry) CountByUser(userID int64) int {
	r.mu.Lock()
	if userID == 0 {
		r.mu.Unlock()
		return 0 // anonymous/token sessions are counted per IP, not here
	}
	now := time.Now()
	n := 0
	var dropped []*Session
	for _, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			r.dropLocked(s)
			dropped = append(dropped, s)
			continue
		}
		if s.UserID == userID {
			n++
		}
	}
	r.mu.Unlock()
	for _, s := range dropped {
		r.finalizeDrop(s)
	}
	return n
}

// CountByIP returns how many live sessions carry the given client IP.
// It powers the anonymous concurrent-session limit; expired sessions are
// reaped on sight, like everywhere else.
func (r *Registry) CountByIP(ip string) int {
	r.mu.Lock()
	if ip == "" {
		r.mu.Unlock()
		return 0
	}
	now := time.Now()
	n := 0
	var dropped []*Session
	for _, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			r.dropLocked(s)
			dropped = append(dropped, s)
			continue
		}
		if s.IP == ip {
			n++
		}
	}
	r.mu.Unlock()
	for _, s := range dropped {
		r.finalizeDrop(s)
	}
	return n
}

// randomNameLocked generates a random n-character Crockford base32
// name. Callers must hold the registry lock.
func (r *Registry) randomNameLocked(n int) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	for {
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			// crypto/rand never fails in practice; fall back to a
			// time-derived name rather than panicking in a request path.
			return fmt.Sprintf("t%x", time.Now().UnixNano())[:n]
		}
		name := make([]byte, n)
		for i, b := range buf {
			name[i] = alphabet[int(b)%len(alphabet)]
		}
		if _, taken := r.sessions[string(name)]; !taken {
			return string(name)
		}
	}
}

// hostOnly strips a port (and brackets) from a Host header value and
// lowercases it, mirroring the edge's normalization.
func hostOnly(hostport string) string {
	host := strings.ToLower(strings.TrimSpace(hostport))
	switch {
	case strings.HasPrefix(host, "["):
		if i := strings.Index(host, "]"); i > -1 {
			return strings.TrimPrefix(host[:i], "[")
		}
		return ""
	case strings.Count(host, ":") > 1:
		return "" // IPv6 literal without brackets: not a tunnel host
	case strings.Contains(host, ":"):
		host = host[:strings.LastIndex(host, ":")]
	}
	return strings.TrimSuffix(host, ".")
}
