// Package session tracks active tunnel sessions: name assignment,
// expiry, and lookup. All state is in-memory; a relay restart drops
// every session.
package session

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrNameTaken is returned when a requested name is already registered.
var ErrNameTaken = errors.New("name already taken")

// ErrInvalidName is returned when a requested name has an invalid format.
var ErrInvalidName = errors.New("invalid name")

// Session describes one registered tunnel.
type Session struct {
	Name      string
	Target    string
	Password  string
	CreatedAt time.Time
	ExpiresAt time.Time

	pending chan DataConn
	auth    auth
}

// Registry stores sessions by name.
type Registry struct {
	mu       sync.Mutex
	sessions map[string]*Session
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{sessions: map[string]*Session{}}
}

// Register creates a session. An empty name gets a random ID of
// randomLen characters (values <= 0 fall back to the legacy 5).
// ttl overrides the registry default when positive.
func (r *Registry) Register(name, target, password string, ttl, defaultTTL time.Duration, randomLen int) (*Session, error) {
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if randomLen <= 0 {
		randomLen = 5
	}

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

	now := time.Now()
	s := &Session{
		Name:      name,
		Target:    target,
		Password:  password,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	s.initPending()
	s.auth.initAuth()
	r.sessions[name] = s
	return s, nil
}

// Lookup returns the session for name, or false if it is unknown or
// expired (expired sessions are deleted on sight).
func (r *Registry) Lookup(name string) (*Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[name]
	if !ok {
		return nil, false
	}
	if time.Now().After(s.ExpiresAt) {
		s.DropAllData()
		delete(r.sessions, name)
		return nil, false
	}
	return s, true
}

// Unregister removes a session. Returns false if it did not exist.
func (r *Registry) Unregister(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[name]
	if !ok {
		return false
	}
	s.DropAllData()
	delete(r.sessions, name)
	return true
}

// Cleanup deletes all expired sessions and returns their names.
func (r *Registry) Cleanup() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	var removed []string
	for name, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			s.DropAllData()
			delete(r.sessions, name)
			removed = append(removed, name)
		}
	}
	return removed
}

// Len returns the number of live sessions (for metrics and tests).
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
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
