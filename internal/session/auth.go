package session

import (
	"crypto/subtle"
	"sync"
	"time"
)

// Brute-force protection for password-protected sessions, in-memory per
// session: after maxPasswordFailures consecutive wrong attempts the
// session refuses further attempts for passwordLockout. A correct
// password resets the counter. These are the defaults snapshotted into
// each Session at registration; the vars exist so tests can shorten
// them before registering.
var (
	maxPasswordFailures = 10
	passwordLockout     = 60 * time.Second
)

// auth tracks the lockout state of a Session's optional password.
type auth struct {
	mu          sync.Mutex
	maxFailures int
	lockout     time.Duration
	failed      int
	lockedUntil time.Time
}

// initAuth snapshots the package defaults into the session.
func (a *auth) initAuth() {
	a.maxFailures = maxPasswordFailures
	a.lockout = passwordLockout
}

// PasswordOK reports whether pass unlocks the session, applying the
// brute-force lockout. A session without a password always passes.
func (s *Session) PasswordOK(pass string) bool {
	if s.Password == "" {
		return true
	}
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if time.Now().Before(s.auth.lockedUntil) {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(pass), []byte(s.Password)) == 1 {
		s.auth.failed = 0
		return true
	}
	s.auth.failed++
	if s.auth.failed >= s.auth.maxFailures {
		s.auth.lockedUntil = time.Now().Add(s.auth.lockout)
		s.auth.failed = 0
	}
	return false
}
