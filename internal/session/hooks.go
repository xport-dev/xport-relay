package session

// Session modes identify the data-plane framing of a session. ModeHTTP
// (the default, also represented by "") speaks the HTTP/1.1 preamble
// protocol; ModeTCP relays raw byte streams (RFC-0001, Section 5.4).
const (
	ModeHTTP = "http"
	ModeTCP  = "tcp"
)

// OnClose registers f to run exactly once when the session is dropped
// (unregister, expiry, or cleanup). Callers use it to release external
// resources bound to the session's lifetime, e.g. a TCP listener port.
func (s *Session) OnClose(f func()) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.hooks = append(s.hooks, f)
}

// runCloseHooks fires every registered hook exactly once.
func (s *Session) runCloseHooks() {
	s.hooksOnce.Do(func() {
		s.hooksMu.Lock()
		hooks := s.hooks
		s.hooks = nil
		s.hooksMu.Unlock()
		for _, f := range hooks {
			f()
		}
	})
}
