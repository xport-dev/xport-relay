package session

import "time"

// Snapshot is a point-in-time view of one live session, used by the
// session reporter.
type Snapshot struct {
	Name      string
	UserID    int64
	Mode      string
	Domain    string
	Target    string
	TCPPort   int
	PublicURL string
	Label     string
	Kind      string
	CreatedAt time.Time
	ExpiresAt time.Time
	// BytesOut/BytesIn are the relayed payload counters at snapshot
	// time; the reporter forwards them for live transfer statistics.
	BytesOut int64
	BytesIn  int64
}

// snapshotOf builds the reporter-facing view of one session. Callers
// must ensure no concurrent Update: either hold the registry lock or
// call it for a session already removed from the map (finalizeDrop).
func snapshotOf(s *Session) Snapshot {
	out, in := s.Bytes()
	return Snapshot{
		Name:      s.Name,
		UserID:    s.UserID,
		Mode:      s.Mode,
		Domain:    s.Domain,
		Target:    s.Target,
		TCPPort:   s.TCPPort,
		PublicURL: s.PublicURL,
		Label:     s.Label,
		Kind:      s.Kind,
		CreatedAt: s.CreatedAt,
		ExpiresAt: s.ExpiresAt,
		BytesOut:  out,
		BytesIn:   in,
	}
}

// Snapshot returns every live session (expired ones reaped on sight,
// like everywhere else).
func (r *Registry) Snapshot() map[string]Snapshot {
	r.mu.Lock()
	now := time.Now()
	out := make(map[string]Snapshot, len(r.sessions))
	var dropped []*Session
	for name, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			r.dropLocked(s)
			dropped = append(dropped, s)
			continue
		}
		out[name] = snapshotOf(s)
	}
	r.mu.Unlock()
	for _, s := range dropped {
		r.finalizeDrop(s)
	}
	return out
}
