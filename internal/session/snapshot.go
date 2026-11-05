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
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Snapshot returns every live session (expired ones reaped on sight,
// like everywhere else).
func (r *Registry) Snapshot() map[string]Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	out := make(map[string]Snapshot, len(r.sessions))
	for name, s := range r.sessions {
		if now.After(s.ExpiresAt) {
			s.DropAllData()
			delete(r.sessions, name)
			delete(r.byDomain, s.Domain)
			continue
		}
		out[name] = Snapshot{
			Name:      s.Name,
			UserID:    s.UserID,
			Mode:      s.Mode,
			Domain:    s.Domain,
			Target:    s.Target,
			TCPPort:   s.TCPPort,
			PublicURL: s.PublicURL,
			Label:     s.Label,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		}
	}
	return out
}
