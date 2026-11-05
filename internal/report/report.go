// Package report implements session reporting: the relay periodically
// diffs the live session registry against what the account server last
// saw and reports started/ended events in batches. The design catches
// every session end (client close, disconnect, TTL expiry, relay
// restart) without touching the control or data plane, and never
// blocks them — reporting is best-effort and fire-and-forget.
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"xport.dev/relay/internal/session"
)

// Event is one session lifecycle event on the wire.
type Event struct {
	Event     string     `json:"event"` // started | ended
	Name      string     `json:"name"`
	UserID    int64      `json:"user_id"`
	Mode      string     `json:"mode"`
	URL       string     `json:"url"`
	Domain    string     `json:"domain,omitempty"`
	Target    string     `json:"target,omitempty"`
	Label     string     `json:"label,omitempty"` // human title (file name, …)
	StartedAt time.Time  `json:"started_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Reason    string     `json:"reason,omitempty"` // ended: stopped | expired
}

// Reporter diffs the registry and posts event batches to the account
// server. With an empty URL it is inert (self-hosters opt out).
type Reporter struct {
	URL        string
	Token      string
	PublicBase string        // "{name}" URL template for HTTP sessions
	TCPHost    string        // advertised host for TCP sessions
	Interval   time.Duration // diff cadence (defaults to 60s)
	FlushEvery time.Duration // batch flush cadence (defaults to 5s)

	registry *session.Registry
	client   *http.Client
	log      *slog.Logger

	mu   sync.Mutex
	seen map[string]session.Snapshot // last reported state
}

// New builds a Reporter; nil registry or empty URL leaves it inert.
func New(reg *session.Registry, url, token, publicBase, tcpHost string, log *slog.Logger) *Reporter {
	if log == nil {
		log = slog.Default()
	}
	return &Reporter{
		URL:        url,
		Token:      token,
		PublicBase: publicBase,
		TCPHost:    tcpHost,
		Interval:   time.Minute,
		FlushEvery: 5 * time.Second,
		registry:   reg,
		client:     &http.Client{Timeout: 5 * time.Second},
		log:        log,
		seen:       map[string]session.Snapshot{},
	}
}

// Run reports until the context ends; a final flush attempt runs on
// shutdown. It returns immediately when reporting is not configured.
//
// The first batch carries a single "restarted" marker: the reporter's
// seen-map starts empty, so the relay has no live sessions, and every
// share the account server still lists as active is stale (the relay
// restarted and forgot it). The account server closes those rows.
func (r *Reporter) Run(ctx context.Context) {
	if r.URL == "" || r.registry == nil {
		return
	}
	var queue []Event
	queue = append(queue, Event{Event: "restarted"})
	flush := func() {
		if len(queue) == 0 {
			return
		}
		batch := queue
		queue = nil
		if err := r.post(batch); err != nil {
			r.log.Warn("session report failed", "events", len(batch), "err", err)
			return // dropped: reporting must never back up
		}
		r.log.Debug("session report delivered", "events", len(batch))
	}

	tick := time.NewTicker(r.Interval)
	flushTick := time.NewTicker(r.FlushEvery)
	defer tick.Stop()
	defer flushTick.Stop()

	r.diff(&queue) // report everything live right away
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case <-tick.C:
			r.diff(&queue)
		case <-flushTick.C:
			flush()
		}
	}
}

// diff compares the registry against the last reported state and
// appends started/ended events. Guarded by mu via Run's single goroutine.
func (r *Reporter) diff(queue *[]Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	current := r.registry.Snapshot()

	for name, snap := range current {
		if _, ok := r.seen[name]; ok {
			continue
		}
		r.seen[name] = snap
		expires := snap.ExpiresAt
		mode := snap.Mode
		if mode == "" {
			mode = session.ModeHTTP
		}
		*queue = append(*queue, Event{
			Event:     "started",
			Name:      snap.Name,
			UserID:    snap.UserID,
			Mode:      mode,
			URL:       r.urlFor(snap),
			Domain:    snap.Domain,
			Target:    snap.Target,
			Label:     snap.Label,
			StartedAt: snap.CreatedAt,
			ExpiresAt: &expires,
		})
	}
	for name, prev := range r.seen {
		if _, ok := current[name]; ok {
			continue
		}
		delete(r.seen, name)
		reason := "stopped"
		if now.After(prev.ExpiresAt) {
			reason = "expired"
		}
		mode := prev.Mode
		if mode == "" {
			mode = session.ModeHTTP
		}
		ended := now
		*queue = append(*queue, Event{
			Event:     "ended",
			Name:      prev.Name,
			UserID:    prev.UserID,
			Mode:      mode,
			URL:       r.urlFor(prev),
			Domain:    prev.Domain,
			Target:    prev.Target,
			StartedAt: prev.CreatedAt,
			EndedAt:   &ended,
			Reason:    reason,
		})
	}
}

// urlFor resolves the public address of a session: the URL stamped at
// register time (tier-based base, BYOD host, tcp:// address) wins; the
// PublicBase template is the fallback for sessions registered before
// the stamp existed.
func (r *Reporter) urlFor(s session.Snapshot) string {
	if s.PublicURL != "" {
		return s.PublicURL
	}
	if s.Domain != "" {
		return "https://" + s.Domain
	}
	if s.Mode == session.ModeTCP && s.TCPPort > 0 {
		return fmt.Sprintf("tcp://%s:%d", r.TCPHost, s.TCPPort)
	}
	return urlTemplateReplace(r.PublicBase, s.Name)
}

func urlTemplateReplace(tpl, name string) string {
	if tpl == "" {
		tpl = "https://{name}.xport.sh"
	}
	out := make([]byte, 0, len(tpl)+len(name))
	for i := 0; i < len(tpl); i++ {
		if tpl[i] == '{' && i+6 <= len(tpl) && tpl[i:i+6] == "{name}" {
			out = append(out, name...)
			i += 5
			continue
		}
		out = append(out, tpl[i])
	}
	return string(out)
}

// post delivers one batch; failures are the caller's to drop.
func (r *Reporter) post(events []Event) error {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
