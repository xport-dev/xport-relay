// Package report implements session reporting: the relay periodically
// diffs the live session registry against what the account server last
// saw and reports started/ended events in batches. The design catches
// every session end (client close, disconnect, TTL expiry, relay
// restart) without touching the control or data plane, and never
// blocks them — reporting is best-effort and fire-and-forget. Session
// drops additionally feed an immediate ended event (registry OnDrop
// hook), so a stopped share leaves the dashboard within seconds
// instead of waiting for the next diff tick.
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
	Kind      string     `json:"kind,omitempty"` // dashboard badge: file, folder, receive, …
	URL       string     `json:"url"`
	Domain    string     `json:"domain,omitempty"`
	Target    string     `json:"target,omitempty"`
	Label     string     `json:"label,omitempty"` // human title (file name, …)
	StartedAt time.Time  `json:"started_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Reason    string     `json:"reason,omitempty"` // ended: stopped | expired
	// Transfer statistics: relayed payload counters. Present on ended
	// (final totals) and on stats events (live totals of running
	// sessions). TCP-mode sessions do not report bytes.
	BytesOut int64 `json:"bytes_out,omitempty"`
	BytesIn  int64 `json:"bytes_in,omitempty"`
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

	mu      sync.Mutex
	seen    map[string]session.Snapshot // last reported state
	queue   []Event                     // pending batch
	wake    chan struct{}               // 1-buffered: drop events signal a prompt flush
	running bool                        // Run has started (queue may be drained)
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
		wake:       make(chan struct{}, 1),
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
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()

	r.enqueue(Event{Event: "restarted"})
	r.diff() // report everything live right away
	tick := time.NewTicker(r.Interval)
	flushTick := time.NewTicker(r.FlushEvery)
	defer tick.Stop()
	defer flushTick.Stop()

	for {
		select {
		case <-ctx.Done():
			r.flush()
			return
		case <-tick.C:
			r.diff()
		case <-flushTick.C:
			r.flush()
		case <-r.wake:
			r.flush()
		}
	}
}

// NotifyDrop is the registry's OnDrop callback: it converts a session
// drop into an immediate ended event so the dashboard reflects a
// stopped share within the flush cadence instead of the (much longer)
// diff interval. Drops the relay never reported as started are ignored.
func (r *Reporter) NotifyDrop(snap session.Snapshot) {
	if r.URL == "" {
		return
	}
	r.mu.Lock()
	if _, ok := r.seen[snap.Name]; !ok {
		r.mu.Unlock()
		return
	}
	delete(r.seen, snap.Name)
	r.queue = append(r.queue, r.endedEvent(snap, time.Now()))
	running := r.running
	r.mu.Unlock()
	if running {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *Reporter) enqueue(ev Event) {
	r.mu.Lock()
	r.queue = append(r.queue, ev)
	r.mu.Unlock()
}

// diff compares the registry against the last reported state and
// appends started/ended events.
func (r *Reporter) diff() {
	now := time.Now()
	current := r.registry.Snapshot()

	r.mu.Lock()
	defer r.mu.Unlock()
	for name, snap := range current {
		if prev, ok := r.seen[name]; ok {
			// Live session: report its transfer totals whenever they
			// grew, so the dashboard can show progress before the
			// share ends. Idle sessions emit nothing.
			if snap.BytesOut != prev.BytesOut || snap.BytesIn != prev.BytesIn {
				r.seen[name] = snap
				r.queue = append(r.queue, r.statsEvent(snap))
			}
			continue
		}
		r.seen[name] = snap
		expires := snap.ExpiresAt
		r.queue = append(r.queue, r.startedEvent(snap, &expires))
	}
	for name, prev := range r.seen {
		if _, ok := current[name]; ok {
			continue
		}
		delete(r.seen, name)
		r.queue = append(r.queue, r.endedEvent(prev, now))
	}
}

func (r *Reporter) startedEvent(snap session.Snapshot, expires *time.Time) Event {
	mode := snap.Mode
	if mode == "" {
		mode = session.ModeHTTP
	}
	return Event{
		Event:     "started",
		Name:      snap.Name,
		UserID:    snap.UserID,
		Mode:      mode,
		Kind:      snap.Kind,
		URL:       r.urlFor(snap),
		Domain:    snap.Domain,
		Target:    snap.Target,
		Label:     snap.Label,
		StartedAt: snap.CreatedAt,
		ExpiresAt: expires,
	}
}

func (r *Reporter) endedEvent(prev session.Snapshot, now time.Time) Event {
	reason := "stopped"
	if now.After(prev.ExpiresAt) {
		reason = "expired"
	}
	mode := prev.Mode
	if mode == "" {
		mode = session.ModeHTTP
	}
	ended := now
	return Event{
		Event:     "ended",
		Name:      prev.Name,
		UserID:    prev.UserID,
		Mode:      mode,
		Kind:      prev.Kind,
		URL:       r.urlFor(prev),
		Domain:    prev.Domain,
		Target:    prev.Target,
		StartedAt: prev.CreatedAt,
		EndedAt:   &ended,
		Reason:    reason,
		BytesOut:  prev.BytesOut,
		BytesIn:   prev.BytesIn,
	}
}

// statsEvent carries the live transfer totals of a running session so
// the dashboard shows progress without waiting for the ended event.
func (r *Reporter) statsEvent(snap session.Snapshot) Event {
	return Event{
		Event:    "stats",
		Name:     snap.Name,
		UserID:   snap.UserID,
		BytesOut: snap.BytesOut,
		BytesIn:  snap.BytesIn,
	}
}

// flush delivers the queued batch; failures are dropped — reporting
// must never back up.
func (r *Reporter) flush() {
	r.mu.Lock()
	if len(r.queue) == 0 {
		r.mu.Unlock()
		return
	}
	batch := r.queue
	r.queue = nil
	r.mu.Unlock()

	if err := r.post(batch); err != nil {
		r.log.Warn("session report failed", "events", len(batch), "err", err)
		return
	}
	r.log.Debug("session report delivered", "events", len(batch))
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
