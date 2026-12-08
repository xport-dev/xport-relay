package report

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"xport.dev/relay/internal/session"
)

// collector captures report batches for assertions.
type collector struct {
	mu     sync.Mutex
	events []Event
	token  string
}

func (c *collector) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.token = r.Header.Get("Authorization")
		var payload struct {
			Events []Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decoding batch: %v", err)
		}
		c.mu.Lock()
		c.events = append(c.events, payload.Events...)
		c.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

func (c *collector) all() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Event{}, c.events...)
}

// started filters out the reporter's startup "restarted" marker.
func (c *collector) started() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Event
	for _, e := range c.events {
		if e.Event == "started" {
			out = append(out, e)
		}
	}
	return out
}

func newReporter(t *testing.T, srv *httptest.Server, reg *session.Registry) *Reporter {
	t.Helper()
	r := New(reg, srv.URL, "report-token", "https://{name}.xport.sh", "tcp.xport.host", nil)
	r.Interval = 20 * time.Millisecond
	r.FlushEvery = 20 * time.Millisecond
	return r
}

func TestReportsStartedAndEnded(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	// Session fields are stamped under the registry lock: the reporter
	// snapshots from its own goroutine.
	reg.Update("demo", func(s *session.Session) { s.UserID = 42 })

	waitFor(t, func() bool { return len(got.started()) == 1 })
	started := got.started()[0]
	if started.Event != "started" || started.Name != "demo" || started.UserID != 42 ||
		started.URL != "https://demo.xport.sh" || started.Mode != session.ModeHTTP {
		t.Errorf("started event = %+v", started)
	}

	reg.Unregister("demo")
	waitFor(t, func() bool { return len(got.all()) == 3 }) // + restarted marker
	var ended Event
	for _, e := range got.all() {
		if e.Event == "ended" {
			ended = e
		}
	}
	if ended.Event != "ended" || ended.Name != "demo" || ended.Reason != "stopped" || ended.EndedAt == nil {
		t.Errorf("ended event = %+v", ended)
	}

	stop()
	<-done
	if got.token != "Bearer report-token" {
		t.Errorf("auth header = %q", got.token)
	}
}

func TestExpiredSessionsReportExpired(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	// Real expiry: short TTL, the snapshot reaping drops the session,
	// and the next diff reports ended with reason "expired".
	if _, err := reg.Register("gone", "http://localhost:1", "", 30*time.Millisecond, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		for _, e := range got.all() {
			if e.Event == "ended" {
				return true
			}
		}
		return false
	})
	var ended *Event
	for _, e := range got.all() {
		if e.Event == "ended" {
			ended = &e
		}
	}
	if ended == nil || ended.Reason != "expired" {
		t.Fatalf("events = %+v, want an expired end", got.all())
	}
	stop()
	<-done
}

// TestLabelFlowsIntoStartedEvent: the client's share label (file name
// and friends) is stamped on the session and reported with the started
// event so the dashboard can show it.
func TestLabelFlowsIntoStartedEvent(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("doc", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	reg.Update("doc", func(s *session.Session) { s.Label = "quarterly-report.pdf" })

	waitFor(t, func() bool { return len(got.started()) == 1 })
	if label := got.started()[0].Label; label != "quarterly-report.pdf" {
		t.Errorf("label = %q, want quarterly-report.pdf", label)
	}
	stop()
	<-done
}

// The first batch after (re)start is a single "restarted" marker: the
// reporter's seen-map is empty, so the account server must close every
// share still listed as active.
func TestRestartedMarkerIsSentFirst(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	r.Interval = time.Hour // no diff ticks during the assertion window
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	waitFor(t, func() bool { return len(got.all()) >= 1 })
	if got.all()[0].Event != "restarted" {
		t.Errorf("first event = %q, want restarted", got.all()[0].Event)
	}
	stop()
	<-done
}

func TestTCPURLAndDomainURL(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("rawdb", "localhost:5432", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	reg.Update("rawdb", func(s *session.Session) {
		s.Mode = session.ModeTCP
		s.TCPPort = 12453
	})
	byod, err := reg.Register("share", "http://localhost:3000", "", time.Hour, time.Hour, 0, "share.acme.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = byod

	waitFor(t, func() bool { return len(got.started()) == 2 })
	for _, e := range got.started() {
		switch e.Name {
		case "rawdb":
			if e.URL != "tcp://tcp.xport.host:12453" || e.Domain != "" {
				t.Errorf("tcp event = %+v", e)
			}
		case "share":
			if e.URL != "https://share.acme.com" {
				t.Errorf("byod event = %+v", e)
			}
		}
	}
	stop()
	<-done
}

// A session stamped with its register-time URL (tier-based free domain,
// BYOD override, tcp:// address) is reported with exactly that URL —
// the PublicBase template only reconstructs unstamped fallbacks.
func TestStampedPublicURLWins(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("freebie", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	reg.Update("freebie", func(s *session.Session) { s.PublicURL = "https://freebie.xport.free" })
	bare, err := reg.Register("plain", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = bare

	waitFor(t, func() bool { return len(got.started()) == 2 })
	for _, e := range got.started() {
		switch e.Name {
		case "freebie":
			if e.URL != "https://freebie.xport.free" {
				t.Errorf("stamped event = %+v", e)
			}
		case "plain":
			if e.URL != "https://plain.xport.sh" {
				t.Errorf("fallback event = %+v", e)
			}
		}
	}
	stop()
	<-done
}

func TestReporterInertWithoutURL(t *testing.T) {
	reg := session.NewRegistry()
	r := New(reg, "", "token", "https://{name}.xport.sh", "tcp.xport.host", nil)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	if _, err := reg.Register("x", "http://a", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	stop()
	select {
	case <-done: // returned promptly
	case <-time.After(2 * time.Second):
		t.Fatal("inert reporter did not return")
	}
}

func TestURLTemplateReplace(t *testing.T) {
	if got := urlTemplateReplace("https://{name}.xport.sh", "demo"); got != "https://demo.xport.sh" {
		t.Errorf("replace = %q", got)
	}
	if got := urlTemplateReplace("", "demo"); got != "https://demo.xport.sh" {
		t.Errorf("default = %q", got)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestNotifyDropReportsEndedPromptly(t *testing.T) {
	reg := session.NewRegistry()
	col := &collector{}
	srv := httptest.NewServer(col.handler(t))
	t.Cleanup(srv.Close)
	r := newReporter(t, srv, reg)
	reg.OnDrop(r.NotifyDrop)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	reg.Register("snap1", "http://localhost:1", "", time.Hour, time.Hour, 5, "", nil)
	time.Sleep(80 * time.Millisecond) // started event lands via the diff
	col.all()                         // drain

	reg.Unregister("snap1") // drop → immediate ended event

	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, e := range col.all() {
			if e.Event == "ended" && e.Name == "snap1" {
				cancel()
				<-done
				return
			}
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("no ended event for snap1 after drop; events: %+v", col.all())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNotifyDropIgnoresUnreportedSession(t *testing.T) {
	reg := session.NewRegistry()
	col := &collector{}
	srv := httptest.NewServer(col.handler(t))
	t.Cleanup(srv.Close)
	r := newReporter(t, srv, reg)
	reg.OnDrop(r.NotifyDrop)

	// Dropped before Run ever saw it: no started was delivered, so no
	// ended may be queued for it.
	sess, err := reg.Register("gone", "http://localhost:1", "", time.Hour, time.Hour, 5, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	reg.Unregister("gone")
	_ = sess

	time.Sleep(60 * time.Millisecond)
	for _, e := range col.all() {
		if e.Name == "gone" && e.Event == "ended" {
			t.Fatalf("ended for never-started session: %+v", e)
		}
	}
}

func TestKindFlowsIntoStartedEvent(t *testing.T) {
	reg := session.NewRegistry()
	col := &collector{}
	srv := httptest.NewServer(col.handler(t))
	t.Cleanup(srv.Close)
	r := newReporter(t, srv, reg)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	reg.Register("fold1", "http://localhost:1", "", time.Hour, time.Hour, 5, "", nil)
	reg.Update("fold1", func(s *session.Session) { s.Kind = "folder" })

	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, e := range col.started() {
			if e.Name == "fold1" {
				if e.Kind != "folder" {
					cancel()
					<-done
					t.Fatalf("kind = %q, want folder", e.Kind)
				}
				cancel()
				<-done
				return
			}
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("no started event for fold1")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEndedEventCarriesTransferBytes(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	reg.Update("demo", func(s *session.Session) {
		s.UserID = 42
		s.AddBytes(1200, 300)
	})

	waitFor(t, func() bool { return len(got.started()) == 1 })
	reg.Unregister("demo")

	waitFor(t, func() bool {
		for _, e := range got.all() {
			if e.Event == "ended" {
				return true
			}
		}
		return false
	})
	for _, e := range got.all() {
		if e.Event == "ended" && (e.BytesOut != 1200 || e.BytesIn != 300) {
			t.Fatalf("ended event bytes = %d/%d, want 1200/300 (%+v)", e.BytesOut, e.BytesIn, e)
		}
	}
	stop()
	<-done
}

func TestStatsEventReportsLiveByteGrowth(t *testing.T) {
	reg := session.NewRegistry()
	got := &collector{}
	srv := httptest.NewServer(got.handler(t))
	defer srv.Close()

	r := newReporter(t, srv, reg)
	r.Interval = 10 * time.Millisecond
	r.FlushEvery = 10 * time.Millisecond
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	reg.Update("demo", func(s *session.Session) { s.UserID = 42 })

	waitFor(t, func() bool { return len(got.started()) == 1 })

	reg.Update("demo", func(s *session.Session) { s.AddBytes(500, 0) })
	waitFor(t, func() bool {
		for _, e := range got.all() {
			if e.Event == "stats" && e.BytesOut == 500 {
				return true
			}
		}
		return false
	})

	// No growth: the totals are reported once, not every tick.
	time.Sleep(80 * time.Millisecond)
	stats := 0
	for _, e := range got.all() {
		if e.Event == "stats" {
			stats++
		}
	}
	if stats != 1 {
		t.Fatalf("stats events = %d, want 1 (idle sessions stay silent)", stats)
	}

	stop()
	<-done
}
