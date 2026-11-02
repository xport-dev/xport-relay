package domains

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMapOwnerIsCaseInsensitive(t *testing.T) {
	m := Map{"share.acme.com": 7}

	for _, host := range []string{"share.acme.com", "SHARE.ACME.COM", "Share.Acme.COM."} {
		id, ok := m.Owner(host)
		if !ok || id != 7 {
			t.Fatalf("Owner(%q) = %d, %v", host, id, ok)
		}
	}
	if _, ok := m.Owner("share.acme.com:443"); ok {
		t.Fatal("a host with port must not match")
	}
	if _, ok := m.Owner("other.com"); ok {
		t.Fatal("unknown domain must not match")
	}
}

func TestWebSourceFetchesAndCaches(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"domains":[{"domain":"a.example.com","user_id":1},{"domain":"B.example.com","user_id":2}]}`))
	}))
	t.Cleanup(srv.Close)

	src := NewWebSource(srv.URL, "secret", time.Minute)
	if id, ok := src.Owner("a.example.com"); !ok || id != 1 {
		t.Fatalf("Owner(a) = %d, %v", id, ok)
	}
	if id, ok := src.Owner("b.example.com"); !ok || id != 2 {
		t.Fatalf("Owner(b) = %d, %v", id, ok)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", calls.Load())
	}
}

func TestWebSourceRetriesAfterTTLAndKeepsLastGoodList(t *testing.T) {
	var fail atomic.Bool
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"domains":[{"domain":"a.example.com","user_id":1}]}`))
	}))
	t.Cleanup(srv.Close)

	now := time.Now()
	src := NewWebSource(srv.URL, "secret", time.Minute)
	src.Now = func() time.Time { return now }
	if _, ok := src.Owner("a.example.com"); !ok {
		t.Fatal("initial fetch must populate")
	}

	// Failure after TTL: old list stays usable, no panic.
	fail.Store(true)
	now = now.Add(2 * time.Minute)
	if _, ok := src.Owner("a.example.com"); !ok {
		t.Fatal("last good list must survive a failed refresh")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected refresh attempt, got %d calls", calls.Load())
	}
}

func TestWebSourceUnavailableIsFailClosed(t *testing.T) {
	src := NewWebSource("http://127.0.0.1:1/none", "secret", time.Minute)
	if _, ok := src.Owner("anything.example.com"); ok {
		t.Fatal("unreachable source must not claim ownership")
	}
}
