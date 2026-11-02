package session

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestOnCloseRunsOnce(t *testing.T) {
	r := NewRegistry()
	s, err := r.Register("hooks", "http://a", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	s.OnClose(func() { calls.Add(1) })
	s.OnClose(func() { calls.Add(1) })

	r.Unregister("hooks")
	r.Unregister("hooks") // second call must not re-fire
	s.DropAllData()       // neither may a direct repeated drop

	if got := calls.Load(); got != 2 {
		t.Errorf("hooks fired %d times, want 2 (once per hook)", got)
	}
}

func TestTCPModeRoundTrip(t *testing.T) {
	r := NewRegistry()
	s, err := r.Register("raw", "localhost:5432", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Mode != "" {
		t.Errorf("default mode = %q, want empty (http)", s.Mode)
	}
	s.Mode = ModeTCP
	got, ok := r.Lookup("raw")
	if !ok || got.Mode != ModeTCP {
		t.Errorf("mode not preserved by lookup: %q", got.Mode)
	}
}
