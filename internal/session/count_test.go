package session

import (
	"testing"
	"time"
)

// registerForTest registers a session and stamps owner/IP the way the
// control plane does (via Update, under the registry lock).
func registerForTest(t *testing.T, r *Registry, name string, ttl time.Duration) *Session {
	t.Helper()
	s, err := r.Register(name, "http://localhost:3000", "", ttl, time.Hour, 5, "", nil)
	if err != nil {
		t.Fatalf("register %q: %v", name, err)
	}
	return s
}

func TestCountByUser(t *testing.T) {
	reg := NewRegistry()
	registerForTest(t, reg, "a", time.Hour)
	registerForTest(t, reg, "b", time.Hour)
	registerForTest(t, reg, "c", time.Hour)
	reg.Update("a", func(s *Session) { s.UserID = 7 })
	reg.Update("b", func(s *Session) { s.UserID = 7 })
	reg.Update("c", func(s *Session) { s.UserID = 8 })

	if n := reg.CountByUser(7); n != 2 {
		t.Errorf("CountByUser(7) = %d, want 2", n)
	}
	if n := reg.CountByUser(8); n != 1 {
		t.Errorf("CountByUser(8) = %d, want 1", n)
	}
	// Anonymous (UserID 0) is never counted here; it is the per-IP path.
	if n := reg.CountByUser(0); n != 0 {
		t.Errorf("CountByUser(0) = %d, want 0", n)
	}

	reg.Unregister("a")
	if n := reg.CountByUser(7); n != 1 {
		t.Errorf("CountByUser(7) after unregister = %d, want 1", n)
	}
}

func TestCountByIP(t *testing.T) {
	reg := NewRegistry()
	registerForTest(t, reg, "a", time.Hour)
	registerForTest(t, reg, "b", time.Hour)
	registerForTest(t, reg, "c", time.Hour)
	reg.Update("a", func(s *Session) { s.IP = "9.9.9.1" })
	reg.Update("b", func(s *Session) { s.IP = "9.9.9.1" })
	reg.Update("c", func(s *Session) { s.IP = "9.9.9.2" })

	if n := reg.CountByIP("9.9.9.1"); n != 2 {
		t.Errorf("CountByIP(9.9.9.1) = %d, want 2", n)
	}
	if n := reg.CountByIP("9.9.9.2"); n != 1 {
		t.Errorf("CountByIP(9.9.9.2) = %d, want 1", n)
	}
	if n := reg.CountByIP(""); n != 0 {
		t.Errorf(`CountByIP("") = %d, want 0`, n)
	}
}

func TestCountByReapsExpiredOnSight(t *testing.T) {
	reg := NewRegistry()
	registerForTest(t, reg, "a", time.Hour)
	registerForTest(t, reg, "b", 40*time.Millisecond)
	reg.Update("a", func(s *Session) { s.UserID = 7 })
	reg.Update("b", func(s *Session) { s.UserID = 7 })
	reg.Update("b", func(s *Session) { s.IP = "9.9.9.1" })

	time.Sleep(60 * time.Millisecond)

	if n := reg.CountByUser(7); n != 1 {
		t.Errorf("CountByUser(7) = %d, want 1 (expired reaped)", n)
	}
	if n := reg.CountByIP("9.9.9.1"); n != 0 {
		t.Errorf("CountByIP = %d, want 0 (expired reaped)", n)
	}
}

func TestOnDropFiresWithSnapshot(t *testing.T) {
	reg := NewRegistry()
	var got []Snapshot
	reg.OnDrop(func(s Snapshot) { got = append(got, s) })

	registerForTest(t, reg, "a", time.Hour)
	reg.Update("a", func(s *Session) { s.UserID = 7 })
	reg.Update("a", func(s *Session) { s.Kind = "folder" })
	reg.Unregister("a")

	if len(got) != 1 {
		t.Fatalf("OnDrop calls = %d, want 1", len(got))
	}
	if got[0].Name != "a" || got[0].UserID != 7 || got[0].Kind != "folder" {
		t.Errorf("snapshot = %+v", got[0])
	}
}

func TestOnDropNoListener(t *testing.T) {
	reg := NewRegistry() // no OnDrop registered: drops stay silent
	registerForTest(t, reg, "a", time.Hour)
	reg.Unregister("a") // must not panic
	if reg.Len() != 0 {
		t.Errorf("len = %d, want 0", reg.Len())
	}
}
