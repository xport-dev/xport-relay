package session

import (
	"strings"
	"testing"
	"time"
)

func TestRegisterRandomName(t *testing.T) {
	r := NewRegistry()
	s, err := r.Register("", "http://localhost:3000", "", 0, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(s.Name) != 5 {
		t.Errorf("Name length = %d, want 5", len(s.Name))
	}
	if s.ExpiresAt.Sub(s.CreatedAt) != time.Hour {
		t.Errorf("TTL = %v, want 1h", s.ExpiresAt.Sub(s.CreatedAt))
	}
	if _, ok := r.Lookup(s.Name); !ok {
		t.Error("registered session not found via Lookup")
	}
}

func TestRegisterCustomName(t *testing.T) {
	r := NewRegistry()
	s, err := r.Register("demo", "http://localhost:3000", "", 30*time.Minute, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if s.Name != "demo" {
		t.Errorf("Name = %q", s.Name)
	}
	if s.ExpiresAt.Sub(s.CreatedAt) != 30*time.Minute {
		t.Errorf("TTL = %v, want 30m (expires overrides default)", s.ExpiresAt.Sub(s.CreatedAt))
	}
}

func TestRegisterDuplicateName(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Register("demo", "http://a", "", 0, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Register("demo", "http://b", "", 0, time.Hour, 0, "", nil); err == nil {
		t.Error("expected error for duplicate name")
	}
}

func TestRegisterInvalidNames(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"-bad", "UPPER", "with space", string(rune(0x10ffff))} {
		if _, err := r.Register(name, "http://a", "", 0, time.Hour, 0, "", nil); err == nil {
			t.Errorf("name %q: expected error, got nil", name)
		}
	}
}

func TestRegisterReservedName(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"www", "api", "docs"} {
		if _, err := r.Register(name, "http://a", "", 0, time.Hour, 0, "", nil); err == nil {
			t.Errorf("reserved name %q: expected error, got nil", name)
		}
	}
}

func TestLookupExpired(t *testing.T) {
	r := NewRegistry()
	s, err := r.Register("", "http://a", "", time.Millisecond, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, ok := r.Lookup(s.Name); ok {
		t.Error("expired session still found via Lookup")
	}
	if r.Len() != 0 {
		t.Errorf("Len = %d, want 0 (expired session not reaped)", r.Len())
	}
}

func TestUnregister(t *testing.T) {
	r := NewRegistry()
	s, _ := r.Register("", "http://a", "", 0, time.Hour, 0, "", nil)
	if !r.Unregister(s.Name) {
		t.Error("Unregister = false, want true")
	}
	if r.Unregister(s.Name) {
		t.Error("second Unregister = true, want false")
	}
	if _, ok := r.Lookup(s.Name); ok {
		t.Error("unregistered session still found")
	}
}

func TestCleanup(t *testing.T) {
	r := NewRegistry()
	expired, _ := r.Register("", "http://a", "", time.Millisecond, time.Hour, 0, "", nil)
	live, _ := r.Register("", "http://b", "", time.Hour, time.Hour, 0, "", nil)
	time.Sleep(5 * time.Millisecond)

	removed := r.Cleanup()
	if len(removed) != 1 || removed[0] != expired.Name {
		t.Errorf("Cleanup removed %v, want [%s]", removed, expired.Name)
	}
	if _, ok := r.Lookup(live.Name); !ok {
		t.Error("live session removed by Cleanup")
	}
}

func TestRandomNamesUnique(t *testing.T) {
	r := NewRegistry()
	seen := map[string]bool{}
	for range 1000 {
		s, err := r.Register("", "http://a", "", 0, time.Hour, 0, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if seen[s.Name] {
			t.Fatalf("duplicate random name %q", s.Name)
		}
		seen[s.Name] = true
	}
}

func TestValidateNameFormat(t *testing.T) {
	valid := []string{"a", "k7fz2", "my-site", strings.Repeat("a", 32)}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", name, err)
		}
	}
	tooLong := strings.Repeat("a", 33)
	if err := ValidateName(tooLong); err == nil {
		t.Error("ValidateName(33 chars) = nil, want error")
	}
}
