package session

import (
	"testing"
	"time"
)

func setLockoutParams(t *testing.T, fails int, lockout time.Duration) {
	t.Helper()
	prevFails, prevLockout := maxPasswordFailures, passwordLockout
	maxPasswordFailures, passwordLockout = fails, lockout
	t.Cleanup(func() {
		maxPasswordFailures, passwordLockout = prevFails, prevLockout
	})
}

func TestPasswordOKNoPassword(t *testing.T) {
	r := NewRegistry()
	s, _ := r.Register("open", "http://a", "", time.Hour, time.Hour, 0, "", nil)
	if !s.PasswordOK("anything") {
		t.Error("session without password must accept any password")
	}
}

func TestPasswordOKCorrectAndWrong(t *testing.T) {
	r := NewRegistry()
	s, _ := r.Register("pw", "http://a", "s3cret", time.Hour, time.Hour, 0, "", nil)
	if !s.PasswordOK("s3cret") {
		t.Error("correct password rejected")
	}
	if s.PasswordOK("nope") {
		t.Error("wrong password accepted")
	}
}

func TestPasswordLockout(t *testing.T) {
	setLockoutParams(t, 3, 150*time.Millisecond)
	r := NewRegistry()
	s, _ := r.Register("locked", "http://a", "s3cret", time.Hour, time.Hour, 0, "", nil)

	// A correct attempt resets the failure counter: 2 wrong, then right.
	s.PasswordOK("bad1")
	s.PasswordOK("bad2")
	if !s.PasswordOK("s3cret") {
		t.Fatal("correct password after 2 failures must pass")
	}

	for range 3 {
		if s.PasswordOK("bad") {
			t.Error("wrong password accepted")
		}
	}

	// Locked out: even the correct password fails now.
	if s.PasswordOK("s3cret") {
		t.Error("correct password accepted during lockout")
	}

	// After the lockout expires, the session unlocks.
	time.Sleep(200 * time.Millisecond)
	if !s.PasswordOK("s3cret") {
		t.Error("correct password rejected after lockout expired")
	}
}
