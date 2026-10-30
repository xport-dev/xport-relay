// Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
// SPDX-License-Identifier: BUSL-1.1

package names

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func exerciseStore(t *testing.T, s Store) {
	t.Helper()
	if _, ok := s.Owner("nope"); ok {
		t.Fatal("empty store must not own anything")
	}
	if err := s.Reserve(Entry{Name: "demo", UserID: 1, Kind: KindCustom}); err != nil {
		t.Fatal(err)
	}
	e, ok := s.Owner("demo")
	if !ok || e.UserID != 1 || e.Kind != KindCustom {
		t.Errorf("owner = %+v, %v", e, ok)
	}
	if err := s.Reserve(Entry{Name: "demo", UserID: 1, Kind: KindFixed}); err != nil {
		t.Fatal(err)
	}
	if got := s.CountFor(1); got != 1 {
		t.Errorf("count = %d, want 1 (same name re-reserved)", got)
	}
	if err := s.Reserve(Entry{Name: "other", UserID: 1, Kind: KindCustom}); err != nil {
		t.Fatal(err)
	}
	if got := s.CountFor(1); got != 2 {
		t.Errorf("count = %d, want 2", got)
	}
	if got := s.CountFor(2); got != 0 {
		t.Errorf("count(user2) = %d, want 0", got)
	}
}

func TestMemStore(t *testing.T) {
	exerciseStore(t, NewMemStore())
}

func TestFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "reserved-names.json")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exerciseStore(t, s)

	// File must exist, be owner-readable only, and survive a reopen.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("names file not persisted: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("perm = %o, want 600", info.Mode().Perm())
	}

	reopened, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.CountFor(1); got != 2 {
		t.Errorf("reopened count = %d, want 2", got)
	}
	if e, ok := reopened.Owner("demo"); !ok || e.Kind != KindFixed {
		t.Errorf("reopened owner = %+v, %v", e, ok)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileStoreCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(path); err == nil {
		t.Error("corrupt names file must fail to open")
	}
}

func TestFileStoreConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = s.Reserve(Entry{Name: string(rune('a'+i)) + string(rune('a'+j%26)), UserID: int64(i + 1), Kind: KindCustom})
				_, _ = s.Owner("demo")
				_ = s.CountFor(int64(i + 1))
			}
		}(i)
	}
	wg.Wait()
	if _, ok := s.Owner("a" + "a"); !ok {
		t.Error("concurrent reserves lost")
	}
}
