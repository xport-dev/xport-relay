package names

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// MemStore keeps reservations in memory only. Reservations are lost on
// restart — the right choice for development and for relays that do not
// need name persistence.
type MemStore struct {
	mu   sync.Mutex
	byID map[int64]map[string]Entry
}

// NewMemStore returns an empty in-memory store.
func NewMemStore() *MemStore {
	return &MemStore{byID: map[int64]map[string]Entry{}}
}

func (s *MemStore) Owner(name string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entries := range s.byID {
		if e, ok := entries[name]; ok {
			return e, true
		}
	}
	return Entry{}, false
}

func (s *MemStore) Reserve(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byID[e.UserID] == nil {
		s.byID[e.UserID] = map[string]Entry{}
	}
	s.byID[e.UserID][e.Name] = e
	return nil
}

func (s *MemStore) CountFor(userID int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID[userID])
}

func (s *MemStore) ListFor(userID int64) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortEntries(s.byID[userID])
}

func (s *MemStore) Release(name string, userID int64) (Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[userID][name]
	if !ok {
		return Entry{}, false, nil
	}
	delete(s.byID[userID], name)
	return e, true, nil
}

func (s *MemStore) Close() error { return nil }

// sortEntries returns the map's values ordered by name. A nil map is
// fine — the result is simply empty.
func sortEntries(m map[string]Entry) []Entry {
	if len(m) == 0 {
		return nil
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		out = append(out, m[n])
	}
	return out
}

// FileStore persists reservations as JSON with atomic rewrites. The
// file is created on first reserve; it is written owner-readable only
// (it maps names to account IDs).
type FileStore struct {
	mu     sync.Mutex
	path   string
	byName map[string]Entry
}

// OpenFile loads (or initializes) the store at path. A missing file is
// not an error; a malformed one is.
func OpenFile(path string) (*FileStore, error) {
	s := &FileStore{path: path, byName: map[string]Entry{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading names file: %w", err)
	}
	if len(data) == 0 {
		return s, nil
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("decoding names file %s: %w", path, err)
	}
	for _, e := range entries {
		s.byName[e.Name] = e
	}
	return s, nil
}

func (s *FileStore) Owner(name string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byName[name]
	return e, ok
}

func (s *FileStore) Reserve(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName[e.Name] = e
	return s.persistLocked()
}

func (s *FileStore) CountFor(userID int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.byName {
		if e.UserID == userID {
			n++
		}
	}
	return n
}

func (s *FileStore) ListFor(userID int64) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]Entry{}
	for _, e := range s.byName {
		if e.UserID == userID {
			m[e.Name] = e
		}
	}
	return sortEntries(m)
}

func (s *FileStore) Release(name string, userID int64) (Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byName[name]
	if !ok || e.UserID != userID {
		return Entry{}, false, nil
	}
	delete(s.byName, name)
	if err := s.persistLocked(); err != nil {
		return Entry{}, false, err
	}
	return e, true, nil
}

func (s *FileStore) Close() error { return nil }

// persistLocked writes the full set atomically (temp file + rename).
// Callers must hold the lock.
func (s *FileStore) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return fmt.Errorf("creating names dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".names-*.tmp")
	if err != nil {
		return fmt.Errorf("creating names temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	entries := make([]Entry, 0, len(s.byName))
	for _, e := range s.byName {
		entries = append(entries, e)
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		tmp.Close()
		return fmt.Errorf("encoding names: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing names temp file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod names file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing names temp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("committing names file: %w", err)
	}
	return nil
}
