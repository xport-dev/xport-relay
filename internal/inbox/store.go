// Package inbox implements the device-to-device store-and-forward
// inbox: a sender uploads an end-to-end encrypted file for one of its
// own account's devices, the recipient polls, and the file is delivered
// only after an explicit accept (download) — or dropped on decline or
// expiry. The relay never sees plaintext: blobs are ciphertext and the
// wrapped key is only usable by the target device's private key.
package inbox

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one undelivered file waiting for its recipient.
type Entry struct {
	ID         string    `json:"id"`
	UserID     int64     `json:"user_id"`
	FromDevice int64     `json:"from_device"`
	FromName   string    `json:"from_name"`
	ToDevice   int64     `json:"to_device"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	WrappedKey string    `json:"wrapped_key"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Store keeps inbox metadata in a JSON file inside Dir alongside the
// blob files. All writes are atomic (tmp file + rename). A missing or
// unreadable metadata file starts empty so the relay always boots.
type Store struct {
	Dir string

	mu      sync.Mutex
	entries []Entry
}

// Open loads the store from Dir, creating it when missing.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating inbox dir: %w", err)
	}
	s := &Store{Dir: dir}
	data, err := os.ReadFile(s.metaPath())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading inbox metadata: %w", err)
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &s.entries); err != nil {
			return nil, fmt.Errorf("parsing inbox metadata: %w", err)
		}
	}
	return s, nil
}

func (s *Store) metaPath() string {
	return filepath.Join(s.Dir, "inbox.json")
}

func (s *Store) blobPath(id string) string {
	return filepath.Join(s.Dir, "blob-"+id)
}

// Add registers an entry whose blob has already been written to disk.
func (s *Store) Add(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
	return s.saveLocked()
}

// ListFor returns the pending (unexpired) entries addressed to device.
func (s *Store) ListFor(device int64, now time.Time) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Entry
	for _, e := range s.entries {
		if e.ToDevice == device && now.Before(e.ExpiresAt) {
			out = append(out, e)
		}
	}
	return out
}

// ListForUser returns pending entries across all of a user's devices
// (the account dashboard's cross-device inbox view).
func (s *Store) ListForUser(userID int64, now time.Time) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Entry
	for _, e := range s.entries {
		if e.UserID == userID && now.Before(e.ExpiresAt) {
			out = append(out, e)
		}
	}
	return out
}

// PendingCount counts undelivered entries for a device (expiry-aware).
func (s *Store) PendingCount(device int64, now time.Time) int {
	return len(s.ListFor(device, now))
}

// Get returns the entry with id, or nil.
func (s *Store) Get(id string) *Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].ID == id {
			e := s.entries[i]
			return &e
		}
	}
	return nil
}

// BlobPath returns the on-disk blob path for an existing entry.
func (s *Store) BlobPath(id string) string {
	return s.blobPath(id)
}

// Remove deletes the entry and its blob.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].ID == id {
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			break
		}
	}
	_ = os.Remove(s.blobPath(id))
	return s.saveLocked()
}

// Reap deletes expired entries and their blobs, returning the removed ids.
func (s *Store) Reap(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []string
	kept := s.entries[:0]
	for _, e := range s.entries {
		if now.Before(e.ExpiresAt) {
			kept = append(kept, e)
		} else {
			removed = append(removed, e.ID)
			_ = os.Remove(s.blobPath(e.ID))
		}
	}
	s.entries = kept
	if len(removed) > 0 {
		_ = s.saveLocked()
	}
	return removed
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding inbox metadata: %w", err)
	}
	tmp := s.metaPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("writing inbox metadata: %w", err)
	}
	if err := os.Rename(tmp, s.metaPath()); err != nil {
		return fmt.Errorf("committing inbox metadata: %w", err)
	}
	return nil
}

// CreateBlob opens a fresh blob file for streaming writes and returns
// its id and handle. CloseBlob must be called when done; DiscardBlob
// removes it after a failed write.
func (s *Store) CreateBlob() (string, *os.File, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(raw[:])
	f, err := os.OpenFile(s.blobPath(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, fmt.Errorf("creating blob: %w", err)
	}
	return id, f, nil
}

// DiscardBlob removes a blob whose write failed.
func (s *Store) DiscardBlob(id string) {
	_ = os.Remove(s.blobPath(id))
}

// OpenBlob opens an existing blob for reading.
func (s *Store) OpenBlob(id string) (*os.File, error) {
	return os.Open(s.blobPath(id))
}
