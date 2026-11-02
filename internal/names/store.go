// Package names implements the name policy for the hosted tier:
// reserved-name persistence, the blocked-word list, and per-plan
// entitlement decisions for requested session names (anonymous vs.
// free vs. pro). Self-hosters in token mode get the legacy behaviour —
// any valid name, nothing persisted.
package names

// Entry is one reserved name. Kind is "fixed" (the user's primary
// name, mirrors users.fixed_name) or "custom".
type Entry struct {
	Name   string `json:"name"`
	UserID int64  `json:"user_id"`
	Kind   string `json:"kind"`
}

// Kinds understood in Entry.Kind.
const (
	KindFixed  = "fixed"
	KindCustom = "custom"
)

// Store persists name reservations across relay restarts.
type Store interface {
	// Owner returns the reservation for name, or false when the name
	// is not reserved.
	Owner(name string) (Entry, bool)
	// Reserve stores the reservation (idempotent upsert — re-reserving
	// the same name for the same user updates the kind).
	Reserve(e Entry) error
	// CountFor returns how many names userID currently holds (fixed
	// and custom together).
	CountFor(userID int64) int
	// ListFor returns all reservations held by userID, sorted by name
	// for deterministic output.
	ListFor(userID int64) []Entry
	// Release removes name when it belongs to userID and reports the
	// removed entry. It reports false when the name is not reserved
	// by that user.
	Release(name string, userID int64) (Entry, bool, error)
	// Close flushes pending writes and releases resources.
	Close() error
}
