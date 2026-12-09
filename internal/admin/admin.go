// Package admin exposes the internal API between the relay and the
// account website: listing, checking, reserving, and releasing a user's
// reserved names. It is mounted only when an internal token is
// configured, and every request must present that token — this endpoint
// is for the account server, not for clients.
package admin

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"xport.dev/relay/internal/inbox"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/session"
)

// Handler serves the internal names API.
type Handler struct {
	store   names.Store
	inbox   *inbox.Store // nil when device-to-device is disabled
	blocked map[string]bool
	token   string
	claims  func() []string
}

// New builds a Handler. A store is always present (the relay falls back
// to an in-memory store); token must be non-empty for the caller to
// mount the handler at all. blocked is the same set the name policy
// enforces, so the account website sees claim decisions consistent with
// session registration. claims returns the custom domains of live
// sessions for the certificate manager (may be nil).
func New(store names.Store, blocked map[string]bool, token string, claims func() []string) *Handler {
	return &Handler{store: store, blocked: blocked, token: token, claims: claims}
}

// SetInbox attaches the device-to-device inbox store so the account
// dashboard can list a user's pending deliveries.
func (h *Handler) SetInbox(s *inbox.Store) { h.inbox = s }

// ServeHTTP authenticates and dispatches the internal API.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="xport-relay-internal"`)
		errJSON(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /names", h.list)
	mux.HandleFunc("POST /names", h.reserve)
	mux.HandleFunc("GET /names/check", h.check)
	mux.HandleFunc("DELETE /names/{name}", h.release)
	mux.HandleFunc("GET /claims", h.claimsList)
	mux.HandleFunc("GET /inbox", h.inboxList)
	mux.ServeHTTP(w, r)
}

// inboxList returns the pending device-to-device entries for one user
// (?user_id=) so the account dashboard can show the cross-device inbox.
func (h *Handler) inboxList(w http.ResponseWriter, r *http.Request) {
	if h.inbox == nil {
		errJSON(w, http.StatusNotFound, "inbox disabled")
		return
	}
	userID, err := strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
	if err != nil || userID <= 0 {
		errJSON(w, http.StatusBadRequest, "user_id required")
		return
	}
	type view struct {
		ID         string    `json:"id"`
		ToDevice   int64     `json:"to_device"`
		FromName   string    `json:"from_name"`
		Name       string    `json:"name"`
		Size       int64     `json:"size"`
		CreatedAt  time.Time `json:"created_at"`
		ExpiresAt  time.Time `json:"expires_at"`
	}
	entries := h.inbox.ListForUser(userID, time.Now())
	out := make([]view, 0, len(entries))
	for _, e := range entries {
		out = append(out, view{
			ID: e.ID, ToDevice: e.ToDevice, FromName: e.FromName,
			Name: e.Name, Size: e.Size, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": out})
}

// claimsList exposes the live session domains so the account server's
// certificate manager can issue per-host certificates for multi-level
// wildcard claims.
func (h *Handler) claimsList(w http.ResponseWriter, _ *http.Request) {
	domains := []string{}
	if h.claims != nil {
		domains = h.claims()
	}
	writeJSON(w, struct {
		Domains []string `json:"domains"`
	}{Domains: domains})
}

func (h *Handler) authorized(r *http.Request) bool {
	const prefix = "Bearer "
	got := r.Header.Get("Authorization")
	if len(got) < len(prefix) || got[:len(prefix)] != prefix {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got[len(prefix):]), []byte(h.token)) == 1
}

// userID parses the ?user_id= scope parameter. The account website acts
// on behalf of exactly one user per request; there is no bulk access.
func userID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
	if err != nil || id <= 0 {
		errJSON(w, http.StatusBadRequest, "user_id must be a positive integer")
		return 0, false
	}
	return id, true
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	entries := h.store.ListFor(id)
	out := struct {
		Names []nameJSON `json:"names"`
	}{Names: []nameJSON{}}
	for _, e := range entries {
		out.Names = append(out.Names, nameJSON{Name: e.Name, Kind: e.Kind})
	}
	writeJSON(w, out)
}

func (h *Handler) release(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	entry, found := h.store.Owner(name)
	if !found {
		errJSON(w, http.StatusNotFound, "name not reserved")
		return
	}
	if entry.UserID != id {
		// Indistinguishable from "not reserved" on purpose: callers may
		// only ever see their own names.
		errJSON(w, http.StatusNotFound, "name not reserved")
		return
	}
	if entry.Kind == names.KindFixed {
		errJSON(w, http.StatusBadRequest, "fixed names are managed by the account server")
		return
	}
	if _, released, err := h.store.Release(name, id); err != nil || !released {
		errJSON(w, http.StatusInternalServerError, "release failed")
		return
	}
	writeJSON(w, struct {
		Released bool   `json:"released"`
		Name     string `json:"name"`
	}{Released: true, Name: name})
}

type nameJSON struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// availability classifies a candidate name with exactly the rules the
// session-registration policy applies: blocked words first, then the
// DNS-safe name format, then existing reservations.
func (h *Handler) availability(name string) string {
	if h.blocked[name] {
		return "blocked"
	}
	if session.ValidateName(name) != nil {
		return "invalid"
	}
	if _, ok := h.store.Owner(name); ok {
		return "taken"
	}
	return "available"
}

// check answers whether a name can still be claimed. Status is one of
// available, taken, blocked, invalid.
func (h *Handler) check(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	writeJSON(w, struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}{Name: name, Status: h.availability(name)})
}

// reserve claims a fixed name for a user. Custom names are reserved by
// the policy at session-registration time; this endpoint exists so the
// account website can claim the primary (fixed) name ahead of any
// session. Re-reserving a name the same user already holds is a no-op.
func (h *Handler) reserve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		UserID int64  `json:"user_id"`
		Kind   string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.UserID <= 0 {
		errJSON(w, http.StatusBadRequest, "user_id must be a positive integer")
		return
	}
	if body.Kind != names.KindFixed {
		errJSON(w, http.StatusBadRequest, "only fixed names can be reserved via this endpoint")
		return
	}
	if status := h.availability(body.Name); status != "available" {
		if status == "taken" {
			if e, ok := h.store.Owner(body.Name); ok && e.UserID == body.UserID {
				writeJSON(w, struct {
					Name    string `json:"name"`
					Kind    string `json:"kind"`
					Claimed bool   `json:"claimed"`
				}{Name: body.Name, Kind: names.KindFixed, Claimed: true})
				return
			}
		}
		errJSON(w, http.StatusConflict, "name is "+status)
		return
	}
	if err := h.store.Reserve(names.Entry{Name: body.Name, UserID: body.UserID, Kind: names.KindFixed}); err != nil {
		errJSON(w, http.StatusInternalServerError, "reserve failed")
		return
	}
	writeJSON(w, struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Claimed bool   `json:"claimed"`
	}{Name: body.Name, Kind: names.KindFixed, Claimed: true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// errJSON writes a JSON error body with the right content type
// (http.Error would claim text/plain).
func errJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
