// Package admin exposes the internal API between the relay and the
// account website: listing and releasing a user's reserved names. It is
// mounted only when an internal token is configured, and every request
// must present that token — this endpoint is for the account server,
// not for clients.
package admin

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"

	"xport.dev/relay/internal/names"
)

// Handler serves the internal names API.
type Handler struct {
	store  names.Store
	token  string
	claims func() []string
}

// New builds a Handler. A store is always present (the relay falls back
// to an in-memory store); token must be non-empty for the caller to
// mount the handler at all. claims returns the custom domains of live
// sessions for the certificate manager (may be nil).
func New(store names.Store, token string, claims func() []string) *Handler {
	return &Handler{store: store, token: token, claims: claims}
}

// ServeHTTP authenticates and dispatches the internal API.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="xport-relay-internal"`)
		errJSON(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /names", h.list)
	mux.HandleFunc("DELETE /names/{name}", h.release)
	mux.HandleFunc("GET /claims", h.claimsList)
	mux.ServeHTTP(w, r)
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
