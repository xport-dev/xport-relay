package inbox

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"xport.dev/relay/internal/auth"
)

// Handler serves the device-to-device inbox API under /v1/inbox. All
// routes sit behind the relay's auth middleware; the sender and the
// recipient must both be device-attached (claims.DeviceID) and live in
// the same account.
type Handler struct {
	Store   *Store
	Resolve Resolver
	TTL     time.Duration
	MaxFile int64
	// MaxPending caps undelivered entries per receiving device.
	MaxPending int
	Log        *slog.Logger
	// Now is replaceable in tests.
	Now func() time.Time

	routes *http.ServeMux
}

// NewHandler wires the endpoints on mux (patterns are /v1/inbox rooted).
func NewHandler(mux *http.ServeMux, store *Store, resolver Resolver, ttl time.Duration, maxFile int64, maxPending int, log *slog.Logger) *Handler {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	h := &Handler{
		Store:      store,
		Resolve:    resolver,
		TTL:        ttl,
		MaxFile:    maxFile,
		MaxPending: maxPending,
		Log:        log,
		Now:        time.Now,
		routes:     mux,
	}
	mux.HandleFunc("GET /v1/inbox", h.list)
	mux.HandleFunc("POST /v1/inbox", h.upload)
	mux.HandleFunc("GET /v1/inbox/{id}", h.download)
	mux.HandleFunc("POST /v1/inbox/{id}/decline", h.decline)
	return h
}

// Reap drops expired entries; call it from the server's cleanup loop.
func (h *Handler) Reap() {
	for _, id := range h.Store.Reap(h.Now()) {
		h.log().Info("inbox entry expired", "id", id)
	}
}

func (h *Handler) log() *slog.Logger {
	if h.Log == nil {
		return slog.Default()
	}
	return h.Log
}

// deviceClaims rejects requests without a device-bound identity.
func deviceClaims(w http.ResponseWriter, r *http.Request) *auth.Claims {
	c := auth.ClaimsFrom(r.Context())
	if c == nil || !c.Valid || c.Anonymous || c.DeviceID == 0 {
		http.Error(w, `{"error":"device required"}`, http.StatusForbidden)
		return nil
	}
	return c
}

// entryView is the recipient-facing JSON shape.
type entryView struct {
	ID         string    `json:"id"`
	FromDevice int64     `json:"from_device"`
	FromName   string    `json:"from_name"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	WrappedKey string    `json:"wrapped_key"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func viewOf(e Entry) entryView {
	return entryView{
		ID:         e.ID,
		FromDevice: e.FromDevice,
		FromName:   e.FromName,
		Name:       e.Name,
		Size:       e.Size,
		WrappedKey: e.WrappedKey,
		ExpiresAt:  e.ExpiresAt,
	}
}

// list returns the pending entries addressed to the caller's device.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	c := deviceClaims(w, r)
	if c == nil {
		return
	}
	entries := h.Store.ListFor(c.DeviceID, h.Now())
	out := make([]entryView, 0, len(entries))
	for _, e := range entries {
		out = append(out, viewOf(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// upload stores a ciphertext blob for a device of the sender's account.
// Query: to (device id), name, key (wrapped file key). Body: ciphertext.
func (h *Handler) upload(w http.ResponseWriter, r *http.Request) {
	c := deviceClaims(w, r)
	if c == nil {
		return
	}

	q := r.URL.Query()
	toID, err := strconv.ParseInt(q.Get("to"), 10, 64)
	if err != nil || toID == 0 || q.Get("name") == "" || q.Get("key") == "" {
		http.Error(w, `{"error":"to, name and key are required"}`, http.StatusBadRequest)
		return
	}

	target, err := h.Resolve.Resolve(r.Context(), toID)
	switch {
	case errors.Is(err, ErrDeviceNotFound):
		http.Error(w, `{"error":"unknown device"}`, http.StatusNotFound)
		return
	case err != nil:
		h.log().Warn("device lookup unavailable", "err", err)
		http.Error(w, `{"error":"device lookup unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	if target.UserID != c.UserID {
		http.Error(w, `{"error":"cross-account delivery is not allowed"}`, http.StatusForbidden)
		return
	}
	if h.MaxPending > 0 && h.Store.PendingCount(toID, h.Now()) >= h.MaxPending {
		http.Error(w, `{"error":"recipient inbox is full"}`, http.StatusTooManyRequests)
		return
	}

	size := r.ContentLength
	// Unknown lengths (chunked upload) skip the declared-size check;
	// the streaming cap below still bounds what lands on disk.
	if size >= 0 && h.MaxFile > 0 && size > h.MaxFile {
		http.Error(w, `{"error":"file too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	id, blob, err := h.Store.CreateBlob()
	if err != nil {
		http.Error(w, `{"error":"storage failed"}`, http.StatusInternalServerError)
		return
	}
	limited := io.LimitReader(r.Body, h.MaxFile+1)
	written, err := io.Copy(blob, limited)
	cerr := blob.Close()
	if err != nil || cerr != nil {
		h.Store.DiscardBlob(id)
		http.Error(w, `{"error":"storing file failed"}`, http.StatusInternalServerError)
		return
	}
	if h.MaxFile > 0 && written > h.MaxFile {
		h.Store.DiscardBlob(id)
		http.Error(w, `{"error":"file too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	entry := Entry{
		ID:         id,
		UserID:     c.UserID,
		FromDevice: c.DeviceID,
		FromName:   c.DeviceName,
		ToDevice:   toID,
		Name:       q.Get("name"),
		Size:       written,
		WrappedKey: q.Get("key"),
		CreatedAt:  h.Now(),
		ExpiresAt:  h.Now().Add(h.TTL),
	}
	if err := h.Store.Add(entry); err != nil {
		h.Store.DiscardBlob(id)
		http.Error(w, `{"error":"storing metadata failed"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "size": written, "expires_at": entry.ExpiresAt})
}

func (h *Handler) entryFor(w http.ResponseWriter, r *http.Request, device int64) *Entry {
	entry := h.Store.Get(r.PathValue("id"))
	if entry == nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return nil
	}
	if entry.ToDevice != device || h.Now().After(entry.ExpiresAt) {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return nil
	}
	return entry
}

// download delivers the blob to the recipient (accept) and removes the
// entry — the accept gate is the whole point of the inbox.
func (h *Handler) download(w http.ResponseWriter, r *http.Request) {
	c := deviceClaims(w, r)
	if c == nil {
		return
	}
	entry := h.entryFor(w, r, c.DeviceID)
	if entry == nil {
		return
	}

	blob, err := h.Store.OpenBlob(entry.ID)
	if err != nil {
		http.Error(w, `{"error":"blob missing"}`, http.StatusGone)
		return
	}
	defer blob.Close() //nolint:errcheck // fully read by io.Copy

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="payload"`)
	w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
	if _, err := io.Copy(w, blob); err != nil {
		h.log().Warn("inbox download interrupted", "id", entry.ID, "err", err)
		return
	}
	if err := h.Store.Remove(entry.ID); err != nil {
		h.log().Warn("inbox entry removal failed", "id", entry.ID, "err", err)
	}
}

// decline drops the entry and its blob without delivering.
func (h *Handler) decline(w http.ResponseWriter, r *http.Request) {
	c := deviceClaims(w, r)
	if c == nil {
		return
	}
	entry := h.entryFor(w, r, c.DeviceID)
	if entry == nil {
		return
	}
	if err := h.Store.Remove(entry.ID); err != nil {
		http.Error(w, `{"error":"removal failed"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
