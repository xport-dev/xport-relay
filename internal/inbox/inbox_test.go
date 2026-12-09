package inbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
)

// testEnv wires a handler with a static resolver and fixed clock,
// invoked directly through the mux (the auth middleware is exercised
// in the auth package's own tests).
type testEnv struct {
	h     *Handler
	store *Store
	now   time.Time
}

func newTestEnv(t *testing.T, devices Map, maxFile int64, maxPending int) *testEnv {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "inbox"))
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{store: store, now: time.Now()}
	mux := http.NewServeMux()
	env.h = NewHandler(mux, store, devices, time.Hour, maxFile, maxPending, nil)
	env.h.Now = func() time.Time { return env.now }
	return env
}

func (e *testEnv) do(t *testing.T, method, path, claims string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if claims != "" {
		parts := strings.SplitN(claims, ":", 2)
		if len(parts) != 2 {
			t.Fatalf("bad claims %q", claims)
		}
		userID, err1 := strconv.ParseInt(parts[0], 10, 64)
		deviceID, err2 := strconv.ParseInt(parts[1], 10, 64)
		if err1 != nil || err2 != nil {
			t.Fatalf("bad claims %q", claims)
		}
		req = req.WithContext(auth.WithClaims(req.Context(), &auth.Claims{
			Valid: true, UserID: userID, DeviceID: deviceID, DeviceName: "dev",
		}))
	}
	rec := httptest.NewRecorder()
	e.h.routes.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) upload(t *testing.T, claims string, to int64, name, key string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	q := url.Values{"to": {strconv.FormatInt(to, 10)}, "name": {name}, "key": {key}}
	return e.do(t, http.MethodPost, "/v1/inbox?"+q.Encode(), claims, body)
}

func decodeEntries(t *testing.T, rec *httptest.ResponseRecorder) []entryView {
	t.Helper()
	var out struct {
		Entries []entryView `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decoding list response: %v (%s)", err, rec.Body.String())
	}
	return out.Entries
}

func TestUploadListDownloadLifecycle(t *testing.T) {
	devices := Map{
		1: {ID: 1, UserID: 7},
		2: {ID: 2, UserID: 7},
	}
	env := newTestEnv(t, devices, 1<<20, 0)

	payload := []byte("ciphertext-bytes")
	rec := env.upload(t, "7:1", 2, "report.pdf", "wrapped-key", payload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: got %d (%s)", rec.Code, rec.Body.String())
	}
	var up struct {
		ID   string `json:"id"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}
	if up.Size != int64(len(payload)) {
		t.Fatalf("size: got %d", up.Size)
	}

	// Recipient sees the entry with its wrapped key.
	rec = env.do(t, http.MethodGet, "/v1/inbox", "7:2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: got %d", rec.Code)
	}
	entries := decodeEntries(t, rec)
	if len(entries) != 1 {
		t.Fatalf("entries: got %d", len(entries))
	}
	if entries[0].Name != "report.pdf" || entries[0].WrappedKey != "wrapped-key" || entries[0].FromDevice != 1 {
		t.Fatalf("entry mismatch: %+v", entries[0])
	}

	// The sender must not download its own upload (recipient only).
	if rec := env.do(t, http.MethodGet, "/v1/inbox/"+up.ID, "7:1", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("sender download: got %d", rec.Code)
	}

	// Recipient downloads (accept) — bytes match, entry is consumed.
	rec = env.do(t, http.MethodGet, "/v1/inbox/"+up.ID, "7:2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("download: got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("download bytes mismatch: %q", rec.Body.Bytes())
	}
	rec = env.do(t, http.MethodGet, "/v1/inbox", "7:2", nil)
	if got := len(decodeEntries(t, rec)); got != 0 {
		t.Fatalf("entries after accept: got %d", got)
	}
}

func TestDeclineDropsEntryAndBlob(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}
	env := newTestEnv(t, devices, 1<<20, 0)

	rec := env.upload(t, "7:1", 2, "report.pdf", "k", []byte("blob"))
	var up struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}

	if rec := env.do(t, http.MethodPost, "/v1/inbox/"+up.ID+"/decline", "7:2", nil); rec.Code != http.StatusOK {
		t.Fatalf("decline: got %d", rec.Code)
	}
	rec = env.do(t, http.MethodGet, "/v1/inbox/"+up.ID, "7:2", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("download after decline: got %d", rec.Code)
	}
	if got := env.store.PendingCount(2, env.now); got != 0 {
		t.Fatalf("pending after decline: got %d", got)
	}
}

func TestUploadRejectsCrossAccountTargets(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 9: {ID: 9, UserID: 8}}
	env := newTestEnv(t, devices, 1<<20, 0)

	rec := env.upload(t, "7:1", 9, "x", "k", []byte("data"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-account upload: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := env.store.PendingCount(9, env.now); got != 0 {
		t.Fatalf("pending: got %d", got)
	}
}

func TestUploadRejectsUnknownTargetAndBadRequests(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}}
	env := newTestEnv(t, devices, 1<<20, 0)

	if rec := env.upload(t, "7:1", 99, "x", "k", []byte("data")); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown device: got %d", rec.Code)
	}
	if rec := env.upload(t, "7:1", 1, "", "k", []byte("data")); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing name: got %d", rec.Code)
	}
	if rec := env.upload(t, "7:1", 1, "x", "", []byte("data")); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing key: got %d", rec.Code)
	}
}

func TestDevicelessAndAnonymousAreRejected(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}
	env := newTestEnv(t, devices, 1<<20, 0)

	// No claims at all (what the middleware lets through never happens,
	// but a nil-claims guard keeps the handler safe).
	if rec := env.do(t, http.MethodGet, "/v1/inbox", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated list: got %d", rec.Code)
	}
	// Valid user, no device attached: upload and list both refuse.
	if rec := env.do(t, http.MethodGet, "/v1/inbox", "7:0", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("deviceless list: got %d", rec.Code)
	}
}

func TestSizeCapIsEnforced(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}
	env := newTestEnv(t, devices, 8, 0)

	if rec := env.upload(t, "7:1", 2, "big", "k", []byte("way-too-large-body")); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: got %d", rec.Code)
	}
	if got := env.store.PendingCount(2, env.now); got != 0 {
		t.Fatalf("pending: got %d", got)
	}
	// Exactly at the cap passes.
	if rec := env.upload(t, "7:1", 2, "ok", "k", []byte("12345678")); rec.Code != http.StatusCreated {
		t.Fatalf("at-cap upload: got %d", rec.Code)
	}
}

func TestMaxPendingCapsPerRecipient(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}
	env := newTestEnv(t, devices, 1<<20, 1)

	if rec := env.upload(t, "7:1", 2, "a", "k", []byte("1")); rec.Code != http.StatusCreated {
		t.Fatalf("first upload: got %d", rec.Code)
	}
	if rec := env.upload(t, "7:1", 2, "b", "k", []byte("2")); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second upload: got %d", rec.Code)
	}
}

func TestReapExpiresOldEntries(t *testing.T) {
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}
	env := newTestEnv(t, devices, 1<<20, 0)

	rec := env.upload(t, "7:1", 2, "old", "k", []byte("data"))
	var up struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}

	env.now = env.now.Add(2 * time.Hour)
	removed := env.store.Reap(env.now)
	if len(removed) != 1 || removed[0] != up.ID {
		t.Fatalf("reaped: %v", removed)
	}
	if rec := env.do(t, http.MethodGet, "/v1/inbox/"+up.ID, "7:2", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("download after reap: got %d", rec.Code)
	}
}

func TestStoreSurvivesReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inbox")
	devices := Map{1: {ID: 1, UserID: 7}, 2: {ID: 2, UserID: 7}}

	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{store: store, now: time.Now()}
	mux := http.NewServeMux()
	env.h = NewHandler(mux, store, devices, time.Hour, 1<<20, 0, nil)
	env.h.Now = func() time.Time { return env.now }

	if rec := env.upload(t, "7:1", 2, "persist", "k", []byte("data")); rec.Code != http.StatusCreated {
		t.Fatalf("upload: got %d", rec.Code)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.PendingCount(2, env.now); got != 1 {
		t.Fatalf("pending after reopen: got %d", got)
	}
}

func TestWebResolver(t *testing.T) {
	var calls int
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/internal/devices/1":
			if r.Header.Get("Authorization") != "Bearer secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"user_id":7,"name":"MacBook Pro"}`))
		case "/internal/devices/9":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer web.Close()

	res := NewWebResolver(web.URL, "secret", time.Minute)
	ctx := context.Background()

	dev, err := res.Resolve(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if dev.UserID != 7 {
		t.Fatalf("user: got %d", dev.UserID)
	}
	// Second lookup hits the cache.
	if _, err := res.Resolve(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("cache missed: %d calls", calls)
	}
	if _, err := res.Resolve(ctx, 9); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("missing device: got %v", err)
	}
	if _, err := res.Resolve(ctx, 5); !errors.Is(err, ErrResolverUnavailable) {
		t.Fatalf("server error: got %v", err)
	}
}
