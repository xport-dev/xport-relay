package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"time"

	"xport.dev/relay/internal/inbox"
	"xport.dev/relay/internal/names"
)

func newTestAdmin(t *testing.T) (*httptest.Server, names.Store) {
	t.Helper()
	store := names.NewMemStore()
	if err := store.Reserve(names.Entry{Name: "fixed-x", UserID: 1, Kind: names.KindFixed}); err != nil {
		t.Fatal(err)
	}
	if err := store.Reserve(names.Entry{Name: "demo", UserID: 1, Kind: names.KindCustom}); err != nil {
		t.Fatal(err)
	}
	if err := store.Reserve(names.Entry{Name: "other", UserID: 2, Kind: names.KindCustom}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(store, names.BlockedSet(nil), "secret-token", nil))
	t.Cleanup(srv.Close)
	return srv, store
}

func do(t *testing.T, method, url, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestListRequiresToken(t *testing.T) {
	srv, _ := newTestAdmin(t)
	if resp := do(t, "GET", srv.URL+"/names?user_id=1", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	if resp := do(t, "GET", srv.URL+"/names?user_id=1", "wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
}

func TestListScopesToUser(t *testing.T) {
	srv, _ := newTestAdmin(t)
	resp := do(t, "GET", srv.URL+"/names?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var body struct {
		Names []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"names"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Names) != 2 || body.Names[0].Name != "demo" || body.Names[0].Kind != "custom" {
		t.Fatalf("names = %+v", body.Names)
	}
}

func TestListRejectsBadUserID(t *testing.T) {
	srv, _ := newTestAdmin(t)
	if resp := do(t, "GET", srv.URL+"/names", "secret-token"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing user_id: %d", resp.StatusCode)
	}
	if resp := do(t, "GET", srv.URL+"/names?user_id=-3", "secret-token"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative user_id: %d", resp.StatusCode)
	}
}

func TestReleaseOwnedName(t *testing.T) {
	srv, store := newTestAdmin(t)
	resp := do(t, "DELETE", srv.URL+"/names/demo?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, found := store.Owner("demo"); found {
		t.Fatal("name must be released")
	}
}

func TestReleaseForeignNameLooksLikeNotFound(t *testing.T) {
	srv, store := newTestAdmin(t)
	resp := do(t, "DELETE", srv.URL+"/names/other?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, found := store.Owner("other"); !found {
		t.Fatal("foreign name must survive")
	}
}

func TestReleaseFixedNameIsRejected(t *testing.T) {
	srv, store := newTestAdmin(t)
	resp := do(t, "DELETE", srv.URL+"/names/fixed-x?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, found := store.Owner("fixed-x"); !found {
		t.Fatal("fixed name must survive")
	}
}

func TestReleaseUnknownNameIsNotFound(t *testing.T) {
	srv, _ := newTestAdmin(t)
	resp := do(t, "DELETE", srv.URL+"/names/nope?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestNamesAreCaseSensitiveOnTheWire(t *testing.T) {
	srv, _ := newTestAdmin(t)
	resp := do(t, "DELETE", srv.URL+"/names/DEMO?user_id=1", "secret-token")
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestInboxListScopesToUser(t *testing.T) {
	store, err := inbox.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	mustAdd := func(e inbox.Entry) {
		t.Helper()
		if err := store.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	mustAdd(inbox.Entry{ID: "a", UserID: 7, ToDevice: 3, FromName: "MacBook", Name: "f.zip", Size: 10, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	mustAdd(inbox.Entry{ID: "b", UserID: 8, ToDevice: 9, FromName: "Other", Name: "g.zip", Size: 20, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	mustAdd(inbox.Entry{ID: "c", UserID: 7, ToDevice: 4, FromName: "MacBook", Name: "h.zip", Size: 30, CreatedAt: now, ExpiresAt: now.Add(-time.Minute)}) // expired

	// Attach the inbox store to the running handler via a fresh server.
	h := New(names.NewMemStore(), names.BlockedSet(nil), "secret-token", nil)
	h.SetInbox(store)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	resp := do(t, "GET", ts.URL+"/inbox?user_id=7", "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var out struct {
		Entries []struct {
			ID       string `json:"id"`
			ToDevice int64  `json:"to_device"`
		} `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 1 || out.Entries[0].ID != "a" {
		t.Fatalf("entries = %+v (want only the live user-7 entry)", out.Entries)
	}

	if resp := do(t, "GET", ts.URL+"/inbox", "secret-token"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing user_id: status = %d", resp.StatusCode)
	}
}

func TestInboxListDisabledWithoutStore(t *testing.T) {
	srv, _ := newTestAdmin(t)
	if resp := do(t, "GET", srv.URL+"/inbox?user_id=1", "secret-token"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}
