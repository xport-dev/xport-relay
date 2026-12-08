package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
