package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"xport.dev/relay/internal/names"
)

func newTestAdminBlocked(t *testing.T) (*httptest.Server, names.Store) {
	t.Helper()
	store := names.NewMemStore()
	if err := store.Reserve(names.Entry{Name: "taken-by-2", UserID: 2, Kind: names.KindCustom}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(store, names.BlockedSet(nil), "secret-token", nil))
	t.Cleanup(srv.Close)
	return srv, store
}

func checkStatus(t *testing.T, srv *httptest.Server, name string) string {
	t.Helper()
	resp := do(t, "GET", srv.URL+"/names/check?name="+name, "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("check %q: status %d", name, resp.StatusCode)
	}
	var out struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Name != name {
		t.Fatalf("echoed name = %q, want %q", out.Name, name)
	}
	return out.Status
}

func TestCheckStatuses(t *testing.T) {
	srv, _ := newTestAdminBlocked(t)
	cases := map[string]string{
		"my-shiny-name": "available",
		"taken-by-2":    "taken",
		"admin":         "blocked",
		"www":           "blocked",
		"Bad_Name!":     "invalid",
		"":              "invalid",
	}
	for name, want := range cases {
		if got := checkStatus(t, srv, name); got != want {
			t.Errorf("check %q = %q, want %q", name, got, want)
		}
	}
}

func TestCheckRequiresToken(t *testing.T) {
	srv, _ := newTestAdminBlocked(t)
	if resp := do(t, "GET", srv.URL+"/names/check?name=foo", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
}

func reserve(t *testing.T, srv *httptest.Server, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/names", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestReserveClaimsFixedName(t *testing.T) {
	srv, store := newTestAdminBlocked(t)
	resp := reserve(t, srv, `{"name":"my-fixed","user_id":1,"kind":"fixed"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	e, ok := store.Owner("my-fixed")
	if !ok || e.UserID != 1 || e.Kind != names.KindFixed {
		t.Fatalf("stored entry = %+v, ok %v", e, ok)
	}
}

func TestReserveRejectsConflicts(t *testing.T) {
	srv, _ := newTestAdminBlocked(t)
	cases := map[string]string{
		`{"name":"taken-by-2","user_id":1,"kind":"fixed"}`: "taken", // owned by another user
		`{"name":"admin","user_id":1,"kind":"fixed"}`:      "blocked",
		`{"name":"Bad_Name","user_id":1,"kind":"fixed"}`:   "invalid",
	}
	for body, want := range cases {
		resp := reserve(t, srv, body)
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("body %s: status %d, want 409 (%s)", body, resp.StatusCode, want)
		}
	}
}

func TestReserveValidatesRequest(t *testing.T) {
	srv, _ := newTestAdminBlocked(t)
	cases := []string{
		`{"name":"ok","user_id":0,"kind":"fixed"}`,  // non-positive user
		`{"name":"ok","user_id":1,"kind":"custom"}`, // custom kinds are not claimable here
		`{"name":"ok","user_id":1}`,                 // missing kind
		`not json`,
	}
	for _, body := range cases {
		if resp := reserve(t, srv, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %s: status %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestReserveIsIdempotentForOwner(t *testing.T) {
	srv, store := newTestAdminBlocked(t)
	if err := store.Reserve(names.Entry{Name: "mine", UserID: 1, Kind: names.KindFixed}); err != nil {
		t.Fatal(err)
	}
	resp := reserve(t, srv, `{"name":"mine","user_id":1,"kind":"fixed"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-reserve own name: status %d", resp.StatusCode)
	}
	if n := store.CountFor(1); n != 1 {
		t.Fatalf("count = %d, want 1", n)
	}
}

func TestReserveRequiresToken(t *testing.T) {
	srv, _ := newTestAdminBlocked(t)
	req, _ := http.NewRequest("POST", srv.URL+"/names", bytes.NewBufferString(`{"name":"x","user_id":1,"kind":"fixed"}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
