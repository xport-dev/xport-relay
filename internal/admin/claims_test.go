package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"xport.dev/relay/internal/names"
)

func TestClaimsList(t *testing.T) {
	claims := func() []string {
		return []string{"demo.acme.com", "foo.bar.acme.com"}
	}
	srv := httptest.NewServer(New(names.NewMemStore(), names.BlockedSet(nil), "secret-token", claims))
	t.Cleanup(srv.Close)

	resp := do(t, "GET", srv.URL+"/claims", "secret-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var out struct {
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	want := []string{"demo.acme.com", "foo.bar.acme.com"}
	if !reflect.DeepEqual(out.Domains, want) {
		t.Errorf("domains = %v, want %v", out.Domains, want)
	}
}

func TestClaimsListNilSource(t *testing.T) {
	srv := httptest.NewServer(New(names.NewMemStore(), names.BlockedSet(nil), "secret-token", nil))
	t.Cleanup(srv.Close)

	resp := do(t, "GET", srv.URL+"/claims", "secret-token")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var out struct {
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Domains == nil {
		t.Error("domains must be [] not null")
	}
}
