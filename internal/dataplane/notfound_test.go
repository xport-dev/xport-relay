package dataplane

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xport.dev/relay/internal/session"
)

// notFoundServer returns a plane whose registry is empty, so every
// public request hits the not-found path.
func notFoundServer(t *testing.T) *httptest.Server {
	t.Helper()
	plane := New(session.NewRegistry(), nil)
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestNotFoundServesPageToBrowsers(t *testing.T) {
	srv := notFoundServer(t)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "nosuchsession.xport.sh"
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	page := string(body)
	for _, want := range []string{"404", "expired", "xport_logo_w.png", "Not available", "xport.dev"} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
}

func TestNotFoundKeepsJSONForAPIClients(t *testing.T) {
	srv := notFoundServer(t)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "nosuchsession.xport.sh"
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "unknown or expired session") {
		t.Errorf("body = %q", body)
	}
}

func TestNotFoundKeepsJSONForNonGET(t *testing.T) {
	srv := notFoundServer(t)

	req, _ := http.NewRequest("POST", srv.URL+"/api/thing", nil)
	req.Host = "nosuchsession.xport.sh"
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestNotFoundPageHasNoUntemplatedPlaceholder(t *testing.T) {
	// Guard against leaking template braces or unbalanced tags.
	for _, bad := range []string{"{{", "}}", "%s"} {
		if strings.Contains(notFoundPage, bad) {
			t.Errorf("notFoundPage contains %q", bad)
		}
	}
}
