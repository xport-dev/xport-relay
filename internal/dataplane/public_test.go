package dataplane

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
)

func newDomainPlaneServer(t *testing.T, domain string) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, domain, nil); err != nil {
		t.Fatal(err)
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := newDataTestServer(mux, reg)
	t.Cleanup(srv.Close)
	return srv, reg
}

func TestPublicHandlerRoutesCustomDomain(t *testing.T) {
	srv, _ := newDomainPlaneServer(t, "share.acme.com")
	fakeClient(t, srv, "demo")

	req, _ := http.NewRequest("GET", srv.URL+"/hello", nil)
	req.Host = "share.acme.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestPublicHandlerRoutesCustomDomainWithPort(t *testing.T) {
	srv, _ := newDomainPlaneServer(t, "share.acme.com")
	fakeClient(t, srv, "demo")

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "Share.Acme.COM.:443"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestPublicHandlerUnknownDomainFallsBackToNameRouting(t *testing.T) {
	srv, _ := newDomainPlaneServer(t, "share.acme.com")
	fakeClient(t, srv, "demo")

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "other.acme.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestPublicHandlerPolicyDeniesBeforeTunneling(t *testing.T) {
	reg := session.NewRegistry()
	pol, err := policy.Parse([]byte(`{"on_http_request":[{"expressions":["req.URL.Path.startsWith('/admin')"],"actions":[{"type":"deny","config":{"status_code":403,"body":"nope"}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", pol); err != nil {
		t.Fatal(err)
	}
	// No fake client: the policy must answer before any data conn.
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := newDataTestServer(mux, reg)
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest("GET", srv.URL+"/admin/users", nil)
	req.Host = "demo.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// Non-matching path still 502s (client unreachable, no data conn).
	req2, _ := http.NewRequest("GET", srv.URL+"/public", nil)
	req2.Host = "demo.xport.sh"
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d", resp2.StatusCode)
	}
}
