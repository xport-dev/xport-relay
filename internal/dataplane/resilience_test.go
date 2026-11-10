package dataplane

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/session"
)

// deadConn simulates a silently died standing data connection: writes
// fail immediately, as does reading.
type deadConn struct{}

func (deadConn) Read([]byte) (int, error)  { return 0, io.EOF }
func (deadConn) Write([]byte) (int, error) { return 0, errors.New("write: broken pipe") }
func (deadConn) Close() error              { return nil }

// retryServer registers a session with a dead connection queued ahead
// of the live fake client, so the first acquire picks the corpse.
// deadFirst queues that many corpses before the live one — one network
// drop kills the whole pool, so drains must survive batches.
func retryServer(t *testing.T, deadFirst int) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	sess, err := reg.Register("retry", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < deadFirst; i++ {
		if !sess.QueueData(context.Background(), deadConn{}) {
			t.Fatal("queueing dead conn failed")
		}
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	fakeClient(t, srv, "retry")
	return srv
}

func TestServeRetriesDeadConnection(t *testing.T) {
	srv := retryServer(t, 1)

	req, _ := http.NewRequest("GET", srv.URL+"/page", nil)
	req.Host = "retry.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 (dead first conn must be retried)", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "hello through the tunnel") {
		t.Errorf("body = %q", body)
	}
}

// A whole pool dies at once (one network drop): the visitor must drain
// every corpse and still be served — retry-once is not enough here.
func TestServeDrainsBatchOfDeadConnections(t *testing.T) {
	srv := retryServer(t, 4)

	req, _ := http.NewRequest("GET", srv.URL+"/page", nil)
	req.Host = "retry.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 (batch of dead conns must be drained)", resp.StatusCode)
	}
}

// lonelyServer registers a session with no data connections at all.
func lonelyServer(t *testing.T) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	if _, err := reg.Register("lonely", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestBadGatewayPageForBrowsers(t *testing.T) {
	srv := lonelyServer(t)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "lonely.xport.sh"
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if ra := resp.Header.Get("Retry-After"); ra != "3" {
		t.Errorf("Retry-After = %q, want 3", ra)
	}
	body, _ := io.ReadAll(resp.Body)
	page := string(body)
	for _, want := range []string{"502", "temporarily unreachable", "Retrying automatically", "xport_logo_w.png", "2000,4000,8000,16000"} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
}

func TestBadGatewayKeepsJSONForAPIClients(t *testing.T) {
	srv := lonelyServer(t)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "lonely.xport.sh"
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "client unreachable") {
		t.Errorf("body = %q", body)
	}
}
