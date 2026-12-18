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

	"github.com/coder/websocket"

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
	srv := newDataTestServer(mux, reg)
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

// Requests with a body are never retried, even when the first connection
// died before delivering anything: Request.Write consumes and closes the
// body on every attempt, so a re-delivery would be truncated. The visitor
// gets a 502 and can retry the upload itself.
func TestServeDoesNotRetryRequestsWithBody(t *testing.T) {
	srv := retryServer(t, 1)

	payload := strings.Repeat("y", 8<<10)
	req, _ := http.NewRequest("POST", srv.URL+"/upload", strings.NewReader(payload))
	req.Host = "retry.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (bodied requests must not be retried)", resp.StatusCode)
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

// silentConn simulates the recycle race: a standing connection the
// client is closing right now. The tunneled request is written
// successfully (both directions of a WebSocket are independent), but
// nobody answers — the close frame surfaces as a read error. No response
// bytes started, so the relay must re-dispatch onto a fresh connection.
type silentConn struct{ wrote bool }

func (c *silentConn) Write(p []byte) (int, error) { c.wrote = true; return len(p), nil }
func (c *silentConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *silentConn) Close() error                { return nil }

func TestServeRetriesUnansweredConnection(t *testing.T) {
	reg := session.NewRegistry()
	sess, err := reg.Register("retry", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.QueueData(context.Background(), &silentConn{}) {
		t.Fatal("queueing silent conn failed")
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := newDataTestServer(mux, reg)
	t.Cleanup(srv.Close)
	fakeClient(t, srv, "retry")

	req, _ := http.NewRequest("GET", srv.URL+"/page", nil)
	req.Host = "retry.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 (unanswered conn must be retried)", resp.StatusCode)
	}
}

// midBodyConn simulates a data connection that dies mid-upload: the
// request headers and the first body chunk went out, then writes fail.
// The visitor body is now partially consumed — re-dispatching the request
// would resend it truncated, so the relay must not retry.
type midBodyConn struct{ writes int }

func (c *midBodyConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes >= 2 {
		return 0, errors.New("write: broken pipe (mid-body)")
	}
	return len(p), nil
}

func (c *midBodyConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *midBodyConn) Close() error             { return nil }

// oneShotClient queues one standing data connection that answers a single
// request with a canned 200 — a manually dialled, deterministic version
// of fakeClient for tests that must control queue order.
func oneShotClient(t *testing.T, srv *httptest.Server, name string) {
	t.Helper()
	url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
	header := dataHeader(t, srv, name)
	conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		t.Fatal(err)
	}
	go answerOne(t, conn)
}

// midBodyServer registers a session whose queue holds a mid-body-dying
// connection ahead of a live one-shot client.
func midBodyServer(t *testing.T) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	sess, err := reg.Register("midbody", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.QueueData(context.Background(), &midBodyConn{}) {
		t.Fatal("queueing mid-body conn failed")
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := newDataTestServer(mux, reg)
	t.Cleanup(srv.Close)
	oneShotClient(t, srv, "midbody")
	return srv
}

// A data connection dying mid-body must not be retried: the request body
// is partially consumed, and every retry would resend a truncated body
// and burn through the client's whole connection pool in a tight loop.
func TestServeDoesNotRetryConsumedBody(t *testing.T) {
	srv := midBodyServer(t)

	// 256 KB forces several bufio flushes, so the mid-body failure lands
	// after the body reader was touched.
	body := strings.NewReader(strings.Repeat("x", 256<<10))
	req, _ := http.NewRequest("POST", srv.URL+"/upload", body)
	req.Host = "midbody.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (mid-body death must not be retried)", resp.StatusCode)
	}

	// The live connection queued behind the mid-body corpse must have
	// survived: a follow-up request gets a proper answer. Before the fix
	// the retry loop drained (and killed) every queued connection.
	req2, _ := http.NewRequest("GET", srv.URL+"/page", nil)
	req2.Host = "midbody.xport.sh"
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("follow-up status = %d, want 200 (queued live conn must survive)", resp2.StatusCode)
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
	srv := newDataTestServer(mux, reg)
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
