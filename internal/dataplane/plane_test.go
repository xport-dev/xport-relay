package dataplane

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/wsio"
)

// newPlaneServer builds a Plane on a real registry with one registered
// session, served by httptest.
func newPlaneServer(t *testing.T, name string) (*httptest.Server, *session.Registry) {
	t.Helper()
	reg := session.NewRegistry()
	if _, err := reg.Register(name, "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, reg
}

// fakeClient stands in for the xport CLI on the data channel: it keeps
// reconnecting and answers every tunneled request with a canned
// response, one request per connection.
func fakeClient(t *testing.T, srv *httptest.Server, name string) {
	t.Helper()
	go func() {
		for t.Context().Err() == nil {
			url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
			header := http.Header{"X-Session-Name": {name}}
			conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
			if err != nil {
				return
			}
			answerOne(t, conn)
		}
	}()
}

func answerOne(t *testing.T, conn *websocket.Conn) {
	stream := wsio.NewStream(t.Context(), conn)
	// Protocol: the relay sends the request first, we answer — same
	// order as the real xport client.
	req, err := http.ReadRequest(bufio.NewReader(stream))
	if err != nil {
		conn.Close(websocket.StatusAbnormalClosure, "read failed")
		return
	}
	defer req.Body.Close()

	body := "hello through the tunnel (path=" + req.URL.Path + ")"
	_, _ = fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
	conn.Close(websocket.StatusNormalClosure, "one-shot done")
}

func publicGet(t *testing.T, srv *httptest.Server, host, path string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestTunnelRoundTrip(t *testing.T) {
	srv, _ := newPlaneServer(t, "demo")
	fakeClient(t, srv, "demo")

	// Retry briefly: the first attempt may race the fake client queueing
	// its data connection.
	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/hello", nil)
		req.Host = "demo.xport.sh"
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusBadGateway {
			resp = r
			break
		}
		r.Body.Close()
		time.Sleep(50 * time.Millisecond)
	}
	if resp == nil {
		t.Fatal("tunnel never answered (persistent 502)")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(got), "path=/hello") {
		t.Errorf("body = %q, want it to contain the tunneled path", got)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain" {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestUnknownSession404(t *testing.T) {
	srv, _ := newPlaneServer(t, "demo")
	resp := publicGet(t, srv, "nope.xport.sh", "/")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestDataMissingSessionName(t *testing.T) {
	srv, _ := newPlaneServer(t, "demo")
	url := srv.URL + "/v1/data"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestDataUnknownSession(t *testing.T) {
	srv, _ := newPlaneServer(t, "demo")
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/data", nil)
	req.Header.Set("X-Session-Name", "ghost")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestPasswordProtectedSession(t *testing.T) {
	reg := session.NewRegistry()
	if _, err := reg.Register("locked", "http://localhost:3000", "s3cret", time.Hour, time.Hour, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	newReq := func(user, pass string) *http.Request {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		req.Host = "locked.xport.sh"
		if pass != "" || user != "" {
			req.SetBasicAuth(user, pass)
		}
		return req
	}

	resp, err := http.DefaultClient.Do(newReq("", ""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no credentials: status = %d, want 401", resp.StatusCode)
	}

	resp, err = http.DefaultClient.Do(newReq("x", "wrong"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: status = %d, want 401", resp.StatusCode)
	}

	// Correct password passes the auth gate; with no data connection the
	// request then waits for acquireTimeout, so use a short client timeout
	// and accept "still waiting" (error) as proof auth passed.
	client := &http.Client{Timeout: 300 * time.Millisecond}
	resp, err = client.Do(newReq("any-user", "s3cret"))
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			t.Errorf("correct password got 401")
		}
	}
}

func TestHostLabel(t *testing.T) {
	tests := map[string]string{
		"demo.xport.sh":      "demo",
		"k7fz2.xport.sh:443": "k7fz2",
		"DEMO.XPORT.SH":      "demo",
		"localhost:8080":     "localhost",
		"onlylabel":          "onlylabel",
		"a.b.c.d":            "a",
		// IPv6 literals are not tunnel hosts: empty label, 404 path.
		"[::1]:8080":  "",
		"[::1]":       "",
		"::1":         "",
		"2001:db8::1": "",
	}
	for in, want := range tests {
		if got := hostLabel(in); got != want {
			t.Errorf("hostLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// newDomainPlaneServer registers a session with a custom domain.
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
	srv := httptest.NewServer(mux)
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
	srv := httptest.NewServer(mux)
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
