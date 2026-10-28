package dataplane

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/wsio"
)

// Tests for the hardening of the public data plane: IPv6 host handling,
// the bounded data-queue wait, and hop-by-hop header stripping.

func TestIPv6HostGets404(t *testing.T) {
	srv, _ := newPlaneServer(t, "demo")
	resp := publicGet(t, srv, "2001:db8::1", "/")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for raw IPv6 host", resp.StatusCode)
	}
}

func TestDataQueueWaitBounded(t *testing.T) {
	prev := queueWaitTimeout
	queueWaitTimeout = 150 * time.Millisecond
	t.Cleanup(func() { queueWaitTimeout = prev })

	srv, reg := newPlaneServer(t, "demo")

	// Fill the pending queue completely with inert connections that just
	// sit (real parked WebSockets would need a polite close handshake the
	// test would have to serve).
	sess, ok := reg.Lookup("demo")
	if !ok {
		t.Fatal("demo session missing")
	}
	for range 32 {
		if !sess.QueueData(context.Background(), fakeDataConn{}) {
			t.Fatal("queue unexpectedly full while filling")
		}
	}

	// The oversubscribed connection must be turned away after
	// queueWaitTimeout — previously it blocked forever (goroutine leak).
	url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
	header := http.Header{"X-Session-Name": {"demo"}}
	conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "test done")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err = conn.Read(ctx)
	var closeErr websocket.CloseError
	if !errors.As(err, &closeErr) {
		t.Fatalf("expected a server close frame, got %v", err)
	}
	if closeErr.Code != websocket.StatusTryAgainLater {
		t.Errorf("close code = %v, want TryAgainLater", closeErr.Code)
	}
}

// fakeDataConn is an inert session.DataConn for queue-filling tests.
type fakeDataConn struct{}

func (fakeDataConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (fakeDataConn) Write(p []byte) (int, error) { return len(p), nil }
func (fakeDataConn) Close() error                { return nil }

func TestResponseHopByHopHeadersStripped(t *testing.T) {
	srv, _ := newPlaneServer(t, "hop")
	url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
	header := http.Header{"X-Session-Name": {"hop"}}

	// One-shot data connection answering with hop-by-hop headers mixed
	// into an ordinary one.
	go func() {
		conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
		if err != nil {
			return
		}
		stream := wsio.NewStream(t.Context(), conn)
		if _, err := http.ReadRequest(bufio.NewReader(stream)); err != nil {
			return
		}
		fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nTrailer: X-End\r\nUpgrade: websocket\r\nProxy-Authenticate: Basic\r\nX-Custom: keepme\r\n\r\nhi")
		conn.Close(websocket.StatusNormalClosure, "one-shot done")
	}()

	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		req.Host = "hop.xport.sh"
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

	for _, h := range []string{"Connection", "Keep-Alive", "TE", "Trailer", "Upgrade", "Proxy-Authenticate"} {
		if got := resp.Header.Get(h); got != "" {
			t.Errorf("hop-by-hop header %q leaked to public client: %q", h, got)
		}
	}
	if got := resp.Header.Get("X-Custom"); got != "keepme" {
		t.Errorf("X-Custom = %q, want keepme (ordinary headers must survive)", got)
	}
}
