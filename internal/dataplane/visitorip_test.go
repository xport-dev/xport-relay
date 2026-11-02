// Visitor metadata: the relay must tell the tunnel target who is
// actually visiting (X-Forwarded-For / X-Real-IP), resolved through the
// trusted edge like the traffic policy's conn.ClientIP.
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

	"xport.dev/relay/internal/wsio"
)

// captureClient answers one tunneled request, echoing the visitor
// headers back in the response body.
func captureClient(t *testing.T, srv *httptest.Server, name string) {
	t.Helper()
	go func() {
		for t.Context().Err() == nil {
			url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
			header := http.Header{"X-Session-Name": {name}}
			conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
			if err != nil {
				return
			}
			answerCaptured(t, conn)
		}
	}()
}

func answerCaptured(t *testing.T, conn *websocket.Conn) {
	stream := wsio.NewStream(t.Context(), conn)
	req, err := http.ReadRequest(bufio.NewReader(stream))
	if err != nil {
		conn.Close(websocket.StatusAbnormalClosure, "read failed")
		return
	}
	defer req.Body.Close()

	body := fmt.Sprintf("xff=%s xri=%s", req.Header.Get("X-Forwarded-For"), req.Header.Get("X-Real-IP"))
	_, _ = fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
	conn.Close(websocket.StatusNormalClosure, "one-shot done")
}

func TestVisitorIPHeadersReachTarget(t *testing.T) {
	srv, _ := newPlaneServer(t, "whoami")
	captureClient(t, srv, "whoami")

	ask := func(set func(*http.Request)) string {
		t.Helper()
		var last string
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
			req.Host = "whoami.xport.sh"
			set(req)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return string(got)
			}
			last = string(got)
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("tunnel never answered: %s", last)
		return ""
	}

	// First X-Forwarded-For entry wins (no CF header present).
	got := ask(func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1") })
	if !strings.Contains(got, "xff=203.0.113.7") || !strings.Contains(got, "xri=203.0.113.7") {
		t.Errorf("resolved visitor = %q, want 203.0.113.7", got)
	}

	// CF-Connecting-IP beats a spoofed X-Forwarded-For (hosted edge).
	got = ask(func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "198.51.100.9")
		r.Header.Set("X-Forwarded-For", "6.6.6.6")
	})
	if !strings.Contains(got, "xff=198.51.100.9") || !strings.Contains(got, "xri=198.51.100.9") {
		t.Errorf("CF visitor = %q, want 198.51.100.9", got)
	}

	// No headers at all: the direct peer (loopback in tests) is reported.
	got = ask(func(r *http.Request) {})
	if !strings.Contains(got, "xff=127.0.0.1") {
		t.Errorf("peer visitor = %q, want 127.0.0.1", got)
	}
}
