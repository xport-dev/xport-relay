package dataplane

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestServeCountsTransferBytes verifies that one tunneled request adds
// its relayed payload — the visitor's request body and the delivered
// response body — to the session's transfer counters.
func TestServeCountsTransferBytes(t *testing.T) {
	srv, reg := newPlaneServer(t, "counted")
	fakeClient(t, srv, "counted")

	payload := strings.Repeat("upload-payload", 100) // 1500 bytes

	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/upload", strings.NewReader(payload))
		req.Host = "counted.xport.sh"
		req.Header.Set("Content-Type", "text/plain")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusBadGateway {
			resp = r
			break
		}
		r.Body.Close()
	}
	if resp == nil {
		t.Fatal("no successful response within deadline")
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}

	sess, ok := reg.Lookup("counted")
	if !ok {
		t.Fatal("session gone")
	}
	out, in := sess.Bytes()
	if in != int64(len(payload)) {
		t.Errorf("bytes in = %d, want %d (request body)", in, len(payload))
	}
	if out != int64(len(body)) {
		t.Errorf("bytes out = %d, want %d (response body)", out, len(body))
	}
}
