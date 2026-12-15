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

// A connection the keepalive reaped while it stood in the queue must be
// drawn as an instant errConnDead (and drained by the retry loop), never
// written to: the corpse fails fast and the visitor is served on a fresh
// connection.
func TestReapedStandingConnIsDrained(t *testing.T) {
	reg := session.NewRegistry()
	sess, err := reg.Register("reaped", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	corpse := &standingConn{DataConn: deadConn{}}
	corpse.dead.Store(true)
	if !sess.QueueData(context.Background(), corpse) {
		t.Fatal("queueing corpse failed")
	}

	plane := New(reg, nil)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	fakeClient(t, srv, "reaped")

	req, _ := http.NewRequest("GET", srv.URL+"/page", nil)
	req.Host = "reaped.xport.sh"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 (reaped conn must be skipped)", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "hello through the tunnel") {
		t.Errorf("body = %q", body)
	}
}

// The keepalive must mark a connection dead and close it when pings stop
// being answered — the relay-side half of corpse detection.
func TestPingLoopReapsUnresponsiveConn(t *testing.T) {
	oldInterval, oldTimeout := dataPingInterval, dataPingTimeout
	dataPingInterval = 10 * time.Millisecond
	dataPingTimeout = 60 * time.Millisecond
	t.Cleanup(func() { dataPingInterval, dataPingTimeout = oldInterval, oldTimeout })

	// Server accepts but never reads, so pings are never answered.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		<-r.Context().Done()
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+strings.TrimPrefix(srv.URL, "http://"), nil)
	if err != nil {
		t.Fatal(err)
	}

	standing := &standingConn{DataConn: deadConn{}}
	plane := New(session.NewRegistry(), nil)
	go plane.pingLoop(ctx, conn, standing)

	deadline := time.After(5 * time.Second)
	for !standing.Dead() {
		select {
		case <-deadline:
			t.Fatal("connection was not reaped despite unanswered pings")
		case <-time.After(10 * time.Millisecond):
		}
	}

	// The reaped connection is closed: further writes must fail.
	if err := conn.Ping(context.Background()); err == nil {
		t.Fatal("ping on reaped connection succeeded, want closed conn")
	}
}

// dispatch must retire a connection's keepalive once a request acquires
// it: pinging a busy connection is wasted work and races the request.
func TestDispatchStopsPingAndSkipsDead(t *testing.T) {
	plane := New(session.NewRegistry(), nil)
	stopped := false
	sc := &standingConn{
		DataConn: deadConn{},
		stopPing: func() { stopped = true },
	}

	if err := plane.dispatch(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), sc, &session.Session{}); !errors.Is(err, errConnDead) {
		t.Fatalf("dead conn: err = %v, want errConnDead", err)
	}
	if !stopped {
		t.Fatal("dispatch did not stop the keepalive")
	}
}
