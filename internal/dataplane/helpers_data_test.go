package dataplane

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"xport.dev/relay/internal/session"
)

// testRegistries maps a test server's URL to the registry behind it, so
// fake clients can look up the data token a real client would have
// received in its "registered" reply.
var testRegistries sync.Map // string -> *session.Registry

// newDataTestServer starts h and remembers reg for dataHeader.
func newDataTestServer(h http.Handler, reg *session.Registry) *httptest.Server {
	srv := httptest.NewServer(h)
	testRegistries.Store(srv.URL, reg)
	return srv
}

// dataHeader builds the /v1/data handshake headers for session name on
// srv, including the session's data token.
func dataHeader(t *testing.T, srv *httptest.Server, name string) http.Header {
	t.Helper()
	h := http.Header{"X-Session-Name": {name}}
	v, ok := testRegistries.Load(srv.URL)
	if !ok {
		return h
	}
	if sess, ok := v.(*session.Registry).Lookup(name); ok {
		h.Set("X-Data-Token", sess.DataToken)
	}
	return h
}
