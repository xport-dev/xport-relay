package dataplane

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"xport.dev/relay/internal/session"
	"xport.dev/relay/internal/wsio"
)

func TestStripCookieDomain(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   string
		domain bool // whether a Domain attribute was present
	}{
		{"parent domain dropped", "session=abc; Domain=.xport.sh; Path=/", "session=abc; Path=/", true},
		{"no leading dot", "session=abc; Domain=xport.sh; HttpOnly", "session=abc; HttpOnly", true},
		{"uppercase attr", "session=abc; DOMAIN=.xport.sh", "session=abc", true},
		{"spaces around equals", "session=abc; Domain = .xport.sh", "session=abc", true},
		{"no domain untouched", "session=abc; Path=/; HttpOnly; SameSite=Lax", "session=abc; Path=/; HttpOnly; SameSite=Lax", false},
		{"quoted value with semicolon", `ticket="a;b"; Domain=.xport.sh; Path=/`, `ticket="a;b"; Path=/`, true},
		{"foreign domain dropped too", "session=abc; Domain=other.example", "session=abc", true},
		{"bare cookie", "session=abc", "session=abc", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripCookieDomain(tc.in)
			if got != tc.want {
				t.Errorf("stripCookieDomain(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestIsSharedHost(t *testing.T) {
	suffixes := []string{"xport.sh", "xport.free"}
	for host, want := range map[string]bool{
		"demo.xport.sh":          true,
		"DEMO.XPORT.SH":          true,
		"a.b.xport.sh":           true, // deeper levels are still tenants
		"demo.xport.sh:443":      true,
		"demo.xport.sh.":         true, // trailing dot FQDN
		"demo.xport.free":        true,
		"xport.sh":               false, // apex is not a tenant session
		"notxport.sh":            false,
		"share.acme.com":         false, // BYOD never matches
		"xport.sh.evil.com":      false,
		"localhost:8080":         false,
		"2001:db8::1":            false,
		"[2001:db8::1]:8080":     false,
	} {
		if got := isSharedHost(host, suffixes); got != want {
			t.Errorf("isSharedHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// newSecPlaneServer builds a public-endpoint test server with cookie
// hardening enabled for the given suffixes; domain optionally registers
// a BYOD session served from that exact host.
func newSecPlaneServer(t *testing.T, sec Security, domain string) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	if _, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, domain, nil); err != nil {
		t.Fatal(err)
	}
	plane := New(reg, nil, sec)
	mux := http.NewServeMux()
	mux.Handle("/v1/data", http.HandlerFunc(plane.DataHandler))
	mux.Handle("/", http.HandlerFunc(plane.PublicHandler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// answerOnce stands in for the xport CLI: answers the next tunneled
// request with the given raw response bytes, then disconnects.
func answerOnce(t *testing.T, srv *httptest.Server, name, rawResponse string) {
	t.Helper()
	go func() {
		url := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/data"
		header := http.Header{"X-Session-Name": {name}}
		conn, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPHeader: header})
		if err != nil {
			return
		}
		stream := wsio.NewStream(t.Context(), conn)
		if _, err := http.ReadRequest(bufio.NewReader(stream)); err != nil {
			return
		}
		fmt.Fprint(stream, rawResponse)
		conn.Close(websocket.StatusNormalClosure, "one-shot done")
	}()
}

func getWithHost(t *testing.T, srv *httptest.Server, host string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestSetCookieDomainStrippedOnSharedSuffix(t *testing.T) {
	srv := newSecPlaneServer(t, Security{
		CookieScopeDowngrade: true,
		SharedSuffixes:       []string{"xport.sh", "xport.free"},
	}, "")
	answerOnce(t, srv, "demo", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: session=abc; Domain=.xport.sh; Path=/\r\nSet-Cookie: hostonly=1; HttpOnly\r\n\r\nhi")

	resp := getWithHost(t, srv, "demo.xport.sh")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("Set-Cookie count = %d, want 2: %v", len(cookies), cookies)
	}
	if got := cookies[0]; got != "session=abc; Path=/" {
		t.Errorf("scoped cookie = %q, want Domain stripped", got)
	}
	if got := cookies[1]; got != "hostonly=1; HttpOnly" {
		t.Errorf("host-only cookie = %q, want untouched", got)
	}
}

func TestSetCookieLeftAloneOnBYOD(t *testing.T) {
	srv := newSecPlaneServer(t, Security{
		CookieScopeDowngrade: true,
		SharedSuffixes:       []string{"xport.sh"},
	}, "share.acme.com")
	answerOnce(t, srv, "demo", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: session=abc; Domain=acme.com\r\n\r\nhi")

	resp := getWithHost(t, srv, "share.acme.com")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Set-Cookie"); got != "session=abc; Domain=acme.com" {
		t.Errorf("BYOD Set-Cookie = %q, want untouched", got)
	}
}

func TestSetCookieLeftAloneWhenDisabled(t *testing.T) {
	srv := newSecPlaneServer(t, Security{}, "") // hardening off
	answerOnce(t, srv, "demo", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: session=abc; Domain=.xport.sh\r\n\r\nhi")

	resp := getWithHost(t, srv, "demo.xport.sh")
	if got := resp.Header.Get("Set-Cookie"); got != "session=abc; Domain=.xport.sh" {
		t.Errorf("disabled hardening changed Set-Cookie: %q", got)
	}
}
