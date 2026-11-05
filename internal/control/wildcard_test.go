// Wildcard BYOD: a session claims a concrete host covered by a
// verified wildcard domain.
package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/domains"
	"xport.dev/relay/internal/session"
)

// wildcardServer serves the control handler with a fixed pro identity
// and the given domains source.
func wildcardServer(t *testing.T, src domains.Source, claims *auth.Claims) *httptest.Server {
	t.Helper()
	reg := session.NewRegistry()
	h := New(reg, time.Hour, 24*time.Hour, 24*time.Hour, 24*time.Hour, 8760*time.Hour, "https://{name}.xport.sh", "", nil, src, nil, SessionLimits{}, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), claims)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDomainClaimViaWildcard(t *testing.T) {
	src := domains.Map{"*.acme.com": 42}
	pro := &auth.Claims{Valid: true, UserID: 42, Plan: "pro"}

	cases := []struct {
		name   string
		domain string
		wantOK bool
	}{
		{"single-level claim", "demo.acme.com", true},
		{"multi-level claim", "foo.bar.acme.com", true},
		{"deep claim", "a.b.c.acme.com", true},
		{"foreign apex", "acme.com", false},
		{"foreign tree", "demo.other.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := wildcardServer(t, src, pro)
			got := registerDomain(t, srv, tc.domain)
			if tc.wantOK {
				if got["type"] != msgRegistered {
					t.Fatalf("reply = %v, want registered", got)
				}
				if url, _ := got["url"].(string); url != "https://"+tc.domain {
					t.Errorf("url = %v, want https://%s", got["url"], tc.domain)
				}
				return
			}
			if got["type"] != msgError {
				t.Errorf("reply = %v, want error", got)
			}
		})
	}
}

func TestDomainClaimWildcardWrongOwner(t *testing.T) {
	src := domains.Map{"*.acme.com": 99}
	stranger := &auth.Claims{Valid: true, UserID: 42, Plan: "pro"}
	srv := wildcardServer(t, src, stranger)

	got := registerDomain(t, srv, "demo.acme.com")
	if got["type"] != msgError || !strings.Contains(got["error"].(string), "not verified") {
		t.Errorf("reply = %v, want not-verified error", got)
	}
}
