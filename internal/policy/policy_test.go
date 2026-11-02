package policy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mustParse(t *testing.T, json string) *Policy {
	t.Helper()
	p, err := Parse([]byte(json))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func newRequest(t *testing.T, method, path string, headers map[string]string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, "http://demo.xport.sh"+path, nil)
	r.RemoteAddr = "198.51.100.7:1234"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func runReq(t *testing.T, p *Policy, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	handled := p.RunRequest(w, r, func(string, ...any) {})
	if handled != (w.Code != http.StatusOK) {
		t.Fatalf("handled=%v code=%d", handled, w.Code)
	}
	return w
}

func TestDenyWithExpression(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"name": "no-admin",
			"expressions": ["req.Method == 'GET' && req.URL.Path.startsWith('/admin')"],
			"actions": [{"type": "deny", "config": {"status_code": 403, "body": "nope"}}]
		}]
	}`)

	// Matching request is denied.
	w := runReq(t, p, newRequest(t, "GET", "/admin/users", nil))
	if w.Code != 403 || w.Body.String() != "nope" {
		t.Fatalf("deny = %d %q", w.Code, w.Body.String())
	}
	// Wrong method passes through (handled=false → 200 from recorder default... ensure not stopped).
	rec := httptest.NewRecorder()
	if p.RunRequest(rec, newRequest(t, "POST", "/admin/users", nil), nil) {
		t.Fatal("POST must not be denied")
	}
	// Other path passes through.
	if p.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/public", nil), nil) {
		t.Fatal("other path must not be denied")
	}
}

func TestExpressionVariables(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["req.Headers['X-Key'][0] == 'sesame' && conn.ClientIP.startsWith('198.51.')"],
			"actions": [{"type": "deny"}]
		}]
	}`)

	if !p.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/", map[string]string{"X-Key": "sesame"}), nil) {
		t.Fatal("matching header + IP must be denied")
	}
	rec := httptest.NewRecorder()
	if p.RunRequest(rec, newRequest(t, "GET", "/", map[string]string{"X-Key": "wrong"}), nil) {
		t.Fatal("wrong header must pass")
	}
}

func TestIPRestrictions(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["req.URL.Path.startsWith('/internal')"],
			"actions": [{"type": "ip_restrictions", "config": {"allow": ["203.0.113.0/24"]}}]
		}]
	}`)

	// Outside the allow list.
	if !p.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/internal/x", nil), nil) {
		t.Fatal("outside allow list must be denied")
	}
	// Inside: spoof the resolved IP via X-Forwarded-For.
	r := newRequest(t, "GET", "/internal/x", map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if p.RunRequest(httptest.NewRecorder(), r, nil) {
		t.Fatal("inside allow list must pass")
	}
	// Deny list wins over allow.
	p2 := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["true"],
			"actions": [{"type": "ip_restrictions", "config": {"allow": ["0.0.0.0/0"], "deny": ["198.51.100.0/24"]}}]
		}]
	}`)
	if !p2.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/", nil), nil) {
		t.Fatal("deny list must win")
	}
}

func TestBasicAuth(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["req.URL.Path.startsWith('/admin')"],
			"actions": [{"type": "basic_auth", "config": {"username": "root", "password": "s3cret", "realm": "ops"}}]
		}]
	}`)

	// No credentials → 401 challenge.
	w := runReq(t, p, newRequest(t, "GET", "/admin", nil))
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `realm="ops"`) {
		t.Fatalf("challenge = %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	// Wrong credentials → 401.
	r := newRequest(t, "GET", "/admin", map[string]string{"Authorization": "Basic " + base64Of("root:wrong")})
	if !p.RunRequest(httptest.NewRecorder(), r, nil) {
		t.Fatal("wrong credentials must be challenged")
	}
	// Right credentials → pass.
	r = newRequest(t, "GET", "/admin", map[string]string{"Authorization": "Basic " + base64Of("root:s3cret")})
	if p.RunRequest(httptest.NewRecorder(), r, nil) {
		t.Fatal("valid credentials must pass")
	}
}

func TestRateLimit(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["req.URL.Path == '/api'"],
			"actions": [{"type": "rate_limit", "config": {"capacity": 2, "rate": "1m"}}]
		}]
	}`)

	denied := 0
	for i := 0; i < 4; i++ {
		if p.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/api", nil), nil) {
			denied++
		}
	}
	if denied != 2 {
		t.Fatalf("capacity 2: got %d denied, want 2", denied)
	}
	// Other paths are not limited.
	if p.RunRequest(httptest.NewRecorder(), newRequest(t, "GET", "/elsewhere", nil), nil) {
		t.Fatal("other path must not be rate limited")
	}
}

func TestRedirect(t *testing.T) {
	p := mustParse(t, `{
		"on_http_request": [{
			"expressions": ["req.URL.Path == '/old'"],
			"actions": [{"type": "redirect", "config": {"url": "https://example.com/new", "status_code": 308}}]
		}]
	}`)
	w := runReq(t, p, newRequest(t, "GET", "/old", nil))
	if w.Code != 308 || w.Header().Get("Location") != "https://example.com/new" {
		t.Fatalf("redirect = %d → %q", w.Code, w.Header().Get("Location"))
	}
}

func TestResponsePhaseHeaders(t *testing.T) {
	p := mustParse(t, `{
		"on_http_response": [{
			"expressions": ["res.StatusCode >= 200 && res.StatusCode < 300"],
			"actions": [
				{"type": "add_headers", "config": {"headers": {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}}},
				{"type": "remove_headers", "config": {"headers": ["Server"]}}
			]
		}]
	}`)

	r := newRequest(t, "GET", "/", nil)
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"nginx"}, "Content-Type": []string{"text/plain"}},
		Body:       http.NoBody,
	}
	p.RunResponse(resp, r, nil)
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers not set: %v", resp.Header)
	}
	if resp.Header.Get("Server") != "" {
		t.Fatal("Server header must be removed")
	}

	// Error responses skip the rule.
	errResp := &http.Response{StatusCode: 500, Header: http.Header{}, Body: http.NoBody}
	p.RunResponse(errResp, r, nil)
	if errResp.Header.Get("X-Frame-Options") != "" {
		t.Fatal("rule must not fire on 500")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	bad := []string{
		`{"on_http_request": [{"expressions": ["req.Method =="], "actions": [{"type": "deny"}]}]}`,
		`{"on_http_request": [{"expressions": ["1 + 1"], "actions": [{"type": "deny"}]}]}`,
		`{"on_http_request": [{"expressions": ["true"], "actions": [{"type": "nonsense"}]}]}`,
		`{"on_http_request": [{"expressions": ["res.StatusCode == 200"], "actions": [{"type": "deny"}]}]}`,
		`{"on_http_request": [{"expressions": ["true"], "actions": [{"type": "redirect", "config": {"url": "javascript:alert(1)"}}]}]}`,
		`{"on_http_request": [{"expressions": ["true"], "actions": [{"type": "basic_auth", "config": {"username": "u"}}]}]}`,
		`{"on_http_request": [{"expressions": ["true"], "actions": [{"type": "rate_limit", "config": {"capacity": -1, "rate": "1m"}}]}]}`,
	}
	for i, js := range bad {
		if _, err := Parse([]byte(js)); err == nil {
			t.Errorf("case %d must fail: %s", i, js)
		}
	}
}

func TestParseLimits(t *testing.T) {
	// Oversized policy.
	if _, err := Parse(make([]byte, MaxBytes+1)); err == nil {
		t.Fatal("oversized policy must fail")
	}
	// Too many rules.
	var sb strings.Builder
	sb.WriteString(`{"on_http_request":[`)
	for i := 0; i <= MaxRules; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"expressions":["true"],"actions":[{"type":"deny"}]}`)
	}
	sb.WriteString(`]}`)
	if _, err := Parse([]byte(sb.String())); err == nil {
		t.Fatal("too many rules must fail")
	}
	// Empty policy parses to nil (no-op).
	p, err := Parse([]byte(`{"on_http_request":[]}`))
	if err != nil || p != nil {
		t.Fatalf("empty policy = %v, %v", p, err)
	}
}

func TestClientIPPrecedence(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	if got := ClientIP(r); got != "10.0.0.1" {
		t.Fatalf("RemoteAddr fallback = %q", got)
	}
	r.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
	if got := ClientIP(r); got != "203.0.113.5" {
		t.Fatalf("XFF first hop = %q", got)
	}
	r.Header.Set("CF-Connecting-IP", "198.51.100.9")
	if got := ClientIP(r); got != "198.51.100.9" {
		t.Fatalf("CF header wins = %q", got)
	}
}
