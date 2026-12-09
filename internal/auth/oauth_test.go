package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// introspectServer fakes the account server's introspection endpoint.
// active decides whether tokens are reported active; it counts calls so
// tests can assert caching.
type introspectServer struct {
	*httptest.Server
	calls  atomic.Int32
	active bool
	body   map[string]any
}

func newIntrospectServer(t *testing.T, active bool) *introspectServer {
	t.Helper()
	is := &introspectServer{active: active}
	is.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.calls.Add(1)
		if err := r.ParseForm(); err != nil || r.PostForm.Get("token") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		body := map[string]any{
			"active":     is.active,
			"user_id":    7,
			"name":       "Sascha",
			"email":      "s@example.com",
			"plan":       "pro",
			"scopes":     []string{"vanity"},
			"fixed_name": "sascha",
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(is.Close)
	return is
}

func authRequest(t *testing.T, srv *httptest.Server, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestOAuthActiveToken(t *testing.T) {
	is := newIntrospectServer(t, true)
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "good-token")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if got := is.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1", got)
	}
}

func TestOAuthInactiveTokenRejected(t *testing.T) {
	is := newIntrospectServer(t, false)
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "bad-token")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate header")
	}
}

func TestOAuthMissingTokenRejected(t *testing.T) {
	is := newIntrospectServer(t, true)
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if got := is.calls.Load(); got != 0 {
		t.Fatalf("introspection calls = %d, want 0 (no token sent)", got)
	}
}

func TestOAuthCache(t *testing.T) {
	is := newIntrospectServer(t, true)
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), okHandler()))
	defer srv.Close()

	for i := 0; i < 5; i++ {
		resp := authRequest(t, srv, "cached-token")
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("request %d: status = %d", i, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	if got := is.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1 (cached)", got)
	}
}

func TestOAuthCacheExpiry(t *testing.T) {
	is := newIntrospectServer(t, true)
	ov := NewOAuthValidator(is.URL, 50*time.Millisecond)
	srv := httptest.NewServer(Middleware(ov, okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	time.Sleep(60 * time.Millisecond)
	resp = authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	if got := is.calls.Load(); got != 2 {
		t.Fatalf("introspection calls = %d, want 2 (cache expired)", got)
	}
}

func TestClaimsReachHandler(t *testing.T) {
	is := newIntrospectServer(t, true)
	seen := make(chan *Claims, 1)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- ClaimsFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), next))
	defer srv.Close()

	resp := authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	claims := <-seen
	if claims == nil || claims.UserID != 7 || claims.Plan != "pro" ||
		claims.FixedName != "sascha" || len(claims.Scopes) != 1 {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestNewOAuthValidatorDefaults(t *testing.T) {
	ov := NewOAuthValidator("https://xport.dev/oauth/introspect", 0)
	if ov.CacheTTL != 60*time.Second {
		t.Fatalf("CacheTTL = %s, want 60s", ov.CacheTTL)
	}
	if ov.NegativeTTL != 15*time.Second {
		t.Fatalf("NegativeTTL = %s, want 15s", ov.NegativeTTL)
	}
	if ov.HTTPClient == nil || ov.Now == nil {
		t.Fatal("HTTPClient/Now must be initialized")
	}
	// Keep-alives must stay disabled: a POST on a silently dropped idle
	// connection stalls until the client timeout and looks exactly like
	// an introspection outage (which is what this transport prevents).
	tr, ok := ov.HTTPClient.Transport.(*http.Transport)
	if !ok || !tr.DisableKeepAlives {
		t.Fatal("introspection client must not reuse connections")
	}
}

func TestAnonymousAllowedWhenEnabled(t *testing.T) {
	is := newIntrospectServer(t, true)
	ov := NewOAuthValidator(is.URL, time.Minute)
	ov.AllowAnonymous = true
	seen := make(chan *Claims, 1)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- ClaimsFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(Middleware(ov, next))
	defer srv.Close()

	resp := authRequest(t, srv, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	claims := <-seen
	if claims == nil || !claims.Anonymous || !claims.Valid || claims.Plan != "free" {
		t.Fatalf("claims = %+v, want anonymous free", claims)
	}
	if got := is.calls.Load(); got != 0 {
		t.Fatalf("introspection calls = %d, want 0 for anonymous", got)
	}
}

func TestAnonymousRejectedWhenDisabled(t *testing.T) {
	is := newIntrospectServer(t, true)
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

// flipServer serves introspection answers controlled by the test: status
// is the HTTP status to return, active the "active" flag inside a 200
// body. Both are plain values so tests can flip them between requests.
type flipServer struct {
	*httptest.Server
	calls  atomic.Int32
	status int
	active bool
}

func newFlipServer(t *testing.T, status int, active bool) *flipServer {
	t.Helper()
	fs := &flipServer{status: status, active: active}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.calls.Add(1)
		if fs.status != http.StatusOK {
			w.WriteHeader(fs.status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"active": fs.active})
	}))
	t.Cleanup(fs.Close)
	return fs
}

func TestTransientFailureIs503AndNotCached(t *testing.T) {
	fs := newFlipServer(t, http.StatusBadGateway, false)
	ov := NewOAuthValidator(fs.URL, time.Minute)
	srv := httptest.NewServer(Middleware(ov, okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "tok")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	_ = resp.Body.Close()

	// Same token again while the endpoint is still down: not answered
	// from cache, the endpoint is re-probed.
	resp = authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	if got := fs.calls.Load(); got != 2 {
		t.Fatalf("introspection calls = %d, want 2 (transient failures are never cached)", got)
	}

	// Endpoint recovers: the very next request succeeds.
	fs.status = http.StatusOK
	fs.active = true
	resp = authRequest(t, srv, "tok")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("after recovery: status = %d, want 204", resp.StatusCode)
	}
}

func TestInactiveAnswerCachedForNegativeTTL(t *testing.T) {
	fs := newFlipServer(t, http.StatusOK, false)
	ov := NewOAuthValidator(fs.URL, time.Minute)
	ov.NegativeTTL = 50 * time.Millisecond
	srv := httptest.NewServer(Middleware(ov, okHandler()))
	defer srv.Close()

	resp := authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}

	// Token activates within the negative window: still rejected from
	// cache (a revoked token must not flap back on one probe).
	fs.active = true
	resp = authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("within negative window: status = %d, want 401", resp.StatusCode)
	}
	if got := fs.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1 (negative cached)", got)
	}

	// After the (short) negative TTL the next request re-probes.
	time.Sleep(60 * time.Millisecond)
	resp = authRequest(t, srv, "tok")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("after negative TTL: status = %d, want 204", resp.StatusCode)
	}
	if got := fs.calls.Load(); got != 2 {
		t.Fatalf("introspection calls = %d, want 2", got)
	}
}

func TestPositiveAnswersStillCacheForCacheTTL(t *testing.T) {
	fs := newFlipServer(t, http.StatusOK, true)
	ov := NewOAuthValidator(fs.URL, time.Minute)
	ov.NegativeTTL = time.Millisecond // must not shorten positive caching
	srv := httptest.NewServer(Middleware(ov, okHandler()))
	defer srv.Close()

	for i := 0; i < 3; i++ {
		resp := authRequest(t, srv, "tok")
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("request %d: status = %d", i, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	if got := fs.calls.Load(); got != 1 {
		t.Fatalf("introspection calls = %d, want 1 (positive cached for CacheTTL)", got)
	}
}

func TestDeviceClaimsReachHandler(t *testing.T) {
	is := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":  true,
			"user_id": 7,
			"plan":    "pro",
			"device": map[string]any{
				"id":         42,
				"name":       "MacBook Pro",
				"public_key": "abc",
			},
		})
	}))
	defer is.Close()

	seen := make(chan *Claims, 1)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- ClaimsFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(Middleware(NewOAuthValidator(is.URL, time.Minute), next))
	defer srv.Close()

	resp := authRequest(t, srv, "tok")
	_ = resp.Body.Close()
	claims := <-seen
	if claims == nil || claims.DeviceID != 42 || claims.DeviceName != "MacBook Pro" {
		t.Fatalf("device claims = %+v", claims)
	}
}
