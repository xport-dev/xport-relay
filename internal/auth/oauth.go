package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OAuthValidator implements Validator for `auth.mode: oauth`. Tokens are
// validated against an RFC 7662-style introspection endpoint (the account
// website) with a short-lived in-memory cache to keep register latency
// low and the account server quiet. When AllowAnonymous is set, requests
// without a bearer token pass as anonymous free-tier clients — that is
// what keeps `xport 3000` working without `xport login` on the hosted
// free tier.
type OAuthValidator struct {
	// IntrospectURL is the endpoint tokens are POSTed to.
	IntrospectURL string
	// CacheTTL is how long a positive (or negative) answer is reused.
	CacheTTL time.Duration
	// AllowAnonymous lets requests without a bearer token through as
	// anonymous free-tier clients.
	AllowAnonymous bool
	// HTTPClient performs the introspection requests.
	HTTPClient *http.Client
	// Now is replaceable in tests.
	Now func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	claims *Claims
	err    error
	until  time.Time
}

// NewOAuthValidator returns a ready-to-use validator.
func NewOAuthValidator(url string, cacheTTL time.Duration) *OAuthValidator {
	if cacheTTL <= 0 {
		cacheTTL = 60 * time.Second
	}
	return &OAuthValidator{
		IntrospectURL: url,
		CacheTTL:      cacheTTL,
		HTTPClient:    &http.Client{Timeout: 10 * time.Second},
		Now:           time.Now,
		cache:         map[string]cacheEntry{},
	}
}

// introspectResponse mirrors the JSON body returned by the account
// server's introspection endpoint.
type introspectResponse struct {
	Active    bool      `json:"active"`
	UserID    int64     `json:"user_id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Plan      string    `json:"plan"`
	Scopes    []string  `json:"scopes"`
	FixedName string    `json:"fixed_name"`
	Branding  *Branding `json:"branding"`
}

// Validate implements Validator.
func (ov *OAuthValidator) Validate(r *http.Request) (*Claims, error) {
	token, err := bearerToken(r)
	if err != nil {
		if ov.AllowAnonymous {
			return &Claims{Valid: true, Anonymous: true, Plan: "free"}, nil
		}
		return nil, err
	}
	if claims, hit := ov.lookup(token); hit {
		if claims.err != nil {
			return nil, claims.err
		}
		return claims.claims, nil
	}
	claims, verr := ov.introspect(r.Context(), token)
	ov.store(token, claims, verr)
	if verr != nil {
		return nil, verr
	}
	return claims, nil
}

func bearerToken(r *http.Request) (string, error) {
	got := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(got) < len(prefix) || !strings.HasPrefix(got, prefix) {
		return "", &ErrUnauthorized{Reason: "missing or malformed bearer token"}
	}
	return got[len(prefix):], nil
}

func (ov *OAuthValidator) lookup(token string) (cacheEntry, bool) {
	ov.mu.Lock()
	defer ov.mu.Unlock()
	e, ok := ov.cache[token]
	if !ok || ov.Now().After(e.until) {
		delete(ov.cache, token)
		return cacheEntry{}, false
	}
	return e, true
}

func (ov *OAuthValidator) store(token string, claims *Claims, err error) {
	ov.mu.Lock()
	defer ov.mu.Unlock()
	ov.cache[token] = cacheEntry{claims: claims, err: err, until: ov.Now().Add(ov.CacheTTL)}
}

func (ov *OAuthValidator) introspect(ctx context.Context, token string) (*Claims, error) {
	form := strings.NewReader("token=" + token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ov.IntrospectURL, form)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := ov.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspection request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, &ErrUnauthorized{Reason: "introspection endpoint error"}
	}
	var ir introspectResponse
	if err := json.Unmarshal(body, &ir); err != nil {
		return nil, fmt.Errorf("decoding introspection response: %w", err)
	}
	if !ir.Active {
		return nil, &ErrUnauthorized{Reason: "token inactive or unknown"}
	}
	return &Claims{
		Valid:     true,
		UserID:    ir.UserID,
		Name:      ir.Name,
		Email:     ir.Email,
		Plan:      ir.Plan,
		Scopes:    ir.Scopes,
		FixedName: ir.FixedName,
		Branding:  SanitizeBranding(ir.Branding),
	}, nil
}
