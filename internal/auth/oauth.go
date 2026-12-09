package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
//
// Caching policy: positive answers are cached for CacheTTL. Definitive
// negatives (the endpoint answered "inactive") are cached for the shorter
// NegativeTTL. Transient failures (endpoint unreachable, non-200,
// unparseable body) are never cached and surface as ErrUnavailable so
// clients retry instead of being told their token died.
type OAuthValidator struct {
	// IntrospectURL is the endpoint tokens are POSTed to.
	IntrospectURL string
	// CacheTTL is how long a positive answer is reused.
	CacheTTL time.Duration
	// NegativeTTL is how long a definitive "inactive" answer is reused.
	NegativeTTL time.Duration
	// AllowAnonymous lets requests without a bearer token through as
	// anonymous free-tier clients.
	AllowAnonymous bool
	// HTTPClient performs the introspection requests.
	HTTPClient *http.Client
	// Log receives WARN entries for rejected tokens and introspection
	// outages (nil discards).
	Log *slog.Logger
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

// Default cache lifetimes, applied when the configuration leaves them
// at zero.
const (
	defaultCacheTTL    = 60 * time.Second
	defaultNegativeTTL = 15 * time.Second
)

// NewOAuthValidator returns a ready-to-use validator.
func NewOAuthValidator(url string, cacheTTL time.Duration) *OAuthValidator {
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	return &OAuthValidator{
		IntrospectURL: url,
		CacheTTL:      cacheTTL,
		NegativeTTL:   defaultNegativeTTL,
		// One fresh connection per introspection on purpose: a POST on a
		// silently-dropped keep-alive connection (intermediaries like
		// CDNs close idle sockets aggressively) would stall until the
		// client timeout and read as a backend outage. The cache keeps
		// this to roughly one handshake per TTL window.
		HTTPClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		},
		Now:   time.Now,
		cache: map[string]cacheEntry{},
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
	Device    *struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	} `json:"device"`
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
		if isUnavailable(verr) {
			ov.logWarn("introspection endpoint unavailable", "err", verr)
		} else {
			ov.logInfo("token rejected", "reason", unauthorizedReason(verr))
		}
		return nil, verr
	}
	return claims, nil
}

func (ov *OAuthValidator) logWarn(msg string, args ...any) {
	if ov.Log != nil {
		ov.Log.Warn(msg, args...)
	}
}

func (ov *OAuthValidator) logInfo(msg string, args ...any) {
	if ov.Log != nil {
		ov.Log.Info(msg, args...)
	}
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
	// Transient failures say nothing about the token: never cache them,
	// so the next request re-probes the endpoint.
	var eu *ErrUnauthorized
	if err != nil && !errors.As(err, &eu) {
		return
	}
	ttl := ov.CacheTTL
	if err != nil {
		ttl = ov.NegativeTTL
		if ttl <= 0 {
			ttl = defaultNegativeTTL
		}
	}
	ov.mu.Lock()
	defer ov.mu.Unlock()
	ov.cache[token] = cacheEntry{claims: claims, err: err, until: ov.Now().Add(ttl)}
}

// isUnavailable reports whether err marks a transient introspection
// failure (ErrUnavailable anywhere in the chain).
func isUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable)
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
		return nil, fmt.Errorf("%w: request: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: endpoint returned %d", ErrUnavailable, resp.StatusCode)
	}
	var ir introspectResponse
	if err := json.Unmarshal(body, &ir); err != nil {
		return nil, fmt.Errorf("%w: decoding response: %w", ErrUnavailable, err)
	}
	if !ir.Active {
		return nil, &ErrUnauthorized{Reason: "token inactive or unknown"}
	}
	claims := &Claims{
		Valid:     true,
		UserID:    ir.UserID,
		Name:      ir.Name,
		Email:     ir.Email,
		Plan:      ir.Plan,
		Scopes:    ir.Scopes,
		FixedName: ir.FixedName,
		Branding:  SanitizeBranding(ir.Branding),
	}
	if ir.Device != nil {
		claims.DeviceID = ir.Device.ID
		claims.DeviceName = ir.Device.Name
	}
	return claims, nil
}
