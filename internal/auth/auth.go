// Package auth implements bearer-token authentication for client-facing
// relay endpoints.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
)

// Claims describes an authenticated client. For token mode only Valid is
// meaningful; OAuth mode fills the identity and entitlement fields from
// the introspection response. Anonymous requests (allowed only when the
// validator opts in) carry Anonymous and the free plan.
type Claims struct {
	Valid     bool
	Anonymous bool
	UserID    int64
	Name      string
	Email     string
	Plan      string
	Scopes    []string
	FixedName string
	// DeviceID and DeviceName identify the CLI/app installation when the
	// token is bound to a device (device-to-device inbox). Zero for
	// anonymous and unattached tokens.
	DeviceID   int64
	DeviceName string
	// Branding carries the account's white-label values for share
	// pages. It is nil for anonymous, free-tier and token-mode clients.
	Branding *Branding
}

// Branding carries optional white-label values for the share pages the
// client renders. Empty or invalid fields are dropped by SanitizeBranding
// before the values leave the auth package.
type Branding struct {
	Name    string `json:"name,omitempty"`
	LogoURL string `json:"logo_url,omitempty"`
	Accent  string `json:"accent,omitempty"`
}

// Validator decides whether a request may reach the relay API and what
// the client is entitled to.
type Validator interface {
	// Validate inspects the request's bearer token. It returns
	// ErrUnauthorized when the token is missing or invalid.
	Validate(r *http.Request) (*Claims, error)
}

// ErrUnauthorized is returned for missing or invalid tokens.
type ErrUnauthorized struct{ Reason string }

func (e *ErrUnauthorized) Error() string { return "unauthorized: " + e.Reason }

// ErrUnavailable marks a transient authentication failure: the validator
// could not reach the account server (or got a unusable answer), so the
// token's validity is unknown. The middleware answers 503 with
// Retry-After; clients must retry. Transient failures are never cached.
var ErrUnavailable = errors.New("authentication backend unavailable")

// unavailable matches any ErrUnavailable via errors.Is.
func unavailable(err error) bool {
	return errors.Is(err, ErrUnavailable)
}

// unauthorized matches any ErrUnauthorized via errors.As.
func unauthorizedReason(err error) string {
	var eu *ErrUnauthorized
	if errors.As(err, &eu) {
		return eu.Reason
	}
	return ""
}

// Middleware returns an http.Handler that authenticates requests with the
// validator. Missing or invalid tokens get 401 + WWW-Authenticate;
// transient backend failures get 503 + Retry-After so clients retry
// instead of treating the token as dead.
func Middleware(v Validator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := v.Validate(r)
		if err != nil {
			if unavailable(err) {
				w.Header().Set("Retry-After", "5")
				http.Error(w, `{"error":"unavailable","reason":"authentication backend unreachable"}`, http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="xport-relay"`)
			reason := unauthorizedReason(err)
			if reason == "" {
				reason = "invalid_token"
			}
			http.Error(w, `{"error":"unauthorized","reason":"`+reason+`"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
	})
}

// claimsContextKey is the context key carrying *Claims.
type claimsContextKey struct{}

// WithClaims stores claims in the context.
func WithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, c)
}

// ClaimsFrom returns the claims stored by Middleware, or nil.
func ClaimsFrom(ctx context.Context) *Claims {
	c, _ := ctx.Value(claimsContextKey{}).(*Claims)
	return c
}

// TokenValidator implements Validator for the static bearer-token mode.
// An empty token disables authentication (development only).
type TokenValidator struct {
	Token string
}

// Validate implements Validator.
func (tv *TokenValidator) Validate(r *http.Request) (*Claims, error) {
	if tv.Token == "" {
		return &Claims{Valid: true}, nil
	}
	got := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(got) < len(prefix) ||
		subtle.ConstantTimeCompare([]byte(got[:len(prefix)]), []byte(prefix)) != 1 {
		return nil, &ErrUnauthorized{Reason: "missing or malformed bearer token"}
	}
	sum := sha256.Sum256([]byte(got[len(prefix):]))
	want := sha256.Sum256([]byte(tv.Token))
	if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
		return nil, &ErrUnauthorized{Reason: "invalid token"}
	}
	return &Claims{Valid: true}, nil
}
