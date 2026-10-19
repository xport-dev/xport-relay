// Package auth implements bearer-token authentication for client-facing
// relay endpoints.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
)

// Middleware returns an http.Handler that requires the configured bearer
// token. An empty token disables authentication and passes everything
// through (intended for development only).
func Middleware(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if len(got) < len(prefix) ||
			subtle.ConstantTimeCompare([]byte(got[:len(prefix)]), []byte(prefix)) != 1 {
			reject(w)
			return
		}
		sum := sha256.Sum256([]byte(got[len(prefix):]))
		if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			reject(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func reject(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="xport-relay"`)
	http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
}
