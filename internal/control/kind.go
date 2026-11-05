package control

import "strings"

// maxKindLen caps the share-kind token a client may attach to a session:
// it only selects a dashboard badge, so a short whitelist-shaped word is
// plenty.
const maxKindLen = 16

// sanitizeKind makes a client-supplied share kind safe to store and
// render: lowercase, alphanumerics and dashes only, capped. Returns ""
// for values with no usable content — the dashboard then falls back to
// the protocol mode (http → tunnel, tcp).
func sanitizeKind(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		}
		return -1
	}, s)
	if len(s) > maxKindLen {
		s = s[:maxKindLen]
	}
	return strings.Trim(s, "-")
}
