package dataplane

import (
	"net/http"
	"strings"
)

// Security configures response hardening on the public data plane. The
// zero value disables everything; the server wires it from the relay's
// security.* config keys.
type Security struct {
	// CookieScopeDowngrade strips Domain attributes from Set-Cookie
	// response headers on shared multi-tenant suffixes. A tenant's
	// backend must not be able to scope a cookie to the parent domain
	// (e.g. Domain=.xport.sh): every sibling subdomain's backend would
	// receive it. Downgrading to a host-only cookie keeps login flows
	// working while closing the cross-tenant leak.
	CookieScopeDowngrade bool
	// SharedSuffixes lists the multi-tenant base domains the downgrade
	// applies to, e.g. ["xport.sh", "xport.free"]. BYOD custom domains
	// never match and are left untouched.
	SharedSuffixes []string
}

// applies reports whether the response to r needs cookie hardening.
func (s Security) applies(r *http.Request) bool {
	if !s.CookieScopeDowngrade || len(s.SharedSuffixes) == 0 {
		return false
	}
	return isSharedHost(r.Host, s.SharedSuffixes)
}

// isSharedHost reports whether hostport is a subdomain of one of the
// shared suffixes. The suffix itself (the apex) is not multi-tenant and
// does not match.
func isSharedHost(hostport string, suffixes []string) bool {
	host := hostport
	if strings.HasPrefix(host, "[") {
		return false // IPv6 literal
	}
	if i := strings.LastIndex(host, ":"); i > -1 && strings.Count(host, ":") == 1 {
		host = host[:i]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, suffix := range suffixes {
		suffix = strings.TrimSuffix(strings.ToLower(suffix), ".")
		if host != suffix && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// hardenResponse mutates resp in place: on shared multi-tenant hosts,
// every Set-Cookie loses its Domain attribute (host-only downgrade).
func (s Security) hardenResponse(hostport string, resp *http.Response) {
	if !s.CookieScopeDowngrade || len(s.SharedSuffixes) == 0 || !isSharedHost(hostport, s.SharedSuffixes) {
		return
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	resp.Header.Del("Set-Cookie")
	for _, c := range cookies {
		resp.Header.Add("Set-Cookie", stripCookieDomain(c))
	}
}

// stripCookieDomain removes the Domain attribute from one Set-Cookie
// value, keeping every other attribute. The split respects double
// quotes: a quoted cookie value may itself contain ';'.
func stripCookieDomain(cookie string) string {
	parts := splitCookieParts(cookie)
	kept := parts[:0]
	for _, p := range parts {
		key, _, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(key), "domain") {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, "; ")
}

// splitCookieParts splits a Set-Cookie value on ';' outside quotes.
func splitCookieParts(cookie string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for _, r := range cookie {
		switch {
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ';' && !inQuote:
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts
}
