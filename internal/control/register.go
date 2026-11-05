// Registration handling for the control plane: entitlement checks
// (name policy, custom domains, TCP gating) and the registry call.
package control

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"xport.dev/relay/internal/auth"
	"xport.dev/relay/internal/names"
	"xport.dev/relay/internal/policy"
	"xport.dev/relay/internal/session"
)

// register validates the session mode and its HTTP-only companions,
// resolves the name entitlement through the policy (which may reject,
// pick the user's fixed name, or shorten/lengthen the random
// assignment), verifies custom-domain ownership, and then registers the
// session.
func (h *Handler) register(r *http.Request, reg registerMsg, ttl time.Duration) (*session.Session, error) {
	mode, err := h.checkMode(auth.ClaimsFrom(r.Context()), reg)
	if err != nil {
		return nil, err
	}
	domain, err := h.claimDomain(auth.ClaimsFrom(r.Context()), reg.Domain)
	if err != nil {
		return nil, err
	}
	pol, err := policy.Parse(reg.Policy)
	if err != nil {
		return nil, err
	}
	dec, err := h.policy.Decide(auth.ClaimsFrom(r.Context()), reg.Name)
	if err != nil {
		return nil, err
	}
	sess, err := h.registry.Register(dec.Name, reg.Target, reg.Password, ttl, h.defaultTTL, dec.RandomLen, domain, pol)
	if err != nil {
		return nil, err
	}
	// Mode must be stamped under the registry lock: the session is
	// already visible to the reporter's Snapshot goroutine.
	h.registry.Update(sess.Name, func(s *session.Session) { s.Mode = mode })
	if label := sanitizeLabel(reg.Label); label != "" {
		h.registry.Update(sess.Name, func(s *session.Session) { s.Label = label })
	}
	if kind := sanitizeKind(reg.Kind); kind != "" {
		h.registry.Update(sess.Name, func(s *session.Session) { s.Kind = kind })
	}
	return sess, nil
}

// checkMode validates the requested session mode and the HTTP-only
// fields that must not accompany a TCP session. Token-mode relays
// (claims without identity) offer TCP freely — self-hosting decides for
// itself; hosted relays (oauth identities) gate TCP behind the paid
// entitlement.
func (h *Handler) checkMode(claims *auth.Claims, reg registerMsg) (string, error) {
	mode := reg.Mode
	if mode == "" {
		mode = session.ModeHTTP
	}
	if mode != session.ModeHTTP && mode != session.ModeTCP {
		return "", fmt.Errorf(`invalid "mode" %q (http or tcp)`, reg.Mode)
	}
	if mode != session.ModeTCP {
		return mode, nil
	}
	if reg.Domain != "" || reg.Password != "" || len(reg.Policy) > 0 {
		return "", fmt.Errorf(`"domain", "password" and "policy" are not supported for tcp sessions`)
	}
	if h.tcp == nil {
		return "", fmt.Errorf("tcp tunnels are not available on this relay")
	}
	if _, _, err := net.SplitHostPort(reg.Target); err != nil {
		return "", fmt.Errorf(`invalid "target" %q for tcp (want host:port)`, reg.Target)
	}
	if claims != nil && (claims.Anonymous || claims.UserID != 0) && !names.HasVanity(claims) {
		return "", fmt.Errorf("tcp tunnels require a Pro or Team plan (https://xport.dev/pricing)")
	}
	return mode, nil
}

var domainFormat = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)

// claimDomain validates a requested custom domain and proves the
// authenticated client owns it. An empty request yields "". Anonymous
// clients and relays without a domains source cannot use BYOD.
func (h *Handler) claimDomain(claims *auth.Claims, domain string) (string, error) {
	if domain == "" {
		return "", nil
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if !domainFormat.MatchString(domain) {
		return "", fmt.Errorf("invalid domain %q (e.g. share.acme.com)", domain)
	}
	if claims == nil || claims.Anonymous || claims.UserID == 0 {
		return "", fmt.Errorf("custom domains require `xport login`")
	}
	if h.domains == nil {
		return "", fmt.Errorf("custom domains are not available on this relay")
	}
	owner, ok := h.domains.Owner(domain)
	if !ok || owner != claims.UserID {
		return "", fmt.Errorf("domain %s is not verified for your account (add it in the dashboard first)", domain)
	}
	return domain, nil
}
