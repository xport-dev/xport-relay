package names

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"xport.dev/relay/internal/auth"
)

// Default limits and lengths, applied when the configuration leaves
// them at zero.
const (
	DefaultAnonRandomLen = 20
	DefaultFreeLimit     = 3
	DefaultProLimit      = 10
	defaultRandomLen     = 5 // legacy short randoms (token mode, authed users)
)

// Decision is the outcome of a name-policy check.
type Decision struct {
	// Name is the effective requested name; empty means the registry
	// must assign a random name of RandomLen characters.
	Name      string
	RandomLen int
}

// Policy decides which session names a client may register. A nil or
// identity-less policy context (token mode) opts out of all enforcement.
type Policy struct {
	Store         Store
	Blocked       map[string]bool
	AnonRandomLen int // random name length for anonymous clients
	FreeLimit     int // custom-name limit, free+login tier
	ProLimit      int // custom-name limit, vanity (pro/team) tier
}

// Policy errors surfaced to the client via the control channel.
var (
	ErrAnonymousCustomName    = errors.New("custom names require an account — run `xport login` (free) or upgrade to a paid plan")
	ErrCustomNamesRequirePaid = errors.New("custom names require a Pro or Team plan — free accounts get random names")
	ErrNameBlocked            = errors.New("name is blocked")
	ErrNameOwned              = errors.New("name is reserved by another account")
	ErrLimitReached           = errors.New("name limit reached for your plan")
)

// scopeVanity is the introspection scope granting paid name features.
const scopeVanity = "vanity"

// Decide resolves the effective name for a register request. claims is
// the authenticated identity from the request context; requested is the
// client-supplied name ("" = no preference).
func (p *Policy) Decide(claims *auth.Claims, requested string) (Decision, error) {
	if p.enforced(claims) {
		return p.decide(claims, requested)
	}
	// Legacy mode (token mode / unauthenticated relay): full freedom,
	// nothing persisted.
	return Decision{Name: requested, RandomLen: defaultRandomLen}, nil
}

// enforced reports whether policy enforcement applies to these claims.
// Token mode returns claims with neither Anonymous nor UserID — that is
// the opt-out signal for self-hosters.
func (p *Policy) enforced(claims *auth.Claims) bool {
	return claims != nil && (claims.Anonymous || claims.UserID != 0)
}

func (p *Policy) decide(c *auth.Claims, requested string) (Decision, error) {
	if c.Anonymous {
		if requested == "" {
			return Decision{RandomLen: p.anonRandomLen()}, nil
		}
		if p.Blocked[requested] {
			return Decision{}, fmt.Errorf("%w: %q", ErrNameBlocked, requested)
		}
		if !randomShape(requested, p.anonRandomLen()) {
			return Decision{}, ErrAnonymousCustomName
		}
		// Random-shape names are ephemeral random assignments, not custom
		// names: a recovering session re-proposes its own name. The
		// registry rejects it when a live session still holds it.
		return Decision{Name: requested, RandomLen: p.anonRandomLen()}, nil
	}

	if requested == "" {
		if c.FixedName != "" && p.claim(c, c.FixedName, KindFixed) == nil {
			return Decision{Name: c.FixedName}, nil
		}
		return Decision{RandomLen: defaultRandomLen}, nil
	}

	if p.Blocked[requested] {
		return Decision{}, fmt.Errorf("%w: %q", ErrNameBlocked, requested)
	}
	// Random-shape names are ephemeral random assignments, not custom
	// names: session recovery re-proposes the previously assigned name.
	// They bypass the paid-name gate, never count against the custom-name
	// limit, and cannot snatch a name another account reserved.
	if randomShape(requested, defaultRandomLen) {
		if e, ok := p.Store.Owner(requested); ok && e.UserID != c.UserID {
			return Decision{}, fmt.Errorf("%w: %q", ErrNameOwned, requested)
		}
		return Decision{Name: requested}, nil
	}
	// free_limit below zero disables custom names for the free tier
	// entirely (hosted default): free accounts keep random names, custom
	// names are a paid feature. Vanity-tier claims are unaffected.
	if !hasVanity(c) && p.freeLimit() < 0 {
		return Decision{}, ErrCustomNamesRequirePaid
	}
	if err := p.claim(c, requested, KindCustom); err != nil {
		return Decision{}, err
	}
	return Decision{Name: requested}, nil
}

// randomShape reports whether name has exactly the shape the registry's
// random-name generator produces: n lowercase alphanumerics from its
// reduced alphabet. Such names are reclaimable random assignments, never
// treated as (paid) custom names.
func randomShape(name string, n int) bool {
	if len(name) != n {
		return false
	}
	for _, ch := range name {
		if !strings.ContainsRune(randomAlphabet, ch) {
			return false
		}
	}
	return true
}

// randomAlphabet mirrors the registry's random-name alphabet. Kept as a
// literal (not imported) so the policy package stays store-agnostic.
const randomAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// claim reserves name for c when free. Re-claiming one's own name is a
// no-op; the fixed name never counts against the custom limit.
func (p *Policy) claim(c *auth.Claims, name, kind string) error {
	if e, ok := p.Store.Owner(name); ok {
		if e.UserID == c.UserID {
			return nil
		}
		return fmt.Errorf("%w: %q", ErrNameOwned, name)
	}
	if kind == KindCustom {
		// Enterprise carries no name cap at all.
		if c.Plan != "enterprise" {
			limit := p.freeLimit()
			if hasVanity(c) {
				limit = p.proLimit()
			}
			if p.Store.CountFor(c.UserID) >= limit {
				return fmt.Errorf("%w (limit %d)", ErrLimitReached, limit)
			}
		}
	}
	return p.Store.Reserve(Entry{Name: name, UserID: c.UserID, Kind: kind})
}

func hasVanity(c *auth.Claims) bool {
	return slices.Contains(c.Scopes, scopeVanity) || c.Plan == "pro" || c.Plan == "team" || c.Plan == "enterprise"
}

// HasVanity reports whether c carries a paid (pro/team/enterprise/vanity)
// entitlement. TCP tunnels and other paid features gate on it; token-mode
// claims (neither Anonymous nor UserID) are not entitled by design.
func HasVanity(c *auth.Claims) bool {
	return hasVanity(c)
}

func (p *Policy) anonRandomLen() int {
	if p.AnonRandomLen > 0 {
		return p.AnonRandomLen
	}
	return DefaultAnonRandomLen
}

func (p *Policy) freeLimit() int {
	if p.FreeLimit != 0 {
		return p.FreeLimit
	}
	return DefaultFreeLimit
}

func (p *Policy) proLimit() int {
	if p.ProLimit > 0 {
		return p.ProLimit
	}
	return DefaultProLimit
}
