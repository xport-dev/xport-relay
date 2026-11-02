package auth

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

const (
	maxBrandNameLen = 40
	maxLogoURLLen   = 300
)

var (
	hexColorRe   = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	oklchColorRe = regexp.MustCompile(`^oklch\([0-9.]+ [0-9.]+ [0-9.]+\)$`)
)

// SanitizeBranding validates and normalizes white-label values received
// from an introspection response. Invalid fields are dropped (an empty
// accent simply renders the default look); a branding block with no
// usable field at all returns nil. The relay applies this before the
// values are forwarded to clients, so a compromised or misconfigured
// account server cannot inject markup into share pages.
func SanitizeBranding(b *Branding) *Branding {
	if b == nil {
		return nil
	}
	out := &Branding{
		Name:    sanitizeBrandName(b.Name),
		LogoURL: sanitizeLogoURL(b.LogoURL),
		Accent:  sanitizeAccent(b.Accent),
	}
	if out.Name == "" && out.LogoURL == "" && out.Accent == "" {
		return nil
	}
	return out
}

func sanitizeBrandName(s string) string {
	s = strings.TrimSpace(stripControl(s))
	r := []rune(s)
	if len(r) > maxBrandNameLen {
		s = string(r[:maxBrandNameLen])
	}
	return s
}

func sanitizeLogoURL(s string) string {
	if len(s) > maxLogoURLLen || strings.ContainsAny(s, " \t\r\n\"'\\<>") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return ""
	}
	return s
}

func sanitizeAccent(s string) string {
	s = strings.TrimSpace(s)
	if hexColorRe.MatchString(s) || oklchColorRe.MatchString(s) {
		return s
	}
	return ""
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
