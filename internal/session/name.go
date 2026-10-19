package session

import (
	"fmt"
	"regexp"
)

// namePattern allows lowercase letters, digits, and hyphens — the
// character set that is safe in DNS labels and URLs.
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// reservedNames can never be registered; they are infrastructure or
// documentation subdomains of xport.sh.
var reservedNames = map[string]bool{
	"www":    true,
	"api":    true,
	"docs":   true,
	"relay":  true,
	"status": true,
	"app":    true,
}

// ValidateName checks the format of a client-requested session name.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("%w: %q (lowercase letters, digits, hyphens; max 32 chars)", ErrInvalidName, name)
	}
	if reservedNames[name] {
		return fmt.Errorf("%w: %q is reserved", ErrInvalidName, name)
	}
	return nil
}
