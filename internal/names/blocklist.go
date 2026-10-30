package names

import "strings"

// builtInBlocked is the always-on blocked-word list: infrastructure
// subdomains plus brand/phishing protection. session.ValidateName has a
// smaller infrastructure list that applies to every mode; this list
// extends it for the hosted (oauth) tier. Matching is exact and
// case-insensitive (requested names are lowercase by format anyway).
var builtInBlocked = []string{
	// account / auth surface
	"login", "logout", "signup", "signin", "register", "auth", "oauth",
	"account", "accounts", "id", "my", "me", "user", "users", "profile",
	// product surface
	"dashboard", "app", "web", "www", "api", "docs", "relay", "status",
	"download", "downloads", "install", "update", "changelog", "blog",
	// admin / money / trust
	"admin", "administrator", "panel", "portal", "root", "support",
	"helpdesk", "help", "security", "secure", "billing", "bill", "pay",
	"payment", "payments", "paywall", "checkout", "store", "shop",
	"invoice", "pro", "plus", "premium", "enterprise", "team", "teams",
	// brand & phishing bait
	"xport", "hostatlas", "akyros", "paypal", "apple", "google",
	"microsoft", "meta", "facebook", "amazon", "cloudflare", "github",
	"gitlab", "stripe", "visa", "mastercard", "bank", "wallet",
	// infra leftovers
	"mail", "email", "smtp", "imap", "pop", "ns1", "ns2", "ftp", "sftp",
	"ssh", "git", "cdn", "static", "assets", "media", "img", "images",
	"dev", "staging", "test", "testing", "beta", "alpha", "localhost",
}

// BlockedSet folds the built-in list and the configured extras into a
// lowercase lookup set.
func BlockedSet(extra []string) map[string]bool {
	set := make(map[string]bool, len(builtInBlocked)+len(extra))
	for _, w := range builtInBlocked {
		set[strings.ToLower(w)] = true
	}
	for _, w := range extra {
		if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
			set[w] = true
		}
	}
	return set
}
