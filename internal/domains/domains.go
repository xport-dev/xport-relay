// Package domains resolves custom-domain (BYOD) ownership for the
// hosted tier: which account owns which verified domain. The relay
// polls the account server's /internal/domains endpoint and caches the
// answer; self-hosters leave the source unconfigured and BYOD stays
// disabled.
package domains

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Source maps a verified domain to its owning user ID.
type Source interface {
	Owner(domain string) (userID int64, ok bool)
}

// Map is a static Source (tests, development).
type Map map[string]int64

// Owner implements Source.
func (m Map) Owner(domain string) (int64, bool) {
	id, ok := m[strings.ToLower(strings.TrimSuffix(domain, "."))]

	return id, ok
}

// WebSource fetches the verified domain list from the account server
// and caches it for TTL. A failed refresh keeps the last good list;
// the next Owner call retries once the TTL has passed.
type WebSource struct {
	// URL is the account server's /internal/domains endpoint.
	URL string
	// Token is the shared internal bearer token.
	Token string
	// TTL is how long a fetched list is used before refreshing.
	TTL time.Duration
	// HTTPClient performs the fetch (default 5 s timeout).
	HTTPClient *http.Client
	// Now is replaceable in tests.
	Now func() time.Time

	mu       sync.Mutex
	fetched  time.Time
	byDomain map[string]int64
}

// NewWebSource returns a ready-to-use source.
func NewWebSource(url, token string, ttl time.Duration) *WebSource {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	return &WebSource{
		URL:        url,
		Token:      token,
		TTL:        ttl,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
		Now:        time.Now,
		byDomain:   map[string]int64{},
	}
}

// Owner implements Source, refreshing the list when the cache is stale.
func (s *WebSource) Owner(domain string) (int64, bool) {
	s.refresh()

	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byDomain[strings.ToLower(strings.TrimSuffix(domain, "."))]

	return id, ok
}

// refresh fetches a new list when the cache is empty or stale. Errors
// are swallowed deliberately: the last good list (or empty map) wins,
// and ownership checks stay fail-closed (unknown domain = not owned).
func (s *WebSource) refresh() {
	s.mu.Lock()
	stale := s.Now().Sub(s.fetched) >= s.TTL
	s.mu.Unlock()
	if !stale {
		return
	}

	byDomain, err := s.fetch()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetched = s.Now()
	if err != nil {
		return
	}
	s.byDomain = byDomain
}

func (s *WebSource) fetch() (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching domains: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching domains: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var payload struct {
		Domains []struct {
			Domain string `json:"domain"`
			UserID int64  `json:"user_id"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decoding domains: %w", err)
	}

	byDomain := make(map[string]int64, len(payload.Domains))
	for _, d := range payload.Domains {
		byDomain[strings.ToLower(strings.TrimSuffix(d.Domain, "."))] = d.UserID
	}

	return byDomain, nil
}
