package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Device is the account-side record the relay needs to authorize an
// upload: who owns the device and which key the sender wrapped for.
type Device struct {
	ID     int64
	UserID int64
}

// ErrDeviceNotFound marks a definitive "no such device" answer.
var ErrDeviceNotFound = errors.New("device not found")

// ErrResolverUnavailable marks a transient lookup failure (account
// server unreachable); uploads must retry rather than fail the token.
var ErrResolverUnavailable = errors.New("device lookup unavailable")

// Resolver maps a device id to its account owner.
type Resolver interface {
	Resolve(ctx context.Context, id int64) (*Device, error)
}

// Map is a static Resolver (tests, development).
type Map map[int64]Device

// Resolve implements Resolver.
func (m Map) Resolve(_ context.Context, id int64) (*Device, error) {
	if d, ok := m[id]; ok {
		d := d
		return &d, nil
	}
	return nil, ErrDeviceNotFound
}

// WebResolver asks the account server's /internal/devices/{id} endpoint
// and caches positive answers briefly. A definitive 404 is not cached;
// transport failures surface as ErrResolverUnavailable.
type WebResolver struct {
	// URL is the account server base (e.g. https://app.xport.dev).
	URL string
	// Token is the shared internal bearer token.
	Token string
	// TTL caches successful lookups.
	TTL time.Duration
	// HTTPClient performs the fetch (5 s timeout when nil).
	HTTPClient *http.Client
	// Now is replaceable in tests.
	Now func() time.Time

	mu      sync.Mutex
	cached  map[int64]cachedDevice
	fetched time.Time
}

type cachedDevice struct {
	dev *Device
}

// NewWebResolver returns a ready-to-use resolver.
func NewWebResolver(url, token string, ttl time.Duration) *WebResolver {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &WebResolver{
		URL:   url,
		Token: token,
		TTL:   ttl,
		Now:   time.Now,
		cached: map[int64]cachedDevice{},
	}
}

// Resolve implements Resolver.
func (w *WebResolver) Resolve(ctx context.Context, id int64) (*Device, error) {
	if d, ok := w.lookup(id); ok {
		return d, nil
	}

	dev, err := w.fetch(ctx, id)
	if err != nil {
		return nil, err
	}
	w.store(id, dev)
	return dev, nil
}

func (w *WebResolver) lookup(id int64) (*Device, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if d, ok := w.cached[id]; ok && w.Now().Before(w.fetched.Add(w.TTL)) {
		return d.dev, true
	}
	return nil, false
}

func (w *WebResolver) store(id int64, dev *Device) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Drop the cache wholesale once it outlives the TTL so stale entries
	// do not accumulate across quiet periods.
	if w.Now().After(w.fetched.Add(w.TTL)) {
		w.cached = map[int64]cachedDevice{}
	}
	w.cached[id] = cachedDevice{dev: dev}
	w.fetched = w.Now()
}

func (w *WebResolver) fetch(ctx context.Context, id int64) (*Device, error) {
	client := w.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/internal/devices/%d", w.URL, id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+w.Token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrResolverUnavailable, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-till-EOF closes

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrResolverUnavailable, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var out struct {
			ID     int64 `json:"id"`
			UserID int64 `json:"user_id"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("%w: bad device payload", ErrResolverUnavailable)
		}
		return &Device{ID: out.ID, UserID: out.UserID}, nil
	case http.StatusNotFound:
		return nil, ErrDeviceNotFound
	default:
		return nil, fmt.Errorf("%w: account server answered %d", ErrResolverUnavailable, resp.StatusCode)
	}
}
