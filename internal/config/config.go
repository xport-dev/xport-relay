// Package config loads the relay's YAML configuration with sane defaults.
//
// Resolution order (later wins): built-in defaults < config file <
// environment variables (XPORT_RELAY_*).
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the root of the relay's YAML configuration file.
type Config struct {
	Server  ServerConfig  `mapstructure:"server"`
	TLS     TLSConfig     `mapstructure:"tls"`
	Auth    AuthConfig    `mapstructure:"auth"`
	Logging LoggingConfig `mapstructure:"logging"`
	Limits  LimitsConfig  `mapstructure:"limits"`
	Names   NamesConfig   `mapstructure:"names"`
	Storage StorageConfig `mapstructure:"storage"`
	// Internal protects the account-facing admin API (names management).
	Internal InternalConfig `mapstructure:"internal"`
	// Domains configures the custom-domain (BYOD) ownership source.
	Domains DomainsConfig `mapstructure:"domains"`
	// TCP controls raw TCP tunnels (register mode: tcp). Disabled by
	// default; self-hosters opt in explicitly.
	TCP TCPConfig `mapstructure:"tcp"`
	// Report controls session reporting to the account server
	// (dashboard share overview/history). Disabled with an empty URL.
	Report ReportConfig `mapstructure:"report"`
	// Inbox configures the device-to-device store-and-forward inbox.
	// Enabled when storage.inbox_dir is set; AccountURL is the account
	// server the device ownership lookups call.
	Inbox InboxConfig `mapstructure:"inbox"`
	// Security controls response hardening on the public data plane.
	Security SecurityConfig `mapstructure:"security"`
}

// SecurityConfig hardens public responses on multi-tenant deployments.
// Cookie scoping stays inert for self-hosters until SharedSuffixes is
// set, even though CookieScopeDowngrade defaults to true.
type SecurityConfig struct {
	// CookieScopeDowngrade strips Domain attributes from Set-Cookie
	// response headers on SharedSuffixes hosts: a tenant backend must
	// not scope cookies to the parent domain (readable by every sibling
	// subdomain's backend). Downgraded host-only cookies keep login
	// flows working. Default true.
	CookieScopeDowngrade bool `mapstructure:"cookie_scope_downgrade"`
	// SharedSuffixes lists the multi-tenant base domains, e.g.
	// ["xport.sh", "xport.free", "xport.host"]. BYOD custom domains
	// never match and are never touched.
	SharedSuffixes []string `mapstructure:"shared_suffixes"`
}

// InboxConfig controls the device-to-device store-and-forward inbox.
type InboxConfig struct {
	// AccountURL is the account server base the device resolver calls
	// (/internal/devices/{id}). Empty derives the base from
	// auth.introspect_url.
	AccountURL string `mapstructure:"account_url"`
}

// ReportConfig controls session reporting. The reporter diffs the live
// sessions periodically and posts started/ended batches; with an empty
// URL it is inert (self-hosters opt out).
type ReportConfig struct {
	// URL is the account server's /internal/sessions endpoint.
	URL string `mapstructure:"url"`
	// Token authenticates the batches (default: internal.token).
	Token string `mapstructure:"token"`
	// Interval is the diff cadence (default 60s).
	Interval time.Duration `mapstructure:"interval"`
	// FlushEvery is the batch flush cadence (default 5s).
	FlushEvery time.Duration `mapstructure:"flush_every"`
}

// TCPConfig controls raw TCP tunnels (register mode: tcp). With Enabled
// false the relay rejects tcp registrations.
type TCPConfig struct {
	// Enabled turns the TCP listener pool on.
	Enabled bool `mapstructure:"enabled"`
	// Host is the address the TCP listeners bind (default 0.0.0.0).
	Host string `mapstructure:"host"`
	// PortMin / PortMax bound the pool of ports allocated per session
	// (defaults 12000 / 12999).
	PortMin int `mapstructure:"port_min"`
	PortMax int `mapstructure:"port_max"`
	// PublicHost is the host advertised to clients, e.g. tcp.xport.host.
	PublicHost string `mapstructure:"public_host"`
}

// DomainsConfig controls custom domains (BYOD). With an empty URL the
// relay rejects --domain registrations (feature disabled).
type DomainsConfig struct {
	// URL is the account server's /internal/domains endpoint the relay
	// polls for the verified-domain list.
	URL string `mapstructure:"url"`
	// Token overrides the bearer token (default: internal.token).
	Token string `mapstructure:"token"`
	// CacheTTL is how long the fetched list is used (default 60s).
	CacheTTL time.Duration `mapstructure:"cache_ttl"`
}

// ServerConfig controls the HTTP listener.
type ServerConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
	// PublicBase is the URL template clients are advertised, e.g.
	// "https://{name}.xport.sh". {name} is replaced by the session name.
	PublicBase string `mapstructure:"public_base"`
	// FreeBase is the URL template for anonymous and free-tier (non-
	// vanity) sessions, e.g. "https://{name}.xport.free". Empty serves
	// every tier from PublicBase (self-hosters and relays without a
	// separate free domain).
	FreeBase string `mapstructure:"free_base"`
}

// TLSConfig controls TLS termination. Empty cert/key means plain HTTP,
// which is intended for development or behind a TLS-terminating proxy.
type TLSConfig struct {
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
}

// AuthConfig controls client authentication.
type AuthConfig struct {
	// Mode selects the validation strategy: "token" (static bearer token)
	// or "oauth" (introspection against the account server).
	Mode string `mapstructure:"mode"`
	// Token is the bearer token clients must present in token mode. Empty
	// disables authentication (development only).
	Token string `mapstructure:"token"`
	// IntrospectURL is the RFC 7662-style endpoint OAuth tokens are
	// validated against in oauth mode, e.g. https://xport.dev/oauth/introspect.
	IntrospectURL string `mapstructure:"introspect_url"`
	// CacheTTL is how long introspection answers are cached (default 60s).
	CacheTTL time.Duration `mapstructure:"cache_ttl"`
	// AllowAnonymous lets requests without a token through as anonymous
	// free-tier clients (hosted free tier). Ignored in token mode.
	AllowAnonymous bool `mapstructure:"allow_anonymous"`
}

// NamesConfig controls the hosted-tier name policy (enforced only in
// oauth mode; token mode keeps full freedom).
type NamesConfig struct {
	// AnonRandomLen is the length of random names assigned to anonymous
	// clients (default 20; logged-in users keep short 5-char randoms).
	AnonRandomLen int `mapstructure:"anon_random_length"`
	// Blocked lists extra blocked words on top of the built-in
	// infrastructure/brand list (exact, case-insensitive match).
	Blocked []string `mapstructure:"blocked"`
	// FreeLimit caps reserved custom names for logged-in free users
	// (default 3). The fixed name never counts against the limit.
	// Values below zero disable custom names for the free tier entirely
	// (hosted default: custom names are a paid feature).
	FreeLimit int `mapstructure:"free_limit"`
	// ProLimit caps reserved custom names for vanity (pro/team) users
	// (default 10).
	ProLimit int `mapstructure:"pro_limit"`
}

// StorageConfig controls optional on-disk persistence.
type StorageConfig struct {
	// NamesFile is the JSON file holding reserved names. Empty keeps
	// reservations in memory only (lost on restart).
	NamesFile string `mapstructure:"names_file"`
	// InboxDir is the directory holding the device-to-device inbox
	// (metadata JSON plus encrypted blob files). Empty disables the
	// inbox endpoints.
	InboxDir string `mapstructure:"inbox_dir"`
}

// LoggingConfig controls log output.
type LoggingConfig struct {
	Level string `mapstructure:"level"`
}

// InternalConfig controls the account-facing admin API. With an empty
// token the endpoint is not mounted at all.
type InternalConfig struct {
	// Token authenticates the account website (names list/release).
	// Generate a long random value; it is a bearer secret.
	Token string `mapstructure:"token"`
}

// LimitsConfig controls session lifetimes and housekeeping.
type LimitsConfig struct {
	// SessionTTL is the default lifetime of a tunnel session.
	SessionTTL time.Duration `mapstructure:"session_ttl"`
	// MaxSessionTTL caps the lifetime pro/team clients may request;
	// longer requests are rejected.
	MaxSessionTTL time.Duration `mapstructure:"max_session_ttl"`
	// FreeMaxSessionTTL caps anonymous and free-plan sessions. Values
	// <= 0 fall back to MaxSessionTTL.
	FreeMaxSessionTTL time.Duration `mapstructure:"free_max_session_ttl"`
	// AnonMaxSessionTTL caps sessions without any account. Values <= 0
	// fall back to MaxSessionTTL.
	AnonMaxSessionTTL time.Duration `mapstructure:"anon_max_session_ttl"`
	// EnterpriseMaxSessionTTL caps enterprise-plan sessions. The
	// default is one year; values <= 0 remove the cap entirely.
	EnterpriseMaxSessionTTL time.Duration `mapstructure:"enterprise_max_session_ttl"`
	// MaxSessionsAnon caps concurrent sessions per client IP for
	// anonymous (and unknown-plan) clients. Values <= 0 mean unlimited.
	MaxSessionsAnon int `mapstructure:"max_sessions_anon"`
	// MaxSessionsFree caps concurrent sessions per account for the
	// registered free plan. Values <= 0 mean unlimited.
	MaxSessionsFree int `mapstructure:"max_sessions_free"`
	// MaxSessionsPro caps concurrent sessions per account for pro/team
	// plans. Enterprise plans are never capped. Values <= 0 mean
	// unlimited.
	MaxSessionsPro int `mapstructure:"max_sessions_pro"`
	// CleanupInterval is how often expired sessions are reaped.
	CleanupInterval time.Duration `mapstructure:"cleanup_interval"`
	// InboxTTL is how long an undelivered inbox entry lives before it
	// and its blob are reaped. The default is 24 hours.
	InboxTTL time.Duration `mapstructure:"inbox_ttl"`
	// InboxMaxFile caps a single inbox upload's declared size.
	InboxMaxFile int64 `mapstructure:"inbox_max_file"`
	// InboxMaxPending caps undelivered entries per receiving device.
	// Values <= 0 mean unlimited.
	InboxMaxPending int `mapstructure:"inbox_max_pending"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Host:       "0.0.0.0",
			Port:       8080,
			PublicBase: "https://{name}.xport.sh",
		},
		TLS:     TLSConfig{},
		Auth:    AuthConfig{Mode: "token", CacheTTL: 60 * time.Second},
		Logging: LoggingConfig{Level: "info"},
		Names: NamesConfig{
			AnonRandomLen: 20,
			FreeLimit:     3,
			ProLimit:      10,
		},
		Limits: LimitsConfig{
			SessionTTL:              24 * time.Hour,
			MaxSessionTTL:           720 * time.Hour, // 30 days, pro/team ceiling
			FreeMaxSessionTTL:       24 * time.Hour,
			AnonMaxSessionTTL:       4 * time.Hour,
			EnterpriseMaxSessionTTL: 8760 * time.Hour, // 365 days
			CleanupInterval:         time.Minute,
			InboxTTL:                24 * time.Hour,
			InboxMaxFile:            1 << 30, // 1 GiB
			InboxMaxPending:         10,
		},
		TCP: TCPConfig{
			Enabled:    false,
			Host:       "0.0.0.0",
			PortMin:    12000,
			PortMax:    12999,
			PublicHost: "localhost",
		},
		Report: ReportConfig{
			Interval:   time.Minute,
			FlushEvery: 5 * time.Second,
		},
		Security: SecurityConfig{
			CookieScopeDowngrade: true,
		},
	}
}

// ErrNoConfigFile is returned by LoadFile when the file does not exist.
var ErrNoConfigFile = errors.New("config file not found")

// Dir returns the directory holding the relay configuration.
func Dir() string {
	if dir := os.Getenv("XPORT_RELAY_CONFIG_DIR"); dir != "" {
		return dir
	}
	return "/etc/xport"
}

// Path returns the expected path of the relay configuration file.
func Path() string {
	return filepath.Join(Dir(), "relay.yaml")
}

// Load reads the config file (if present), applies defaults for anything
// not set, and returns the merged result. A missing file is not an error.
func Load() (*Config, error) {
	v := viperFor()
	v.SetConfigFile(Path())
	return load(v)
}

// LoadFile reads an explicit config file. A missing file yields
// ErrNoConfigFile.
func LoadFile(path string) (*Config, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoConfigFile
	}
	v := viperFor()
	v.SetConfigFile(path)
	return load(v)
}

func viperFor() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix("XPORT_RELAY")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	d := Default()
	v.SetDefault("server.host", d.Server.Host)
	v.SetDefault("server.port", d.Server.Port)
	v.SetDefault("server.public_base", d.Server.PublicBase)
	v.SetDefault("server.free_base", d.Server.FreeBase)
	v.SetDefault("tls.cert_file", d.TLS.CertFile)
	v.SetDefault("tls.key_file", d.TLS.KeyFile)
	v.SetDefault("auth.token", d.Auth.Token)
	v.SetDefault("auth.mode", d.Auth.Mode)
	v.SetDefault("auth.introspect_url", d.Auth.IntrospectURL)
	v.SetDefault("auth.cache_ttl", d.Auth.CacheTTL)
	v.SetDefault("auth.allow_anonymous", d.Auth.AllowAnonymous)
	v.SetDefault("logging.level", d.Logging.Level)
	v.SetDefault("names.anon_random_length", d.Names.AnonRandomLen)
	v.SetDefault("names.free_limit", d.Names.FreeLimit)
	v.SetDefault("names.pro_limit", d.Names.ProLimit)
	v.SetDefault("storage.names_file", d.Storage.NamesFile)
	v.SetDefault("storage.inbox_dir", d.Storage.InboxDir)
	v.SetDefault("limits.session_ttl", d.Limits.SessionTTL)
	v.SetDefault("limits.max_session_ttl", d.Limits.MaxSessionTTL)
	v.SetDefault("limits.cleanup_interval", d.Limits.CleanupInterval)
	v.SetDefault("limits.inbox_ttl", d.Limits.InboxTTL)
	v.SetDefault("limits.inbox_max_file", d.Limits.InboxMaxFile)
	v.SetDefault("limits.inbox_max_pending", d.Limits.InboxMaxPending)
	v.SetDefault("tcp.enabled", d.TCP.Enabled)
	v.SetDefault("tcp.host", d.TCP.Host)
	v.SetDefault("tcp.port_min", d.TCP.PortMin)
	v.SetDefault("tcp.port_max", d.TCP.PortMax)
	v.SetDefault("tcp.public_host", d.TCP.PublicHost)
	v.SetDefault("report.url", d.Report.URL)
	v.SetDefault("inbox.account_url", d.Inbox.AccountURL)
	v.SetDefault("report.token", d.Report.Token)
	v.SetDefault("report.interval", d.Report.Interval)
	v.SetDefault("report.flush_every", d.Report.FlushEvery)
	v.SetDefault("security.cookie_scope_downgrade", d.Security.CookieScopeDowngrade)
	v.SetDefault("security.shared_suffixes", d.Security.SharedSuffixes)
	return v
}

func load(v *viper.Viper) (*Config, error) {
	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if errors.As(err, &notFound) || errors.Is(err, os.ErrNotExist) {
			// No config file: defaults + env only.
		} else {
			return nil, fmt.Errorf("reading config: %w", err)
		}
	}
	cfg := Default()
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	return cfg, nil
}
