package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDefaultsWhenNoFile(t *testing.T) {
	t.Setenv("XPORT_RELAY_CONFIG_DIR", t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Host != "0.0.0.0" {
		t.Errorf("Server.Host = %q", cfg.Server.Host)
	}
	if cfg.Server.Port != 8080 {
		t.Errorf("Server.Port = %d", cfg.Server.Port)
	}
	if cfg.Auth.Token != "" {
		t.Errorf("Auth.Token = %q, want empty", cfg.Auth.Token)
	}
	if cfg.Logging.Level != "info" {
		t.Errorf("Logging.Level = %q", cfg.Logging.Level)
	}
	if cfg.Limits.SessionTTL != 24*time.Hour {
		t.Errorf("Limits.SessionTTL = %v, want 24h", cfg.Limits.SessionTTL)
	}
	if cfg.Limits.MaxSessionTTL != 720*time.Hour {
		t.Errorf("Limits.MaxSessionTTL = %v, want 720h (30 days)", cfg.Limits.MaxSessionTTL)
	}
	if cfg.Limits.FreeMaxSessionTTL != 24*time.Hour {
		t.Errorf("Limits.FreeMaxSessionTTL = %v, want 24h", cfg.Limits.FreeMaxSessionTTL)
	}
	if cfg.Limits.AnonMaxSessionTTL != 4*time.Hour {
		t.Errorf("Limits.AnonMaxSessionTTL = %v, want 4h", cfg.Limits.AnonMaxSessionTTL)
	}
	if cfg.Limits.EnterpriseMaxSessionTTL != 8760*time.Hour {
		t.Errorf("Limits.EnterpriseMaxSessionTTL = %v, want 8760h (365 days)", cfg.Limits.EnterpriseMaxSessionTTL)
	}
	if !cfg.Security.CookieScopeDowngrade {
		t.Error("Security.CookieScopeDowngrade = false, want true by default")
	}
	if len(cfg.Security.SharedSuffixes) != 0 {
		t.Errorf("Security.SharedSuffixes = %v, want empty by default (self-hosters opt in)", cfg.Security.SharedSuffixes)
	}
}

func TestLoadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.yaml")
	content := `
server:
  host: 127.0.0.1
  port: 9090
tls:
  cert_file: /etc/xport/tls.crt
  key_file: /etc/xport/tls.key
auth:
  token: test-token
logging:
  level: debug
limits:
  max_session_ttl: 12h
  max_sessions_anon: 1
  max_sessions_free: 5
  max_sessions_pro: 20
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("Server.Port = %d, want 9090", cfg.Server.Port)
	}
	if cfg.TLS.CertFile != "/etc/xport/tls.crt" {
		t.Errorf("TLS.CertFile = %q", cfg.TLS.CertFile)
	}
	if cfg.Auth.Token != "test-token" {
		t.Errorf("Auth.Token = %q", cfg.Auth.Token)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("Logging.Level = %q", cfg.Logging.Level)
	}
	if cfg.Limits.MaxSessionTTL != 12*time.Hour {
		t.Errorf("Limits.MaxSessionTTL = %v, want 12h", cfg.Limits.MaxSessionTTL)
	}
	if cfg.Limits.MaxSessionsAnon != 1 {
		t.Errorf("Limits.MaxSessionsAnon = %d, want 1", cfg.Limits.MaxSessionsAnon)
	}
	if cfg.Limits.MaxSessionsFree != 5 {
		t.Errorf("Limits.MaxSessionsFree = %d, want 5", cfg.Limits.MaxSessionsFree)
	}
	if cfg.Limits.MaxSessionsPro != 20 {
		t.Errorf("Limits.MaxSessionsPro = %d, want 20", cfg.Limits.MaxSessionsPro)
	}
}

func TestLoadFileMissing(t *testing.T) {
	_, err := LoadFile(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != ErrNoConfigFile {
		t.Errorf("err = %v, want ErrNoConfigFile", err)
	}
}

func TestEnvOverridesDefault(t *testing.T) {
	t.Setenv("XPORT_RELAY_CONFIG_DIR", t.TempDir())
	t.Setenv("XPORT_RELAY_SERVER_PORT", "1234")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 1234 {
		t.Errorf("Server.Port = %d, want 1234 from env", cfg.Server.Port)
	}
}

func TestLoadFileInvalidYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.yaml")
	if err := os.WriteFile(path, []byte("server: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Error("expected error for invalid YAML, got nil")
	}
}
