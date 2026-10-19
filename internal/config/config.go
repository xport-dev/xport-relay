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

	"github.com/spf13/viper"
)

// Config is the root of the relay's YAML configuration file.
type Config struct {
	Server  ServerConfig  `mapstructure:"server"`
	TLS     TLSConfig     `mapstructure:"tls"`
	Auth    AuthConfig    `mapstructure:"auth"`
	Logging LoggingConfig `mapstructure:"logging"`
}

// ServerConfig controls the HTTP listener.
type ServerConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
}

// TLSConfig controls TLS termination. Empty cert/key means plain HTTP,
// which is intended for development or behind a TLS-terminating proxy.
type TLSConfig struct {
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
}

// AuthConfig controls client authentication.
type AuthConfig struct {
	// Token is the bearer token clients must present. Empty disables
	// authentication (development only).
	Token string `mapstructure:"token"`
}

// LoggingConfig controls log output.
type LoggingConfig struct {
	Level string `mapstructure:"level"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Host: "0.0.0.0",
			Port: 8080,
		},
		TLS:     TLSConfig{},
		Auth:    AuthConfig{},
		Logging: LoggingConfig{Level: "info"},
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
	v.SetDefault("tls.cert_file", d.TLS.CertFile)
	v.SetDefault("tls.key_file", d.TLS.KeyFile)
	v.SetDefault("auth.token", d.Auth.Token)
	v.SetDefault("logging.level", d.Logging.Level)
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
