// Package config loads and validates ThreatPanel's runtime configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from Go duration strings such as "5m".
type Duration time.Duration

// Std returns the standard library duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// UnmarshalYAML parses "5m", "90m", "24h", etc.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("duración inválida")
	}
	if node.Tag == "!!int" {
		return fmt.Errorf("la duración debe incluir unidad (ejemplo: 5m, 24h)")
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil {
		return fmt.Errorf("duración inválida %q: %w", node.Value, err)
	}
	if parsed <= 0 {
		return fmt.Errorf("la duración debe ser positiva: %q", node.Value)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML renders the duration as a readable string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Config is the complete effective configuration.
type Config struct {
	Server  ServerConfig  `yaml:"server"`
	Auth    AuthConfig    `yaml:"auth"`
	Storage StorageConfig `yaml:"storage"`
	Sources SourcesConfig `yaml:"sources"`
}

type ServerConfig struct {
	Listen string `yaml:"listen"`
}

type AuthConfig struct {
	Password      string `yaml:"password"`
	SessionSecret string `yaml:"session_secret"`
}

type StorageConfig struct {
	Path             string `yaml:"path"`
	RetentionDays    int    `yaml:"retention_days"`
	RawRetentionDays int    `yaml:"raw_retention_days"`
}

// ToggleConfig controls whether a source is enabled and how often it is polled.
type ToggleConfig struct {
	Enabled  *bool    `yaml:"enabled"`
	Interval Duration `yaml:"interval"`
}

// EnabledOr returns the configured value or fallback when unset.
func (t ToggleConfig) EnabledOr(fallback bool) bool {
	if t.Enabled == nil {
		return fallback
	}
	return *t.Enabled
}

// KeyedConfig is a toggle plus an API key.
type KeyedConfig struct {
	ToggleConfig `yaml:",inline"`
	APIKey       string `yaml:"api_key"`
}

// NVDConfig adds the optional initial backfill window.
type NVDConfig struct {
	ToggleConfig      `yaml:",inline"`
	APIKey            string `yaml:"api_key"`
	InitialWindowDays int    `yaml:"initial_window_days"`
}

// AbuseCHConfig holds the shared Auth-Key for ThreatFox, URLhaus and MalwareBazaar.
type AbuseCHConfig struct {
	AuthKey string `yaml:"auth_key"`
}

// SourcesConfig contains the configuration of each built-in source.
type SourcesConfig struct {
	CISAKEV        ToggleConfig  `yaml:"cisa_kev"`
	NVD            NVDConfig     `yaml:"nvd"`
	MITREAttack    ToggleConfig  `yaml:"mitre_attack"`
	EPSS           ToggleConfig  `yaml:"epss"`
	OTX            KeyedConfig   `yaml:"otx"`
	ThreatFox      ToggleConfig  `yaml:"threatfox"`
	URLhaus        ToggleConfig  `yaml:"urlhaus"`
	MalwareBazaar  ToggleConfig  `yaml:"malwarebazaar"`
	PhishStats     KeyedConfig   `yaml:"phishstats"`
	RansomwareLive KeyedConfig   `yaml:"ransomware_live"`
	CISAAdvisories ToggleConfig  `yaml:"cisa_advisories"`
	AbuseCH        AbuseCHConfig `yaml:"abusech"`
}

// Default returns a complete, localhost-only configuration.
func Default() Config {
	enabled := true
	yes := func() *bool { v := enabled; return &v }
	return Config{
		Server: ServerConfig{Listen: "127.0.0.1:8787"},
		Storage: StorageConfig{
			Path:             "./data/threatpanel.db",
			RetentionDays:    90,
			RawRetentionDays: 14,
		},
		Sources: SourcesConfig{
			CISAKEV:        ToggleConfig{Enabled: yes(), Interval: Duration(5 * time.Minute)},
			NVD:            NVDConfig{ToggleConfig: ToggleConfig{Enabled: yes(), Interval: Duration(5 * time.Minute)}, InitialWindowDays: 30},
			MITREAttack:    ToggleConfig{Enabled: yes(), Interval: Duration(24 * time.Hour)},
			EPSS:           ToggleConfig{Enabled: yes(), Interval: Duration(24 * time.Hour)},
			OTX:            KeyedConfig{ToggleConfig: ToggleConfig{Enabled: yes(), Interval: Duration(2 * time.Minute)}},
			ThreatFox:      ToggleConfig{Enabled: yes(), Interval: Duration(5 * time.Minute)},
			URLhaus:        ToggleConfig{Enabled: yes(), Interval: Duration(5 * time.Minute)},
			MalwareBazaar:  ToggleConfig{Enabled: yes(), Interval: Duration(5 * time.Minute)},
			PhishStats:     KeyedConfig{ToggleConfig: ToggleConfig{Enabled: yes(), Interval: Duration(90 * time.Minute)}},
			RansomwareLive: KeyedConfig{ToggleConfig: ToggleConfig{Enabled: yes(), Interval: Duration(30 * time.Minute)}},
			CISAAdvisories: ToggleConfig{Enabled: yes(), Interval: Duration(15 * time.Minute)},
		},
	}
}

// Load reads an optional YAML file over the defaults, applies environment
// overrides and validates the result. An empty path means defaults + env only.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("leer configuración %s: %w", path, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parsear configuración %s: %w", path, err)
		}
	}
	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func envString(name string) (string, bool) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	return v, v != ""
}

func applyEnv(cfg *Config) {
	if v, ok := envString("THREATPANEL_LISTEN"); ok {
		cfg.Server.Listen = v
	}
	if v, ok := envString("THREATPANEL_DB_PATH"); ok {
		cfg.Storage.Path = v
	}
	if v, ok := envString("THREATPANEL_ADMIN_PASSWORD"); ok {
		cfg.Auth.Password = v
	}
	if v, ok := envString("THREATPANEL_SESSION_SECRET"); ok {
		cfg.Auth.SessionSecret = v
	}
	if v, ok := envString("THREATPANEL_NVD_API_KEY"); ok {
		cfg.Sources.NVD.APIKey = v
	}
	if v, ok := envString("THREATPANEL_ABUSECH_AUTH_KEY"); ok {
		cfg.Sources.AbuseCH.AuthKey = v
	}
	if v, ok := envString("THREATPANEL_OTX_API_KEY"); ok {
		cfg.Sources.OTX.APIKey = v
	}
	if v, ok := envString("THREATPANEL_PHISHSTATS_API_KEY"); ok {
		cfg.Sources.PhishStats.APIKey = v
	}
	if v, ok := envString("THREATPANEL_RANSOMWARE_LIVE_API_KEY"); ok {
		cfg.Sources.RansomwareLive.APIKey = v
	}
}

func isLoopbackListen(listen string) (bool, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false, fmt.Errorf("dirección de escucha inválida %q: %w", listen, err)
	}
	if host == "" {
		return false, nil
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false, nil
	}
	if port == "" {
		return false, fmt.Errorf("puerto vacío en %q", listen)
	}
	return ip.IsLoopback(), nil
}

// Validate checks configuration invariants and source-specific minimum periods.
func (c Config) Validate() error {
	loopback, err := isLoopbackListen(c.Server.Listen)
	if err != nil {
		return err
	}
	if !loopback && strings.TrimSpace(c.Auth.Password) == "" {
		return fmt.Errorf("escuchar en %q no es localhost: define auth.password o THREATPANEL_ADMIN_PASSWORD (o usa 127.0.0.1)", c.Server.Listen)
	}
	if c.Auth.SessionSecret != "" && len(c.Auth.SessionSecret) < 16 {
		return fmt.Errorf("auth.session_secret debe tener al menos 16 caracteres")
	}
	if strings.TrimSpace(c.Storage.Path) == "" {
		return fmt.Errorf("storage.path no puede estar vacío")
	}
	if c.Storage.RetentionDays < 1 || c.Storage.RetentionDays > 3650 {
		return fmt.Errorf("storage.retention_days debe estar entre 1 y 3650")
	}
	if c.Storage.RawRetentionDays < 0 || c.Storage.RawRetentionDays > c.Storage.RetentionDays {
		return fmt.Errorf("storage.raw_retention_days debe estar entre 0 y storage.retention_days")
	}
	type intervalRule struct {
		name string
		val  time.Duration
		min  time.Duration
	}
	rules := []intervalRule{
		{"cisa_kev", c.Sources.CISAKEV.Interval.Std(), time.Minute},
		{"nvd", c.Sources.NVD.Interval.Std(), 2 * time.Minute},
		{"mitre_attack", c.Sources.MITREAttack.Interval.Std(), 6 * time.Hour},
		{"epss", c.Sources.EPSS.Interval.Std(), 6 * time.Hour},
		{"otx", c.Sources.OTX.Interval.Std(), 2 * time.Minute},
		{"threatfox", c.Sources.ThreatFox.Interval.Std(), 5 * time.Minute},
		{"urlhaus", c.Sources.URLhaus.Interval.Std(), 5 * time.Minute},
		{"malwarebazaar", c.Sources.MalwareBazaar.Interval.Std(), 5 * time.Minute},
		{"phishstats", c.Sources.PhishStats.Interval.Std(), 90 * time.Minute},
		{"ransomware_live", c.Sources.RansomwareLive.Interval.Std(), 30 * time.Minute},
		{"cisa_advisories", c.Sources.CISAAdvisories.Interval.Std(), 5 * time.Minute},
	}
	for _, r := range rules {
		if r.val < r.min {
			return fmt.Errorf("sources.%s.interval=%s es inferior al mínimo permitido (%s) por la fuente", r.name, r.val, r.min)
		}
	}
	if strings.TrimSpace(c.Sources.NVD.APIKey) == "" && c.Sources.NVD.Interval.Std() < 5*time.Minute {
		return fmt.Errorf("sources.nvd.interval inferior a 5m requiere sources.nvd.api_key (límite de NVD sin clave)")
	}
	if c.Sources.NVD.InitialWindowDays < 1 || c.Sources.NVD.InitialWindowDays > 120 {
		return fmt.Errorf("sources.nvd.initial_window_days debe estar entre 1 y 120")
	}
	return nil
}
