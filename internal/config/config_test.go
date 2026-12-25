package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != "127.0.0.1:8787" {
		t.Fatalf("listen=%q", cfg.Server.Listen)
	}
	if cfg.Sources.RansomwareLive.Interval.Std() != 30*time.Minute {
		t.Fatalf("ransomware interval=%v", cfg.Sources.RansomwareLive.Interval.Std())
	}
	if !cfg.Sources.OTX.EnabledOr(true) || !cfg.Sources.CISAKEV.EnabledOr(true) {
		t.Fatal("default sources should be enabled")
	}
}

func TestLoadYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:9000"
auth:
  password: "secret-pass"
storage:
  path: "/tmp/tp.db"
  retention_days: 30
  raw_retention_days: 7
sources:
  nvd:
    enabled: false
    interval: 10m
    api_key: "file-key"
    initial_window_days: 14
  ransomware_live:
    interval: 45m
    api_key: "file-ransom-key"
  abusech:
    auth_key: "file-abuse-key"
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THREATPANEL_OTX_API_KEY", "env-otx")
	t.Setenv("THREATPANEL_ABUSECH_AUTH_KEY", "env-abuse")
	t.Setenv("THREATPANEL_NVD_API_KEY", "env-nvd")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != "0.0.0.0:9000" || cfg.Auth.Password != "secret-pass" {
		t.Fatalf("unexpected server/auth: %+v %+v", cfg.Server, cfg.Auth)
	}
	if cfg.Sources.NVD.EnabledOr(true) {
		t.Fatal("nvd should be disabled")
	}
	if cfg.Sources.NVD.APIKey != "env-nvd" || cfg.Sources.OTX.APIKey != "env-otx" || cfg.Sources.AbuseCH.AuthKey != "env-abuse" {
		t.Fatalf("env overrides failed: %+v", cfg.Sources)
	}
	if cfg.Sources.RansomwareLive.Interval.Std() != 45*time.Minute {
		t.Fatalf("ransomware interval=%v", cfg.Sources.RansomwareLive.Interval.Std())
	}
}

func TestNonLoopbackRequiresPassword(t *testing.T) {
	cfg := Default()
	cfg.Server.Listen = "0.0.0.0:8787"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("expected password error, got %v", err)
	}
	cfg.Auth.Password = "x"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestIntervalsValidation(t *testing.T) {
	cfg := Default()
	cfg.Sources.RansomwareLive.Interval = Duration(5 * time.Minute)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected interval floor error")
	}
	cfg = Default()
	cfg.Sources.PhishStats.Interval = Duration(time.Hour)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected phishstats interval floor error")
	}
	cfg = Default()
	cfg.Sources.ThreatFox.Interval = Duration(4 * time.Minute)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected abuse.ch interval floor error")
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("server:\n  listn: 127.0.0.1:8787\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected unknown field error")
	}
}
