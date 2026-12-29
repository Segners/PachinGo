package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Segners/PachinGo/internal/config"
)

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	src := config.Default()
	src.SSH.DefaultUser = "deploy"
	enabled := true
	if err := src.UpsertTarget(config.Target{
		Name: "web-01", Kind: config.KindVM, Host: "10.0.0.1", Enabled: &enabled,
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.SSH.DefaultUser != "deploy" {
		t.Fatalf("user=%s", got.SSH.DefaultUser)
	}
	if len(got.Targets) != 1 || got.Targets[0].Name != "web-01" {
		t.Fatalf("targets=%v", got.Targets)
	}
}

func TestUpsertAndDelete(t *testing.T) {
	cfg := config.Default()
	if err := cfg.UpsertTarget(config.Target{Name: "a", Kind: config.KindLXC, Host: "1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.UpsertTarget(config.Target{Name: "a", Kind: config.KindVM, Host: "2.2.2.2"}); err != nil {
		t.Fatal(err)
	}
	if cfg.Targets[0].Host != "2.2.2.2" || cfg.Targets[0].Kind != config.KindVM {
		t.Fatalf("upsert replace failed: %+v", cfg.Targets[0])
	}
	if err := cfg.DeleteTarget("a"); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 0 {
		t.Fatal("expected empty")
	}
}

func TestSelectTargets(t *testing.T) {
	off := false
	cfg := config.Default()
	cfg.Targets = []config.Target{
		{Name: "web", Kind: config.KindVM, Host: "10.0.0.1"},
		{Name: "db", Kind: config.KindLXC, Host: "10.0.0.2"},
		{Name: "old", Kind: config.KindVM, Host: "10.0.0.3", Enabled: &off},
	}
	all, err := cfg.SelectTargets(nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("all=%v err=%v", all, err)
	}
	got, err := cfg.SelectTargets([]string{"DB"})
	if err != nil || len(got) != 1 || got[0].Name != "db" {
		t.Fatalf("filter=%v err=%v", got, err)
	}
	if _, err := cfg.SelectTargets([]string{"missing"}); err == nil {
		t.Fatal("expected unknown target error")
	}
	if _, err := cfg.SelectTargets([]string{"old"}); err == nil {
		t.Fatal("expected disabled target error")
	}
}

func TestValidateDuplicate(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{
		{Name: "x", Kind: config.KindVM, Host: "1"},
		{Name: "X", Kind: config.KindVM, Host: "2"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected duplicate error")
	}
}

func TestLoadExampleConfig(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "config.example.yml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("example config not found")
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.ConnectTimeout.Std() != 10*time.Second {
		t.Fatalf("connect timeout=%v", cfg.SSH.ConnectTimeout.Std())
	}
	if len(cfg.Targets) < 1 {
		t.Fatal("expected sample targets")
	}
}

func TestValidateSecurityConstraints(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{
			name: "option-injection host",
			mutate: func(c *config.Config) {
				c.Targets = []config.Target{{Name: "web", Kind: config.KindVM, Host: "-oProxyCommand=sh"}}
			},
		},
		{
			name: "shell metachar host",
			mutate: func(c *config.Config) {
				c.Targets = []config.Target{{Name: "web", Kind: config.KindVM, Host: "10.0.0.1;id"}}
			},
		},
		{
			name: "port out of range",
			mutate: func(c *config.Config) {
				c.Targets = []config.Target{{Name: "web", Kind: config.KindVM, Host: "10.0.0.1", Port: 70000}}
			},
		},
		{
			name: "invalid ssh user",
			mutate: func(c *config.Config) {
				c.Targets = []config.Target{{Name: "web", Kind: config.KindVM, Host: "10.0.0.1", User: "-root"}}
			},
		},
		{
			name: "unsafe scan_roots command sub",
			mutate: func(c *config.Config) {
				c.ScanRoots = []string{"/opt/$(whoami)"}
			},
		},
		{
			name: "relative scan_roots",
			mutate: func(c *config.Config) {
				c.ScanRoots = []string{"relative/dir"}
			},
		},
		{
			name: "unsupported package manager",
			mutate: func(c *config.Config) {
				c.Targets = []config.Target{{Name: "web", Kind: config.KindVM, Host: "10.0.0.1", PackageManager: "pacman"}}
			},
		},
		{
			name: "excessive concurrency",
			mutate: func(c *config.Config) {
				c.Concurrency = 999
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestClearTargetPassword(t *testing.T) {
	cfg := config.Default()
	if err := cfg.UpsertTarget(config.Target{
		Name:        "web-01",
		Kind:        config.KindVM,
		Host:        "10.0.0.10",
		PasswordEnc: "cipher123",
	}); err != nil {
		t.Fatal(err)
	}
	if !cfg.ClearTargetPassword("WEB-01") {
		t.Fatal("expected target password to be cleared")
	}
	if cfg.Targets[0].PasswordEnc != "" {
		t.Fatalf("expected empty PasswordEnc, got %q", cfg.Targets[0].PasswordEnc)
	}
}

func TestParseJumpEndpointAndSeparatedSecrets(t *testing.T) {
	u, h, p, err := config.ParseJumpEndpoint("ops@bastion.lan:2222")
	if err != nil || u != "ops" || h != "bastion.lan" || p != 2222 {
		t.Fatalf("ParseJumpEndpoint got (%q, %q, %d, %v)", u, h, p, err)
	}
	u2, h2, p2, err := config.ParseJumpEndpoint("10.0.0.1")
	if err != nil || u2 != "" || h2 != "10.0.0.1" || p2 != 22 {
		t.Fatalf("ParseJumpEndpoint default port got (%q, %q, %d, %v)", u2, h2, p2, err)
	}
	for _, bad := range []string{"@bastion.lan", "ops@bastion.lan:99999", "-oProxy=x", "ops@bad host"} {
		if _, _, _, err := config.ParseJumpEndpoint(bad); err == nil {
			t.Fatalf("expected ParseJumpEndpoint error for %q", bad)
		}
	}

	cfg := config.Default()
	if err := cfg.UpsertTarget(config.Target{
		Name:             "app-01",
		Kind:             config.KindLXC,
		Host:             "10.0.0.30",
		PasswordEnc:      "ssh-enc",
		SudoPasswordEnc:  "sudo-enc",
		KeyPassphraseEnc: "key-enc",
		JumpHost:         "ops@bastion.lan:22",
	}); err != nil {
		t.Fatal(err)
	}

	// Updating host without specifying secrets must preserve all 3 encrypted secrets.
	if err := cfg.UpsertTarget(config.Target{
		Name: "app-01",
		Kind: config.KindLXC,
		Host: "10.0.0.31",
	}); err != nil {
		t.Fatal(err)
	}
	got := cfg.Targets[0]
	if got.PasswordEnc != "ssh-enc" || got.SudoPasswordEnc != "sudo-enc" || got.KeyPassphraseEnc != "key-enc" {
		t.Fatalf("secrets were not preserved on upsert: %+v", got)
	}

	if !cfg.ClearTargetSudoPassword("app-01") || cfg.Targets[0].SudoPasswordEnc != "" {
		t.Fatal("failed to clear sudo password")
	}
	if !cfg.ClearTargetKeyPassphrase("app-01") || cfg.Targets[0].KeyPassphraseEnc != "" {
		t.Fatal("failed to clear key passphrase")
	}
	if cfg.Targets[0].PasswordEnc != "ssh-enc" {
		t.Fatal("clearing sudo/key passphrase should not clear ssh password")
	}
}
