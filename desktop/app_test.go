package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Segners/PachinGo/internal/audit"
	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/proxmox"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	t.Setenv("PACHINGO_CONFIG", cfgPath)
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)

	al, err := audit.New(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.auditLog = al
	if err := a.reloadConfigLocked(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAppSecretsMaskedPreservedAndCleared(t *testing.T) {
	a := newTestApp(t)

	err := a.UpsertTargetWithSecrets(
		config.Target{
			Name:       "prod-web",
			Kind:       config.KindVM,
			Host:       "10.0.1.10",
			User:       "deploy",
			Port:       22,
			PrivateKey: "~/.ssh/id_ed25519",
			JumpHost:   "ops@bastion.lan:22",
		},
		TargetSecrets{
			SSHPassword:   "ssh-secret-1",
			SudoPassword:  "sudo-secret-2",
			KeyPassphrase: "key-pass-3",
		},
	)
	if err != nil {
		t.Fatalf("UpsertTargetWithSecrets: %v", err)
	}

	// ListTargets must mask all 3 secrets and never expose raw ciphertext or plaintext.
	targets, err := a.ListTargets()
	if err != nil || len(targets) != 1 {
		t.Fatalf("ListTargets: %+v err=%v", targets, err)
	}
	got := targets[0]
	if got.PasswordEnc != maskedPasswordSentinel ||
		got.SudoPasswordEnc != maskedPasswordSentinel ||
		got.KeyPassphraseEnc != maskedPasswordSentinel {
		t.Fatalf("expected masked secrets, got %+v", got)
	}

	// On-disk YAML must hold real encrypted values (distinct from sentinel and plaintext).
	diskCfg, err := config.Load(a.GetConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	raw := diskCfg.Targets[0]
	for name, val := range map[string]string{
		"password_enc":       raw.PasswordEnc,
		"sudo_password_enc":  raw.SudoPasswordEnc,
		"key_passphrase_enc": raw.KeyPassphraseEnc,
	} {
		if val == "" || val == maskedPasswordSentinel || strings.Contains(val, "secret") || strings.Contains(val, "pass") {
			t.Fatalf("%s invalid on disk: %q", name, val)
		}
	}

	// Clearing only sudo password must leave SSH password and key passphrase intact.
	if err := a.UpsertTargetWithSecrets(
		config.Target{Name: "prod-web", Kind: config.KindVM, Host: "10.0.1.10", User: "deploy", Port: 22},
		TargetSecrets{ClearSudoPassword: true},
	); err != nil {
		t.Fatal(err)
	}
	after, err := a.ListTargets()
	if err != nil {
		t.Fatal(err)
	}
	if after[0].SudoPasswordEnc != "" {
		t.Fatalf("expected cleared sudo secret, got %q", after[0].SudoPasswordEnc)
	}
	if after[0].PasswordEnc != maskedPasswordSentinel || after[0].KeyPassphraseEnc != maskedPasswordSentinel {
		t.Fatalf("other secrets should remain intact: %+v", after[0])
	}
}

func TestAppGlobalSettingsRoundTripAndValidation(t *testing.T) {
	a := newTestApp(t)

	gs, err := a.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.Concurrency = 12
	gs.JumpHost = "ops@bastion.internal:2222"
	gs.DefaultMode = config.ModeHelper
	gs.ScanRoots = []string{"/var/www", "/opt"}
	if err := a.SaveGlobalSettings(gs); err != nil {
		t.Fatalf("SaveGlobalSettings: %v", err)
	}

	reloaded, err := a.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Concurrency != 12 || reloaded.JumpHost != "ops@bastion.internal:2222" || reloaded.DefaultMode != config.ModeHelper || len(reloaded.ScanRoots) != 2 {
		t.Fatalf("unexpected reloaded settings: %+v", reloaded)
	}

	script := a.GetHelperInstallScript("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey pachingo")
	if !strings.Contains(script, `restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper"`) {
		t.Fatalf("expected ForceCommand restriction in install script: %s", script)
	}
	pveScript := a.GetProxmoxHelperScript("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey pachingo")
	if !strings.Contains(pveScript, "pct list") || !strings.Contains(pveScript, "pct push") {
		t.Fatalf("expected pct list/push in Proxmox bulk LXC script: %s", pveScript)
	}

	// Invalid timeout and unsafe jump_host must be rejected.
	bad := reloaded
	bad.ConnectTimeout = "not-a-duration"
	if err := a.SaveGlobalSettings(bad); err == nil {
		t.Fatal("expected error on invalid connect_timeout")
	}
	bad2 := reloaded
	bad2.JumpHost = "-oProxyCommand=sh"
	if err := a.SaveGlobalSettings(bad2); err == nil {
		t.Fatal("expected error on unsafe jump_host")
	}
}

func TestAppSecurityGuardsAndConfirmation(t *testing.T) {
	a := newTestApp(t)

	if _, err := a.ApplyUpdates(false, nil); err == nil {
		t.Fatal("ApplyUpdates without confirm must fail")
	}
	if _, err := a.ApplySecurityUpdates(false, nil); err == nil {
		t.Fatal("ApplySecurityUpdates without confirm must fail")
	}
	if _, err := a.RebootTargets(false, nil); err == nil {
		t.Fatal("RebootTargets without confirm must fail")
	}

	if a.CancelOperation() {
		t.Fatal("CancelOperation should return false when idle")
	}

	// SetConfigPath must reject UNC paths and non-YAML extensions.
	for _, badPath := range []string{"", `\\evil-share\config.yml`, "config.exe", "notes.txt"} {
		if err := a.SetConfigPath(badPath); err == nil {
			t.Fatalf("expected SetConfigPath rejection for %q", badPath)
		}
	}

	// OpenPath must reject UNC paths and arbitrary files outside exportsDir.
	outsideFile := filepath.Join(t.TempDir(), "payload.exe")
	if err := os.WriteFile(outsideFile, []byte("noop"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, badOpen := range []string{"", `\\evil-share\report.xlsx`, outsideFile} {
		if err := a.OpenPath(badOpen); err == nil {
			t.Fatalf("expected OpenPath rejection for %q", badOpen)
		}
	}
}

func TestAppImportProxmoxTargets(t *testing.T) {
	a := newTestApp(t)

	n, err := a.ImportProxmoxTargets([]proxmox.Guest{
		{Node: "pve1", VMID: 101, Name: "web-lxc", Kind: "lxc", Host: "10.0.10.21", Tags: []string{"prod", "proxmox"}},
		{Node: "pve1", VMID: 102, Name: "no-ip-vm", Kind: "vm", Host: ""},
		{Node: "pve1", VMID: 103, Name: "db-vm", Kind: "vm", Host: "10.0.10.22", Tags: []string{"db"}},
	}, "deploy", "~/.ssh/id_ed25519")
	if err != nil {
		t.Fatalf("ImportProxmoxTargets: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 imported targets, got %d", n)
	}

	targets, err := a.ListTargets()
	if err != nil || len(targets) != 2 {
		t.Fatalf("expected 2 targets after import, got %+v err=%v", targets, err)
	}
	if targets[0].Name != "web-lxc" || targets[1].Name != "db-vm" {
		t.Fatalf("unexpected imported targets: %+v", targets)
	}
}
