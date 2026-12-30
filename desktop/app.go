package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/Segners/PachinGo/internal/audit"
	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/crypto"
	"github.com/Segners/PachinGo/internal/executor"
	"github.com/Segners/PachinGo/internal/helper"
	"github.com/Segners/PachinGo/internal/inventory"
	"github.com/Segners/PachinGo/internal/proxmox"
	"github.com/Segners/PachinGo/internal/report"
	"github.com/Segners/PachinGo/internal/sshx"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	maskedPasswordSentinel = "__ENCRYPTED__"
	clearPasswordSentinel  = "__CLEAR__"
)

// TargetSecrets carries plaintext secret updates or explicit clear flags from the UI.
type TargetSecrets struct {
	SSHPassword        string `json:"ssh_password"`
	SudoPassword       string `json:"sudo_password"`
	KeyPassphrase      string `json:"key_passphrase"`
	ClearSSHPassword   bool   `json:"clear_ssh_password"`
	ClearSudoPassword  bool   `json:"clear_sudo_password"`
	ClearKeyPassphrase bool   `json:"clear_key_passphrase"`
}

// GlobalSettings exposes global SSH, bastion, concurrency, and scan_roots options to the UI.
type GlobalSettings struct {
	Concurrency    int      `json:"concurrency"`
	DefaultUser    string   `json:"default_user"`
	DefaultPort    int      `json:"default_port"`
	ConnectTimeout string   `json:"connect_timeout"`
	CommandTimeout string   `json:"command_timeout"`
	KnownHosts     string   `json:"known_hosts"`
	DefaultKey     string   `json:"default_private_key"`
	JumpHost       string   `json:"jump_host"`
	JumpUser       string   `json:"jump_user"`
	JumpPrivateKey string   `json:"jump_private_key"`
	DefaultMode    string   `json:"default_mode"`
	ScanRoots      []string `json:"scan_roots"`
}

// App is the Wails backend binding PachinGo core.
type App struct {
	mu             sync.Mutex
	ctx            context.Context
	cfgPath        string
	cfg            *config.Config
	auditLog       *audit.Logger
	lastCheck      []executor.HostResult
	lastInv        []inventory.HostInventory
	lastExportPath string

	opMu     sync.Mutex
	opCancel context.CancelFunc
	opSeq    uint64
}

// NewApp creates the application struct.
func NewApp() *App {
	return &App{
		cfgPath: defaultConfigPath(),
	}
}

func defaultConfigPath() string {
	if p := os.Getenv("PACHINGO_CONFIG"); p != "" {
		return p
	}
	var roots []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		roots = append(roots, cwd)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		roots = append(roots, filepath.Dir(exe))
	}
	rels := []string{
		filepath.Join("configs", "config.yml"),
		filepath.Join("..", "configs", "config.yml"),
		filepath.Join("..", "..", "configs", "config.yml"),
		filepath.Join("..", "..", "..", "configs", "config.yml"),
	}
	for _, base := range roots {
		for _, rel := range rels {
			if abs, err := filepath.Abs(filepath.Join(base, rel)); err == nil {
				if info, err := os.Stat(abs); err == nil && !info.IsDir() {
					return abs
				}
			}
		}
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join("configs", "config.yml")
	}
	return filepath.Join(dir, "pachingo", "config.yml")
}

func (a *App) startup(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
	al, err := audit.New("")
	if err == nil {
		a.mu.Lock()
		a.auditLog = al
		a.mu.Unlock()
	}
	a.mu.Lock()
	_ = a.reloadConfigLocked()
	a.mu.Unlock()
}

func (a *App) reloadConfigLocked() error {
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			cfg = config.Default()
			cfg.SetPath(a.cfgPath)
			if mkErr := os.MkdirAll(filepath.Dir(a.cfgPath), 0o700); mkErr == nil {
				_ = cfg.Save(a.cfgPath)
			}
			a.cfg = cfg
			return nil
		}
		return err
	}
	a.cfg = cfg
	return nil
}

func (a *App) ensureCfgLocked() error {
	if a.cfg == nil {
		return a.reloadConfigLocked()
	}
	return nil
}

func (a *App) snapshotCfg() (*config.Config, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureCfgLocked(); err != nil {
		return nil, err
	}
	cp := *a.cfg
	cp.ScanRoots = append([]string(nil), a.cfg.ScanRoots...)
	cp.Targets = append([]config.Target(nil), a.cfg.Targets...)
	return &cp, nil
}

func (a *App) appCtx() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx == nil {
		return context.Background()
	}
	return a.ctx
}

func (a *App) beginOp(timeout time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(a.appCtx(), timeout)
	a.opMu.Lock()
	if a.opCancel != nil {
		a.opCancel()
	}
	a.opSeq++
	seq := a.opSeq
	a.opCancel = cancel
	a.opMu.Unlock()

	finish := func() {
		cancel()
		a.opMu.Lock()
		if a.opSeq == seq {
			a.opCancel = nil
		}
		a.opMu.Unlock()
	}
	return ctx, finish
}

// CancelOperation cancels any running SSH check, upgrade, inventory scan, or export.
func (a *App) CancelOperation() bool {
	a.opMu.Lock()
	cancel := a.opCancel
	a.opCancel = nil
	a.opMu.Unlock()
	if cancel != nil {
		cancel()
		a.logAudit("cancel", "", true, "opération interrompue par l'opérateur")
		return true
	}
	return false
}

func (a *App) logAudit(action, target string, success bool, detail string) {
	a.mu.Lock()
	al := a.auditLog
	a.mu.Unlock()
	if al == nil {
		return
	}
	_ = al.Log(action, target, success, detail)
}

func isUNCPath(p string) bool {
	return strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`)
}

func validateYAMLFilePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("chemin de configuration vide")
	}
	if isUNCPath(trimmed) {
		return "", errors.New("chemins réseau UNC non autorisés")
	}
	ext := strings.ToLower(filepath.Ext(trimmed))
	if ext != ".yml" && ext != ".yaml" {
		return "", errors.New("le fichier de configuration doit avoir l'extension .yml ou .yaml")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	if isUNCPath(abs) {
		return "", errors.New("chemins réseau UNC non autorisés")
	}
	return abs, nil
}

// GetConfigPath returns the active config file path.
func (a *App) GetConfigPath() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfgPath
}

// SetConfigPath switches the config file and reloads.
func (a *App) SetConfigPath(path string) error {
	abs, err := validateYAMLFilePath(path)
	if err != nil {
		return err
	}
	a.mu.Lock()
	prev := a.cfgPath
	a.cfgPath = abs
	if err := a.reloadConfigLocked(); err != nil {
		a.cfgPath = prev
		a.mu.Unlock()
		a.logAudit("config_switch", "", false, err.Error())
		return err
	}
	a.mu.Unlock()
	a.logAudit("config_switch", "", true, abs)
	return nil
}

// GetGlobalSettings returns global SSH, bastion, concurrency, and scan_roots settings.
func (a *App) GetGlobalSettings() (GlobalSettings, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureCfgLocked(); err != nil {
		return GlobalSettings{}, err
	}
	c := a.cfg
	defaultMode := c.SSH.DefaultMode
	if defaultMode == "" {
		defaultMode = config.ModeStandard
	}
	return GlobalSettings{
		Concurrency:    c.Concurrency,
		DefaultUser:    c.SSH.DefaultUser,
		DefaultPort:    c.SSH.DefaultPort,
		ConnectTimeout: c.SSH.ConnectTimeout.Std().String(),
		CommandTimeout: c.SSH.CommandTimeout.Std().String(),
		KnownHosts:     c.SSH.KnownHosts,
		DefaultKey:     c.SSH.DefaultKey,
		JumpHost:       c.SSH.JumpHost,
		JumpUser:       c.SSH.JumpUser,
		JumpPrivateKey: c.SSH.JumpPrivateKey,
		DefaultMode:    defaultMode,
		ScanRoots:      append([]string(nil), c.ScanRoots...),
	}, nil
}

// SaveGlobalSettings validates and saves global SSH, bastion, concurrency, and scan_roots settings.
func (a *App) SaveGlobalSettings(gs GlobalSettings) error {
	connDur, err := time.ParseDuration(strings.TrimSpace(gs.ConnectTimeout))
	if err != nil || connDur <= 0 {
		return errors.New("connect_timeout invalide (ex. 10s)")
	}
	cmdDur, err := time.ParseDuration(strings.TrimSpace(gs.CommandTimeout))
	if err != nil || cmdDur <= 0 {
		return errors.New("command_timeout invalide (ex. 5m)")
	}

	a.mu.Lock()
	if err := a.ensureCfgLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	cp := *a.cfg
	cp.Concurrency = gs.Concurrency
	cp.SSH.DefaultUser = strings.TrimSpace(gs.DefaultUser)
	cp.SSH.DefaultPort = gs.DefaultPort
	cp.SSH.ConnectTimeout = config.Duration(connDur)
	cp.SSH.CommandTimeout = config.Duration(cmdDur)
	cp.SSH.KnownHosts = strings.TrimSpace(gs.KnownHosts)
	cp.SSH.DefaultKey = strings.TrimSpace(gs.DefaultKey)
	cp.SSH.JumpHost = strings.TrimSpace(gs.JumpHost)
	cp.SSH.JumpUser = strings.TrimSpace(gs.JumpUser)
	cp.SSH.JumpPrivateKey = strings.TrimSpace(gs.JumpPrivateKey)
	cp.SSH.DefaultMode = strings.ToLower(strings.TrimSpace(gs.DefaultMode))
	var cleanRoots []string
	for _, r := range gs.ScanRoots {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			cleanRoots = append(cleanRoots, trimmed)
		}
	}
	if len(cleanRoots) > 0 {
		cp.ScanRoots = cleanRoots
	}
	if err := cp.Validate(); err != nil {
		a.mu.Unlock()
		return err
	}
	*a.cfg = cp
	if err := a.cfg.Save(a.cfgPath); err != nil {
		a.mu.Unlock()
		a.logAudit("config_write", "global_ssh", false, err.Error())
		return err
	}
	a.mu.Unlock()
	a.logAudit("config_write", "global_ssh", true, "paramètres SSH / bastion mis à jour")
	return nil
}

// ListTargets returns all configured targets with encrypted secrets masked.
func (a *App) ListTargets() ([]config.Target, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureCfgLocked(); err != nil {
		return nil, err
	}
	masked := make([]config.Target, len(a.cfg.Targets))
	for i, t := range a.cfg.Targets {
		if t.PasswordEnc != "" {
			t.PasswordEnc = maskedPasswordSentinel
		}
		if t.SudoPasswordEnc != "" {
			t.SudoPasswordEnc = maskedPasswordSentinel
		}
		if t.KeyPassphraseEnc != "" {
			t.KeyPassphraseEnc = maskedPasswordSentinel
		}
		if len(t.Tags) > 0 {
			t.Tags = append([]string(nil), t.Tags...)
		}
		masked[i] = t
	}
	return masked, nil
}

// UpsertTarget creates or updates a target and saves YAML (legacy single-password compatibility).
func (a *App) UpsertTarget(t config.Target, passwordPlain string) error {
	return a.UpsertTargetWithSecrets(t, TargetSecrets{
		SSHPassword:      passwordPlain,
		ClearSSHPassword: t.PasswordEnc == clearPasswordSentinel,
	})
}

// UpsertTargetWithSecrets creates or updates a target with independent SSH password, sudo secret, and key passphrase.
func (a *App) UpsertTargetWithSecrets(t config.Target, secrets TargetSecrets) error {
	a.mu.Lock()
	if err := a.ensureCfgLocked(); err != nil {
		a.mu.Unlock()
		return err
	}

	// Never accept raw ciphertext strings from the frontend bridge.
	t.PasswordEnc = ""
	t.SudoPasswordEnc = ""
	t.KeyPassphraseEnc = ""

	var notes []string
	if !secrets.ClearSSHPassword && secrets.SSHPassword != "" {
		enc, err := crypto.Encrypt(secrets.SSHPassword)
		if err != nil {
			a.mu.Unlock()
			return err
		}
		t.PasswordEnc = enc
		notes = append(notes, "ssh_pass")
	}
	if !secrets.ClearSudoPassword && secrets.SudoPassword != "" {
		enc, err := crypto.Encrypt(secrets.SudoPassword)
		if err != nil {
			a.mu.Unlock()
			return err
		}
		t.SudoPasswordEnc = enc
		notes = append(notes, "sudo_pass")
	}
	if !secrets.ClearKeyPassphrase && secrets.KeyPassphrase != "" {
		enc, err := crypto.Encrypt(secrets.KeyPassphrase)
		if err != nil {
			a.mu.Unlock()
			return err
		}
		t.KeyPassphraseEnc = enc
		notes = append(notes, "key_passphrase")
	}

	if err := a.cfg.UpsertTarget(t); err != nil {
		a.mu.Unlock()
		return err
	}
	if secrets.ClearSSHPassword {
		a.cfg.ClearTargetPassword(t.Name)
		notes = append(notes, "clear_ssh_pass")
	}
	if secrets.ClearSudoPassword {
		a.cfg.ClearTargetSudoPassword(t.Name)
		notes = append(notes, "clear_sudo_pass")
	}
	if secrets.ClearKeyPassphrase {
		a.cfg.ClearTargetKeyPassphrase(t.Name)
		notes = append(notes, "clear_key_passphrase")
	}
	if err := a.cfg.Save(a.cfgPath); err != nil {
		a.mu.Unlock()
		a.logAudit("config_write", t.Name, false, err.Error())
		return err
	}
	a.mu.Unlock()

	detail := "upsert"
	if len(notes) > 0 {
		detail = "upsert (" + strings.Join(notes, ", ") + ")"
	}
	a.logAudit("config_write", t.Name, true, detail)
	return nil
}

// DeleteTarget removes a target and saves YAML.
func (a *App) DeleteTarget(name string) error {
	a.mu.Lock()
	if err := a.ensureCfgLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.cfg.DeleteTarget(name); err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.cfg.Save(a.cfgPath); err != nil {
		a.mu.Unlock()
		a.logAudit("config_write", name, false, err.Error())
		return err
	}
	a.mu.Unlock()
	a.logAudit("config_write", name, true, "delete")
	return nil
}

func (a *App) findTarget(cfg *config.Config, name string) (config.Target, error) {
	for _, t := range cfg.Targets {
		if strings.EqualFold(t.Name, strings.TrimSpace(name)) {
			return t, nil
		}
	}
	return config.Target{}, fmt.Errorf("cible introuvable: %s", name)
}

// ProbeTargetHostKey captures a target's SSH public key SHA-256 fingerprint before authentication.
func (a *App) ProbeTargetHostKey(name string) (*sshx.HostKeyInfo, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	t, err := a.findTarget(cfg, name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.appCtx(), 15*time.Second)
	defer cancel()
	return sshx.ProbeHostKey(ctx, cfg, t)
}

// TrustTargetHostKey verifies the server's SHA-256 fingerprint and writes it to known_hosts.
func (a *App) TrustTargetHostKey(name, expectedFingerprint string, replaceOnMismatch bool) (*sshx.HostKeyInfo, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	t, err := a.findTarget(cfg, name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.appCtx(), 15*time.Second)
	defer cancel()
	info, err := sshx.TrustHostKey(ctx, cfg, t, expectedFingerprint, replaceOnMismatch)
	if err != nil {
		a.logAudit("hostkey_trust", t.Name, false, err.Error())
		return nil, err
	}
	action := "hostkey_trust"
	if replaceOnMismatch {
		action = "hostkey_rotate"
	}
	a.logAudit(action, t.Name, true, info.KeyType+" "+info.Fingerprint)
	return info, nil
}

// DiscoverProxmox queries a Proxmox VE cluster using a read-only API Token.
func (a *App) DiscoverProxmox(req proxmox.DiscoverRequest) ([]proxmox.Guest, error) {
	ctx, finish := a.beginOp(45 * time.Second)
	defer finish()
	guests, err := proxmox.Discover(ctx, req)
	if err != nil {
		a.logAudit("proxmox_discover", req.BaseURL, false, err.Error())
		return nil, err
	}
	a.logAudit("proxmox_discover", req.BaseURL, true, fmt.Sprintf("%d invité(s) découvert(s)", len(guests)))
	return guests, nil
}

// ImportProxmoxTargets adds or updates discovered Proxmox VMs and LXCs in config.yml.
func (a *App) ImportProxmoxTargets(guests []proxmox.Guest, sshUser, privateKey string) (int, error) {
	a.mu.Lock()
	if err := a.ensureCfgLocked(); err != nil {
		a.mu.Unlock()
		return 0, err
	}
	imported := 0
	enabled := true
	for _, g := range guests {
		host := strings.TrimSpace(g.Host)
		if host == "" {
			continue
		}
		kind := config.KindVM
		if strings.EqualFold(g.Kind, "lxc") {
			kind = config.KindLXC
		}
		t := config.Target{
			Name:       g.Name,
			Kind:       kind,
			Host:       host,
			User:       strings.TrimSpace(sshUser),
			Port:       22,
			PrivateKey: strings.TrimSpace(privateKey),
			Tags:       g.Tags,
			Enabled:    &enabled,
		}
		if err := a.cfg.UpsertTarget(t); err != nil {
			a.mu.Unlock()
			return 0, err
		}
		imported++
	}
	if imported == 0 {
		a.mu.Unlock()
		return 0, errors.New("aucun hôte avec adresse IP valide à importer")
	}
	if err := a.cfg.Save(a.cfgPath); err != nil {
		a.mu.Unlock()
		a.logAudit("proxmox_import", "", false, err.Error())
		return 0, err
	}
	a.mu.Unlock()
	a.logAudit("proxmox_import", "", true, fmt.Sprintf("%d cible(s) importée(s)", imported))
	return imported, nil
}

// CheckUpdates vérifie les mises à jour des cibles choisies.
func (a *App) CheckUpdates(names []string) ([]executor.HostResult, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 2*time.Minute)
	defer finish()
	results, err := executor.CheckAll(ctx, cfg, names, a.emitPatchLog)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.lastCheck = results
	a.mu.Unlock()
	for _, r := range results {
		a.logAudit("check", r.Name, r.Error == "", r.Error)
	}
	return results, nil
}

// ApplyUpdates applique toutes les mises à jour des cibles choisies, après confirmation.
func (a *App) ApplyUpdates(confirm bool, names []string) ([]executor.HostResult, error) {
	if !confirm {
		return nil, fmt.Errorf("confirmation required")
	}
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 10*time.Minute)
	defer finish()
	results, err := executor.ApplyAll(ctx, cfg, names, a.emitPatchLog)
	if err != nil {
		return nil, err
	}
	for _, r := range results {
		a.logAudit("upgrade", r.Name, r.Error == "", r.Error)
	}
	return results, nil
}

// ApplySecurityUpdates applique uniquement les correctifs de sécurité sur les cibles choisies.
func (a *App) ApplySecurityUpdates(confirm bool, names []string) ([]executor.HostResult, error) {
	if !confirm {
		return nil, fmt.Errorf("confirmation required")
	}
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 10*time.Minute)
	defer finish()
	results, err := executor.ApplySecurityAll(ctx, cfg, names, a.emitPatchLog)
	if err != nil {
		return nil, err
	}
	for _, r := range results {
		a.logAudit("upgrade_security", r.Name, r.Error == "", r.Error)
	}
	return results, nil
}

// RebootTargets redémarre proprement les cibles choisies après confirmation explicite.
func (a *App) RebootTargets(confirm bool, names []string) ([]executor.HostResult, error) {
	if !confirm {
		return nil, fmt.Errorf("confirmation required")
	}
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.ConnectTimeout.Std() + 2*time.Minute)
	defer finish()
	results, err := executor.RebootAll(ctx, cfg, names, a.emitPatchLog)
	if err != nil {
		return nil, err
	}
	for _, r := range results {
		a.logAudit("reboot", r.Name, r.Error == "", r.Error)
	}
	return results, nil
}

func (a *App) emitPatchLog(target, line string) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return
	}
	runtime.EventsEmit(ctx, "patch:log", map[string]string{
		"target": target,
		"line":   line,
	})
}

// ScanInventory scanne les technos des cibles choisies.
func (a *App) ScanInventory(names []string) ([]inventory.HostInventory, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 5*time.Minute)
	defer finish()
	results, err := inventory.ScanAll(ctx, cfg, names)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.lastInv = results
	a.mu.Unlock()
	for _, r := range results {
		a.logAudit("inventory", r.Name, r.Error == "", r.Error)
	}
	return results, nil
}

// findProjectRoot detects the PachinGo workspace root if running from source or build/bin.
func findProjectRoot() string {
	var bases []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		bases = append(bases, cwd)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		bases = append(bases, filepath.Dir(exe))
	}
	ups := []string{".", "..", filepath.Join("..", ".."), filepath.Join("..", "..", "..")}
	for _, b := range bases {
		for _, up := range ups {
			cand := filepath.Join(b, up)
			if abs, err := filepath.Abs(cand); err == nil {
				if info, err := os.Stat(filepath.Join(abs, "go.mod")); err == nil && !info.IsDir() {
					return abs
				}
			}
		}
	}
	return ""
}

func (a *App) exportsDir() string {
	// 1. If inside the PachinGo project folder, always use <project>/exports (never AppData).
	if root := findProjectRoot(); root != "" {
		return filepath.Join(root, "exports")
	}

	// 2. If config is inside a configs/ directory, place exports/ next to it.
	a.mu.Lock()
	cfgPath := a.cfgPath
	a.mu.Unlock()
	cfgDir := filepath.Dir(cfgPath)
	if strings.EqualFold(filepath.Base(cfgDir), "configs") {
		if abs, err := filepath.Abs(filepath.Join(cfgDir, "..", "exports")); err == nil {
			return abs
		}
	}

	// 3. Standalone installed binary: use visible ~/Documents/PachinGo/Exports instead of hidden AppData.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		docs := filepath.Join(home, "Documents")
		if info, err := os.Stat(docs); err == nil && info.IsDir() {
			return filepath.Join(docs, "PachinGo", "Exports")
		}
		return filepath.Join(home, "PachinGo-Exports")
	}

	if abs, err := filepath.Abs("exports"); err == nil {
		return abs
	}
	return "exports"
}

// GetExportsDir returns the default visible directory where Excel reports are saved.
func (a *App) GetExportsDir() string {
	return a.exportsDir()
}

// ExportExcel writes an Excel report into the default exports directory and returns its path.
func (a *App) ExportExcel(withCheck bool) (string, error) {
	dir := a.exportsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("pachingo-%s.xlsx", time.Now().Format("20060102-150405")))
	return a.writeExportToPath(path, withCheck)
}

// ExportExcelAs opens a native Save File dialog so the user picks the exact destination folder and filename.
func (a *App) ExportExcelAs(withCheck bool) (string, error) {
	dir := a.exportsDir()
	_ = os.MkdirAll(dir, 0o700)
	defaultName := fmt.Sprintf("pachingo-%s.xlsx", time.Now().Format("20060102-150405"))

	chosen, err := runtime.SaveFileDialog(a.appCtx(), runtime.SaveDialogOptions{
		DefaultDirectory: dir,
		DefaultFilename:  defaultName,
		Title:            "Enregistrer le rapport Excel PachinGo",
		Filters: []runtime.FileFilter{
			{DisplayName: "Classeur Excel (*.xlsx)", Pattern: "*.xlsx"},
		},
	})
	if err != nil || strings.TrimSpace(chosen) == "" {
		return "", err
	}
	if !strings.EqualFold(filepath.Ext(chosen), ".xlsx") {
		chosen += ".xlsx"
	}
	if err := os.MkdirAll(filepath.Dir(chosen), 0o700); err != nil {
		return "", err
	}
	return a.writeExportToPath(chosen, withCheck)
}

func (a *App) writeExportToPath(path string, withCheck bool) (string, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return "", err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 10*time.Minute)
	defer finish()

	a.mu.Lock()
	inv := append([]inventory.HostInventory(nil), a.lastInv...)
	checks := append([]executor.HostResult(nil), a.lastCheck...)
	a.mu.Unlock()

	if len(inv) == 0 {
		scanned, err := inventory.ScanAll(ctx, cfg, nil)
		if err != nil {
			return "", err
		}
		inv = scanned
		a.mu.Lock()
		a.lastInv = inv
		a.mu.Unlock()
	}
	if withCheck && len(checks) == 0 {
		checked, err := executor.CheckAll(ctx, cfg, nil, a.emitPatchLog)
		if err != nil {
			return "", err
		}
		checks = checked
		a.mu.Lock()
		a.lastCheck = checks
		a.mu.Unlock()
	}
	if !withCheck {
		checks = nil
	}
	if err := report.Export(path, inv, checks); err != nil {
		a.logAudit("export", "", false, err.Error())
		return "", err
	}
	if abs, absErr := filepath.Abs(path); absErr == nil {
		path = abs
	}
	a.mu.Lock()
	a.lastExportPath = path
	a.mu.Unlock()
	a.logAudit("export", "", true, path)
	return path, nil
}

// GetAuditTail returns the last n audit events.
func (a *App) GetAuditTail(n int) ([]audit.Event, error) {
	a.mu.Lock()
	al := a.auditLog
	a.mu.Unlock()
	if al == nil {
		return nil, nil
	}
	if n <= 0 {
		n = 50
	}
	if n > 500 {
		n = 500
	}
	return al.Tail(n)
}

// OpenPath opens an exported report (.xlsx) or its exports folder using the native OS file manager / handler.
// Note: Wails BrowserOpenURL blocks file:// URLs, so we launch explorer.exe / rundll32 / open / xdg-open directly
// after strictly verifying the target belongs to exportsDir() or lastExportPath.
func (a *App) OpenPath(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("chemin vide")
	}
	if isUNCPath(trimmed) {
		return errors.New("chemins réseau UNC non autorisés")
	}

	// Ensure default exports dir exists on disk if user clicks "Ouvrir le dossier" before first export.
	defaultExp := a.exportsDir()
	if absTr, err := filepath.Abs(trimmed); err == nil && strings.EqualFold(filepath.Clean(absTr), filepath.Clean(defaultExp)) {
		_ = os.MkdirAll(defaultExp, 0o700)
	}

	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("fichier ou dossier introuvable: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	resClean := filepath.Clean(resolved)

	expDir := defaultExp
	if realExp, err := filepath.EvalSymlinks(expDir); err == nil {
		expDir = realExp
	}
	expClean := filepath.Clean(expDir)

	a.mu.Lock()
	lastExp := a.lastExportPath
	a.mu.Unlock()
	if lastExp != "" {
		if realLast, err := filepath.EvalSymlinks(lastExp); err == nil {
			lastExp = filepath.Clean(realLast)
		} else {
			lastExp = filepath.Clean(lastExp)
		}
	}

	allowed := false
	if info.IsDir() {
		if strings.EqualFold(resClean, expClean) {
			allowed = true
		} else if lastExp != "" && strings.EqualFold(resClean, filepath.Dir(lastExp)) {
			allowed = true
		}
	} else if strings.EqualFold(filepath.Ext(resClean), ".xlsx") {
		if lastExp != "" && strings.EqualFold(resClean, lastExp) {
			allowed = true
		} else if rel, relErr := filepath.Rel(expClean, resClean); relErr == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			allowed = true
		}
	}

	if !allowed {
		return errors.New("ouverture refusée : seuls les rapports .xlsx générés et leur dossier d'exports sont autorisés")
	}

	return openNativeOSPath(resClean, info.IsDir())
}

func openNativeOSPath(cleanPath string, isDir bool) error {
	var cmd *exec.Cmd
	switch goruntime.GOOS {
	case "windows":
		if isDir {
			cmd = exec.Command("explorer.exe", cleanPath)
		} else {
			cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", cleanPath)
		}
	case "darwin":
		cmd = exec.Command("open", cleanPath)
	default:
		cmd = exec.Command("xdg-open", cleanPath)
	}
	return cmd.Start()
}

// SelectConfigFile opens a file dialog to pick a YAML config.
func (a *App) SelectConfigFile() (string, error) {
	path, err := runtime.OpenFileDialog(a.appCtx(), runtime.OpenDialogOptions{
		Title: "Choisir config.yml",
		Filters: []runtime.FileFilter{
			{DisplayName: "YAML", Pattern: "*.yml;*.yaml"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := a.SetConfigPath(path); err != nil {
		return "", err
	}
	return a.GetConfigPath(), nil
}

// SelectPrivateKeyFile opens a native file dialog starting in ~/.ssh so the user can pick an SSH private key.
func (a *App) SelectPrivateKeyFile() (string, error) {
	defaultDir := config.ExpandHome("~/.ssh")
	if info, err := os.Stat(defaultDir); err != nil || !info.IsDir() {
		defaultDir = ""
	}
	chosen, err := runtime.OpenFileDialog(a.appCtx(), runtime.OpenDialogOptions{
		DefaultDirectory: defaultDir,
		Title:            "Choisir une clé privée SSH",
	})
	if err != nil || strings.TrimSpace(chosen) == "" {
		return "", err
	}
	return strings.TrimSpace(chosen), nil
}

// GetDefaultPublicKey reads the local .pub file matching default_private_key (or ~/.ssh/id_ed25519.pub)
// so the pachingo-helper setup assistant can pre-fill authorized_keys safely.
func (a *App) GetDefaultPublicKey() string {
	cfg, err := a.snapshotCfg()
	var candidates []string
	if err == nil && strings.TrimSpace(cfg.SSH.DefaultKey) != "" {
		priv := config.ExpandHome(strings.TrimSpace(cfg.SSH.DefaultKey))
		if strings.HasSuffix(strings.ToLower(priv), ".pub") {
			candidates = append(candidates, priv)
		} else {
			candidates = append(candidates, priv+".pub")
		}
	}
	candidates = append(
		candidates,
		config.ExpandHome("~/.ssh/id_ed25519.pub"),
		config.ExpandHome("~/.ssh/id_rsa.pub"),
	)
	for _, p := range candidates {
		fi, statErr := os.Stat(p)
		if statErr != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 4096 {
			continue
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			continue
		}
		line := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
		if strings.HasPrefix(line, "ssh-") || strings.HasPrefix(line, "ecdsa-") || strings.HasPrefix(line, "sk-") {
			return line
		}
	}
	return ""
}

// GetHelperInstallScript returns the hardened POSIX setup script for pachingo-helper with the operator's public key.
func (a *App) GetHelperInstallScript(publicKey string) string {
	return helper.BuildLinuxInstallScript(publicKey)
}

// GetProxmoxHelperScript returns the Proxmox VE host bulk LXC deployment script with the operator's public key.
func (a *App) GetProxmoxHelperScript(publicKey string) string {
	return helper.BuildProxmoxBulkLXCScript(publicKey)
}

func (a *App) resolveHelperLinuxBinary(goarch string) ([]byte, error) {
	if goarch != "amd64" && goarch != "arm64" {
		return nil, fmt.Errorf("architecture non supportée : %s", goarch)
	}
	binName := "pachingo-helper-linux-" + goarch
	var candidates []string

	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, binName),
			filepath.Join(exeDir, "bin", binName),
		)
	}
	root := findProjectRoot()
	if root != "" {
		candidates = append(candidates, filepath.Join(root, "bin", binName))
	}

	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Size() > 1024 {
			return os.ReadFile(p)
		}
	}

	// Auto-compile on the fly if running inside the source repository and Go is installed.
	if root != "" {
		goBin, lookErr := exec.LookPath("go")
		if lookErr != nil {
			for _, fallback := range []string{`C:\Program Files\Go\bin\go.exe`, `/usr/local/go/bin/go`, `/usr/bin/go`} {
				if fi, sErr := os.Stat(fallback); sErr == nil && !fi.IsDir() {
					goBin = fallback
					break
				}
			}
		}
		if goBin != "" {
			outPath := filepath.Join(root, "bin", binName)
			_ = os.MkdirAll(filepath.Dir(outPath), 0o755)
			cmd := exec.Command(goBin, "build", "-trimpath", "-ldflags=-s -w", "-o", outPath, "./cmd/pachingo-helper")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
			if out, bErr := cmd.CombinedOutput(); bErr == nil {
				return os.ReadFile(outPath)
			} else {
				return nil, fmt.Errorf("compilation auto de %s échouée : %w (%s)", binName, bErr, strings.TrimSpace(string(out)))
			}
		}
	}

	return nil, fmt.Errorf("binaire Linux %s introuvable — exécutez 'make build-helper' ou placez %s à côté de PachinGo", binName, binName)
}

// DeployHelper pushes and locks down pachingo-helper in parallel over SSH across selected targets.
func (a *App) DeployHelper(req executor.DeployHelperRequest) ([]executor.DeployHelperResult, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 5*time.Minute)
	defer finish()

	results, err := executor.DeployHelperAll(ctx, cfg, req, a.resolveHelperLinuxBinary, a.emitPatchLog)
	if err != nil {
		return nil, err
	}

	var succeeded []string
	for _, r := range results {
		detail := r.Detail
		if !r.Success {
			detail = r.Error
		}
		a.logAudit("helper_deploy", r.Name, r.Success, detail)
		if r.Success {
			succeeded = append(succeeded, strings.ToLower(r.Name))
		}
	}

	if req.SwitchMode && len(succeeded) > 0 {
		okSet := make(map[string]struct{}, len(succeeded))
		for _, n := range succeeded {
			okSet[n] = struct{}{}
		}
		a.mu.Lock()
		if a.ensureCfgLocked() == nil {
			changed := 0
			for i := range a.cfg.Targets {
				if _, ok := okSet[strings.ToLower(a.cfg.Targets[i].Name)]; ok {
					a.cfg.Targets[i].User = "pachingo"
					a.cfg.Targets[i].Mode = config.ModeHelper
					changed++
				}
			}
			if changed > 0 {
				if saveErr := a.cfg.Save(a.cfgPath); saveErr == nil {
					a.mu.Unlock()
					a.logAudit("config_write", "helper_deploy", true, fmt.Sprintf("%d cible(s) basculée(s) sur user=pachingo, mode=helper", changed))
				} else {
					a.mu.Unlock()
				}
			} else {
				a.mu.Unlock()
			}
		} else {
			a.mu.Unlock()
		}
	}

	return results, nil
}

// ProbeEndpointHostKey captures the SSH host key SHA-256 fingerprint of an arbitrary SSH endpoint (e.g. a Proxmox host).
func (a *App) ProbeEndpointHostKey(rawHost string, rawPort int) (*sshx.HostKeyInfo, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	host, port, err := executor.NormalizeProxmoxEndpoint(rawHost, rawPort)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.appCtx(), 15*time.Second)
	defer cancel()
	return sshx.ProbeHostKey(ctx, cfg, config.Target{
		Name: "proxmox:" + host,
		Host: host,
		Port: port,
	})
}

// TrustEndpointHostKey verifies and writes an arbitrary SSH endpoint's SHA-256 fingerprint (e.g. Proxmox host) into known_hosts.
func (a *App) TrustEndpointHostKey(rawHost string, rawPort int, expectedFingerprint string, replaceOnMismatch bool) (*sshx.HostKeyInfo, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	host, port, err := executor.NormalizeProxmoxEndpoint(rawHost, rawPort)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.appCtx(), 15*time.Second)
	defer cancel()
	t := config.Target{
		Name: "proxmox:" + host,
		Host: host,
		Port: port,
	}
	info, err := sshx.TrustHostKey(ctx, cfg, t, expectedFingerprint, replaceOnMismatch)
	if err != nil {
		a.logAudit("hostkey_trust", t.Name, false, err.Error())
		return nil, err
	}
	a.logAudit("hostkey_trust", t.Name, true, info.KeyType+" "+info.Fingerprint)
	return info, nil
}

// DeployHelperViaProxmox connects once over SSH to a Proxmox VE server, uploads pachingo-helper,
// and pushes it into all running LXC containers via `pct push` and `pct exec`.
func (a *App) DeployHelperViaProxmox(req executor.ProxmoxDeployRequest) ([]executor.ProxmoxLXCDeployResult, error) {
	cfg, err := a.snapshotCfg()
	if err != nil {
		return nil, err
	}
	ctx, finish := a.beginOp(cfg.SSH.CommandTimeout.Std() + 8*time.Minute)
	defer finish()

	results, err := executor.DeployHelperViaProxmox(ctx, cfg, req, a.resolveHelperLinuxBinary, a.emitPatchLog)
	if err != nil {
		return nil, err
	}

	okNames := map[string]struct{}{}
	okIPs := map[string]struct{}{}
	for _, r := range results {
		detail := r.Detail
		if !r.Success {
			detail = r.Error
		}
		a.logAudit("pve_helper_deploy", fmt.Sprintf("%s (lxc/%d)", r.Name, r.VMID), r.Success, detail)
		if r.Success && !strings.HasPrefix(r.Detail, "Ignoré") {
			if r.Name != "" {
				okNames[strings.ToLower(strings.TrimSpace(r.Name))] = struct{}{}
			}
			for _, ip := range r.IPs {
				if trimmed := strings.ToLower(strings.TrimSpace(ip)); trimmed != "" {
					okIPs[trimmed] = struct{}{}
				}
			}
		}
	}

	if req.SwitchMode && (len(okNames) > 0 || len(okIPs) > 0) {
		a.mu.Lock()
		if a.ensureCfgLocked() == nil {
			changed := 0
			for i := range a.cfg.Targets {
				tName := strings.ToLower(strings.TrimSpace(a.cfg.Targets[i].Name))
				tHost := strings.ToLower(strings.TrimSpace(a.cfg.Targets[i].Host))
				_, matchName := okNames[tName]
				_, matchIP := okIPs[tHost]
				if matchName || matchIP {
					a.cfg.Targets[i].User = "pachingo"
					a.cfg.Targets[i].Mode = config.ModeHelper
					changed++
				}
			}
			if changed > 0 {
				if saveErr := a.cfg.Save(a.cfgPath); saveErr == nil {
					a.mu.Unlock()
					a.logAudit("config_write", "pve_helper_deploy", true, fmt.Sprintf("%d cible(s) LXC basculée(s) sur user=pachingo, mode=helper", changed))
				} else {
					a.mu.Unlock()
				}
			} else {
				a.mu.Unlock()
			}
		} else {
			a.mu.Unlock()
		}
	}

	return results, nil
}
