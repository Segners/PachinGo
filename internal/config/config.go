package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Kind labels a target as VM or LXC.
type Kind string

const (
	KindVM  Kind = "vm"
	KindLXC Kind = "lxc"

	ModeStandard = "standard"
	ModeHelper   = "helper"
)

// Duration wraps time.Duration for YAML strings like "10s".
type Duration time.Duration

// UnmarshalYAML parses duration strings.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		var n int64
		if err2 := value.Decode(&n); err2 != nil {
			return err
		}
		*d = Duration(time.Duration(n))
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML writes duration as a string.
func (d Duration) MarshalYAML() (interface{}, error) {
	return time.Duration(d).String(), nil
}

// Std converts to time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Config is the root YAML configuration.
type Config struct {
	Concurrency int       `yaml:"concurrency" json:"concurrency"`
	SSH         SSHConfig `yaml:"ssh" json:"ssh"`
	ScanRoots   []string  `yaml:"scan_roots" json:"scan_roots"`
	Targets     []Target  `yaml:"targets" json:"targets"`
	path        string    `yaml:"-" json:"-"`
}

// SSHConfig holds shared SSH defaults.
type SSHConfig struct {
	DefaultUser    string   `yaml:"default_user" json:"default_user"`
	DefaultPort    int      `yaml:"default_port" json:"default_port"`
	ConnectTimeout Duration `yaml:"connect_timeout" json:"connect_timeout"`
	CommandTimeout Duration `yaml:"command_timeout" json:"command_timeout"`
	KnownHosts     string   `yaml:"known_hosts" json:"known_hosts"`
	DefaultKey     string   `yaml:"default_private_key" json:"default_private_key"`
	JumpHost       string   `yaml:"jump_host,omitempty" json:"jump_host,omitempty"`
	JumpUser       string   `yaml:"jump_user,omitempty" json:"jump_user,omitempty"`
	JumpPrivateKey string   `yaml:"jump_private_key,omitempty" json:"jump_private_key,omitempty"`
	DefaultMode    string   `yaml:"default_mode,omitempty" json:"default_mode,omitempty"` // standard | helper
}

// Target is a single SSH-reachable host.
type Target struct {
	Name             string   `yaml:"name" json:"name"`
	Kind             Kind     `yaml:"kind" json:"kind"`
	Host             string   `yaml:"host" json:"host"`
	User             string   `yaml:"user,omitempty" json:"user,omitempty"`
	Port             int      `yaml:"port,omitempty" json:"port,omitempty"`
	PrivateKey       string   `yaml:"private_key,omitempty" json:"private_key,omitempty"`
	KeyPassphraseEnc string   `yaml:"key_passphrase_enc,omitempty" json:"key_passphrase_enc,omitempty"`
	PasswordEnc      string   `yaml:"password_enc,omitempty" json:"password_enc,omitempty"`
	SudoPasswordEnc  string   `yaml:"sudo_password_enc,omitempty" json:"sudo_password_enc,omitempty"`
	JumpHost         string   `yaml:"jump_host,omitempty" json:"jump_host,omitempty"`
	Mode             string   `yaml:"mode,omitempty" json:"mode,omitempty"`                       // standard | helper (empty = inherit ssh.default_mode)
	PackageManager   string   `yaml:"package_manager,omitempty" json:"package_manager,omitempty"` // apt|dnf|yum|apk optional override
	Tags             []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Enabled          *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// IsEnabled returns whether the target is active (default true).
func (t Target) IsEnabled() bool {
	if t.Enabled == nil {
		return true
	}
	return *t.Enabled
}

// Path returns the file path this config was loaded from (if any).
func (c *Config) Path() string {
	return c.path
}

// SetPath sets the config file path used by Save.
func (c *Config) SetPath(path string) {
	c.path = path
}

// Default returns a sensible empty configuration.
func Default() *Config {
	return &Config{
		Concurrency: 8,
		SSH: SSHConfig{
			DefaultUser:    "root",
			DefaultPort:    22,
			ConnectTimeout: Duration(10 * time.Second),
			CommandTimeout: Duration(5 * time.Minute),
			KnownHosts:     "~/.ssh/known_hosts",
		},
		ScanRoots: []string{"/var/www", "/opt", "/srv", "/app", "$HOME"},
		Targets:   []Target{},
	}
}

// Load reads and validates a YAML config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.path = path
	applyDefaults(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyDefaults(cfg *Config) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	if cfg.SSH.DefaultPort == 0 {
		cfg.SSH.DefaultPort = 22
	}
	if cfg.SSH.ConnectTimeout == 0 {
		cfg.SSH.ConnectTimeout = Duration(10 * time.Second)
	}
	if cfg.SSH.CommandTimeout == 0 {
		cfg.SSH.CommandTimeout = Duration(5 * time.Minute)
	}
	if cfg.SSH.KnownHosts == "" {
		cfg.SSH.KnownHosts = "~/.ssh/known_hosts"
	}
	cfg.SSH.DefaultMode = strings.ToLower(strings.TrimSpace(cfg.SSH.DefaultMode))
	if len(cfg.ScanRoots) == 0 {
		cfg.ScanRoots = []string{"/var/www", "/opt", "/srv", "/app", "$HOME"}
	}
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		t.Name = strings.TrimSpace(t.Name)
		t.Host = strings.TrimSpace(t.Host)
		t.User = strings.TrimSpace(t.User)
		t.Mode = strings.ToLower(strings.TrimSpace(t.Mode))
		t.PackageManager = strings.ToLower(strings.TrimSpace(t.PackageManager))
		if t.User == "" {
			t.User = cfg.SSH.DefaultUser
		}
		if t.Port == 0 {
			t.Port = cfg.SSH.DefaultPort
		}
		if t.PrivateKey == "" {
			t.PrivateKey = cfg.SSH.DefaultKey
		}
		if t.Kind == "" {
			t.Kind = KindVM
		}
	}
}

var (
	hostLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	sshUserRe   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,62}\$?$`)
)

func validateHost(raw string) error {
	h := strings.TrimSpace(raw)
	if h == "" {
		return errors.New("host is required")
	}
	if h != raw {
		return errors.New("host must not contain leading or trailing spaces")
	}
	if strings.HasPrefix(h, "-") {
		return errors.New("host must not start with '-'")
	}
	for _, r := range h {
		if r <= 0x20 || r == 0x7f {
			return errors.New("host contains invalid whitespace or control character")
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		return nil
	}
	if len(h) > 253 {
		return errors.New("hostname exceeds 253 characters")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if !hostLabelRe.MatchString(label) {
			return fmt.Errorf("invalid host or IP %q", h)
		}
	}
	return nil
}

func validateUser(u string) error {
	if u == "" {
		return nil
	}
	if !sshUserRe.MatchString(u) {
		return fmt.Errorf("invalid SSH username %q", u)
	}
	return nil
}

func validatePort(p int) error {
	if p < 0 || p > 65535 {
		return fmt.Errorf("port %d out of range (1..65535)", p)
	}
	return nil
}

func validateScanRoot(root string) error {
	if root == "" {
		return errors.New("scan_roots entry cannot be empty")
	}
	for _, r := range root {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("scan_roots entry %q contains control characters", root)
		}
	}
	if strings.ContainsAny(root, ";|&`><") || strings.Contains(root, "$(") {
		return fmt.Errorf("scan_roots entry %q contains unsafe shell characters", root)
	}
	validPrefix := strings.HasPrefix(root, "/") ||
		root == "~" || strings.HasPrefix(root, "~/") ||
		root == "$HOME" || strings.HasPrefix(root, "$HOME/")
	if !validPrefix {
		return fmt.Errorf("scan_roots entry %q must be an absolute path or start with ~/ or $HOME/", root)
	}
	return nil
}

func validatePackageManager(pm string) error {
	switch strings.ToLower(strings.TrimSpace(pm)) {
	case "", "apt", "dnf", "yum", "apk":
		return nil
	default:
		return fmt.Errorf("package_manager %q must be apt, dnf, yum, or apk", pm)
	}
}

func validateExecutionMode(m string) error {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", ModeStandard, ModeHelper:
		return nil
	default:
		return fmt.Errorf("execution mode %q must be %q or %q", m, ModeStandard, ModeHelper)
	}
}

// EffectiveMode resolves the execution mode for a target ("standard" or "helper").
func (c *Config) EffectiveMode(t Target) string {
	switch strings.ToLower(strings.TrimSpace(t.Mode)) {
	case ModeHelper:
		return ModeHelper
	case ModeStandard:
		return ModeStandard
	}
	if c != nil && strings.EqualFold(strings.TrimSpace(c.SSH.DefaultMode), ModeHelper) {
		return ModeHelper
	}
	return ModeStandard
}

// EffectiveUser resolves the SSH username for a target.
func (c *Config) EffectiveUser(t Target) string {
	if u := strings.TrimSpace(t.User); u != "" {
		return u
	}
	if c != nil && strings.TrimSpace(c.SSH.DefaultUser) != "" {
		return strings.TrimSpace(c.SSH.DefaultUser)
	}
	return "root"
}

// ParseJumpEndpoint parses an optional [user@]host[:port] bastion specification.
func ParseJumpEndpoint(raw string) (user, host string, port int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", 0, nil
	}
	if at := strings.IndexByte(s, '@'); at >= 0 {
		user = s[:at]
		s = s[at+1:]
		if user == "" {
			return "", "", 0, errors.New("jump_host user before '@' cannot be empty")
		}
		if err := validateUser(user); err != nil {
			return "", "", 0, fmt.Errorf("jump_host: %w", err)
		}
	}
	port = 22
	if h, pStr, splitErr := net.SplitHostPort(s); splitErr == nil {
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", "", 0, fmt.Errorf("jump_host invalid port %q", pStr)
		}
		host = h
		port = p
	} else {
		host = s
	}
	if err := validateHost(host); err != nil {
		return "", "", 0, fmt.Errorf("jump_host: %w", err)
	}
	return user, host, port, nil
}

// Validate checks required fields, formats, bounds, and uniqueness.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	if c.Concurrency < 0 || c.Concurrency > 128 {
		return fmt.Errorf("concurrency %d out of range (1..128)", c.Concurrency)
	}
	if err := validatePort(c.SSH.DefaultPort); err != nil {
		return fmt.Errorf("ssh.default_port: %w", err)
	}
	if err := validateUser(c.SSH.DefaultUser); err != nil {
		return fmt.Errorf("ssh.default_user: %w", err)
	}
	if err := validateUser(c.SSH.JumpUser); err != nil {
		return fmt.Errorf("ssh.jump_user: %w", err)
	}
	if _, _, _, err := ParseJumpEndpoint(c.SSH.JumpHost); err != nil {
		return fmt.Errorf("ssh.jump_host: %w", err)
	}
	if err := validateExecutionMode(c.SSH.DefaultMode); err != nil {
		return fmt.Errorf("ssh.default_mode: %w", err)
	}
	if c.SSH.ConnectTimeout < 0 {
		return errors.New("ssh.connect_timeout cannot be negative")
	}
	if c.SSH.CommandTimeout < 0 {
		return errors.New("ssh.command_timeout cannot be negative")
	}
	for _, root := range c.ScanRoots {
		if err := validateScanRoot(root); err != nil {
			return err
		}
	}
	seen := map[string]struct{}{}
	for i, t := range c.Targets {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			return fmt.Errorf("targets[%d]: name is required", i)
		}
		for _, r := range name {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("target %q: name contains control characters", name)
			}
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate target name: %s", t.Name)
		}
		seen[key] = struct{}{}
		if err := validateHost(t.Host); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if err := validatePort(t.Port); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if err := validateUser(t.User); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if err := validatePackageManager(t.PackageManager); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if err := validateExecutionMode(t.Mode); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if _, _, _, err := ParseJumpEndpoint(t.JumpHost); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		switch t.Kind {
		case KindVM, KindLXC, "":
		default:
			return fmt.Errorf("target %s: kind must be vm or lxc", t.Name)
		}
	}
	return nil
}

// EnabledTargets renvoie les cibles activées (enabled absent = activée).
func (c *Config) EnabledTargets() []Target {
	out := make([]Target, 0, len(c.Targets))
	for _, t := range c.Targets {
		if t.IsEnabled() {
			out = append(out, t)
		}
	}
	return out
}

// SelectTargets filtre les cibles activées par nom.
// Une liste vide renvoie toutes les cibles activées.
// Un nom inconnu ou désactivé renvoie une erreur.
func (c *Config) SelectTargets(names []string) ([]Target, error) {
	enabled := c.EnabledTargets()
	if len(names) == 0 {
		return enabled, nil
	}
	byName := make(map[string]Target, len(c.Targets))
	for _, t := range c.Targets {
		byName[strings.ToLower(t.Name)] = t
	}
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		key := strings.ToLower(strings.TrimSpace(n))
		if key == "" {
			continue
		}
		t, ok := byName[key]
		if !ok {
			return nil, fmt.Errorf("cible inconnue: %s", strings.TrimSpace(n))
		}
		if !t.IsEnabled() {
			return nil, fmt.Errorf("cible désactivée: %s", t.Name)
		}
		want[key] = struct{}{}
	}
	if len(want) == 0 {
		return enabled, nil
	}
	out := make([]Target, 0, len(want))
	for _, t := range enabled {
		if _, ok := want[strings.ToLower(t.Name)]; ok {
			out = append(out, t)
		}
	}
	return out, nil
}

// Save writes the config atomically to its path (or path argument if set).
func (c *Config) Save(path string) error {
	if path == "" {
		path = c.path
	}
	if path == "" {
		return errors.New("config path is empty")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	c.path = path
	return nil
}

// UpsertTarget inserts or replaces a target by name.
func (c *Config) UpsertTarget(t Target) error {
	t.Name = strings.TrimSpace(t.Name)
	t.Host = strings.TrimSpace(t.Host)
	t.User = strings.TrimSpace(t.User)
	t.PrivateKey = strings.TrimSpace(t.PrivateKey)
	t.JumpHost = strings.TrimSpace(t.JumpHost)
	t.Mode = strings.ToLower(strings.TrimSpace(t.Mode))
	t.PackageManager = strings.ToLower(strings.TrimSpace(t.PackageManager))
	if t.Name == "" {
		return errors.New("name is required")
	}
	if t.Host == "" {
		return errors.New("host is required")
	}
	if t.Kind == "" {
		t.Kind = KindVM
	}
	if t.Kind != KindVM && t.Kind != KindLXC {
		return errors.New("kind must be vm or lxc")
	}
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].Name, t.Name) {
			if t.PasswordEnc == "" {
				t.PasswordEnc = c.Targets[i].PasswordEnc
			}
			if t.SudoPasswordEnc == "" {
				t.SudoPasswordEnc = c.Targets[i].SudoPasswordEnc
			}
			if t.KeyPassphraseEnc == "" {
				t.KeyPassphraseEnc = c.Targets[i].KeyPassphraseEnc
			}
			c.Targets[i] = t
			return c.Validate()
		}
	}
	c.Targets = append(c.Targets, t)
	return c.Validate()
}

// ClearTargetPassword removes any stored encrypted SSH password on a target.
func (c *Config) ClearTargetPassword(name string) bool {
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].Name, name) {
			c.Targets[i].PasswordEnc = ""
			return true
		}
	}
	return false
}

// ClearTargetSudoPassword removes any stored encrypted sudo password on a target.
func (c *Config) ClearTargetSudoPassword(name string) bool {
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].Name, name) {
			c.Targets[i].SudoPasswordEnc = ""
			return true
		}
	}
	return false
}

// ClearTargetKeyPassphrase removes any stored encrypted private-key passphrase on a target.
func (c *Config) ClearTargetKeyPassphrase(name string) bool {
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].Name, name) {
			c.Targets[i].KeyPassphraseEnc = ""
			return true
		}
	}
	return false
}

// DeleteTarget removes a target by name.
func (c *Config) DeleteTarget(name string) error {
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].Name, name) {
			c.Targets = append(c.Targets[:i], c.Targets[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("target not found: %s", name)
}

// ExpandHome expands a leading ~/.
func ExpandHome(path string) string {
	if path == "" {
		return path
	}
	if strings.HasPrefix(path, "~/") || path == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		if path == "~" {
			return home
		}
		return filepath.Join(home, path[2:])
	}
	return path
}
