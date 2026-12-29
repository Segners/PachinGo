package sshx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Segners/PachinGo/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// HostKeyInfo describes a remote SSH server's public key fingerprint and trust state.
type HostKeyInfo struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	KeyType        string `json:"key_type"`
	Fingerprint    string `json:"fingerprint"`
	KnownHostsPath string `json:"known_hosts_path"`
	Status         string `json:"status"` // trusted | unknown | mismatch
	Line           string `json:"line"`
}

var errProbeCaptured = errors.New("ssh host key captured")

func resolveKnownHostsPath(cfg *config.Config) string {
	path := config.ExpandHome(cfg.SSH.KnownHosts)
	if path == "" {
		path = filepath.Join(mustHome(), ".ssh", "known_hosts")
	}
	return path
}

// ProbeHostKey connects to the target and captures its SSH host key during KEX
// before sending any user authentication credentials.
func ProbeHostKey(ctx context.Context, cfg *config.Config, t config.Target) (*HostKeyInfo, error) {
	port := t.Port
	if port == 0 {
		port = cfg.SSH.DefaultPort
	}
	if port == 0 {
		port = 22
	}
	timeout := cfg.SSH.ConnectTimeout.Std()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	khPath := resolveKnownHostsPath(cfg)
	var existingCB ssh.HostKeyCallback
	if _, err := os.Stat(khPath); err == nil {
		if cb, cbErr := knownhosts.New(khPath); cbErr == nil {
			existingCB = cb
		}
	}

	addr := net.JoinHostPort(t.Host, fmt.Sprintf("%d", port))
	rawConn, jumpClient, jumpAgent, err := dialTargetTransport(ctx, cfg, t, addr, timeout, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = rawConn.Close()
		if jumpClient != nil {
			_ = jumpClient.Close()
		}
		if jumpAgent != nil {
			_ = jumpAgent.Close()
		}
	}()

	var captured *HostKeyInfo
	probeCfg := &ssh.ClientConfig{
		Config:  hardenedAlgorithms(),
		User:    "probe",
		Auth:    nil,
		Timeout: timeout,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			status := "unknown"
			if existingCB != nil {
				checkErr := existingCB(hostname, remote, key)
				if checkErr == nil {
					status = "trusted"
				} else {
					var keyErr *knownhosts.KeyError
					if errors.As(checkErr, &keyErr) && len(keyErr.Want) > 0 {
						status = "mismatch"
					}
				}
			}
			norm := knownhosts.Normalize(addr)
			captured = &HostKeyInfo{
				Host:           t.Host,
				Port:           port,
				KeyType:        key.Type(),
				Fingerprint:    ssh.FingerprintSHA256(key),
				KnownHostsPath: khPath,
				Status:         status,
				Line:           knownhosts.Line([]string{norm}, key),
			}
			return errProbeCaptured
		},
	}

	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn, _, _, hsErr := ssh.NewClientConn(rawConn, addr, probeCfg)
	if conn != nil {
		_ = conn.Close()
	}
	if captured != nil {
		return captured, nil
	}
	return nil, fmt.Errorf("probe host key %s: %w", addr, hsErr)
}

// TrustHostKey verifies that the server presents expectedFingerprint and records it in known_hosts.
// When replaceOnMismatch is true, conflicting entries for the same host:port are replaced.
func TrustHostKey(
	ctx context.Context,
	cfg *config.Config,
	t config.Target,
	expectedFingerprint string,
	replaceOnMismatch bool,
) (*HostKeyInfo, error) {
	want := strings.TrimSpace(expectedFingerprint)
	if want == "" {
		return nil, errors.New("expected SHA256 fingerprint is required")
	}
	info, err := ProbeHostKey(ctx, cfg, t)
	if err != nil {
		return nil, err
	}
	if info.Fingerprint != want {
		return nil, fmt.Errorf("fingerprint changed during verification (got %s, expected %s)", info.Fingerprint, want)
	}
	if info.Status == "trusted" {
		return info, nil
	}
	if info.Status == "mismatch" && !replaceOnMismatch {
		return nil, fmt.Errorf(
			"conflit de clé SSH dans %s pour %s:%d — cochez le remplacement explicite si la machine a été réinstallée",
			info.KnownHostsPath, info.Host, info.Port,
		)
	}

	khPath := info.KnownHostsPath
	if err := os.MkdirAll(filepath.Dir(khPath), 0o700); err != nil {
		return nil, err
	}

	norm := knownhosts.Normalize(net.JoinHostPort(info.Host, fmt.Sprintf("%d", info.Port)))
	var keptLines []string
	if existing, readErr := os.ReadFile(khPath); readErr == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(existing), "\r\n", "\n"), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if replaceOnMismatch && hostLineMatches(trimmed, norm) {
				continue
			}
			keptLines = append(keptLines, line)
		}
	}
	keptLines = append(keptLines, info.Line)
	payload := strings.Join(keptLines, "\n") + "\n"

	tmp := khPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(payload), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, khPath); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	info.Status = "trusted"
	return info, nil
}

func hostLineMatches(line, normalizedHost string) bool {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return false
	}
	for _, token := range strings.Split(fields[0], ",") {
		if strings.EqualFold(strings.TrimSpace(token), normalizedHost) {
			return true
		}
	}
	return false
}
