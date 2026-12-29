package sshx_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/crypto"
	"github.com/Segners/PachinGo/internal/sshx"
	"golang.org/x/crypto/ssh"
)

type mockSSHServer struct {
	ln       net.Listener
	mu       sync.RWMutex
	hostKey  ssh.Signer
	allowKey ssh.PublicKey
	execOut  string
	wg       sync.WaitGroup
}

func startMockSSHServer(t *testing.T, hostKey ssh.Signer, allowKey ssh.PublicKey, execOut string) (*mockSSHServer, string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mockSSHServer{
		ln:       ln,
		hostKey:  hostKey,
		allowKey: allowKey,
		execOut:  execOut,
	}
	s.wg.Add(1)
	go s.serve()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return s, host, port
}

func (s *mockSSHServer) setHostKey(k ssh.Signer) {
	s.mu.Lock()
	s.hostKey = k
	s.mu.Unlock()
}

func (s *mockSSHServer) close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *mockSSHServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockSSHServer) handleConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	s.mu.RLock()
	hk := s.hostKey
	allowKey := s.allowKey
	execOut := s.execOut
	s.mu.RUnlock()

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allowKey != nil && bytes.Equal(key.Marshal(), allowKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
	}
	srvCfg.AddHostKey(hk)

	_, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range requests {
				if req.Type == "exec" {
					_ = req.Reply(true, nil)
					_, _ = ch.Write([]byte(execOut))
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
				_ = req.Reply(false, nil)
			}
		}()
	}
}

func generateED25519Signer(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, signer
}

func TestProbeAndTrustHostKeyLifecycle(t *testing.T) {
	_, hostKey1 := generateED25519Signer(t)
	_, hostKey2 := generateED25519Signer(t)

	srv, host, port := startMockSSHServer(t, hostKey1, nil, "")
	defer srv.close()

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	cfg := config.Default()
	cfg.SSH.KnownHosts = khPath
	cfg.SSH.ConnectTimeout = config.Duration(5 * time.Second)
	target := config.Target{Name: "lab-01", Kind: config.KindVM, Host: host, Port: port, User: "deploy"}

	ctx := context.Background()

	// 1. Initial probe must report "unknown" and match hostKey1 SHA-256 fingerprint.
	info, err := sshx.ProbeHostKey(ctx, cfg, target)
	if err != nil {
		t.Fatalf("ProbeHostKey: %v", err)
	}
	wantFP1 := ssh.FingerprintSHA256(hostKey1.PublicKey())
	if info.Status != "unknown" || info.Fingerprint != wantFP1 || info.KeyType != "ssh-ed25519" {
		t.Fatalf("unexpected initial probe: %+v (want fp=%s)", info, wantFP1)
	}

	// 2. TrustHostKey must reject wrong expected fingerprint (TOCTOU protection).
	if _, err := sshx.TrustHostKey(ctx, cfg, target, "SHA256:tampered", false); err == nil {
		t.Fatal("expected error on fingerprint mismatch")
	}

	// 3. TrustHostKey with matching fingerprint records entry and marks host trusted.
	trusted, err := sshx.TrustHostKey(ctx, cfg, target, wantFP1, false)
	if err != nil {
		t.Fatalf("TrustHostKey: %v", err)
	}
	if trusted.Status != "trusted" {
		t.Fatalf("expected trusted status, got %q", trusted.Status)
	}

	// 4. Subsequent probe reports "trusted".
	again, err := sshx.ProbeHostKey(ctx, cfg, target)
	if err != nil || again.Status != "trusted" {
		t.Fatalf("expected trusted after save, got info=%+v err=%v", again, err)
	}

	// 5. Rotate server host key -> probe must report "mismatch".
	srv.setHostKey(hostKey2)
	wantFP2 := ssh.FingerprintSHA256(hostKey2.PublicKey())
	mismatch, err := sshx.ProbeHostKey(ctx, cfg, target)
	if err != nil {
		t.Fatalf("ProbeHostKey after rotation: %v", err)
	}
	if mismatch.Status != "mismatch" || mismatch.Fingerprint != wantFP2 {
		t.Fatalf("expected mismatch with fp2, got %+v", mismatch)
	}

	// 6. TrustHostKey without replaceOnMismatch must refuse conflicting key.
	if _, err := sshx.TrustHostKey(ctx, cfg, target, wantFP2, false); err == nil {
		t.Fatal("expected mismatch refusal when replaceOnMismatch=false")
	}

	// 7. TrustHostKey with replaceOnMismatch=true replaces old key cleanly.
	rotated, err := sshx.TrustHostKey(ctx, cfg, target, wantFP2, true)
	if err != nil || rotated.Status != "trusted" {
		t.Fatalf("expected rotation success, got info=%+v err=%v", rotated, err)
	}
	finalProbe, err := sshx.ProbeHostKey(ctx, cfg, target)
	if err != nil || finalProbe.Status != "trusted" || finalProbe.Fingerprint != wantFP2 {
		t.Fatalf("expected final trusted fp2, got info=%+v err=%v", finalProbe, err)
	}
}

func TestDialWithPassphraseKeyAndSanitizedRun(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("APPDATA", tmpDir)
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	_, hostSigner := generateED25519Signer(t)
	clientPriv, clientSigner := generateED25519Signer(t)

	srv, host, port := startMockSSHServer(t, hostSigner, clientSigner.PublicKey(), "\x1b[32mhello SecretToken42!\x1b[0m\n")
	defer srv.close()

	keyPath := filepath.Join(tmpDir, "id_ed25519_enc")
	passphrase := "key-passphrase-test!"
	block, err := ssh.MarshalPrivateKeyWithPassphrase(clientPriv, "pachingo-test", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	khPath := filepath.Join(tmpDir, "known_hosts")
	cfg := config.Default()
	cfg.SSH.KnownHosts = khPath
	cfg.SSH.ConnectTimeout = config.Duration(5 * time.Second)
	cfg.SSH.CommandTimeout = config.Duration(10 * time.Second)

	target := config.Target{
		Name:       "enc-host",
		Kind:       config.KindVM,
		Host:       host,
		Port:       port,
		User:       "deploy",
		PrivateKey: keyPath,
	}

	ctx := context.Background()
	info, err := sshx.ProbeHostKey(ctx, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshx.TrustHostKey(ctx, cfg, target, info.Fingerprint, false); err != nil {
		t.Fatal(err)
	}

	// Dialing without passphrase must fail with helpful passphrase error.
	if _, err := sshx.Dial(ctx, cfg, target); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Fatalf("expected passphrase error, got %v", err)
	}

	encPass, err := crypto.Encrypt(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	target.KeyPassphraseEnc = encPass

	cl, err := sshx.Dial(ctx, cfg, target)
	if err != nil {
		t.Fatalf("Dial with encrypted key failed: %v", err)
	}
	defer func() { _ = cl.Close() }()

	cl.AddRedactedSecret("SecretToken42!")
	var streamed []string
	cl.SetLineLogger(func(line string) {
		streamed = append(streamed, line)
	})

	out, err := cl.Run(ctx, "echo test")
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if strings.Contains(out, "SecretToken42!") || strings.Contains(out, "\x1b") {
		t.Fatalf("output not properly sanitized: %q", out)
	}
	if !strings.Contains(out, "hello [REDACTED]") {
		t.Fatalf("unexpected Run output: %q", out)
	}
	if len(streamed) == 0 || strings.Contains(strings.Join(streamed, "\n"), "SecretToken42!") {
		t.Fatalf("streamed lines leaked secret or empty: %+v", streamed)
	}
}
