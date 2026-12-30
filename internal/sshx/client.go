package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/crypto"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const maxOutputBytes = 8 << 20 // 8 MiB safety cap per command

var (
	ansiOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiCSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
)

// Client wraps an SSH connection for a single target.
type Client struct {
	cfg         *config.Config
	target      config.Target
	client      *ssh.Client
	jumpClient  *ssh.Client
	jumpAgent   io.Closer
	agentCloser io.Closer
	onLine      func(line string) // optional live console callback

	secretMu sync.RWMutex
	secrets  []string
}

// SetLineLogger registers a callback invoked for each stdout/stderr line.
func (c *Client) SetLineLogger(fn func(line string)) {
	c.onLine = fn
}

// AddRedactedSecret registers a sensitive value to scrub from command outputs and live logs.
func (c *Client) AddRedactedSecret(secret string) {
	if secret == "" {
		return
	}
	c.secretMu.Lock()
	defer c.secretMu.Unlock()
	for _, s := range c.secrets {
		if s == secret {
			return
		}
	}
	c.secrets = append(c.secrets, secret)
}

func (c *Client) sanitize(s string) string {
	c.secretMu.RLock()
	secrets := append([]string(nil), c.secrets...)
	c.secretMu.RUnlock()
	return SanitizeOutput(s, secrets...)
}

// SanitizeOutput strips dangerous ANSI terminal escape sequences and redacts secrets.
func SanitizeOutput(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	s = ansiOSCRe.ReplaceAllString(s, "")
	s = ansiCSIRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hardenedAlgorithms() ssh.Config {
	return ssh.Config{
		Ciphers: []string{
			"chacha20-poly1305@openssh.com",
			"aes256-gcm@openssh.com",
			"aes128-gcm@openssh.com",
			"aes256-ctr",
			"aes192-ctr",
			"aes128-ctr",
		},
		KeyExchanges: []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256",
			"ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521",
			"diffie-hellman-group14-sha256",
		},
		MACs: []string{
			"hmac-sha2-256-etm@openssh.com",
			"hmac-sha2-512-etm@openssh.com",
			"hmac-sha2-256",
			"hmac-sha2-512",
		},
	}
}

// Dial opens an SSH session to the target using key, agent, or encrypted password.
func Dial(ctx context.Context, cfg *config.Config, t config.Target) (*Client, error) {
	user := t.User
	if user == "" {
		user = cfg.SSH.DefaultUser
	}
	port := t.Port
	if port == 0 {
		port = cfg.SSH.DefaultPort
	}
	timeout := cfg.SSH.ConnectTimeout.Std()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	auth, agentCloser, pwSecret, err := buildAuth(t, cfg)
	if err != nil {
		return nil, err
	}

	hostKeyCallback, err := hostKeyCallback(cfg.SSH.KnownHosts)
	if err != nil {
		if agentCloser != nil {
			_ = agentCloser.Close()
		}
		return nil, err
	}

	sshCfg := &ssh.ClientConfig{
		Config:          hardenedAlgorithms(),
		User:            user,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(t.Host, fmt.Sprintf("%d", port))
	rawConn, jumpClient, jumpAgent, err := dialTargetTransport(ctx, cfg, t, addr, timeout, hostKeyCallback)
	if err != nil {
		if agentCloser != nil {
			_ = agentCloser.Close()
		}
		return nil, err
	}

	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		if jumpClient != nil {
			_ = jumpClient.Close()
		}
		if jumpAgent != nil {
			_ = jumpAgent.Close()
		}
		if agentCloser != nil {
			_ = agentCloser.Close()
		}
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	cl := &Client{
		cfg:         cfg,
		target:      t,
		client:      ssh.NewClient(conn, chans, reqs),
		jumpClient:  jumpClient,
		jumpAgent:   jumpAgent,
		agentCloser: agentCloser,
	}
	if pwSecret != "" {
		cl.AddRedactedSecret(pwSecret)
	}
	return cl, nil
}

func dialTargetTransport(
	ctx context.Context,
	cfg *config.Config,
	t config.Target,
	targetAddr string,
	timeout time.Duration,
	hkCallback ssh.HostKeyCallback,
) (net.Conn, *ssh.Client, io.Closer, error) {
	rawJump := strings.TrimSpace(t.JumpHost)
	if rawJump == "" {
		rawJump = strings.TrimSpace(cfg.SSH.JumpHost)
	}
	if rawJump == "" {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var dialer net.Dialer
		conn, err := dialer.DialContext(dialCtx, "tcp", targetAddr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ssh dial %s: %w", targetAddr, err)
		}
		return conn, nil, nil, nil
	}

	jUser, jHost, jPort, err := config.ParseJumpEndpoint(rawJump)
	if err != nil {
		return nil, nil, nil, err
	}
	if jUser == "" {
		jUser = cfg.SSH.JumpUser
	}
	if jUser == "" {
		jUser = cfg.SSH.DefaultUser
	}
	if jUser == "" {
		jUser = t.User
	}
	jKey := cfg.SSH.JumpPrivateKey
	if jKey == "" {
		jKey = cfg.SSH.DefaultKey
	}
	if jKey == "" {
		jKey = t.PrivateKey
	}

	jTarget := config.Target{
		Name:       "bastion:" + jHost,
		Host:       jHost,
		Port:       jPort,
		User:       jUser,
		PrivateKey: jKey,
	}
	jAuth, jAgent, _, err := buildAuth(jTarget, cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bastion auth %s: %w", jHost, err)
	}
	if hkCallback == nil {
		hkCallback, err = hostKeyCallback(cfg.SSH.KnownHosts)
		if err != nil {
			if jAgent != nil {
				_ = jAgent.Close()
			}
			return nil, nil, nil, err
		}
	}

	jAddr := net.JoinHostPort(jHost, fmt.Sprintf("%d", jPort))
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	jRaw, err := dialer.DialContext(dialCtx, "tcp", jAddr)
	if err != nil {
		if jAgent != nil {
			_ = jAgent.Close()
		}
		return nil, nil, nil, fmt.Errorf("bastion dial %s: %w", jAddr, err)
	}

	jCfg := &ssh.ClientConfig{
		Config:          hardenedAlgorithms(),
		User:            jUser,
		Auth:            jAuth,
		HostKeyCallback: hkCallback,
		Timeout:         timeout,
	}
	_ = jRaw.SetDeadline(time.Now().Add(timeout))
	jConn, jChans, jReqs, err := ssh.NewClientConn(jRaw, jAddr, jCfg)
	if err != nil {
		_ = jRaw.Close()
		if jAgent != nil {
			_ = jAgent.Close()
		}
		return nil, nil, nil, fmt.Errorf("bastion ssh %s: %w", jAddr, err)
	}
	_ = jRaw.SetDeadline(time.Time{})
	jClient := ssh.NewClient(jConn, jChans, jReqs)

	tunneled, err := jClient.Dial("tcp", targetAddr)
	if err != nil {
		_ = jClient.Close()
		if jAgent != nil {
			_ = jAgent.Close()
		}
		return nil, nil, nil, fmt.Errorf("bastion tunnel %s -> %s: %w", jAddr, targetAddr, err)
	}
	return tunneled, jClient, jAgent, nil
}

func buildAuth(t config.Target, cfg *config.Config) ([]ssh.AuthMethod, io.Closer, string, error) {
	var methods []ssh.AuthMethod

	keyPath := t.PrivateKey
	if keyPath == "" {
		keyPath = cfg.SSH.DefaultKey
	}
	if keyPath != "" {
		signer, err := loadPrivateKey(config.ExpandHome(keyPath), t.KeyPassphraseEnc)
		if err != nil {
			return nil, nil, "", err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	a, agentCloser := agentAuth()
	if a != nil {
		methods = append(methods, a)
	}

	var pwSecret string
	if t.PasswordEnc != "" {
		pw, err := crypto.Decrypt(t.PasswordEnc)
		if err != nil {
			if agentCloser != nil {
				_ = agentCloser.Close()
			}
			return nil, nil, "", fmt.Errorf("decrypt password: %w", err)
		}
		pwSecret = pw
		methods = append(methods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	}

	if len(methods) == 0 {
		if agentCloser != nil {
			_ = agentCloser.Close()
		}
		return nil, nil, "", fmt.Errorf("target %s: no SSH auth method (private key, agent, or password_enc)", t.Name)
	}
	return methods, agentCloser, pwSecret, nil
}

func loadPrivateKey(path, passphraseEnc string) (ssh.Signer, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat private key %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("private key %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key %s has insecure permissions %04o (fix with chmod 600)", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	defer clear(data)

	if passphraseEnc != "" {
		pass, decErr := crypto.Decrypt(passphraseEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt key passphrase: %w", decErr)
		}
		passBytes := []byte(pass)
		defer clear(passBytes)
		signer, parseErr := ssh.ParsePrivateKeyWithPassphrase(data, passBytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse encrypted private key %s: %w", path, parseErr)
		}
		return signer, nil
	}

	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		var passMissing *ssh.PassphraseMissingError
		if errors.As(err, &passMissing) {
			return nil, fmt.Errorf("private key %s requires a passphrase — configure key passphrase on the target", path)
		}
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	return signer, nil
}

func agentAuth() (ssh.AuthMethod, io.Closer) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil
	}
	return ssh.PublicKeysCallback(agent.NewClient(conn).Signers), conn
}

func hostKeyCallback(knownHostsPath string) (ssh.HostKeyCallback, error) {
	path := config.ExpandHome(knownHostsPath)
	if path == "" {
		path = filepath.Join(mustHome(), ".ssh", "known_hosts")
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("known_hosts file not found at %s — add host keys before connecting", path)
		}
		return nil, err
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	return cb, nil
}

func mustHome() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

// Close closes the SSH connection, any bastion tunnel, and any opened agent sockets.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	var closeErr error
	if c.client != nil {
		closeErr = c.client.Close()
		c.client = nil
	}
	if c.jumpClient != nil {
		_ = c.jumpClient.Close()
		c.jumpClient = nil
	}
	if c.agentCloser != nil {
		_ = c.agentCloser.Close()
		c.agentCloser = nil
	}
	if c.jumpAgent != nil {
		_ = c.jumpAgent.Close()
		c.jumpAgent = nil
	}
	return closeErr
}

// Run executes a remote command and returns combined stdout+stderr.
func (c *Client) Run(ctx context.Context, command string) (string, error) {
	return c.RunWithStdin(ctx, command, nil)
}

// UploadStream executes a remote command while streaming raw binary data over stdin WITHOUT allocating a PTY
// (preserving 8-bit binary integrity without TTY line-discipline mangling).
func (c *Client) UploadStream(ctx context.Context, command string, r io.Reader) (string, error) {
	timeout := c.cfg.SSH.CommandTimeout.Std()
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	session, err := c.client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	session.Stdin = r
	out := safeBuffer{limit: maxOutputBytes}
	session.Stdout = &out
	session.Stderr = &out

	errCh := make(chan error, 1)
	go func() {
		errCh <- session.Run(command)
	}()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return c.sanitize(out.String()), ctx.Err()
	case err := <-errCh:
		return c.sanitize(out.String()), err
	}
}

// RunWithStdin executes a remote command, optionally feeding stdin (e.g. sudo -S).
func (c *Client) RunWithStdin(ctx context.Context, command string, stdin []byte) (string, error) {
	timeout := c.cfg.SSH.CommandTimeout.Std()
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	session, err := c.client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	// PTY only when feeding sudo -S (some hosts use Defaults requiretty).
	if stdin != nil {
		_ = session.RequestPty("xterm", 40, 80, ssh.TerminalModes{
			ssh.ECHO:          0,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		})
		session.Stdin = bytes.NewReader(stdin)
	}

	// Never share one bytes.Buffer across Stdout+Stderr without sync.
	out := safeBuffer{limit: maxOutputBytes}
	var streamer *lineStreamer
	var writer io.Writer = &out
	if c.onLine != nil {
		streamer = newLineStreamer(func(line string) {
			c.onLine(c.sanitize(line))
		})
		writer = io.MultiWriter(&out, streamer)
	}
	session.Stdout = writer
	session.Stderr = writer

	errCh := make(chan error, 1)
	go func() {
		errCh <- session.Run(command)
	}()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		if streamer != nil {
			streamer.Flush()
		}
		return c.sanitize(out.String()), ctx.Err()
	case err := <-errCh:
		if streamer != nil {
			streamer.Flush()
		}
		return c.sanitize(out.String()), err
	}
}

// lineStreamer splits writes into lines and invokes onLine for each.
type lineStreamer struct {
	mu     sync.Mutex
	buf    strings.Builder
	onLine func(line string)
}

func newLineStreamer(onLine func(line string)) *lineStreamer {
	return &lineStreamer{onLine: onLine}
}

func (l *lineStreamer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			line := strings.TrimRight(l.buf.String(), "\r")
			l.buf.Reset()
			if l.onLine != nil {
				l.onLine(line)
			}
			continue
		}
		l.buf.WriteByte(b)
	}
	return len(p), nil
}

func (l *lineStreamer) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buf.Len() == 0 {
		return
	}
	line := strings.TrimRight(l.buf.String(), "\r")
	l.buf.Reset()
	if l.onLine != nil {
		l.onLine(line)
	}
}

// safeBuffer is safe for concurrent Write from SSH stdout/stderr copy goroutines.
type safeBuffer struct {
	mu        sync.Mutex
	b         bytes.Buffer
	limit     int
	truncated bool
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	origLen := len(p)
	if s.limit > 0 {
		rem := s.limit - s.b.Len()
		if rem <= 0 {
			s.truncated = true
			return origLen, nil
		}
		if len(p) > rem {
			p = p[:rem]
			s.truncated = true
		}
	}
	_, err := s.b.Write(p)
	return origLen, err
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.truncated {
		return s.b.String() + "\n[output truncated: exceeded 8 MiB limit]"
	}
	return s.b.String()
}

// Shell runs script with /bin/sh -c and safe quoting.
func (c *Client) Shell(ctx context.Context, script string) (string, error) {
	return c.Run(ctx, "/bin/sh -c "+ShellQuote(script))
}

// ShellQuote wraps s in single quotes for POSIX sh.
func ShellQuote(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

// Target returns the associated config target.
func (c *Client) Target() config.Target {
	return c.target
}
