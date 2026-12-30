package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/crypto"
	"github.com/Segners/PachinGo/internal/helper"
	"github.com/Segners/PachinGo/internal/sshx"
)

// DeployHelperRequest holds parameters for parallel SSH deployment of pachingo-helper across targets.
// AdminUser, AdminKey, and AdminPass are ephemeral bootstrap credentials and are never persisted to YAML.
type DeployHelperRequest struct {
	TargetNames []string `json:"target_names"`
	PublicKey   string   `json:"public_key"`
	AdminUser   string   `json:"admin_user"`
	AdminKey    string   `json:"admin_key"`
	AdminPass   string   `json:"admin_pass"`
	SwitchMode  bool     `json:"switch_mode"`
}

// DeployHelperResult describes the deployment outcome on a single target.
type DeployHelperResult struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Arch    string `json:"arch,omitempty"`
	Success bool   `json:"success"`
	Detail  string `json:"detail,omitempty"`
	Error   string `json:"error,omitempty"`
}

// BinaryResolver loads or builds the static Linux pachingo-helper binary for the requested GOARCH ("amd64" or "arm64").
type BinaryResolver func(goarch string) ([]byte, error)

// ValidateSSHPublicKey ensures the public key is a clean single-line OpenSSH public key.
func ValidateSSHPublicKey(raw string) (string, error) {
	pub := strings.TrimSpace(raw)
	if pub == "" {
		return "", errors.New("clé publique SSH requise (ex. ssh-ed25519 AAAA...)")
	}
	if len(pub) > 4096 {
		return "", errors.New("clé publique SSH trop longue")
	}
	if strings.ContainsAny(pub, "\r\n'\"`$;|&<>") {
		return "", errors.New("la clé publique SSH contient des caractères non autorisés ou plusieurs lignes")
	}
	validPrefix := strings.HasPrefix(pub, "ssh-ed25519 ") ||
		strings.HasPrefix(pub, "ssh-rsa ") ||
		strings.HasPrefix(pub, "ecdsa-sha2-") ||
		strings.HasPrefix(pub, "sk-ssh-ed25519@openssh.com ") ||
		strings.HasPrefix(pub, "sk-ecdsa-sha2-")
	if !validPrefix {
		return "", errors.New("format de clé publique non reconnu (attendu : ssh-ed25519, ecdsa-sha2-* ou ssh-rsa)")
	}
	return pub, nil
}

// MapUnameArch maps `uname -m` output to GOARCH ("amd64" or "arm64").
func MapUnameArch(unameM string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(unameM)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("architecture distante non supportée : %q (supporté : x86_64, aarch64)", strings.TrimSpace(unameM))
	}
}

// DeployHelperAll pushes and locks down pachingo-helper across selected targets concurrently over SSH.
func DeployHelperAll(
	ctx context.Context,
	cfg *config.Config,
	req DeployHelperRequest,
	resolveBin BinaryResolver,
	log LogFunc,
) ([]DeployHelperResult, error) {
	pubKey, err := ValidateSSHPublicKey(req.PublicKey)
	if err != nil {
		return nil, err
	}
	if resolveBin == nil {
		return nil, errors.New("binary resolver manquant")
	}
	targets, err := cfg.SelectTargets(req.TargetNames)
	if err != nil {
		return nil, err
	}

	var binMu sync.Mutex
	binCache := map[string][]byte{}
	hashCache := map[string]string{}
	getBinary := func(goarch string) ([]byte, string, error) {
		binMu.Lock()
		defer binMu.Unlock()
		if data, ok := binCache[goarch]; ok {
			return data, hashCache[goarch], nil
		}
		data, bErr := resolveBin(goarch)
		if bErr != nil {
			return nil, "", bErr
		}
		if len(data) < 4 || string(data[:4]) != "\x7fELF" {
			return nil, "", fmt.Errorf("binaire pachingo-helper (%s) invalide (en-tête ELF absent)", goarch)
		}
		sum := sha256.Sum256(data)
		hexSum := hex.EncodeToString(sum[:])
		binCache[goarch] = data
		hashCache[goarch] = hexSum
		return data, hexSum, nil
	}

	var ephemeralPassEnc string
	if strings.TrimSpace(req.AdminPass) != "" {
		enc, encErr := crypto.Encrypt(req.AdminPass)
		if encErr != nil {
			return nil, fmt.Errorf("chiffrement temporaire du mot de passe : %w", encErr)
		}
		ephemeralPassEnc = enc
	}

	results := make([]DeployHelperResult, len(targets))
	sem := make(chan struct{}, poolSize(cfg.Concurrency))
	var wg sync.WaitGroup

	for i, origTarget := range targets {
		wg.Add(1)
		go func(i int, orig config.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := DeployHelperResult{
				Name: orig.Name,
				Host: orig.Host,
			}

			boot := orig
			boot.Mode = config.ModeStandard
			if u := strings.TrimSpace(req.AdminUser); u != "" {
				boot.User = u
			}
			if k := strings.TrimSpace(req.AdminKey); k != "" {
				boot.PrivateKey = k
			}
			if ephemeralPassEnc != "" {
				boot.PasswordEnc = ephemeralPassEnc
			}

			emit(log, orig.Name, "→ [deploy] connexion SSH initiale…")
			client, dialErr := sshx.Dial(ctx, cfg, boot)
			if dialErr != nil {
				res.Error = dialErr.Error()
				emit(log, orig.Name, "✗ "+res.Error)
				results[i] = res
				return
			}
			defer func() { _ = client.Close() }()
			if req.AdminPass != "" {
				client.AddRedactedSecret(req.AdminPass)
			}

			if arch, detail, depErr := deploySingleTarget(ctx, client, orig, pubKey, req.AdminPass, getBinary, log); depErr != nil {
				res.Arch = arch
				res.Error = depErr.Error()
				emit(log, orig.Name, "✗ "+res.Error)
			} else {
				res.Arch = arch
				res.Success = true
				res.Detail = detail
				emit(log, orig.Name, "✓ "+detail)
			}
			results[i] = res
		}(i, origTarget)
	}

	wg.Wait()
	return results, nil
}

func deploySingleTarget(
	ctx context.Context,
	client *sshx.Client,
	orig config.Target,
	pubKey string,
	adminPass string,
	getBinary func(goarch string) ([]byte, string, error),
	log LogFunc,
) (arch string, detail string, err error) {
	probeOut, probeErr := client.Run(ctx, `printf '%s|%s|%s\n' "$(uname -s 2>/dev/null)" "$(uname -m 2>/dev/null)" "$(id -u 2>/dev/null)"`)
	if probeErr != nil {
		if helper.IsHelperInterceptOutput(probeOut) {
			return "", "Micro-sonde déjà active et verrouillée sur cette clé", nil
		}
		return "", "", fmt.Errorf("sonde système initiale : %w", probeErr)
	}

	parts := strings.Split(strings.TrimSpace(strings.SplitN(strings.TrimSpace(probeOut), "\n", 2)[0]), "|")
	if len(parts) < 3 {
		return "", "", fmt.Errorf("réponse système inattendue : %q", strings.TrimSpace(probeOut))
	}
	if !strings.EqualFold(strings.TrimSpace(parts[0]), "linux") {
		return "", "", fmt.Errorf("OS distant non supporté : %q (Linux requis)", parts[0])
	}
	goarch, archErr := MapUnameArch(parts[1])
	if archErr != nil {
		return "", "", archErr
	}
	isRoot := strings.TrimSpace(parts[2]) == "0"

	binBytes, expectedSHA256, binErr := getBinary(goarch)
	if binErr != nil {
		return goarch, "", binErr
	}

	emit(log, orig.Name, fmt.Sprintf("→ [deploy] envoi de pachingo-helper (%s, %.1f Mio)…", goarch, float64(len(binBytes))/(1024*1024)))
	uploadCmd := `umask 077 && tmp=$(mktemp "${HOME:-/tmp}/.pachingo-helper.XXXXXX" 2>/dev/null || mktemp /tmp/.pachingo-helper.XXXXXX) && cat > "$tmp" && printf 'PACHINGO_TMP:%s\n' "$tmp"`
	upOut, upErr := client.UploadStream(ctx, uploadCmd, bytes.NewReader(binBytes))
	if upErr != nil {
		return goarch, "", fmt.Errorf("téléversement du binaire : %w (%s)", upErr, strings.TrimSpace(upOut))
	}

	tmpPath := extractMarkerValue(upOut, "PACHINGO_TMP:")
	if tmpPath == "" || !strings.HasPrefix(tmpPath, "/") || strings.ContainsAny(tmpPath, " '\"`;|&$()\n\r") {
		return goarch, "", fmt.Errorf("chemin temporaire distant invalide : %q", tmpPath)
	}

	installBody := buildAtomicInstallScript(tmpPath, expectedSHA256, pubKey)
	emit(log, orig.Name, "→ [deploy] vérification SHA-256 et verrouillage du compte pachingo…")

	out, instErr := runBootstrapPrivileged(ctx, client, orig, isRoot, adminPass, installBody)
	if instErr != nil {
		// Ensure temporary uploaded file is cleaned up on failure
		_, _ = client.Run(ctx, "rm -f "+sshx.ShellQuote(tmpPath))
		return goarch, "", fmt.Errorf("installation root : %w (%s)", instErr, strings.TrimSpace(out))
	}

	return goarch, fmt.Sprintf("pachingo-helper (%s) installé et verrouillé", goarch), nil
}

func extractMarkerValue(out, prefix string) string {
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func buildAtomicInstallScript(tmpPath, expectedSHA256, pubKey string) string {
	baseSetup := helper.BuildLinuxInstallScript(pubKey)
	return fmt.Sprintf(`set -eu
TMP_BIN=%s
EXPECTED_SHA=%s
trap 'rm -f "$TMP_BIN" /usr/local/sbin/pachingo-helper.new' EXIT

if command -v sha256sum >/dev/null 2>&1; then
  GOT_SHA=$(sha256sum "$TMP_BIN" | awk '{print $1}')
elif command -v openssl >/dev/null 2>&1; then
  GOT_SHA=$(openssl dgst -sha256 "$TMP_BIN" | awk '{print $NF}')
else
  echo "ERREUR: sha256sum ou openssl requis pour vérifier l'intégrité du binaire" >&2
  exit 1
fi

if [ "$GOT_SHA" != "$EXPECTED_SHA" ]; then
  echo "ERREUR: empreinte SHA-256 invalide (attendu $EXPECTED_SHA, reçu $GOT_SHA)" >&2
  exit 1
fi

if ! command -v sudo >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q sudo
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q sudo
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache -q sudo
  fi
fi

mkdir -p /usr/local/sbin
cp "$TMP_BIN" /usr/local/sbin/pachingo-helper.new
chown root:root /usr/local/sbin/pachingo-helper.new
chmod 0755 /usr/local/sbin/pachingo-helper.new
mv -f /usr/local/sbin/pachingo-helper.new /usr/local/sbin/pachingo-helper
rm -f "$TMP_BIN"

%s

/usr/local/sbin/pachingo-helper ping >/dev/null
`, sshx.ShellQuote(tmpPath), sshx.ShellQuote(expectedSHA256), baseSetup)
}

func runBootstrapPrivileged(
	ctx context.Context,
	client *sshx.Client,
	orig config.Target,
	isRoot bool,
	adminPass string,
	script string,
) (string, error) {
	quoted := sshx.ShellQuote(script)
	if isRoot {
		return client.Run(ctx, "/bin/sh -c "+quoted)
	}

	// Check passwordless sudo first
	if probe, err := client.Run(ctx, `sudo -n true >/dev/null 2>&1; echo EXIT:$?`); err == nil && strings.Contains(probe, "EXIT:0") {
		return client.Run(ctx, "sudo -n /bin/sh -c "+quoted)
	}

	sudoSecret := strings.TrimSpace(adminPass)
	if sudoSecret == "" {
		enc := orig.SudoPasswordEnc
		if enc == "" {
			enc = orig.PasswordEnc
		}
		if enc != "" {
			if dec, err := crypto.Decrypt(enc); err == nil {
				sudoSecret = dec
				client.AddRedactedSecret(dec)
			}
		}
	}
	if sudoSecret == "" {
		return "", errors.New("élévation sudo avec mot de passe requise — renseignez le mot de passe initial dans la fenêtre de déploiement (ou connectez-vous en root)")
	}
	return client.RunWithStdin(ctx, "sudo -S -p '' /bin/sh -c "+quoted, []byte(sudoSecret+"\n"))
}
