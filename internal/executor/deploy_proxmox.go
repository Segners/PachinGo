package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/crypto"
	"github.com/Segners/PachinGo/internal/sshx"
)

// ProxmoxDeployRequest holds ephemeral SSH credentials for a Proxmox VE host
// to push pachingo-helper into all running LXC containers via `pct push` + `pct exec`.
type ProxmoxDeployRequest struct {
	ProxmoxHost    string `json:"proxmox_host"`
	ProxmoxPort    int    `json:"proxmox_port"`
	ProxmoxUser    string `json:"proxmox_user"`
	ProxmoxPass    string `json:"proxmox_pass"`
	ProxmoxKey     string `json:"proxmox_key"`
	ProxmoxKeyPass string `json:"proxmox_key_pass"`
	PublicKey      string `json:"public_key"`
	ExcludeVMIDs   string `json:"exclude_vmids"`
	SwitchMode     bool   `json:"switch_mode"`
}

// ProxmoxLXCDeployResult reports the outcome for one LXC container discovered on the Proxmox host.
type ProxmoxLXCDeployResult struct {
	VMID    int      `json:"vmid"`
	Name    string   `json:"name"`
	IPs     []string `json:"ips,omitempty"`
	Arch    string   `json:"arch,omitempty"`
	Success bool     `json:"success"`
	Detail  string   `json:"detail,omitempty"`
	Error   string   `json:"error,omitempty"`
}

var excludeVMIDTokenRe = regexp.MustCompile(`^[0-9]{1,9}$`)

// NormalizeProxmoxEndpoint extracts host and port (defaulting to 22) from user input.
func NormalizeProxmoxEndpoint(rawHost string, rawPort int) (string, int, error) {
	s := strings.TrimSpace(rawHost)
	s = strings.TrimPrefix(s, "ssh://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return "", 0, errors.New("adresse IP ou nom d'hôte du serveur Proxmox requis")
	}
	port := rawPort
	if port <= 0 {
		port = 22
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("port SSH Proxmox invalide : %q", pStr)
		}
		// Ignore Web UI port 8006 if accidentally pasted from browser URL and use explicit SSH port
		if p == 8006 && rawPort > 0 && rawPort != 8006 {
			port = rawPort
		} else if p != 8006 {
			port = p
		}
		s = h
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port SSH Proxmox hors limites : %d", port)
	}
	if strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n'\"`;|&$()") {
		return "", 0, fmt.Errorf("hôte Proxmox invalide : %q", s)
	}
	return s, port, nil
}

func parseExcludeVMIDs(raw string) (string, error) {
	var ids []string
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if !excludeVMIDTokenRe.MatchString(tok) {
			return "", fmt.Errorf("VMID à exclure invalide : %q (nombres uniquement)", tok)
		}
		ids = append(ids, tok)
	}
	return strings.Join(ids, " "), nil
}

// DeployHelperViaProxmox connects once over SSH to a Proxmox VE node, uploads pachingo-helper,
// and deploys it into all running LXC containers via `pct push` and `pct exec`.
func DeployHelperViaProxmox(
	ctx context.Context,
	cfg *config.Config,
	req ProxmoxDeployRequest,
	resolveBin BinaryResolver,
	log LogFunc,
) ([]ProxmoxLXCDeployResult, error) {
	pubKey, err := ValidateSSHPublicKey(req.PublicKey)
	if err != nil {
		return nil, err
	}
	if resolveBin == nil {
		return nil, errors.New("binary resolver manquant")
	}
	host, port, err := NormalizeProxmoxEndpoint(req.ProxmoxHost, req.ProxmoxPort)
	if err != nil {
		return nil, err
	}
	excludeSpaceSep, err := parseExcludeVMIDs(req.ExcludeVMIDs)
	if err != nil {
		return nil, err
	}
	user := strings.TrimSpace(req.ProxmoxUser)
	if user == "" {
		user = "root"
	}

	pveTarget := config.Target{
		Name:       "proxmox:" + host,
		Kind:       config.KindVM,
		Host:       host,
		Port:       port,
		User:       user,
		PrivateKey: strings.TrimSpace(req.ProxmoxKey),
		Mode:       config.ModeStandard,
	}
	if pveTarget.PrivateKey == "" {
		pveTarget.PrivateKey = cfg.SSH.DefaultKey
	}
	if pveTarget.PrivateKey == "" {
		for _, cand := range []string{"~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"} {
			if fi, statErr := os.Stat(config.ExpandHome(cand)); statErr == nil && fi.Mode().IsRegular() {
				pveTarget.PrivateKey = cand
				break
			}
		}
	}
	if strings.TrimSpace(req.ProxmoxKeyPass) != "" {
		encKP, kpErr := crypto.Encrypt(req.ProxmoxKeyPass)
		if kpErr != nil {
			return nil, fmt.Errorf("chiffrement temporaire de la passphrase de clé : %w", kpErr)
		}
		pveTarget.KeyPassphraseEnc = encKP
	}
	if strings.TrimSpace(req.ProxmoxPass) != "" {
		enc, encErr := crypto.Encrypt(req.ProxmoxPass)
		if encErr != nil {
			return nil, fmt.Errorf("chiffrement temporaire du mot de passe Proxmox : %w", encErr)
		}
		pveTarget.PasswordEnc = enc
	}

	emit(log, pveTarget.Name, fmt.Sprintf("→ [proxmox] connexion SSH à %s@%s:%d…", user, host, port))
	client, err := sshx.Dial(ctx, cfg, pveTarget)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()
	if req.ProxmoxPass != "" {
		client.AddRedactedSecret(req.ProxmoxPass)
	}

	probeOut, probeErr := client.Run(ctx, `printf '%s|%s|%s\n' "$(uname -s 2>/dev/null)" "$(uname -m 2>/dev/null)" "$(id -u 2>/dev/null)"`)
	if probeErr != nil {
		return nil, fmt.Errorf("sonde SSH Proxmox : %w", probeErr)
	}
	parts := strings.Split(strings.TrimSpace(strings.SplitN(strings.TrimSpace(probeOut), "\n", 2)[0]), "|")
	if len(parts) < 3 || !strings.EqualFold(strings.TrimSpace(parts[0]), "linux") {
		return nil, fmt.Errorf("hôte %s n'est pas un serveur Linux Proxmox valide", host)
	}
	goarch, err := MapUnameArch(parts[1])
	if err != nil {
		return nil, err
	}
	isRoot := strings.TrimSpace(parts[2]) == "0"

	binBytes, err := resolveBin(goarch)
	if err != nil {
		return nil, err
	}
	if len(binBytes) < 4 || string(binBytes[:4]) != "\x7fELF" {
		return nil, fmt.Errorf("binaire Linux %s invalide", goarch)
	}
	sum := sha256.Sum256(binBytes)
	expectedSHA := hex.EncodeToString(sum[:])

	emit(log, pveTarget.Name, fmt.Sprintf("→ [proxmox] envoi unique du binaire pachingo-helper (%s)…", goarch))
	uploadCmd := `umask 077 && tmp=$(mktemp "${HOME:-/tmp}/.pachingo-pve-helper.XXXXXX" 2>/dev/null || mktemp /tmp/.pachingo-pve-helper.XXXXXX) && cat > "$tmp" && printf 'PACHINGO_TMP:%s\n' "$tmp"`
	upOut, upErr := client.UploadStream(ctx, uploadCmd, bytes.NewReader(binBytes))
	if upErr != nil {
		return nil, fmt.Errorf("téléversement vers Proxmox : %w (%s)", upErr, strings.TrimSpace(upOut))
	}
	tmpPath := extractMarkerValue(upOut, "PACHINGO_TMP:")
	if tmpPath == "" || !strings.HasPrefix(tmpPath, "/") || strings.ContainsAny(tmpPath, " '\"`;|&$()\n\r") {
		return nil, fmt.Errorf("chemin temporaire Proxmox invalide : %q", tmpPath)
	}

	script := buildProxmoxRemotePushScript(tmpPath, expectedSHA, goarch, pubKey, excludeSpaceSep)
	emit(log, pveTarget.Name, "→ [proxmox] déploiement pct push sur tous les conteneurs LXC démarrés…")
	out, runErr := runBootstrapPrivileged(ctx, client, pveTarget, isRoot, req.ProxmoxPass, script)
	if runErr != nil {
		_, _ = client.Run(ctx, "rm -f "+sshx.ShellQuote(tmpPath))
		results := parseProxmoxLXCResults(out)
		if len(results) > 0 {
			return results, nil
		}
		return nil, fmt.Errorf("exécution root sur Proxmox : %w (%s)", runErr, strings.TrimSpace(out))
	}

	results := parseProxmoxLXCResults(out)
	if len(results) == 0 {
		return nil, errors.New("aucun conteneur LXC en cours d'exécution ('running') trouvé par 'pct list' sur ce nœud Proxmox")
	}
	return results, nil
}

func buildProxmoxRemotePushScript(tmpPath, expectedSHA, hostArch, pubKey, excludeSpaceSep string) string {
	cleanPub := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(pubKey), "'", ""), "\n", "")
	return fmt.Sprintf(`set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
TMP_BIN=%s
EXPECTED_SHA=%s
HOST_ARCH=%s
EXCLUDE=" %s "
PUBKEY='%s'
trap 'rm -f "$TMP_BIN"' EXIT

if ! command -v pct >/dev/null 2>&1; then
  echo "ERREUR: commande '/usr/sbin/pct' introuvable — vérifiez que vous avez saisi l'adresse IP du serveur Proxmox VE." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  GOT_SHA=$(sha256sum "$TMP_BIN" | awk '{print $1}')
elif command -v openssl >/dev/null 2>&1; then
  GOT_SHA=$(openssl dgst -sha256 "$TMP_BIN" | awk '{print $NF}')
else
  echo "ERREUR: sha256sum introuvable sur Proxmox" >&2
  exit 1
fi

if [ "$GOT_SHA" != "$EXPECTED_SHA" ]; then
  echo "ERREUR: SHA-256 invalide sur Proxmox (attendu $EXPECTED_SHA, reçu $GOT_SHA)" >&2
  exit 1
fi
chmod 0644 "$TMP_BIN"

for vmid in $(pct list | awk 'NR>1 && $2=="running" {print $1}'); do
  CNAME=$(pct config "$vmid" 2>/dev/null | awk '/^hostname:/ {print $2; exit}')
  [ -n "$CNAME" ] || CNAME="lxc-$vmid"
  CIPS=$(pct exec "$vmid" -- hostname -I 2>/dev/null | tr '\r\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//' || true)

  case "$EXCLUDE" in
    *" $vmid "*)
      printf 'PACHINGO_PVE_RES:%%s|%%s|%%s|%%s|skip|Ignoré (liste exclusion)\n' "$vmid" "$CNAME" "$CIPS" "$HOST_ARCH"
      continue
      ;;
  esac

  RAW_ARCH=$(pct exec "$vmid" -- uname -m 2>/dev/null || echo "unknown")
  CARCH=""
  case "$RAW_ARCH" in
    x86_64|amd64) CARCH="amd64" ;;
    aarch64|arm64) CARCH="arm64" ;;
  esac

  if [ "$CARCH" != "$HOST_ARCH" ]; then
    printf 'PACHINGO_PVE_RES:%%s|%%s|%%s|%%s|err|Architecture LXC (%%s) différente du nœud\n' "$vmid" "$CNAME" "$CIPS" "$RAW_ARCH" "$RAW_ARCH"
    continue
  fi

  if ! pct push "$vmid" "$TMP_BIN" /usr/local/sbin/pachingo-helper.new >/dev/null 2>&1; then
    printf 'PACHINGO_PVE_RES:%%s|%%s|%%s|%%s|err|Échec de pct push dans le conteneur\n' "$vmid" "$CNAME" "$CIPS" "$CARCH"
    continue
  fi

  if ERR_MSG=$(pct exec "$vmid" -- sh -s "$PUBKEY" <<'LXCEOF' 2>&1
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
PUB="$1"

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

if ! command -v sudo >/dev/null 2>&1; then
  echo "sudo introuvable et installation auto impossible" >&2
  exit 1
fi

chown root:root /usr/local/sbin/pachingo-helper.new
chmod 0755 /usr/local/sbin/pachingo-helper.new
mv -f /usr/local/sbin/pachingo-helper.new /usr/local/sbin/pachingo-helper

if ! id -u pachingo >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/pachingo --shell /bin/sh pachingo
  else
    adduser -S -D -h /var/lib/pachingo -s /bin/sh pachingo
  fi
fi
passwd -l pachingo >/dev/null 2>&1 || usermod -L pachingo >/dev/null 2>&1 || true

mkdir -p /etc/sudoers.d
cat >/etc/sudoers.d/pachingo <<'SUDOEOF'
Defaults:pachingo !requiretty
Defaults:pachingo env_keep += "SSH_ORIGINAL_COMMAND"
pachingo ALL=(root) NOPASSWD: /usr/local/sbin/pachingo-helper
SUDOEOF
chmod 0440 /etc/sudoers.d/pachingo
if command -v visudo >/dev/null 2>&1; then
  visudo -cf /etc/sudoers.d/pachingo >/dev/null
fi

PACHINGO_HOME=$(getent passwd pachingo | cut -d: -f6)
mkdir -p "$PACHINGO_HOME/.ssh"
printf 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper" %%s\n' "$PUB" >"$PACHINGO_HOME/.ssh/authorized_keys"
chown -R pachingo: "$PACHINGO_HOME/.ssh"
chmod 0700 "$PACHINGO_HOME/.ssh"
chmod 0600 "$PACHINGO_HOME/.ssh/authorized_keys"

/usr/local/sbin/pachingo-helper ping >/dev/null
LXCEOF
  ); then
    SSH_NOTE="Installée & verrouillée"
    if ! pct exec "$vmid" -- sh -c 'pgrep -x sshd >/dev/null 2>&1 || systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null'; then
      SSH_NOTE="Installée (attention: démon sshd inactif dans ce LXC)"
    fi
    printf 'PACHINGO_PVE_RES:%%s|%%s|%%s|%%s|ok|%%s\n' "$vmid" "$CNAME" "$CIPS" "$CARCH" "$SSH_NOTE"
  else
    CLEAN_ERR=$(printf '%%s' "$ERR_MSG" | tr '\r\n|' '   ' | head -c 240)
    printf 'PACHINGO_PVE_RES:%%s|%%s|%%s|%%s|err|%%s\n' "$vmid" "$CNAME" "$CIPS" "$CARCH" "$CLEAN_ERR"
  fi
done
`,
		sshx.ShellQuote(tmpPath),
		sshx.ShellQuote(expectedSHA),
		sshx.ShellQuote(hostArch),
		excludeSpaceSep,
		cleanPub,
	)
}

func parseProxmoxLXCResults(out string) []ProxmoxLXCDeployResult {
	var list []ProxmoxLXCDeployResult
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PACHINGO_PVE_RES:") {
			continue
		}
		payload := strings.TrimPrefix(line, "PACHINGO_PVE_RES:")
		parts := strings.SplitN(payload, "|", 6)
		if len(parts) < 6 {
			continue
		}
		vmid, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
		ips := strings.Fields(parts[2])
		state := strings.TrimSpace(parts[4])
		msg := strings.TrimSpace(parts[5])

		item := ProxmoxLXCDeployResult{
			VMID: vmid,
			Name: strings.TrimSpace(parts[1]),
			IPs:  ips,
			Arch: strings.TrimSpace(parts[3]),
		}
		switch state {
		case "ok":
			item.Success = true
			item.Detail = msg
		case "skip":
			item.Success = true
			item.Detail = msg
		default:
			item.Success = false
			item.Error = msg
		}
		list = append(list, item)
	}
	return list
}
