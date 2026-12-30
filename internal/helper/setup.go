package helper

import "strings"

func sanitizePubKeyForSingleQuote(sshPublicKey string) string {
	pub := strings.TrimSpace(sshPublicKey)
	if pub == "" {
		pub = "ssh-ed25519 AAAA...VOTRE_CLE_PUBLIQUE_SSH... pachingo-controller"
	}
	pub = strings.ReplaceAll(pub, "\r", "")
	pub = strings.ReplaceAll(pub, "\n", "")
	pub = strings.ReplaceAll(pub, "'", "")
	return pub
}

// BuildLinuxInstallScript returns a ready-to-run POSIX root setup script that configures:
// 1. A locked unprivileged system account `pachingo`
// 2. Strict `/etc/sudoers.d/pachingo` allowing ONLY `/usr/local/sbin/pachingo-helper` (no wildcard `*`)
// 3. `~pachingo/.ssh/authorized_keys` locked down with OpenSSH `restrict,command="..."`
func BuildLinuxInstallScript(sshPublicKey string) string {
	pub := sanitizePubKeyForSingleQuote(sshPublicKey)

	return `#!/bin/sh
set -eu

# 1. Vérification du binaire micro-sonde /usr/local/sbin/pachingo-helper
if [ ! -f /usr/local/sbin/pachingo-helper ]; then
  echo "ERREUR: copiez d'abord pachingo-helper dans /usr/local/sbin/pachingo-helper" >&2
  exit 1
fi
chown root:root /usr/local/sbin/pachingo-helper
chmod 0755 /usr/local/sbin/pachingo-helper

# 2. Création du compte dédié sans mot de passe 'pachingo'
if ! id -u pachingo >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/pachingo --shell /bin/sh pachingo
  else
    adduser -S -D -h /var/lib/pachingo -s /bin/sh pachingo
  fi
fi
passwd -l pachingo >/dev/null 2>&1 || usermod -L pachingo >/dev/null 2>&1 || true

# 3. Règle sudoers stricte SANS joker '*' (aucune évasion GTFOBins possible)
mkdir -p /etc/sudoers.d
cat >/etc/sudoers.d/pachingo <<'EOF'
Defaults:pachingo !requiretty
Defaults:pachingo env_keep += "SSH_ORIGINAL_COMMAND"
pachingo ALL=(root) NOPASSWD: /usr/local/sbin/pachingo-helper
EOF
chmod 0440 /etc/sudoers.d/pachingo
if command -v visudo >/dev/null 2>&1; then
  visudo -cf /etc/sudoers.d/pachingo >/dev/null
fi

# 4. Clé SSH verrouillée par ForceCommand (aucun shell, aucun port-forwarding)
PACHINGO_HOME=$(getent passwd pachingo | cut -d: -f6)
mkdir -p "$PACHINGO_HOME/.ssh"
PUBKEY='` + pub + `'
printf 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper" %s\n' "$PUBKEY" >"$PACHINGO_HOME/.ssh/authorized_keys"
chown -R pachingo: "$PACHINGO_HOME/.ssh"
chmod 0700 "$PACHINGO_HOME/.ssh"
chmod 0600 "$PACHINGO_HOME/.ssh/authorized_keys"

echo "OK: compte verrouillé 'pachingo' + micro-sonde pachingo-helper opérationnels."
`
}

// BuildProxmoxBulkLXCScript returns a ready-to-run script for a Proxmox VE host (`root`)
// that automatically pushes and locks down pachingo-helper across ALL running LXC containers.
func BuildProxmoxBulkLXCScript(sshPublicKey string) string {
	pub := sanitizePubKeyForSingleQuote(sshPublicKey)

	return `#!/bin/sh
# À exécuter en root directement sur le nœud Proxmox VE.
# Déploie (ou met à jour) pachingo-helper sur tous les conteneurs LXC démarrés en une seule passe.
# Optionnel : EXCLUDE_VMIDS="100 999" sh proxmox-deploy-lxc.sh

set -eu

if ! command -v pct >/dev/null 2>&1; then
  echo "ERREUR: commande 'pct' introuvable — exécutez ce script sur l'hôte Proxmox VE." >&2
  exit 1
fi

BIN_AMD64=""
for cand in ./pachingo-helper-linux-amd64 /root/pachingo-helper-linux-amd64 /tmp/pachingo-helper-linux-amd64; do
  if [ -f "$cand" ]; then BIN_AMD64="$cand"; break; fi
done
BIN_ARM64=""
for cand in ./pachingo-helper-linux-arm64 /root/pachingo-helper-linux-arm64 /tmp/pachingo-helper-linux-arm64; do
  if [ -f "$cand" ]; then BIN_ARM64="$cand"; break; fi
done

if [ -z "$BIN_AMD64" ] && [ -z "$BIN_ARM64" ]; then
  echo "ERREUR: déposez pachingo-helper-linux-amd64 (ou arm64) dans /root/ sur ce nœud Proxmox." >&2
  exit 1
fi

PUBKEY='` + pub + `'
EXCLUDE=" ${EXCLUDE_VMIDS:-} "
OK_COUNT=0
SKIP_COUNT=0

for vmid in $(pct list | awk 'NR>1 && $2=="running" {print $1}'); do
  case "$EXCLUDE" in
    *" $vmid "*)
      echo "[-] LXC $vmid : ignoré (EXCLUDE_VMIDS)"
      SKIP_COUNT=$((SKIP_COUNT + 1))
      continue
      ;;
  esac

  ARCH=$(pct exec "$vmid" -- uname -m 2>/dev/null || echo "unknown")
  SRC_BIN=""
  case "$ARCH" in
    x86_64|amd64) SRC_BIN="$BIN_AMD64" ;;
    aarch64|arm64) SRC_BIN="$BIN_ARM64" ;;
  esac

  if [ -z "$SRC_BIN" ]; then
    echo "[!] LXC $vmid ($ARCH) : binaire correspondant absent, ignoré."
    SKIP_COUNT=$((SKIP_COUNT + 1))
    continue
  fi

  if ! pct exec "$vmid" -- sh -c 'command -v sudo >/dev/null 2>&1' ; then
    echo "[!] LXC $vmid : 'sudo' non installé dans ce conteneur, ignoré."
    SKIP_COUNT=$((SKIP_COUNT + 1))
    continue
  fi

  echo "[+] LXC $vmid ($ARCH) : déploiement de pachingo-helper..."
  pct push "$vmid" "$SRC_BIN" /usr/local/sbin/pachingo-helper.new
  pct exec "$vmid" -- sh -s "$PUBKEY" <<'LXCEOF'
set -eu
PUB="$1"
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
printf 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper" %s\n' "$PUB" >"$PACHINGO_HOME/.ssh/authorized_keys"
chown -R pachingo: "$PACHINGO_HOME/.ssh"
chmod 0700 "$PACHINGO_HOME/.ssh"
chmod 0600 "$PACHINGO_HOME/.ssh/authorized_keys"
LXCEOF

  OK_COUNT=$((OK_COUNT + 1))
done

echo "==> Terminé : $OK_COUNT LXC équipé(s), $SKIP_COUNT ignoré(s)."
`
}
