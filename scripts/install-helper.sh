#!/bin/sh
# Script d'installation durci de la micro-sonde passive pachingo-helper sur VM / LXC Linux.
# Usage (en root sur la machine cible) :
#   sh install-helper.sh "ssh-ed25519 AAAA... pachingo-controller"

set -eu

PUBKEY="${1:-}"
if [ -z "$PUBKEY" ]; then
  echo "Usage: sh $0 '<cle_publique_ssh_ed25519>'" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ERREUR: ce script doit être exécuté en root." >&2
  exit 1
fi

if [ ! -f /usr/local/sbin/pachingo-helper ]; then
  echo "ERREUR: copiez d'abord le binaire Linux pachingo-helper dans /usr/local/sbin/pachingo-helper" >&2
  exit 1
fi
chown root:root /usr/local/sbin/pachingo-helper
chmod 0755 /usr/local/sbin/pachingo-helper

if ! id -u pachingo >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/pachingo --shell /bin/sh pachingo
  else
    adduser -S -D -h /var/lib/pachingo -s /bin/sh pachingo
  fi
fi
passwd -l pachingo >/dev/null 2>&1 || usermod -L pachingo >/dev/null 2>&1 || true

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

PACHINGO_HOME=$(getent passwd pachingo | cut -d: -f6)
mkdir -p "$PACHINGO_HOME/.ssh"
printf 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper" %s\n' "$PUBKEY" >"$PACHINGO_HOME/.ssh/authorized_keys"
chown -R pachingo: "$PACHINGO_HOME/.ssh"
chmod 0700 "$PACHINGO_HOME/.ssh"
chmod 0600 "$PACHINGO_HOME/.ssh/authorized_keys"

echo "OK: compte dédié 'pachingo' + micro-sonde /usr/local/sbin/pachingo-helper verrouillés."
