# PachinGo

Outil de **patch management**, **sécurité** et **inventaire technologique** en Go pour des **VM** et **conteneurs LXC** via SSH.

## Fonctionnalités

- **Connexion SSH durcie** : clé privée Ed25519 / agent / secrets séparés chiffrés en local (`AES-256-GCM`), **Bastion / ProxyJump** natif (global ou par cible), vérification stricte `known_hosts` avec approbation TOFU SHA-256 intégrée
- **Micro-sonde passive `pachingo-helper` (moindre privilège)** : binaire statique Linux zéro dépendance appelé via un compte dédié `pachingo` verrouillé par `ForceCommand` SSH et `sudoers` sans joker `*` (aucun shell interactif ni évasion possible)
- **Patch management multi-OS** (`apt`, `dnf`, `yum`, `apk`) : vérification dry-run, correctifs de **sécurité uniquement**, mise à jour complète et **redémarrage contrôlé** après confirmation explicite
- **Découverte Proxmox VE** (optionnelle) : import en lecture seule des VM et LXC via API Token (`PVEAuditor`) avec récupération des IP et tags
- **Inventaire technologique multi-stack** : Angular, React, Vue, Next.js, Nuxt, NestJS, Flask, Django, FastAPI, Blazor / .NET, Laravel, Symfony, Go, Docker / Compose
- **Export Excel multi-feuilles** (`Hosts`, `Technologies`, `Updates`) & journal d'audit JSONL local
- **Application Desktop Wails** : interface épurée avec barre latérale, thèmes Clair / Sombre, tiroir d'édition coulissant et tableaux unifiés à sélection multiple (`Maj + Clic`, filtres Type / Tag / État) adaptés aux parcs de 50+ machines

## Prérequis

- [Go](https://go.dev/dl/) **1.26+** (CLI & micro-sonde)
- [Make](https://www.gnu.org/software/make/) (Git Bash / WSL sous Windows)
- Pour le desktop : [Wails v2](https://wails.io/) + Node.js

```bash
make check-tools
```

## Configuration

Copiez l'exemple puis adaptez vos hôtes (ou gérez-les directement depuis l'interface Desktop) :

```bash
cp configs/config.example.yml configs/config.yml
```

```yaml
concurrency: 8
ssh:
  default_user: pachingo        # ou deploy / root
  default_port: 22
  connect_timeout: 10s
  command_timeout: 5m
  known_hosts: ~/.ssh/known_hosts
  default_private_key: ~/.ssh/id_ed25519
  default_mode: helper          # standard | helper (micro-sonde verrouillée)
  # jump_host: ops@bastion.lan:22
scan_roots:
  - /var/www
  - /opt
  - /srv
  - /app
  - $HOME
targets:
  - name: web-01
    kind: vm                    # vm | lxc
    host: 10.0.0.11
    tags: [prod, web]
    enabled: true
```

Les hôtes doivent être présents dans `known_hosts` (`StrictHostKeyChecking` ; dans le Desktop, l'icône clé 🔑 permet d'inspecter et approuver l'empreinte SHA-256 en un clic).  
`configs/config.yml` est ignoré par git — ne committez jamais de secrets.

## Micro-sonde passive `pachingo-helper` (Recommandé)

Pour éviter de donner un accès `sudo ALL` ou un shell root à un compte d'automatisation, PachinGo fournit un binaire Linux statique (`CGO_ENABLED=0`, bibliothèque standard uniquement, ~3 Mo) qui n'accepte que 6 verbes fixes (`ping`, `check`, `upgrade`, `upgrade-security`, `inventory`, `reboot`) sans jamais invoquer `/bin/sh`.

### Compilation des binaires Linux (`amd64` & `arm64`)

```bash
make build-helper
# Génère bin/pachingo-helper-linux-amd64 et bin/pachingo-helper-linux-arm64
```

### Déploiement sur vos VM et LXC (3 méthodes au choix)

Depuis le bouton **Micro-sonde** du Desktop (**Parc SSH → Micro-sonde**), vous pouvez choisir :

1. **Push auto via SSH Proxmox (tous les LXC en 1 clic, sans terminal)** : renseignez l'IP SSH de votre serveur Proxmox VE et votre compte `root` / `sudo` Proxmox ; PachinGo envoie une seule fois le binaire au nœud Proxmox, parcourt `pct list`, pousse et verrouille `pachingo-helper` dans tous vos LXC démarrés sans avoir besoin des mots de passe internes des conteneurs, puis bascule automatiquement les cibles LXC correspondantes (nom ou IP) sur `user: pachingo` + `mode: helper`.
2. **Déploiement SSH direct groupé (VM & serveurs dédiés)** : cochez vos machines et renseignez une seule fois un compte `root` / `sudo` interne éphémère ; PachinGo téléverse le binaire en parallèle avec vérification `SHA-256` et verrouille le compte `pachingo`.
3. **Scripts manuels** ([scripts/proxmox-deploy-lxc.sh](scripts/proxmox-deploy-lxc.sh) pour un nœud Proxmox ou [scripts/install-helper.sh](scripts/install-helper.sh) pour un Template VM / Cloud-Init).

Le script :
- crée le compte système verrouillé `pachingo` (sans mot de passe),
- configure `/etc/sudoers.d/pachingo` (`0440`) autorisant uniquement `/usr/local/sbin/pachingo-helper` **sans joker `*`**,
- verrouille `~pachingo/.ssh/authorized_keys` (`0600`) avec `restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper"`.

Dans PachinGo (**Paramètres SSH**), définissez ensuite `Utilisateur SSH par défaut = pachingo` et `Mode d'exécution par défaut = Micro-sonde pachingo-helper` (une bascule automatique est également prévue si une clé `ForceCommand` est détectée).

## CLI

```bash
go run ./cmd/pachingo
# ou
make build
./bin/pachingo --config configs/config.yml check
./bin/pachingo --config configs/config.yml run --confirm --security-only
./bin/pachingo --config configs/config.yml run --confirm
./bin/pachingo --config configs/config.yml reboot --confirm -t web-01
./bin/pachingo --config configs/config.yml inventory
./bin/pachingo --config configs/config.yml export -o exports/inventory.xlsx
```

| Commande | Rôle |
|----------|------|
| `check` | Liste les paquets upgradables et leur sévérité sécurité (dry-run) |
| `run --confirm` | Applique les mises à jour (`--security-only` pour les correctifs de sécurité seuls) |
| `reboot --confirm` | Redémarre proprement les cibles sélectionnées (`-t nom`) |
| `inventory` | Scanne les stacks applicatives déployées sur les cibles |
| `export` | Génère le rapport Excel (`Hosts`, `Technologies`, `Updates`) |
| `version` | Affiche la version du binaire |

## Desktop (Wails)

Sous Windows, double-cliquez sur **`build-pachingo.bat`** (ou lancez `.\scripts\build-desktop.ps1`) : cela compile l'exécutable natif autonome `desktop/build/bin/PachinGo.exe` (sans terminal) et crée automatiquement le raccourci **PachinGo** sur le **Bureau** et dans le **Menu Démarrer**.

En ligne de commande :

```bash
cd desktop
wails dev -s          # mode développement (-s contourne gcimporter de Wails CLI avec Go 1.26)
wails build -clean -s # génère desktop/build/bin/PachinGo.exe
wails build -nsis -s  # génère un installateur Windows Setup.exe (nécessite NSIS)
```

Ou depuis la racine : `make desktop-dev` / `make desktop-build`.

Espaces : **Parc SSH** (gestion YAML, tiroir coulissant, assistant Micro-sonde, import Proxmox VE, empreintes SSH), **Correctifs** (tableau unifié multi-filtres + console SSH temps réel), **Inventaire** (vue par hôte / composants), **Rapports & Audit**.

## Sécurité

- **Moindre privilège** : mode `pachingo-helper` avec `ForceCommand` (`restrict,command=...`), `sudoers` sans `*`, zéro invocation de shell (`/bin/sh`) et validation stricte des verbes/chemins
- **Auth SSH & secrets** : clé privée (`0600`/`0400` vérifié sous Unix) / agent en priorité ; passphrase, mot de passe `sudo` et mot de passe SSH stockés séparément en **AES-256-GCM** (clé protégée par Windows DPAPI / trousseau Linux, effacement mémoire après usage)
- **Cryptographie SSH durcie** : suites AEAD/CTR modernes (`chacha20-poly1305`, `aes256-gcm`, `curve25519-sha256`, `hmac-sha2-*-etm`), bastion natif chiffré de bout en bout et vérification stricte `known_hosts`
- **Protection des flux distants** : plafond mémoire par commande, filtrage des séquences d'échappement ANSI/OSC et masquage automatique des secrets (`[REDACTED]`)
- **Inventaire maîtrisé** : sans `eval`, sans suivi de liens symboliques, dossiers système sensibles exclus, limité aux fichiers réguliers (`128 Kio` max par manifeste)
- **Exports & Desktop** : protection Excel contre l'injection de formules (`=`, `+`, `@`, `-`), permissions restreintes (`0600` / `0700`), CSP WebView strictement locale, masquage des chiffrés côté UI et confinement de `OpenPath` aux exports générés
- **Confirmation & traçabilité** : upgrades et redémarrages uniquement sur confirmation explicite, journalisés en JSONL local

## Architecture

Le desktop Wails et la micro-sonde partagent le **même** `go.mod` racine :

```
cmd/pachingo/          CLI Cobra
cmd/pachingo-helper/   Micro-sonde passive Linux (CGO_ENABLED=0, stdlib uniquement)
desktop/               App Wails (React + TypeScript + Go bindings)
internal/config/       YAML load/save/CRUD, validation & modes d'exécution
internal/sshx/         Client SSH durci, Bastion natif & TOFU known_hosts
internal/helper/       Protocole strict, runner sans shell & script d'installation
internal/patch/        Gestionnaires apt / dnf / yum / apk & classification sécurité
internal/executor/     Pool concurrent SSH / helper & streaming console
internal/inventory/    Scan technologique multi-stack
internal/proxmox/      Découverte lecture seule Proxmox VE (API Token)
internal/report/       Export Excel (excelize)
internal/audit/        Journal d'audit JSONL local
internal/crypto/       Chiffrement AES-256-GCM + DPAPI / keyring
scripts/               build-desktop.ps1 & install-helper.sh
configs/               config.example.yml
```

## Makefile

| Cible | Description |
|-------|-------------|
| `make build` | Compile le CLI `bin/pachingo` |
| `make build-helper` | Cross-compile la micro-sonde Linux (`amd64` & `arm64`) dans `bin/` |
| `make test` | Exécute les tests unitaires avec `-race` |
| `make lint` | Analyse `golangci-lint` |
| `make all` | `lint` + `test` + `build` |
| `make desktop-dev` | Lance le desktop Wails en mode développement |
| `make desktop-build` | Compile le binaire desktop Wails |

## CI/CD

| Workflow | Déclencheur | Rôle |
|----------|-------------|------|
| [CI Pipeline](.github/workflows/ci.yml) | Push / PR (`main`, `dev`) | frontend build, `gofmt`, `go vet`, `golangci-lint`, tests `-race` (CLI + Helper + Desktop), builds multi-OS |
| [Release](.github/workflows/release.yml) | Tag `v*.*.*` ou manuel | Validation tests, GoReleaser CLI + `pachingo-helper` Linux (`amd64`/`arm64`), Desktop Windows (`.zip` + NSIS) & Linux + SHA-256 |

```bash
git tag v0.2.0
git push origin v0.2.0
```

## Licence

[GPL-3.0](LICENSE)
