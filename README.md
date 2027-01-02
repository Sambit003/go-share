<div align="center">

<p align="center">
  <img src="docs/assets/banner.png" alt="Go-Share — Zero-cloud encrypted LAN file mesh" width="100%" />
</p>

<p align="center">
  <a href="docs/GUIDE.md"><strong>Setup &amp; Usage Guidebook</strong></a> ·
  <a href="docs/Go-Share-Guidebook-v0.4.x.pdf"><strong>PDF Handbook</strong></a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#what-you-can-do">Features</a> ·
  <a href="#under-the-hood-technical-reference">Technical Reference</a> ·
  <a href="api/openapi.yaml">OpenAPI 3.1</a> ·
  <a href="https://github.com/Sambit003/go-share/releases">Releases</a>
</p>

<p align="center">
  <a href="https://github.com/Sambit003/go-share/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Sambit003/go-share/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Core_Deps-0_(Pure_Stdlib)-10B981?style=flat-square" alt="Zero Dependencies" /></a>
  <a href="#security--post-quantum-cryptography"><img src="https://img.shields.io/badge/PQC-ML--KEM_%2B_ML--DSA--87-38BDF8?style=flat-square" alt="Post-Quantum Cryptography" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-27272A?style=flat-square" alt="GPLv3 License" /></a>
</p>

</div>

---

**Go-Share** lets you move files, back up photos, and share your clipboard across your own devices over Wi-Fi, with no cloud servers involved.

Run one small app on your computer and connect your **Windows, macOS, Linux, iPhone, and Android** devices privately at **1+ GB/s** local speeds. Drag and drop large files, back up your phone's camera roll, mount your vault like a normal folder in Finder or Explorer, copy on your laptop and paste on your phone, or open a temporary room for friends. Every byte stays encrypted on your own network.

New to Go-Share? Start with **Part 1 (Everyday Quick Start)** in the [Setup & Usage Guidebook](docs/GUIDE.md) or download the printable [Go-Share v0.4.x PDF Guidebook](docs/Go-Share-Guidebook-v0.4.x.pdf). Both start in plain English and keep the full technical reference and troubleshooting playbook in Part 2.

---

## Quick Start

### 1. Install in One Command

**macOS / Linux** (verified SHA-384 download, with SHA-256 fallback):

```bash
curl -fsSL https://go-share.sambitchakraborty.com/install.sh | sh
# or directly from GitHub:
curl -fsSL https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.sh | sh
```

**Windows PowerShell** (verified SHA-384 download, with SHA-256 fallback):

```powershell
irm https://go-share.sambitchakraborty.com/install.ps1 | iex
# or directly from GitHub:
irm https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.ps1 | iex
```

**Package Managers & Docker:**

```bash
# Homebrew (macOS & Linux; optional `brew services start go-share`)
brew install sambit003/tap/go-share

# Scoop (Windows)
scoop bucket add go-share https://github.com/Sambit003/scoop-bucket
scoop install go-share

# Winget (Windows)
winget install Sambit003.GoShare

# Docker (multi-arch linux/amd64 + linux/arm64; add -postgres tag for PostgreSQL)
docker run --rm -p 8443:8443 -p 8080:8080 -v go-share-data:/var/lib/go-share ghcr.io/sambit003/go-share:latest
```

Prefer manual downloads? Grab pre-built binaries for `linux`, `darwin`, and `windows` (`amd64` / `arm64`) from [Releases](https://github.com/Sambit003/go-share/releases) or [build from source](docs/GUIDE.md#building-from-source-go-127--node-22).

### 2. Set Up & Start

```bash
# Recommended first time: resumable step-by-step setup wizard
go-share setup

# Or launch right away (creates your private local vault automatically)
go-share

# Instant guest drop (QR + 6-digit PIN, works on any phone in 10 seconds)
go-share serve --quick
```

On first run, Go-Share creates your private local vault on your Wi-Fi automatically (`0600` config, `10 GiB` default upload limit). It opens the web page with a guided setup wizard and 5-step tour on `https://<node>.local:8443` and `https://<lan-ip>:8443`, and prints a scannable QR code for your phone. For plain HTTP in local testing or behind a reverse proxy, run `go-share serve --insecure-http`.

### 3. Connect Your Computer & Phone (Once)

```bash
# Trust your Go-Share certificate on this computer (removes browser warnings)
# macOS uses your personal login keychain (no sudo); pass --system for machine-wide trust
go-share trust-ca

# Show a scannable QR code for your iPhone or Android
go-share qr                  # Default .local smart QR
go-share qr --trust          # Direct phone onboarding page
go-share qr --ip             # Direct LAN IP fallback if your Wi-Fi blocks .local
```

Trust the certificate once on your phone and add Go-Share to your Home Screen. Every extra computer you pair later is trusted automatically with a padlock. Your phone also shows up in the **Connected Phone** sidebar card with its real name and model.

### 4. Helpful Everyday Extras

```bash
go-share context-menu install   # Right-click "Send with Go-Share" (with app icon)
go-share tray                   # Optional Windows/Linux system tray icon
go-share update --auto check    # Opt-in update checks (OFF by default)
go-share mesh update --dry-run  # Preview 1-by-1 rolling update across paired devices
```

Shared clipboard is enabled by default (`CLIPBOARD_SYNC=true`). Copy text or screenshots on one device and paste on another right away. Password managers and Windows Explorer file copies are skipped automatically. Pause anytime in the web page, or start with `go-share serve --clip-sync=false`.

---

## What You Can Do

| Feature | What It Does |
| :--- | :--- |
| **Fast Encrypted File Vault** | Drag and drop files or folders with pause/resume, **1+ GB/s local speeds** (`1.27 GB/s` encrypted reads, `1.71 GB/s` unencrypted reads, `522 MB/s` encrypted uploads), adaptive `4–32 MiB` upload chunks, constant `O(1)` RAM (`~15 MiB` idle / `~22–32 MiB` peak), `10 GiB` default limit (configurable to unlimited), live speed readout, streaming ZIP downloads, seekable video/audio previews, Version History, and 7-day Trash |
| **Camera Roll Backup** | Back up photos and videos from your phone into `"Camera Roll"` (or any folder). Duplicates already in your vault are skipped automatically (`SHA-384`) |
| **Mount Like a Normal Folder** | Built-in WebDAV drive (`/dav/`) works directly in Windows Explorer, macOS Finder (`⌘K`), iPhone Files, and Linux Files |
| **Automatic Shared Clipboard** | Enabled by default (`CLIPBOARD_SYNC=true`). Text and PNG/JPEG/WebP screenshots stay in volatile RAM only (20 items, never touches disk). Skips 1Password, Bitwarden, KeePassXC, Apple Passwords, and Explorer `CF_HDROP` file copies. Includes iPhone Back-Tap & Android Shortcuts via scoped `gsc_...` tokens |
| **Pair Multiple Computers** | Pair laptops, desktops, and servers with a 6-digit code or QR over local mDNS (`_goshare._tcp.local.`). Accounts, files, and clipboard stay in sync with no cloud |
| **Guest Quick-Drop & Share Links** | Accept files from guests with a temporary 6-digit PIN and QR (`/drop`), or create expiring, download-capped, password-protected share links (`/s/<token>`) with downloadable signed manifests |
| **Live Broadcast Rooms** | Temporary LAN rooms (`/room`, 15m to 24h) for live file, link, and fenced code sharing with optional room passphrase |
| **Safe Device Updates** | OFF by default (`AUTO_UPDATE_MODE=off`, zero outbound traffic). Opt in to `check`, `apply`, or `mesh` 1-by-1 LAN-relayed rolling updates with SHA-384 / ML-DSA-87 verification, anti-downgrade, smoke tests, and automatic rollback to `.prev` |
| **Privacy & Screen-Share Guards** | Privacy Mode (`⇧⌘P`) blurs filenames and secrets during calls, Vault Lock (`⇧⌘L`) adds idle auto-lock, sensitive actions require password confirmation, and zero tokens live in `localStorage` |
| **Mobile PWA & Desktop Tools** | Installable Home Screen app (offline recovery, Screen Wake Lock, Android Share Target to Vault or Clipboard), right-click menu, system tray, `send`, `watch`, bidirectional `sync`, `beam`, and verified `backup` / `restore` |

---

## Under the Hood (Technical Reference)

For internals, all 32 CLI commands and flags, REST API endpoints, env vars, WAN recipes, and the full troubleshooting playbook, read [Part 2 of `docs/GUIDE.md`](docs/GUIDE.md#part-2-technical-deep-dive--reference).

### Architecture

```mermaid
flowchart LR
    Clients["Browsers · iOS / Android PWA · WebDAV · CLI"] -->|"Hybrid PQC TLS 1.3\n(X25519MLKEM768 / SecP384r1MLKEM1024)"| MW

    subgraph Node["go-share (Single Static Binary · CGO_ENABLED=0)"]
        MW["Middleware\nLAN CIDR Guard · Rate Limit · CORS · HttpOnly Cookie / JWT · Sudo Step-Up"]
        API["internal/httpapi & internal/webdav\nVault · Mesh PKI · Clipboard v2 · Rooms · Quick-Drop · Shares · /dav/ · Embedded Next.js UI"]
        MESH["internal/mesh & internal/tlsutil\nDual-CA (CA₁/CA₂) · Sub-CA CSR · ML-DSA-87 Peer RPC · ML-KEM-1024 Transfer · mDNS"]
        CLIP["internal/clipboard & internal/clipbridge\nRAM AES-256-GCM Ring (Text + Images) · Native OS Bridge · Scoped gsc_ Tokens"]
        CRYPTO["internal/crypto\nGSHR v2 Chunked AES-256-GCM · HKDF-SHA384 · ML-DSA-87 · PBKDF2-SHA512"]
        MW --> API
        API --> CRYPTO
        API --> MESH
        API --> CLIP
    end

    Node -->|"Durable WAL"| DB[("localdb (default)\nPostgreSQL (-tags postgres)")]
    Node -->|"Encrypted Blobs"| BLOB[("Local FS (default)\nS3 / MinIO / R2")]
    MESH <-->|"ML-DSA-87 Signed LAN RPC\n+ UDP 5353 mDNS"| Peers["Paired LAN Nodes"]
```

### Security & Post-Quantum Cryptography

Written in pure Go (`CGO_ENABLED=0`, zero third-party core runtime dependencies), aligned with NSA CNSA 2.0 and NIST FIPS 203 / 204:

| Layer | Primitive / Mechanism | Guarantee |
| :--- | :--- | :--- |
| **LAN Transport** | Hybrid PQC TLS 1.3 (`X25519MLKEM768`, `SecP384r1MLKEM1024`) | Harvest-now-decrypt-later resistance; strict `PQC_PROFILE=cnsa2` mode available |
| **Mesh PKI** | 3-Tier Name-Constrained ECDSA P-384 (`CA₁` / `CA₂` → `Sub-CA` → `Leaf`) | Critical RFC 5280 LAN Name Constraints prevent signing any public domain; TLS 1.3 `ExportKeyingMaterial` channel-bound CSR enrollment |
| **Peer Auth & Integrity** | FIPS 204 `ML-DSA-87` + `SHA-384` | Signs every peer RPC, file provenance manifest (`go-share verify`), and hash-chained audit log (`go-share audit-verify`) |
| **File Encryption (`GSHR` v2)** | Chunked `AES-256-GCM` + `HKDF-SHA384/512` | `1 MiB` pooled streaming, `O(1)` memory & HTTP Range seeking; AAD binds header, chunk index, and final flag; Managed & Zero-Knowledge Passphrase modes |
| **Password Hashing** | `PBKDF2-HMAC-SHA512` (210k) / `PBKDF2-HMAC-SHA256` (600k) | Login password hashing (verifies legacy SHA-256 hashes) and zero-knowledge file passphrase key wrapping |
| **RAM Clipboard** | Ephemeral per-boot `AES-256-GCM` | Never touches disk; zeroed on expiry/eviction/wipe; honors OS concealment flags (`CanUploadToCloudClipboard=0`, `CF_HDROP`, etc.); mesh-wide signed wipe tombstones |
| **Session & UI Hardening** | `HttpOnly; SameSite=Strict` refresh cookie + Sudo Step-Up | Zero JWTs in `localStorage`; 3-minute `X-GoShare-Sudo` window (5-attempt lockout) for PKI, pairing, rollouts, trash purge, and shortcut tokens |

### Verifying Binaries & OS Security Prompts

Every GitHub Release publishes `SHA256SUMS.txt`, `SHA384SUMS.txt`, and GitHub SLSA Build Provenance Attestations (plus optional ML-DSA-87 manifest signatures):

```bash
# 1. Verify archive checksums (Linux / macOS)
sha256sum -c --ignore-missing SHA256SUMS.txt       # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS.txt   # macOS (or SHA384SUMS.txt with -a 384)

# 2. Verify SLSA build provenance against GitHub Actions (requires GitHub CLI)
gh attestation verify go-share_v*.tar.gz --repo Sambit003/go-share
```

```powershell
# Windows (PowerShell) — verify downloaded archive SHA-256 against SHA256SUMS.txt
(Get-FileHash .\go-share_v*_windows_amd64.zip -Algorithm SHA256).Hash
```

Installing via `curl | sh` or `brew install sambit003/tap/go-share` avoids macOS quarantine flags. For manually downloaded unsigned archives, verify the checksum above and run `xattr -dr com.apple.quarantine "$(command -v go-share)"`. On Apple Developer ID signed releases (`codesign --options runtime --timestamp` + notarization), macOS Application Firewall (`ALF`) and Sequoia/Tahoe Local Network Privacy (TCC) permissions persist across upgrades and under background `launchd` agents.

On Windows builds prior to Authenticode provisioning, verify `SHA256SUMS.txt` or `gh attestation verify`, then click **More info → Run anyway**.

---

## CLI Quick Reference

```text
Setup & Lifecycle     go-share setup [--status | --reset] | init | doctor
                      go-share [serve] [--quick] [--wan off|overlay|tsnet|guest-funnel] [--compat localsend] [--insecure-http] [--clip-sync=false] [-d]
                      go-share start | stop | restart | status [--qr] | open [--no-login] | logs -f
                      # Local CLI commands & `go-share open` auto-sign-in over the 0600 loopback control socket (disable with CLI_LOCAL_AUTH=false)

TLS & LAN Mesh        go-share trust-ca [--system] | tls enable | tls rotate-root [--overlay] | qr [--ip] [--trust] [--portal]
                      go-share login | logout | discover | devices [list|rename] | mesh <status|peers|pair|rename|unpair|rotate-root|update>

Files & Sync          go-share send <path> (--to NODE | --all)    # adaptive 4-32 MiB chunks
                      go-share watch <dir> --all | sync <dir> --all

Clipboard & Beam      go-share clip <sync|get|set> | beam <url-or-note> [--to NODE | --all]

Desktop & Updates     go-share context-menu <install|uninstall|status> | tray [--install-autostart]
                      go-share update [--check] [--auto off|check|apply|mesh] [--interval 6h] [--restart]
                      go-share verify | audit-verify | sign-file | backup | restore | version
```

---

## Documentation

| Guide | What You'll Find |
| :--- | :--- |
| **[PDF Guidebook (v0.4.x)](docs/Go-Share-Guidebook-v0.4.x.pdf)** | Printable handbook: plain-English onboarding first, technical reference & troubleshooting second |
| **[Setup & Usage Guidebook (Markdown)](docs/GUIDE.md)** | Two-part guide: Part 1 everyday quick start; Part 2 cryptography, all 32 CLI commands, REST API, env vars, and deep troubleshooting playbook |
| **[LAN Deployment Guide](docs/LAN_DEPLOYMENT.md)** | Production/appliance patterns, Docker LAN/Desktop profiles, firewall rules, and systemd/launchd/Windows service setup |
| **[WAN & Overlay Deployment Guide](docs/WAN_DEPLOYMENT.md)** | Tailscale, Headscale, NetBird, embedded `-tags tsnet`, isolated Guest Funnel (`--wan=guest-funnel`), and reverse proxy recipes |
| **[OpenAPI 3.1 Spec](api/openapi.yaml)** | Machine-readable REST API specification (`v0.4.0`, also served live at `GET /openapi.yaml`) |
| **[Configuration Template](.env.example)** | Supported environment variables and defaults |

---

## Building & Testing Locally

```bash
# 1. Build embedded Next.js Web UI & verify TypeScript / UI craft checks
cd web && npm ci && npm run typecheck && npm run check:craft && npm run build:embed && cd ..

# 2. Vet & run full Go test suite
go vet ./...
go test -race ./...

# 3. Build single zero-dependency binary
CGO_ENABLED=0 go build -ldflags "-s -w" -o go-share ./cmd/server
```

---

## Contributing & License

Contributions, security audits, and bug reports are welcome. Branch off `main`, run `go vet ./...`, `go test -race ./...`, and `cd web && npm run typecheck && npm run check:craft`, and open a Pull Request.

Go-Share is licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).
