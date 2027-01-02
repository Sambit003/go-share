<div align="center">

<p align="center">
  <img src="docs/assets/banner.png" alt="Go-Share — Zero-cloud encrypted LAN file mesh" width="100%" />
</p>

<p align="center">
  <a href="docs/GUIDE.md"><strong>Setup &amp; Usage Guidebook</strong></a> ·
  <a href="docs/Go-Share-Guidebook-v0.4.x.pdf"><strong>PDF Handbook</strong></a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#whats-inside">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security--post-quantum-cryptography">Cryptography</a> ·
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

**Go-Share** — *Single-binary, post-quantum encrypted LAN/mesh file vault, WebDAV drive, and RAM clipboard—zero cloud.*

Written in pure Go (`CGO_ENABLED=0`, zero third-party runtime dependencies) with an embedded air-gapped Next.js Web Portal, Go-Share lets you move multi-gigabyte files, back up your phone's camera roll, mount your vault as a native OS network drive, sync your real OS clipboard (text & screenshots), or spin up live LAN broadcast rooms across **Windows, macOS, Linux, iOS, and Android** — all over padlock-trusted **Hybrid Post-Quantum TLS 1.3**, without a single byte ever leaving your network.

> **New to Go-Share?** Read the complete **[Setup & Usage Guidebook](docs/GUIDE.md)** or download the printable **[Go-Share v0.4.x PDF Guidebook (`Go-Share-Guidebook-v0.4.x.pdf`)](docs/Go-Share-Guidebook-v0.4.x.pdf)** covering all 31 CLI commands, guided desktop & mobile onboarding, Dual-CA Mesh PKI, high-bandwidth transfers, default-ON Universal Clipboard, orchestrated rolling auto-updates, WebDAV mounting, and troubleshooting.

---

## Quick Start

### 1. Install in One Command

**macOS / Linux (verified SHA-384 installer, with safe SHA-256 fallback):**

```bash
curl -fsSL https://go-share.sambitchakraborty.com/install.sh | sh
# or directly from GitHub:
curl -fsSL https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.sh | sh
```

**Windows (PowerShell 5.1+ / 7+, verified SHA-384 installer, with safe SHA-256 fallback):**

```powershell
irm https://go-share.sambitchakraborty.com/install.ps1 | iex
# or directly from GitHub:
irm https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.ps1 | iex
```

**Package Managers & Containers:**

```bash
# Homebrew (macOS & Linux — includes `brew services start go-share`)
brew install sambit003/tap/go-share

# Scoop (Windows)
scoop bucket add go-share https://github.com/Sambit003/scoop-bucket
scoop install go-share

# Winget (Windows)
winget install Sambit003.GoShare

# Docker (multi-arch linux/amd64 + linux/arm64 on GHCR; add -postgres tag for PostgreSQL)
docker run --rm -p 8443:8443 -p 8080:8080 -v go-share-data:/var/lib/go-share ghcr.io/sambit003/go-share:latest
```

Prefer manual archives? Download pre-built binaries (`linux`, `darwin`, `windows` × `amd64`, `arm64`, with bundled `docs/GUIDE.md` & `deploy/` service templates) from **[Releases](https://github.com/Sambit003/go-share/releases)** or [build from source](docs/GUIDE.md#option-c-build-from-source-go-127--node-22).

### 2. Run in One Command (Zero Config or Guided Setup)

```bash
# Guided full-screen resumable setup wizard (config, background daemon, CA trust, live .local -> IP QR)
go-share setup

# Instant zero-CA LAN Quick Drop (QR + 6-digit PIN, works on any phone in 10 seconds)
go-share serve --quick

# Full post-quantum encrypted vault, WebDAV drive, and default-ON RAM clipboard
go-share
```

**Go-Share auto-initializes on first run** — generating a `0600` config with a **FIPS 204 ML-DSA-87** signing identity, a 256-bit `STORAGE_MASTER_KEY`, a **Name-Constrained 3-Tier LAN PKI Root CA**, and a `10 GiB` default upload limit. It opens the embedded Web Portal (complete with a **WebUI Setup Wizard** and interactive **5-step Product Tour**) on **`https://<node>.local:8443`** and **`https://<lan-ip>:8443`** (with `:8080` HTTP redirect & smart IP → `.local` `/trust` auto-upgrade), advertises via an **RFC 6762 §6.7 / IPv6 mDNS responder** (`_goshare._tcp.local.`), and prints a scannable terminal QR code defaulting to `.local` (pass `go-share qr --ip` for a direct LAN IP fallback).

> **Need plain HTTP for local dev or a reverse proxy?** Run `go-share serve --insecure-http` (listens on `:8080`). For strict IaC/container setups that must not auto-initialize, pass `--auto-init=false`.

### 3. Trust Once on Desktop & Phone

```bash
# Desktop (Windows / macOS / Linux) — 1-command OS trust store install
# (Zero-sudo user login keychain on macOS by default; pass --system for machine-wide System.keychain)
go-share trust-ca

# Phone (iOS .mobileconfig / Android .cer or .crt) — scan the .local smart QR (or --ip / --trust)
go-share qr
go-share qr --trust          # Direct /trust onboarding URL (auto-upgrades IP -> .local when reachable)
go-share qr --ip             # Fallback direct LAN IP QR on networks without mDNS
```

Because Go-Share uses a **Mesh-Wide Dual-CA + Per-Node Sub-CA PKI**, you trust **one** Root CA once on your phone — every additional laptop or server you pair into your mesh is automatically trusted with a green padlock. Once connected, your phone appears in the **Connected Phone sidebar card** with **real mobile Name + Model detection** (`Sec-CH-UA-Model` / UA parsing).

### 4. Desktop Integration & Auto-Update

```bash
go-share context-menu install   # Right-click "Send with Go-Share" (with Go-Share app icon)
go-share tray                   # Native Windows/Linux system tray companion
go-share update --auto check    # Opt-in update checks (off by default for zero outbound LAN traffic)
go-share mesh update --dry-run  # Preview 1-by-1 LAN-relayed rolling update across paired nodes
```

> **Universal Clipboard Auto-Sync is ON by default (`CLIPBOARD_SYNC=true`):** Native OS clipboard sync (text & screenshots, password-manager safe, echo-loop protected) runs automatically on boot and can be paused/resumed from the Web UI (persisted `0600`) or disabled with `--clip-sync=false`.

---

## What's Inside

| Pillar | Capabilities |
| :--- | :--- |
| **Encrypted File Vault & High-Bandwidth Pipeline** | Drag-and-drop resumable uploads with **adaptive `4 → 8 → 16 → 32 MiB` LAN chunks**, **`1 MiB` pooled AEAD streaming** (**`1.27 GB/s`** encrypted reads, **`1.71 GB/s`** unencrypted reads, **`522 MB/s`** encrypted uploads over local HTTPS TLS 1.3), constant **`O(1)` RAM** (`~15 MiB` idle / `~22–32 MiB` active peak), live **`Doto` pixel-font speed readout**, fast CLI `go-share send` (`16/32 MiB` adaptive chunks), `10 GiB` default limit (configurable to unlimited), folder uploads, **streaming multi-file batch ZIP**, Quick Look with **`O(1)` seekable encrypted video/audio** & VLC stream URLs, Version History, 7-day Trash, and local copy eviction |
| **Camera Roll LAN Backup** | Select photos/videos from your phone — client-side **SHA-384 deduplication** uploads only new shots directly into `"Camera Roll"` (customizable target folder) |
| **Dual-CA Mesh PKI & mDNS** | Zero-cloud **RFC 6762 §6.7 / IPv6 mDNS** discovery (`_goshare._tcp.local.`), default `.local` QR (`--ip` fallback) + smart IP → `.local` `/trust` auto-upgrade, mutual **ML-DSA-87** QR/6-digit pairing, **3-tier Name-Constrained PKI** (`CA₁` Founder + `CA₂` Standby failover + per-node 45d Sub-CA), TLS 1.3 channel-bound CSR enrollment, zero-downtime Root CA rotation, and duplicate-NodeID clone detection |
| **Orchestrated Rolling Auto-Update** | Opt-in (`AUTO_UPDATE_MODE=off` default — zero outbound network traffic under `--wan=off`; `check`, `apply`, `mesh`) via WebUI **Software Updates** card (`/nodes#software-updates` + Settings drawer) or CLI (`go-share update --auto`, `go-share mesh update`): **1-by-1 LAN-relayed rolling wave**, ML-DSA-87 / direct GitHub **SHA-384 verification**, unconditional remote anti-downgrade, staged smoke test, `X-GoShare-Sudo` confirmation, circuit-breaker halt, and automatic health-verified rollback to `.prev` |
| **Native OS Drive (WebDAV)** | Built-in RFC 4918 WebDAV server at `/dav/` — mount your encrypted vault directly in **Windows Explorer**, **macOS Finder (`⌘K`)**, **iOS Files**, and **Linux GVFS** |
| **Universal RAM Clipboard v2 (Default-ON)** | Enabled out of the box (`CLIPBOARD_SYNC=true`, `0600` persisted pref) — volatile **AES-256-GCM RAM history ring** (20 items, 16 MiB cap, never touches disk) for **text & PNG/JPEG/WebP screenshots**, native zero-subprocess Windows `user32.dll` / macOS / Linux (`wl-paste --watch` on Wayland) auto-sync, **`A→B→A` echo-loop prevention**, Windows `CanUploadToCloudClipboard` / `CF_HDROP` & password-manager exclusion (Bitwarden, 1Password, KeePassXC, Apple Passwords), **`ValidateImageDimensions` OOM guard**, mesh-wide wipe tombstones, and **scoped `gsc_...` iOS Back-Tap / Android Shortcuts** |
| **Live Broadcast Rooms** | Ephemeral real-time LAN rooms (`/room`) with optional salted passphrase lock (10-attempt lockout), 15m–24h TTL, multi-line fenced code blocks with 1-click Copy, and live file/link streaming |
| **Guest Quick-Drop & Share Links** | Time-boxed 6-digit PIN & QR inbox (`/drop`) for guests without login; expiring, download-capped (burn-after-reading), password-protected public links (`/s/<token>`) with downloadable **ML-DSA-87 signed manifests** |
| **Security UX & Privacy Lock** | **Privacy / Screen-Share Mode (`⇧⌘P`)**, **Vault Lock (`⇧⌘L`) + Idle Auto-Lock**, **Password Step-Up ("Sudo Mode")** for PKI/pairing/rollouts/destructive actions, masked-by-default secrets with **Copy Without Revealing**, and **`HttpOnly; SameSite=Strict`** refresh cookies (zero tokens in `localStorage`) |
| **Desktop & Mobile Ecosystem** | **Real mobile Name + Model detection** & connected phone sidebar card, full **PWA** (offline recovery, Screen Wake Lock, native Share, App Badging, **Android Share Target** → Vault or 1-click Clipboard), right-click **"Send with Go-Share"** context menu (Windows HKCU `.ico` / Linux hicolor SVG+PNG / macOS), System Tray, CLI `setup` / `send` / `watch` / bidirectional `sync` / `beam`, and SHA-256 verified `backup` / `restore` |

---

## Architecture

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

---

## Security & Post-Quantum Cryptography

Go-Share aligns with **NSA CNSA 2.0** and **NIST FIPS 203 / 204** standards with zero external crypto dependencies:

| Layer | Primitive / Mechanism | Guarantee |
| :--- | :--- | :--- |
| **LAN Transport** | Hybrid PQC TLS 1.3 (`X25519MLKEM768`, `SecP384r1MLKEM1024`) | Harvest-now-decrypt-later resistance; strict `PQC_PROFILE=cnsa2` mode available |
| **Mesh PKI** | 3-Tier Name-Constrained ECDSA P-384 (`CA₁` / `CA₂` → `Sub-CA` → `Leaf`) | Critical RFC 5280 LAN Name Constraints prevent signing any public internet domain; TLS 1.3 `ExportKeyingMaterial` channel-bound CSR enrollment |
| **Peer Auth & Integrity** | **FIPS 204 ML-DSA-87** + **SHA-384** | Signs every peer RPC, file provenance manifest (`go-share verify`), and hash-chained audit log (`go-share audit-verify`) |
| **File Encryption (`GSHR` v2)** | Chunked `AES-256-GCM` + `HKDF-SHA384/512` | `O(1)` memory streaming & HTTP Range seeking; AAD binds header, chunk index, and final flag; supports Managed & Zero-Knowledge Passphrase modes |
| **RAM Clipboard** | Ephemeral per-boot `AES-256-GCM` | Never touches disk; zeroed on expiry/eviction/wipe; honors OS password-manager concealment flags; mesh-wide signed wipe tombstones |
| **Session & UI Hardening** | `HttpOnly; SameSite=Strict` refresh cookie + Sudo Step-Up | Zero JWTs in `localStorage`; 3-minute password step-up window with 5-attempt lockout for PKI, pairing, trash purge, and shortcut tokens |

### Verifying Binaries & OS Security Prompts

Every GitHub Release publishes **`SHA256SUMS.txt`**, **`SHA384SUMS.txt`**, and **GitHub SLSA Build Provenance Attestations** (plus optional ML-DSA-87 manifest signatures):

```bash
# 1. Verify archive checksums (Linux / macOS)
sha256sum -c --ignore-missing SHA256SUMS.txt       # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS.txt   # macOS (or SHA384SUMS.txt with -a 384)

# 2. Verify SLSA build provenance directly against GitHub Actions (requires GitHub CLI)
gh attestation verify go-share_v*.tar.gz --repo Sambit003/go-share
```

```powershell
# Windows (PowerShell) — verify downloaded archive SHA-256 against SHA256SUMS.txt
(Get-FileHash .\go-share_v*_windows_amd64.zip -Algorithm SHA256).Hash
```

* **macOS Gatekeeper & Quarantine:** Installing via `curl | sh` or `brew install sambit003/tap/go-share` avoids browser quarantine flags. If you manually downloaded an unsigned release tarball in Safari/Chrome and macOS displays *"cannot be verified"*, verify its checksum/attestation above and clear the quarantine attribute:
  ```bash
  xattr -dr com.apple.quarantine "$(command -v go-share)"
  ```
  > **Why Apple Developer ID signing matters on macOS:** Beyond clearing Gatekeeper, signing with a stable Apple Developer ID certificate (`codesign --options runtime --timestamp` + notarization in our release pipeline) gives macOS a persistent designated requirement so **Application Firewall (`ALF`) allow rules** and **macOS Sequoia/Tahoe Local Network Privacy (TCC) permissions** persist across `go-share` updates and under background `launchd` agents instead of resetting by binary hash on every upgrade.
* **Windows SmartScreen:** On builds prior to Authenticode certificate provisioning, Windows Defender SmartScreen may display *"Windows protected your PC"*. After verifying `SHA256SUMS.txt` or `gh attestation verify`, click **More info → Run anyway**.

---

## CLI Quick Reference

```text
Setup & Lifecycle     go-share setup [--status | --reset] | init | doctor
                      go-share [serve] [--quick] [--wan off|overlay|tsnet|guest-funnel] [--insecure-http] [--clip-sync=false] [-d]
                      go-share start | stop | restart | status [--qr] | open | logs -f

TLS & LAN Mesh        go-share trust-ca [--system] | tls enable | tls rotate-root [--overlay] | qr [--ip] [--trust] [--portal]
                      go-share login | logout | discover | mesh <status|peers|pair|unpair|rotate-root|update>

Files & Sync          go-share send <path> (--to NODE | --all)    # 16/32 MiB adaptive chunks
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
| **[PDF Guidebook (v0.4.x)](docs/Go-Share-Guidebook-v0.4.x.pdf)** | Printable branded Go-Share v0.4.x PDF Guidebook with architecture diagram, guided onboarding, Dual-CA PKI, all 31 CLI commands & flags, rolling auto-updates, REST API, env vars, and troubleshooting playbook |
| **[Setup & Usage Guidebook (Markdown)](docs/GUIDE.md)** | Online web-readable handbook covering verified SHA-384 installation, `go-share setup`, `.local` mDNS & mobile HTTPS onboarding, Dual-CA mesh pairing, high-bandwidth transfers, WebDAV, default-ON Universal Clipboard v2, Broadcast Rooms, rolling auto-updates, and troubleshooting |
| **[LAN Deployment Guide](docs/LAN_DEPLOYMENT.md)** | Dedicated production/appliance deployment patterns, Docker LAN/Desktop profiles, firewall rules, rolling fleet updates, and systemd/launchd/Windows service setup |
| **[WAN & Overlay Deployment Guide](docs/WAN_DEPLOYMENT.md)** | Zero-domain Tailscale, Headscale, NetBird, embedded `-tags tsnet`, physically isolated Guest Funnel (`--wan=guest-funnel`), and Caddy/Nginx reverse proxy recipes |
| **[OpenAPI 3.1 Spec](api/openapi.yaml)** | Complete machine-readable REST API specification (`v0.4.0`, also served live at `GET /openapi.yaml`) |
| **[Configuration Template](.env.example)** | Every supported environment variable and default |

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

Contributions, security audits, and bug reports are welcome! Branch off `main`, ensure `go vet ./...`, `go test -race ./...`, and `cd web && npm run typecheck && npm run check:craft` pass cleanly, and open a Pull Request.

Go-Share is licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
