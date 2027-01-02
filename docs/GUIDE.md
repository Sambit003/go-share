# Go-Share Setup & Usage Guidebook

> **Single-binary, post-quantum encrypted LAN/mesh file vault, WebDAV drive, and RAM clipboard—zero cloud.** Built in pure Go (`CGO_ENABLED=0`, zero third-party core dependencies) with an embedded air-gapped Next.js Web UI, Dual-CA Post-Quantum TLS 1.3, Universal RAM Clipboard, WebDAV network drive, and Live Broadcast Rooms.
>
> **Prefer an offline / printable manual?** Download the branded **[Go-Share v0.4.x PDF Guidebook](Go-Share-Guidebook-v0.4.x.pdf)** covering all 31 CLI commands & flags, architecture diagram, guided desktop & mobile onboarding, Dual-CA Mesh PKI, high-bandwidth transfers, default-ON Universal Clipboard, orchestrated rolling auto-updates, REST API reference, and full troubleshooting playbook.

---

## Table of Contents

1. [Installation & First-Run Setup](#1-installation--first-run-setup)
2. [Padlock-Trusted LAN HTTPS & Mobile Onboarding](#2-padlock-trusted-lan-https--mobile-onboarding)
3. [Multi-Node LAN Mesh & Dual-CA PKI](#3-multi-node-lan-mesh--dual-ca-pki)
4. [File Vault, Camera Roll Backup, WebDAV & Desktop Integration](#4-file-vault-camera-roll-backup-webdav--desktop-integration)
5. [Universal RAM Clipboard v2 & Mobile Shortcuts](#5-universal-ram-clipboard-v2--mobile-shortcuts)
6. [Live Broadcast Rooms, Quick-Drop PINs, Share Links & Beam](#6-live-broadcast-rooms-quick-drop-pins-share-links--beam)
7. [Security UX, Privacy Mode, Vault Lock & Verification](#7-security-ux-privacy-mode-vault-lock--verification)
8. [Operations, Backups, OS Services & Troubleshooting](#8-operations-backups-os-services--troubleshooting)

---

## 1. Installation & First-Run Setup

### Option A: Verified One-Line Installers & Package Managers (Recommended)

The official installers download both the release archive and **`SHA384SUMS.txt`**, verify the **SHA-384** digest before extracting (with a safe fallback to `SHA256SUMS.txt` if SHA-384 is unavailable, aborting on any mismatch), place `go-share` on your `PATH`, clear `com.apple.quarantine` on macOS, and offer optional desktop Root CA trust:

```bash
# macOS & Linux (POSIX sh — supports GOSHARE_VERSION, GOSHARE_INSTALL_DIR, GOSHARE_TRUST_CA=1)
curl -fsSL https://go-share.sambitchakraborty.com/install.sh | sh
# or directly from GitHub:
curl -fsSL https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.sh | sh
```

```powershell
# Windows (PowerShell 5.1+ / 7+ — installs to %LOCALAPPDATA%\go-share\bin and updates User PATH)
irm https://go-share.sambitchakraborty.com/install.ps1 | iex
# or directly from GitHub:
irm https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.ps1 | iex
```

**Package Managers:**

```bash
# Homebrew (macOS & Linux — includes background `brew services start go-share`)
brew install sambit003/tap/go-share
brew services start go-share   # Optional: run on login, logs at $(brew --prefix)/var/log/go-share.log

# Scoop (Windows — supports 64bit & arm64)
scoop bucket add go-share https://github.com/Sambit003/scoop-bucket
scoop install go-share

# Winget (Windows — supports x64 & arm64)
winget install Sambit003.GoShare
```

### Option B: Download Pre-Built Single Binary

Download the latest archive for your OS/architecture (`windows/amd64`, `windows/arm64`, `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`) from [GitHub Releases](https://github.com/Sambit003/go-share/releases), verify against `SHA256SUMS.txt` / `SHA384SUMS.txt` (see [Verifying Binaries & OS Security Prompts](#verifying-binaries--os-security-prompts)), extract `go-share`, and place it on your `PATH`. Every release archive also bundles `README.md`, `LICENSE`, `docs/GUIDE.md`, and `deploy/` OS service templates.

To upgrade an existing installation later with automatic SHA-384 verification (or enable scheduled / mesh rolling updates — see [Orchestrated Rolling Auto-Update](#orchestrated-rolling-auto-update)):

```bash
go-share update --check
go-share update                                       # Downloads, verifies SHA-384, smoke-tests & restarts daemon
go-share update --auto check --interval 6h            # Opt-in background checks (off by default)
go-share mesh update --dry-run                        # Preview 1-by-1 LAN-relayed rolling wave across peers
```

### Option C: Build From Source (Go 1.27+ & Node 22+)

```bash
git clone https://github.com/Sambit003/go-share.git
cd go-share

# 1. Build and embed the air-gapped Next.js Web UI into internal/webui/dist
cd web && npm ci && npm run build:embed && cd ..

# 2. Build the zero-dependency static Go binary
CGO_ENABLED=0 go build -ldflags "-s -w" -o go-share ./cmd/server
```

> **Optional PostgreSQL build:** To compile with the native `pgx/v5` PostgreSQL driver instead of the default embedded WAL database (`DB_DRIVER=local`), run `make build-postgres` (builds with `-tags postgres` without adding third-party dependencies to default `go.mod`).

### Option D: Docker & Docker Compose (Multi-Arch GHCR)

Pre-built multi-architecture (`linux/amd64` and `linux/arm64`) images are published to GitHub Container Registry on every release:
* **`ghcr.io/sambit003/go-share:latest`** (and `:vX.Y.Z`) — default zero-dependency `CGO_ENABLED=0` (`localdb`) build
* **`ghcr.io/sambit003/go-share:latest-postgres`** (and `:vX.Y.Z-postgres`) — built with `BUILD_TAGS=postgres`

```bash
# Quick standalone container (cross-platform)
docker run --rm -p 8443:8443 -p 8080:8080 -v go-share-data:/var/lib/go-share ghcr.io/sambit003/go-share:latest

# Linux ONLY — Single-node LAN appliance (uses `network_mode: host` for native mDNS + real LAN IP)
# Note: `network_mode: host` does NOT bridge mDNS multicast on macOS or Windows Docker Desktop.
docker compose -f docker-compose.lan.yml up -d

# macOS / Windows Docker Desktop — Cross-platform bridge mode (publishes :8443 & :8080)
docker compose -f docker-compose.desktop.yml up -d

# Full cluster stack (Go-Share with -tags postgres + PostgreSQL 16 + MinIO S3)
docker compose up -d --build
```

### First-Run Bootstrap & Guided Setup

Go-Share needs **zero manual config** — run **`go-share setup`** (aliases: `guide`, `welcome`) for a **full-screen resumable interactive setup wizard** that walks through config initialization, background server startup, desktop Root CA trust, and phone pairing with a live `.local` → IP QR fallback (persisting non-sensitive progress in `onboarding-state.json` so you can stop and resume anytime; pass `--status` to inspect or `--reset` to restart).

Alternatively, `go-share serve --quick` starts an instant zero-CA LAN Quick Drop inbox in seconds, while running bare `go-share` **auto-initializes on first run** — writing a `0600` `go-share.env` with `JWT_ALG=MLDSA87` (FIPS 204 asymmetric JWT + node identity), a random 256-bit `STORAGE_MASTER_KEY`, an absolute `AUDIT_LOG_PATH`, a `10 GiB` default `MAX_UPLOAD_BYTES`, and a **3-tier Name-Constrained LAN PKI Root CA**, then printing a scannable terminal QR code defaulting to `.local`. Opening the embedded Web Portal guides new users through an in-browser **WebUI Setup Wizard** and an interactive **5-step Product Tour**.

```bash
# Full-screen resumable interactive setup wizard (with live .local -> IP QR fallback)
go-share setup
go-share setup --status           # Print current onboarding checklist without prompts

# Instant zero-CA LAN Quick Drop (QR + 6-digit PIN, zero cert install on guest phones)
go-share serve --quick

# Zero-config first launch (auto-initializes on first run & starts HTTPS on :8443 + :8080 redirect)
go-share

# Or customize explicitly before starting:
go-share init                     # Interactive config generation (or pass --non-interactive)
go-share doctor                   # Audit config permissions, CA trust, firewall, mDNS, and directories
go-share serve                    # Start foreground server (pass --insecure-http for plain HTTP :8080,
                                  # --clip-sync=false to disable default-ON OS clipboard sync,
                                  # or --auto-init=false in strict IaC/container setups)
```

### Background Daemon & Everyday CLI Lifecycle

```bash
go-share start            # Start detached in background with rotating JSONL logs
go-share status           # Check health, node ID, reachable URLs, and peers
go-share status --qr      # Reprint the connection QR card
go-share open             # Open the Go-Share Web Portal in your default browser
go-share logs -f          # Live-tail structured server logs
go-share restart          # Gracefully drain & restart
go-share stop             # Graceful shutdown (drains SSE, mDNS, and localdb WAL)
```

### Default OS Data & Config Locations

| OS | Config File (`go-share.env`) | Data Directory (`state`, `uploads`, `certs`, `logs`) |
| :--- | :--- | :--- |
| **Windows** | `%APPDATA%\go-share\go-share.env` | `%LOCALAPPDATA%\go-share\data\` |
| **macOS** | `~/Library/Application Support/go-share/go-share.env` | `~/Library/Application Support/go-share/data/` |
| **Linux** | `~/.config/go-share/go-share.env` | `~/.local/share/go-share/data/` |

---

## 2. Padlock-Trusted LAN HTTPS & Mobile Onboarding

Go-Share runs **HTTPS-first** on `:8443` with **Hybrid Post-Quantum TLS 1.3** (`X25519MLKEM768` / `SecP384r1MLKEM1024`) and listens on `:8080` for automatic HTTP→HTTPS redirects and `/trust` phone onboarding.

Because Go-Share uses a **Mesh-Wide 3-Tier PKI (`CA₁` → Per-Node `Sub-CA` → 30-day `Leaf`)** with **Critical RFC 5280 LAN Name Constraints**, your Root CA can *only* sign private LAN IPs and `.local` hostnames (never public websites like `google.com` or your bank) — and **you only trust the Root CA once per device**, even if you add more laptops/servers to your mesh later!

### Step 1: Trust on Desktop (1 Command)

```bash
go-share trust-ca
```

This installs the local Root CA into your OS trust store:
* **macOS:** Installs into your user **login keychain** (`~/Library/Keychains/login.keychain-db`) with **zero `sudo`** (prompts via native macOS Touch ID / password sheet and skips cleanly if already trusted). Pass `go-share trust-ca --system` if you specifically want a machine-wide install into `/Library/Keychains/System.keychain`.
* **Windows:** Installs into the Current User Root certificate store (no admin required).
* **Linux:** Installs into system `ca-certificates`.

> **Firefox users:** Firefox uses its own certificate store by default. Enable `security.enterprise_roots.enabled = true` in `about:config` so Firefox trusts your OS keychain / trust store.

### Step 2: Trust Once on iPhone / Android (`.local` mDNS QR & Smart `/trust`)

Go-Share runs an **RFC 6762 §6.7 / IPv6 mDNS responder** (`_goshare._tcp.local.`), so `go-share qr` now **defaults to your `.local` mDNS URL** (keeping your phone bookmark valid even when your laptop's Wi-Fi IP changes) and supports `--ip` as a direct LAN IP fallback on networks where mDNS multicast is blocked.

1. Print the onboarding QR code in your terminal (or open **Security → Local HTTPS Root CA** in the Web UI):
   ```bash
   go-share qr              # Default .local smart QR (auto-probes HTTPS or redirects to /trust)
   go-share qr --trust      # Direct /trust CA onboarding QR
   go-share qr --ip         # Fallback direct LAN IP QR if your network blocks mDNS
   ```
2. Scan the QR code with your phone camera to open `http://<node>.local:8080/trust` (or `http://<your-lan-ip>:8080/trust` — `/trust` performs a **smart IP → `.local` auto-upgrade** whenever your phone can resolve `.local`, so your final HTTPS bookmark stays stable across DHCP renewals).
3. **Verify the Root CA SHA-256 fingerprint** displayed on `/trust` matches the `CA SHA256: XXXX XXXX … XXXX XXXX` shown in your server terminal or **Security** tab (`/security`) (anti-MITM check).
4. Install the certificate:
   * **iOS / iPadOS (open `/trust` in Safari):** Tap **Download iOS Profile (`.mobileconfig`)** → **Settings → Profile Downloaded → Install** → **Settings → General → About → Certificate Trust Settings** → enable full trust for **Go-Share Local Root CA**.
   * **Android:** Tap **Download Root CA (`.cer` / `/ca.der` or `.crt` / `/ca.crt`)** → **Settings → Security → Encryption & credentials → Install a certificate → CA certificate** → select the downloaded CA file.
5. Once your phone signs in (or scans the Mobile QR handoff), it appears in the **Connected Phone sidebar card** with **real mobile Name + Model detection** (`Sec-CH-UA-Model` & User-Agent model extraction) so you can rename, beam files to, or revoke devices in 1 click.

> **Upgrading an older HTTP-only setup:** Run `go-share tls enable && go-share trust-ca`.

---

## 3. Multi-Node LAN Mesh & Dual-CA PKI

Pair multiple machines (Windows PC, MacBook, Linux workstation, Raspberry Pi) on your LAN so your accounts, file catalog, encrypted file replicas, and RAM clipboard sync seamlessly — **zero cloud servers involved**.

### Discovering LAN Nodes

```bash
go-share discover
```

Go-Share automatically broadcasts and discovers `_goshare._tcp.local.` over RFC 6762/6763 mDNS/DNS-SD and dynamically refreshes TLS SANs if your Wi-Fi IP changes after sleep/wake.

### Pairing Two Nodes (Web UI — Recommended)

1. On **Node A** (your first/Founder node), open **LAN Mesh (`/nodes`)** → click **Generate 6-Digit Code**.
2. Confirm your password in the **Step-Up Verification** prompt.
3. Click **Reveal Code & QR** to display the 5-minute one-time code and pinned QR (carries both ML-DSA-87 `pqc_fp` and `root_ca_fp` pins).
   * *Opened by mistake?* Click **Cancel Offer** to revoke it immediately.
4. On **Node B**, open **LAN Mesh (`/nodes`)** → click **Scan QR** (or paste Node A's URL + 6-digit code) → click **Pair Node**.

### Pairing Headlessly via CLI

```bash
# Inspect live Dual-CA PKI role, epoch, Sub-CA expiry, and clock offset
go-share mesh status

# List discovered & paired peers
go-share mesh peers

# Pair interactively or with an explicit peer URL & code
go-share mesh pair --peer https://192.168.0.129:8443 --code 482910

# Unpair a node
go-share mesh unpair <NODE_ID>
```

### How Dual-CA Active-Standby + Sub-CA Enrollment Works

```text
  CA₁ (Founder Root CA · 5y · MaxPathLen=2)
   ├── CrossCert (90d rolling · MaxPathLen=1) ──▶ CA₂ (Standby Root CA)
   │                                               └── Signs Member Sub-CAs if CA₁ is offline!
   ├── Sub-CA (Node A · 45d · MaxPathLen=0 · Critical LAN Name Constraints) ──▶ 30d Leaf
   └── Sub-CA (Node B · 45d · MaxPathLen=0 · Critical LAN Name Constraints) ──▶ 30d Leaf
```

* **Trust Once on Mobile:** Your phone trusts `CA₁` once. Every newly paired node automatically completes a **TLS 1.3 channel-bound CSR enrollment** (`ExportKeyingMaterial`) and receives its own 45-day Sub-CA signed by `CA₁`. Your phone immediately trusts Node B, Node C, etc. with a green padlock — **no second CA download needed**.
* **Founder Offline Resilience:** The first enrolled peer is automatically elected **Standby `CA₂`** and holds a rolling 90-day Name-Constrained Cross-Certificate signed by `CA₁`. Even if your Founder laptop is powered off, `CA₂` keeps signing renewals and onboarding new peers.
* **Zero-Downtime Root CA Rotation:** From **Security (`/security`)** (requires password step-up) or via `go-share mesh rotate-root` / `go-share tls rotate-root`, Go-Share rotates to a new Root CA with a 90-day transition Cross-Certificate so existing phones don't break mid-rotation.
* **Cloned VM / Duplicate NodeID Protection:** Ephemeral per-boot nonces detect copied signing keys on the LAN and display a red alert banner in `/security`.

---

## 4. File Vault, Camera Roll Backup, WebDAV & Desktop Integration

### Encrypted File Vault & High-Bandwidth Transfer Pipeline (`/`)

* **Drag & Drop Anywhere (Adaptive LAN Chunking):** Drop individual files or entire nested folders onto the Web UI. Resumable uploads automatically scale across **adaptive `4 → 8 → 16 → 32 MiB` LAN upload chunks** (`10 GiB` default `MAX_UPLOAD_BYTES`, configurable to `0` for unlimited) with pause/resume/cancel and a live **`Doto` pixel-font speed readout** in the Upload Dock.
* **Sustained Multi-Gigabit Throughput in `O(1)` RAM:** Powered by **`1 MiB` pooled AEAD streaming**, Go-Share achieves up to **`1.27 GB/s` encrypted reads**, **`1.71 GB/s` unencrypted reads**, and **`522 MB/s` encrypted uploads** over local HTTPS TLS 1.3 while maintaining constant **`O(1)` RAM** (`~15 MiB` idle / `~22–32 MiB` active peak) regardless of file size.
* **Three Encryption Modes:**
  * **Managed (Default):** Streaming `GSHR` v2 chunked `AES-256-GCM + HKDF-SHA384` with random 256-bit DEK wrapped by `STORAGE_MASTER_KEY`.
  * **Zero-Knowledge Passphrase:** DEK wrapped with your per-file passphrase (never stored on the server); prompts with a masked decrypt dialog on download.
  * **Unencrypted:** Plaintext storage for non-sensitive media if desired.
* **Quick Look & `O(1)` Streaming Media:** Preview images, PDFs, code, audio, and seekable encrypted video directly in the browser, or click **Copy Stream URL (VLC)** to play directly in VLC/mpv.
* **Multi-Select Batch ZIP:** Select multiple files → click **Download ZIP** to stream a single on-the-fly ZIP archive in `O(1)` RAM.
* **Versions, Trash & Local Eviction:** Overwriting a filename preserves previous versions; deleting moves files to a **7-day Trash**; if a file is replicated on a paired peer, you can **Evict Local Copy** to free disk space while keeping it downloadable on demand.

### Camera Roll LAN Photo Backup

Click **Photos** on the Files page (mobile or desktop) to select photos/videos from your camera roll. Go-Share hashes each file locally with **SHA-384** (`POST /api/v1/files/dedup-check`), automatically skips photos already backed up to your vault, and streams only new photos into `"Camera Roll"` (or any target folder you specify in the dialog).

### Native OS Network Drive (WebDAV `/dav/`)

Mount your Go-Share vault directly in your OS file manager using your Go-Share email & password (requires HTTPS when TLS is enabled):

* **Windows Explorer:**
  ```powershell
  net use Z: "https://<your-lan-ip>:8443/dav/" /user:you@lan.local *
  ```
  *(Or File Explorer → Map Network Drive → paste `https://<your-lan-ip>:8443/dav/`.)*
* **macOS Finder:** Press `⌘K` (Go → Connect to Server) → enter `https://<your-lan-ip>:8443/dav/`.
* **iOS / iPadOS Files App:** Tap `•••` → **Connect to Server** → enter `https://<your-lan-ip>:8443/dav/`.
* **Linux Files (GNOME/Nautilus):**
  ```bash
  gio mount davs://<your-lan-ip>:8443/dav/
  ```

### Desktop Right-Click Context Menu (With Native Go-Share Icon)

Send any file or folder straight to your LAN mesh from your OS file manager:

```bash
# Install right-click "Send with Go-Share" (Windows HKCU, Linux .desktop/Dolphin, macOS script)
go-share context-menu install

# Or always target one specific node
go-share context-menu install --to macbook

# Inspect or remove
go-share context-menu status
go-share context-menu uninstall
```

On Windows, this installs a multi-resolution `go-share.ico` into `%LOCALAPPDATA%\go-share\go-share.ico` (no admin required). On Linux, it installs scalable SVG + 256px PNG hicolor icons (`Icon=go-share`).

### System Tray & CLI Folder Sync

```bash
# Native Windows/Linux system tray app (with optional OS login autostart)
go-share tray
go-share tray --install-autostart

# One-shot verified upload (file or directory) using fast adaptive 16/32 MiB chunks
go-share send ./report.pdf --all
go-share send ./assets --to macbook

# Watch a directory (one-way auto-upload)
go-share watch ./exports --all --interval 2s

# Bidirectional folder sync (respects .goshareignore, creates safe conflict copies)
go-share sync ./notes --folder notes --all
```

### Connected Phones & Full Progressive Web App (PWA)

* **Real Mobile Name + Model Detection:** Go-Share detects real phone hardware models via `Sec-CH-UA-Model` Client Hints and User-Agent parsing and displays active sessions in the **Connected Phone sidebar card** (managed via `/api/v1/devices` and `/api/v1/nearby`), where you can rename devices, beam files directly, or revoke a device session instantaneously.
* **Full PWA Capabilities:** Installing Go-Share to your phone or desktop Home Screen enables **offline recovery**, **Screen Wake Lock** during long uploads/downloads, **native Web Share**, **App Badging** for incoming transfers, and **Android Share Target**.
* **Android / Chrome PWA Share Sheet:** Whenever you tap **Share → Go-Share** from Photos, Files, or your browser on Android, Go-Share opens `/share-target` where you can **Upload to Vault**, **Beam to Paired Nodes**, or **1-click Send to LAN Clipboard** (including screenshots!).

> **iOS / iPadOS note:** Apple Safari does not implement the Web Share Target API, so PWAs cannot register in the native iOS Share Sheet. On iPhone/iPad, upload directly via the Go-Share Web UI (with full Wake Lock & offline recovery), mount your vault in the native **Apple Files** app via WebDAV (`/dav/`), or use **Apple Shortcuts** with a scoped `gsc_...` token to push clipboard items via Back-Tap.

---

## 5. Universal RAM Clipboard v2 & Mobile Shortcuts

Go-Share's clipboard is **100% volatile RAM-only** — encrypted with a fresh per-boot `AES-256-GCM` key, never written to disk or WAL, and explicitly zeroed on expiry, eviction, or wipe.

### Capabilities

* **Encrypted RAM History Ring:** Holds up to **20 items** (16 MiB cap per user) supporting both **UTF-8 text (up to 128 KiB)** and **PNG/JPEG/WebP screenshots (up to 8 MiB)**.
* **Smart Auto-Classification:** Automatically tags items as `Secret` (AWS keys, JWTs, PEM keys, `ghp_`/`sk-` tokens → shorter 60s default TTL & auto-masked), `Image`, `Link`, `Code`, `Color` (with live swatch), or `Text`.
* **Masked by Default + Copy Without Revealing:** Every history card starts masked so shoulder-surfers cannot read tokens or screenshots; clicking **Copy** copies straight to your OS clipboard without unmasking it on screen.
* **Pin in RAM & Save to Vault:** Pin an important snippet until server restart, or click **Save to Vault** to permanently archive a screenshot or note into `/clipboard`.
* **Mesh-Wide Wipe Tombstones:** Holding **Hold to Wipe All** (or deleting a single card) gossips a signed tombstone so paired LAN nodes zero the secret from RAM simultaneously.

### Native Zero-Subprocess OS Clipboard Auto-Sync (Default-ON in v0.4.0)

In Go-Share `v0.4.0`, **Universal Clipboard Auto-Sync is enabled by default (`CLIPBOARD_SYNC=true`)** so `Ctrl+C` and `Win+Shift+S` screenshots sync across your devices out of the box with **0% idle CPU** and **zero PowerShell spawning**.

* **Native OS Bridges:** Windows `user32.dll`, macOS Pasteboard, and Linux Wayland (`wl-paste --watch` with zero shell invocation) / X11.
* **Safety & Reliability Guards:**
  * **`0600` Persisted Pause/Resume Preference:** Pausing or resuming OS Auto-Sync in the Web UI is saved with `0600` permissions so your choice persists across restarts.
  * **`A → B → A` Echo-Loop Prevention:** Content hashing and origin suppression prevent infinite re-broadcast loops between paired nodes.
  * **Password-Manager & Explorer Safe:** Automatically detects and skips concealed secrets from 1Password, Bitwarden, KeePassXC, Apple Passwords, and Windows Cloud Clipboard (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0`, **`CanUploadToCloudClipboard=0`**, `org.nspasteboard.ConcealedType`, `x-kde-passwordManagerHint=secret`), and ignores Windows Explorer file drops (**`CF_HDROP`**) so copying files never overwrites your clipboard with paths or icons.
  * **`ValidateImageDimensions` OOM Guard:** Inspects raster image headers without decoding full pixel buffers to reject decompression bombs before allocating memory.

Control or override it in any of three ways:

1. **Web UI Toggle (Easiest):** Open **Universal Clipboard (`/clipboard`)** and flip **OS Auto-Sync** on/off anytime without restarting the server (persisted `0600`).
2. **Server Flag / Env (Override Default-ON):** Pass `go-share serve --clip-sync=false` (or set `CLIPBOARD_SYNC=false` in `go-share.env`) on headless servers or machines where you do not want local OS clipboard bridging.
3. **Standalone CLI Bridge** (auto-refreshes JWT indefinitely):
   ```bash
   go-share clip sync --email you@lan.local --password "your-password"
   go-share clip set "hello mesh"
   go-share clip get
   ```

### Mobile Shortcuts (iPhone Back-Tap & Android Quick Tile)

Because mobile OSes sandbox background clipboard daemons, Go-Share supports **scoped, revocable clipboard-only tokens (`gsc_...`)**:

1. Open **Universal Clipboard (`/clipboard`)** → click **Mobile Shortcuts**.
2. Confirm your password (Step-Up Verification) and mint a named token (e.g., `iPhone Back-Tap`, 30-day TTL).
3. Copy the token into **Apple Shortcuts** (`Get Clipboard` → `POST https://<lan-ip>:8443/api/v1/clipboard` with header `X-Clipboard-Token: gsc_...`) or **Android HTTP Shortcuts**.
4. Bind the shortcut to **iPhone Back-Tap** or the **Action Button** to push your phone clipboard directly to your PC's `Ctrl+V`.

> **Strict least privilege:** `gsc_...` tokens are hashed with SHA-256 on disk, restricted exclusively to clipboard endpoints, and strictly return `401 Unauthorized` on `/api/v1/files`, `/api/v1/mesh/*`, WebDAV, and PKI routes. Revoke a lost phone's token in 1 click.

---

## 6. Live Broadcast Rooms, Quick-Drop PINs, Share Links & Beam

### Live Broadcast Rooms (`/room`)

Create ephemeral real-time LAN rooms (15m to 24h TTL) for classrooms, team standups, or quick multi-device collaboration:

* **Optional Room Passphrase:** Protected via salted constant-time SHA-256 + 10-attempt lockout (`POST /api/v1/rooms/{code}/unlock` issues an opaque `X-Room-Token` so passphrases never appear in URLs).
* **Live Feed:** Drop files, paste links, or post multi-line fenced code blocks (```` ```go ... ``` ````) with 1-click Copy — streams live to all participants via SSE and auto-wipes when closed.

### Guest Quick-Drop (`/drop`)

Need someone on your Wi-Fi to send you files without creating an account?

1. Open **Quick-Drop (`/drop`)** → set TTL & max files → click **Generate 6-Digit PIN** (masked by default with Eye toggle).
2. Let your guest scan the QR code or enter the 6-digit PIN at `https://<lan-ip>:8443/drop`. Files land encrypted in your vault immediately.

### Public Share Links (`/s/<token>`)

Click **Share & QR** on any file to create a link with optional **expiration TTL**, **max downloads (burn-after-reading)**, and **link password**. Newly generated links are masked by default with an amber reminder if no password was set. Every file also exposes a downloadable **ML-DSA-87 signed provenance manifest**.

### Beam (`go-share beam`)

Send a URL or private note straight to another paired device's browser (notes stay hidden behind a **Copy** action in the toast so secrets never flash on screen):

```bash
go-share beam https://example.com/docs --all --title "API Docs"
go-share beam "deploy token note" --to macbook
```

---

## 7. Security UX, Privacy Mode, Vault Lock & Verification

### Built-In Shoulder-Surfing & Session Protection

| Feature | Shortcut / Location | What It Protects |
| :--- | :--- | :--- |
| **Privacy / Screen-Share Mode** | `Ctrl/⌘ + Shift + P` or Header Eye icon | Globally blurs filenames, thumbnails, folders, clipboard, PINs, share URLs, peer IPs, sidebar email, Audit details/IPs, and Network JSON while keeping public Root CA SHA-256 visible |
| **Vault Lock + Idle Auto-Lock** | `Ctrl/⌘ + Shift + L` or Header Lock icon | Unmounts all sensitive page trees behind a password-protected lock screen while background uploads keep running. Configure `Off / 5m / 15m / 30m` idle timeout in **Security (`/security`)** |
| **Password Step-Up ("Sudo Mode")** | Automatic 3-min grace window | Requires password confirmation (`POST /api/v1/auth/verify-password`, 5-attempt lockout) before **Rotate Root CA**, **Generate Pairing Code**, **Unpair Node**, **Start Update Rollout**, **Empty Trash**, and **Mint Shortcut Token**. The server enforces this, so `go-share mesh pair start`, `unpair`, `rotate-root`, and `update` also need `--password` (or `GOSHARE_PASSWORD`), even with `--token` |
| **HttpOnly Refresh Cookies** | Automatic on Web UI | 7-day refresh tokens live strictly in `HttpOnly; SameSite=Strict; Path=/api/v1/auth` cookies (`Secure` over HTTPS); short-lived access tokens stay in JS memory only (**zero tokens in `localStorage`**) |

### Offline Post-Quantum Verification (FIPS 204 ML-DSA-87)

```bash
# Verify a downloaded file against its signed provenance manifest offline
go-share verify \
  --file ./archive.zip \
  --manifest ./archive.zip.manifest.json \
  --pubkey https://<your-lan-ip>:8443/.well-known/pqc-keys.json

# Verify the SHA-384 hash-chained, ML-DSA-87 signed audit log for tampering
go-share audit-verify \
  --log ./data/audit/audit.jsonl \
  --pubkey https://<your-lan-ip>:8443/.well-known/pqc-keys.json

# Sign any arbitrary local file or release checksum list with your ML-DSA-87 key
go-share sign-file --file ./SHA256SUMS.txt
```

### Verifying Binaries & OS Security Prompts

Every Go-Share release on GitHub publishes `SHA256SUMS.txt`, `SHA384SUMS.txt`, and free **GitHub SLSA Build Provenance Attestations** (signed via GitHub OIDC) for all 6 binary archives and both GHCR container images:

```bash
# Verify release archive checksums on Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
sha384sum -c --ignore-missing SHA384SUMS.txt

# Verify release archive checksums on macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
shasum -a 384 -c --ignore-missing SHA384SUMS.txt

# Verify SLSA build provenance against GitHub Actions (requires GitHub CLI `gh`)
gh attestation verify go-share_v0.4.0_darwin_arm64.tar.gz --repo Sambit003/go-share
gh attestation verify oci://ghcr.io/sambit003/go-share:latest --repo Sambit003/go-share
```

```powershell
# Verify downloaded archive SHA-256 on Windows PowerShell
(Get-FileHash .\go-share_v0.4.0_windows_amd64.zip -Algorithm SHA256).Hash
# Compare against the matching entry in SHA256SUMS.txt
```

#### macOS Gatekeeper, Quarantine & Developer ID Signing Persistence

* **Avoiding Gatekeeper quarantine:** Installing via `curl -fsSL .../scripts/install.sh | sh` or `brew install sambit003/tap/go-share` avoids browser quarantine flags.
* **Manual browser downloads:** If you downloaded an unsigned release `.tar.gz` through Safari or Chrome and macOS blocks execution (*"Apple could not verify `go-share`"*), first verify `SHA256SUMS.txt` or `gh attestation verify` above, then strip the browser quarantine extended attribute:
  ```bash
  xattr -dr com.apple.quarantine "$(command -v go-share)"
  ```
* **Apple Developer ID Signing & macOS Permissions Persistence:** When Go-Share releases are signed with an Apple Developer ID certificate (`codesign --options runtime --timestamp` + `xcrun notarytool`), macOS tracks permissions by the certificate's stable designated requirement rather than by raw binary hash. This means **macOS Application Firewall (`socketfilterfw` / ALF) allow rules** and **macOS Sequoia/Tahoe Local Network Privacy (TCC) grants** persist cleanly across `go-share` upgrades and work reliably when running under background **`launchd` agents** (`brew services start go-share` or `com.goshare.server.plist`).

#### Windows SmartScreen

* On unsigned Windows builds (before Authenticode / Azure Trusted Signing credentials are provisioned), Windows Defender SmartScreen may show *"Windows protected your PC"*.
* Verify the `.zip` archive with `Get-FileHash -Algorithm SHA256` against `SHA256SUMS.txt` (or `gh attestation verify`), then click **More info → Run anyway** (or install via `scripts/install.ps1`, Scoop, or Winget).

---

## 8. Operations, Backups, OS Services & Troubleshooting

### Orchestrated Rolling Auto-Update

Go-Share supports verified self-updates and **1-by-1 LAN-relayed rolling mesh updates** while preserving our strict pure-LAN default: **`AUTO_UPDATE_MODE=off` by default**, guaranteeing **zero outbound network traffic under `--wan=off`** until you explicitly opt in.

#### Modes & Verification Guarantees

* **`off` (Default):** Scheduler parks silently and makes zero outbound network requests.
* **`check`:** Periodically checks GitHub Releases (default every `6h`, minimum `15m`) and surfaces available updates in the Web UI without installing.
* **`apply`:** Automatically downloads, verifies, smoke-tests, and updates this node with automatic health-verified rollback.
* **`mesh`:** Coordinates a **1-by-1 LAN-relayed rolling wave** across paired peers — downloading each target platform's archive once on the coordinator and streaming it over ML-DSA-87 signed LAN RPC (`/api/v1/mesh/update/apply`) so peers without direct internet access can still update safely.

Every rollout enforces:
1. **Cryptographic Integrity:** Verifies **ML-DSA-87** signed `SHA384SUMS.manifest.json` (when `AUTO_UPDATE_PUBKEY` / `GOSHARE_UPDATE_PUBKEY` is pinned) or direct GitHub **SHA-384** (`SHA384SUMS.txt`). Relayed updates without a pinned ML-DSA-87 key are rejected by default (`AUTO_UPDATE_ALLOW_UNPINNED_RELAY=false`).
2. **Unconditional Remote Anti-Downgrade:** Paired peers unconditionally reject downgrades from remote coordinators.
3. **Staged Smoke Test & Graceful Drain:** Stages the new binary, executes a bounded smoke test (`version` check), drains active transfers, and preserves the prior binary as `.prev`.
4. **Sudo Confirmation, Circuit-Breaker Halt & Automatic Rollback:** Manual rollouts require Admin role plus **`X-GoShare-Sudo`** password step-up confirmation. During a mesh wave, each peer must report healthy on the target version before the next node starts; any failure triggers an immediate **circuit-breaker halt** and **automatic health-verified rollback to `.prev`**.

#### CLI & Web UI Controls

* **Web UI:** Open the **Software Updates** card in **LAN Mesh (`/nodes#software-updates`)** or the **Settings drawer** to configure mode/interval, check now, or launch a self/mesh rollout with live per-node progress.
* **CLI:**
  ```bash
  # Configure persisted auto-update policy (and live-update running daemon)
  go-share update --auto check --interval 6h
  go-share update --auto apply --interval 6h --restart
  go-share update --auto mesh --interval 6h --restart
  go-share update --auto off

  # Trigger or preview a 1-by-1 rolling mesh update wave
  go-share mesh update --dry-run
  go-share mesh update --version v0.4.1
  go-share mesh update --peer macbook --peer nas-01
  go-share mesh update --force
  ```

---

### Verified Encrypted Backups & Restore

```bash
# Create a SHA-256 verified backup archive (config + embedded DB + certs + encrypted blobs)
go-share backup --output ./go-share-backup.tar.gz

# Restore and verify checksums cleanly into a target directory
go-share restore --input ./go-share-backup.tar.gz --target-dir ./restored-node
```

### Hardened OS Service Templates

Production service definitions are bundled in [`deploy/`](../deploy):
* **Linux (`systemd`):** [`deploy/systemd/go-share.service`](../deploy/systemd/go-share.service)
* **macOS (`launchd`):** [`deploy/launchd/com.goshare.server.plist`](../deploy/launchd/com.goshare.server.plist)
* **Windows Service:** [`deploy/windows/install-service.ps1`](../deploy/windows/install-service.ps1)

### Key Environment Variables

See [`.env.example`](../.env.example) for the complete reference. Environment variables always override `go-share.env`.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HTTP_ADDR` | `:8443` *(TLS)* / `:8080` | Primary server bind port (`:8443` HTTPS-first with `TLS_MODE=auto`; `:8080` with `TLS_MODE=off`) |
| `HTTP_REDIRECT_ADDR` | `:8080` | Plain HTTP → HTTPS redirect & `/trust` phone onboarding port |
| `BIND_MODE` | `lan` | `lan`, `loopback`, `all`, or `interface:<name>` |
| `PREFERRED_INTERFACE` | *(auto)* | Pin a specific interface (e.g. `en0`, `eth0`, `utun0`) as the primary advertised URL/QR while still listening on all LAN/loopback addresses |
| `PUBLIC_BASE_URL` | *(auto)* | Pin an explicit primary advertised/QR/share base URL (e.g. `https://10.0.0.5:8443` or `https://goshare-mac.local:8443`) |
| `LAN_ONLY` | `true` | Enforce private LAN / VPN / loopback CIDR allowlist |
| `TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs/IPs trusted to supply `X-Forwarded-For` and `X-Forwarded-Proto` (prevents header spoofing from untrusted LAN peers) |
| `TLS_MODE` | `auto` | `auto` (Dual-CA PQC LAN PKI), `custom`, or `off` |
| `TLS_ALLOW_CGNAT` | `false` | Opt-in to include `100.64.0.0/10` & VPN/tailnet interfaces (`utun*`, `tailscale*`, `wg*`) in reachable URLs, TLS SANs, and Sub-CA Name Constraints |
| `JWT_ALG` | `MLDSA87` | `MLDSA87` (default, FIPS 204 asymmetric post-quantum JWT), `HS384`, or `HS256` |
| `PQC_PROFILE` | `hybrid` | `hybrid` (`X25519MLKEM768` / `SecP384r1MLKEM1024`) or `cnsa2` (strict) |
| `MAX_UPLOAD_BYTES` | `10737418240` *(10 GiB)* | Per-file upload cap in bytes (`0` = unlimited) |
| `DEFAULT_USER_QUOTA_BYTES` | `0` *(unlimited)* | Per-user vault quota in bytes (`0` = unlimited) |
| `MAX_TOTAL_STORAGE_BYTES` | `0` *(unlimited)* | Node-wide total storage cap in bytes (`0` = unlimited) |
| `AUDIT_LOG_PATH` | `<dataDir>/audit/audit.jsonl` | SHA-384 hash-chained, ML-DSA-87 signed audit log path (absolute path emitted by `go-share init`) |
| `LOG_FILE` | `<dataDir>/logs/server.log` | Rotating JSONL server log path (set `off` or `none` to disable) |
| `CLIPBOARD_SYNC` | `true` | Start built-in native OS clipboard bridge active on boot (`--clip-sync=false` to disable) |
| `AUTO_UPDATE_MODE` | `off` | `off` (zero outbound traffic under `--wan=off`), `check`, `apply`, or `mesh` |
| `AUTO_UPDATE_INTERVAL` | `6h` | Background release check cadence when enabled (minimum `15m`) |
| `AUTO_UPDATE_REPO` | `Sambit003/go-share` | GitHub release repository in strict `owner/repo` format |
| `AUTO_UPDATE_PUBKEY` | *(empty)* | Optional path or HTTPS URL to pinned ML-DSA-87 release public key (falls back to `GOSHARE_UPDATE_PUBKEY`) |
| `AUTO_UPDATE_ALLOW_MESH` | `true` | Allow this node to accept 1-by-1 LAN-relayed updates from paired mesh admins |
| `AUTO_UPDATE_ALLOW_UNPINNED_RELAY` | `false` | Permit mesh-relayed archives without a pinned ML-DSA-87 key (`false` recommended) |
| `DB_DRIVER` | `local` | `local` (embedded CRC32C WAL), `postgres` (`make build-postgres`), or `memory` |
| `STORAGE_DRIVER` | `local` | `local` filesystem or `s3` (AWS S3 / MinIO / Cloudflare R2) |

### Troubleshooting

* **`tls: unknown certificate` in server logs when opening from phone/browser:** Your device hasn't trusted the local Root CA yet. Run `go-share trust-ca` on desktop or open `http://<lan-ip>:8080/trust` on your phone (and on iOS, remember **Settings → General → About → Certificate Trust Settings**).
* **`.local` mDNS URL doesn't resolve on Windows/Android:** Use the direct LAN IP printed in the startup banner (`https://192.168.x.x:8443`) or `https://127.0.0.1:8443` locally.
* **Windows Firewall blocking phone access:** Allow inbound TCP `8443` and `8080` (and UDP `5353` for mDNS) on Private networks for `go-share.exe`.
* **Using Tailscale / ZeroTier across subnets:** Set `TLS_ALLOW_CGNAT=true` in `go-share.env`, restart, and rotate Sub-CA/Root CA so `100.64.0.0/10` is permitted by Name Constraints and VPN/tailnet interfaces (`utun*`, `tailscale*`, `wg*`) are included in reachable URLs and TLS SANs. On multi-homed machines, you can also set `PREFERRED_INTERFACE=<name>` or `PUBLIC_BASE_URL=<url>`, or run `go-share qr --interface <name>`.
* **Windows 11 right-click menu:** Classic HKCU Explorer verbs appear under **Show more options** (or `Shift + Right-Click`).

#### macOS Discovery & Firewall Troubleshooting

If a fresh macOS node is not discovered by other LAN peers or cannot accept incoming phone/peer connections, run `go-share doctor` first and check these three macOS-specific protections:

1. **macOS Sequoia / Tahoe (15+) Local Network Privacy:**
   * Open **System Settings → Privacy & Security → Local Network** and make sure **Go-Share** and/or your terminal app (**Terminal**, **iTerm2**, **Ghostty**, **VS Code**) is toggled **ON**.
   * When you run `go-share` interactively in a terminal, macOS inherits the terminal's Local Network permission. Unsigned background `launchd` agents (`LaunchAgents`) may be silently blocked with `EPERM`/`EHOSTUNREACH` on LAN sockets until granted Local Network access (Go-Share uses native macOS Bonjour `/usr/bin/dns-sd -R` for peer advertising so remote nodes can still discover your Mac even if raw UDP `:5353` is restricted).
2. **macOS Application Firewall (`socketfilterfw`):**
   * If the macOS Firewall is enabled, **both** `--add` and `--unblockapp` are required (adding alone leaves incoming TCP `:8443`/`:8080` blocked):
     ```bash
     sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/go-share
     sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /usr/local/bin/go-share
     ```
     *(On Apple Silicon Homebrew installs, substitute `/opt/homebrew/bin/go-share`.)*
   * **Stealth Mode:** If Firewall Stealth Mode is enabled, LAN discovery probes and port checks may silently time out — run `go-share doctor` to verify firewall and mDNS status.
   * **Unsigned binary updates:** macOS tracks unsigned binaries by code hash. After replacing an unsigned `go-share` binary during an upgrade, re-run `--add` and `--unblockapp` (see [Verifying Binaries & OS Security Prompts](#verifying-binaries--os-security-prompts) for how Apple Developer ID signing persists Firewall & Local Network permissions across updates and under `launchd`).
3. **macOS Docker Desktop (`docker-compose.lan.yml` vs `docker-compose.desktop.yml`):**
   * `docker-compose.lan.yml` is **Linux-only**: Docker Desktop on macOS (and Windows) runs containers inside a Linux VM where `network_mode: host` does **not** bridge UDP `224.0.0.251:5353` mDNS multicast to your Mac's Wi-Fi (`en0`).
   * On macOS Docker Desktop, use `docker compose -f docker-compose.desktop.yml up -d` (which publishes both `:8443` and `:8080` and uses `PUBLIC_BASE_URL`), or run the native `darwin` binary for full native Bonjour mDNS discovery.
