# Go-Share Setup & Usage Guidebook

Go-Share lets you move files, back up photos, and share your clipboard across your own devices over Wi-Fi. There is no cloud account, no subscription, and no outside server holding your files.

This guidebook has two parts:

* [Part 1: Everyday Quick Start](#part-1-everyday-quick-start) covers setup, connecting your phone and computers, and daily use in plain English.
* [Part 2: Technical Deep Dive & Reference](#part-2-technical-deep-dive--reference) covers encryption details, all 32 CLI commands and flags, the REST API, environment variables, server deployment, and troubleshooting.

If you want a printable copy, download the [Go-Share v0.4.x PDF Guidebook](Go-Share-Guidebook-v0.4.x.pdf).

---

## Table of Contents

### Part 1: Everyday Quick Start
1. [Install Go-Share](#1-install-go-share)
2. [First-Time Setup & Starting Go-Share](#2-first-time-setup--starting-go-share)
3. [Connect Your Computer & Phone](#3-connect-your-computer--phone)
4. [Everyday Tasks](#4-everyday-tasks)
5. [Quick Fixes](#5-quick-fixes)

### Part 2: Technical Deep Dive & Reference
6. [Architecture, Post-Quantum Cryptography & Security Internals](#6-architecture-post-quantum-cryptography--security-internals)
7. [Complete 32-Command CLI Reference](#7-complete-32-command-cli-reference)
8. [REST API Reference](#8-rest-api-reference)
9. [Environment Variables & OS Paths](#9-environment-variables--os-paths)
10. [Optional WAN Modes, LocalSend & Building From Source](#10-optional-wan-modes-localsend--building-from-source)
11. [Production Deployment, Backups & Rolling Auto-Update Internals](#11-production-deployment-backups--rolling-auto-update-internals)
12. [Deep Troubleshooting Playbook](#12-deep-troubleshooting-playbook)

---

## Part 1: Everyday Quick Start

Everything in Part 1 runs on your home or office Wi-Fi. Nothing leaves your network, and you only set each device up once.

---

### 1. Install Go-Share

#### One-line installer (recommended)

Open Terminal on macOS or Linux, or PowerShell on Windows, and paste the matching command.

macOS or Linux:
```bash
curl -fsSL https://go-share.sambitchakraborty.com/install.sh | sh
```
Direct GitHub link: `curl -fsSL https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.sh | sh`

Windows (PowerShell):
```powershell
irm https://go-share.sambitchakraborty.com/install.ps1 | iex
```
Direct GitHub link: `irm https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.ps1 | iex`

> **Why is this safe?** The installer checks the download's fingerprint (SHA-384, falling back to SHA-256 only if SHA-384 is missing) before unpacking anything. If the file does not match, it stops right away. On macOS it also avoids the browser quarantine popup.

#### Package managers

If you already use Homebrew, Scoop, or Winget:

```bash
# macOS & Linux (Homebrew)
brew install sambit003/tap/go-share

# Windows (Scoop)
scoop bucket add go-share https://github.com/Sambit003/scoop-bucket
scoop install go-share

# Windows (Winget)
winget install Sambit003.GoShare
```

#### Direct download

You can also grab the zip or tar archive for your computer from [GitHub Releases](https://github.com/Sambit003/go-share/releases), unpack it, and put `go-share` on your `PATH`.

> **If your computer shows a warning on a manual download:** On macOS, using the one-line installer or Homebrew skips the Gatekeeper popup. If you downloaded an archive in Safari or Chrome, verify its checksum first (see [Section 6.6](#66-verifying-downloads--os-security-prompts)) and clear the download flag with `xattr -dr com.apple.quarantine "$(command -v go-share)"`. On Windows, SmartScreen may show "Windows protected your PC" on builds without a commercial signing certificate. Verify the checksum first, then click **More info → Run anyway** (or use the PowerShell installer, Scoop, or Winget).

---

### 2. First-Time Setup & Starting Go-Share

Go-Share creates your private local vault right on your computer and generates its own keys automatically. You do not need to edit a config file.

#### Option A: Guided setup wizard (best for first time)

Run:

```bash
go-share setup
```

The wizard walks you through four steps:

1. Create your private local vault on your Wi-Fi (nothing goes to the cloud).
2. Start Go-Share in the background.
3. Trust your private certificate on this computer so browsers show a padlock.
4. Show a QR code you can scan with your phone.

You can quit anytime and run `go-share setup` again to resume where you stopped. Use `go-share setup --status` to check progress, or `go-share setup --reset` to start over.

If you prefer doing this in a browser, run `go-share`, open the link it prints, and follow the built-in setup screen and short 5-step tour.

#### Option B: Instant guest drop (10 seconds, no phone setup)

When someone next to you just needs to send you a file right now, run:

```bash
go-share serve --quick
```

This prints a QR code and a 6-digit PIN. Any phone on the same Wi-Fi can scan it and drop files straight to your computer without installing a certificate or creating an account.

#### Option C: Everyday controls

Once set up, these commands turn Go-Share on and off or check on it:

```bash
go-share start       # Run quietly in the background
go-share status      # Check if it is running and view your address
go-share status --qr # Reprint the QR code for your phone
go-share open        # Open the Go-Share web page in your browser (auto-signs in locally; pass --no-login to skip)
go-share stop        # Stop the server
go-share restart     # Restart the server
```

---

### 3. Connect Your Computer & Phone

Go-Share encrypts traffic between your devices over your local Wi-Fi, so each device needs to trust your own Go-Share certificate once. After that, browsers show a padlock with no warning screen.

> **Why is this safe?** Your Go-Share certificate only works for private home or office Wi-Fi addresses and `.local` names. It cannot imitate public sites like your bank or email, and the signing key never leaves your network.

#### Step 1: Trust the certificate on this computer

```bash
go-share trust-ca
```

On macOS this adds the certificate to your personal login keychain with Touch ID or your password, so no `sudo` is needed. On Windows it adds it to your Current User trust store with no admin prompt. On Linux it adds it to your system certificate store.

If you use Firefox, it keeps its own certificate list by default. Open `about:config` in Firefox and set `security.enterprise_roots.enabled` to `true` so it picks up the certificate from your computer.

#### Step 2: Connect your iPhone or Android (once)

1. Print the QR code on your computer with `go-share qr`. If your Wi-Fi blocks `.local` names, run `go-share qr --ip` instead. To jump straight to the phone certificate page, run `go-share qr --trust`.
2. Scan the QR code with your phone camera to open the setup page.
3. Check that the short fingerprint code on your phone matches the one shown on your computer. This confirms you are connecting to your own computer.
4. Install the certificate once. On iPhone or iPad, open the page in Safari, tap **Download iOS Profile**, go to **Settings → Profile Downloaded → Install**, and then go to **Settings → General → About → Certificate Trust Settings** to turn on full trust for **Go-Share Local Root CA**. On Android, tap **Download Root CA**, go to **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**, and pick the downloaded file.
5. Save Go-Share to your Home Screen. In Safari tap **Share → Add to Home Screen**; in Chrome tap the menu and choose **Add to Home screen**. It opens full-screen like an app, keeps the screen awake during large transfers, and reconnects if Wi-Fi drops briefly.

After you sign in on your phone, it appears in the **Connected Phone** card in the sidebar with its real name and model. From there you can rename it (click the pencil icon in the Sidebar, Nearby Devices strip, or `/nodes`, or run `go-share devices rename` for an interactive picker), send a file to it, or disconnect it. Custom names survive restarts.

You only install this certificate once per phone. Any extra computers you pair later will be trusted automatically.

---

### 4. Everyday Tasks

#### Files, previews, and camera roll backup

Drag files or whole folders onto the Go-Share web page. Large transfers pause and resume cleanly, move at over 1 GB/s on fast local links, and show a live transfer speed readout.

By default, Go-Share encrypts every uploaded file automatically. If you want a file that only opens with a separate password you choose, pick **Passphrase-locked** mode when uploading. Go-Share does not save that passphrase anywhere.

You can preview photos, PDFs, code, music, and video right in the browser, and encrypted videos still seek quickly. Click **Copy Stream URL** if you prefer playing a video in VLC or mpv. To grab several files at once, select them and click **Download ZIP**. Replacing a file keeps older versions, deleted files stay in a 7-day Trash, and if a file is already backed up on a paired computer you can choose **Evict Local Copy** to free disk space while keeping it downloadable later.

To back up your phone's camera roll, tap **Photos** on the Files page and pick pictures or videos. Go-Share skips photos that are already in your vault and uploads only new ones into your **Camera Roll** folder (or another folder you choose).

#### Open your vault like a normal folder

You can mount Go-Share right inside your file manager and sign in with your Go-Share email and password:

* In Windows Explorer, map a network drive to `https://<your-lan-ip>:8443/dav/` (or run `net use Z: "https://<your-lan-ip>:8443/dav/" /user:you@lan.local *`).
* In macOS Finder, press `⌘K` (**Go → Connect to Server**) and enter `https://<your-lan-ip>:8443/dav/`.
* In the iPhone or iPad Files app, tap `•••`, choose **Connect to Server**, and enter `https://<your-lan-ip>:8443/dav/`.
* On Linux (GNOME/Nautilus), run `gio mount davs://<your-lan-ip>:8443/dav/`.

#### Right-click menu, tray icon, and folder sync

To send files straight from Explorer, Linux Files, or macOS without opening the browser, install the right-click menu or optional tray icon:

```bash
go-share context-menu install
go-share tray
go-share tray --install-autostart
```

From a terminal, you can also send files once, watch a folder, or keep a folder in sync both ways:

```bash
go-share send ./vacation.mp4 --all
go-share watch ./exports --all
go-share sync ./notes --folder notes --all
```

#### Shared clipboard (copy on laptop, paste on phone)

The shared clipboard is turned on automatically. Copy text or a screenshot on one device and it is ready to paste on your other devices within seconds.

Clipboard items stay in temporary memory (up to 20 recent items) and are never written to disk. They clear automatically when they expire, or immediately if you hold **Hold to Wipe All**. Entries marked private by password managers (1Password, Bitwarden, KeePassXC, Apple Passwords) are skipped automatically, and copied files in Windows Explorer are ignored so your clipboard is not overwritten.

History cards start blurred so someone glancing at your screen cannot read a code or screenshot. Clicking **Copy** grabs the item without revealing it. You can pin a snippet until restart, or click **Save to Vault** to keep it permanently.

To pause clipboard sharing anytime, open **Universal Clipboard** in the Go-Share web page and flip **OS Auto-Sync** off. Your choice is saved across restarts. On a server without a desktop, start Go-Share with `go-share serve --clip-sync=false`.

On Android, tapping **Share → Go-Share** from any app lets you send straight to your Vault, paired computers, or Clipboard. On iPhone and iPad, Apple does not let web apps register in the iOS Share Sheet, so open **Universal Clipboard → Mobile Shortcuts**, create a clipboard-only token, and add it to the Apple Shortcuts app. Bind that shortcut to Back-Tap or the Action Button to push copied text straight to your computer.

#### Sharing with guests and friends

Open **Quick-Drop** in the web page to create a temporary 6-digit PIN and QR code so guests can send you files without making an account.

To share a file out, click **Share & QR** on that file and set an optional expiration timer, download limit (such as one download only), and password.

For a group, open **Rooms** to create a temporary shared space lasting anywhere from 15 minutes to 24 hours. Everyone in the room gets live updates for files, links, and code blocks, and you can protect the room with a passphrase.

To toss a link or quick note straight to another paired device's browser:

```bash
go-share beam https://example.com/docs --all --title "Docs"
```

#### Pairing a second computer

If you want a laptop and desktop to share the same vault, clipboard, and files:

1. On your first computer, open **LAN Mesh** in the web page and click **Generate 6-Digit Code** (enter your password when asked).
2. On the second computer, open **LAN Mesh**, scan the QR code or type the first computer's address and 6-digit code, and click **Pair Node**.

Both computers sync automatically from then on, and your phone already trusts the second computer.

#### Privacy and screen-share helpers

Press `Ctrl/⌘ + Shift + P` (or click the Eye icon in the header) to blur file names, thumbnails, folders, clipboard items, PINs, share links, and IP addresses while sharing your screen.

Press `Ctrl/⌘ + Shift + L` (or click the Lock icon) to lock the page behind your password while background uploads keep running. You can turn on automatic idle locking (`5m`, `15m`, or `30m`) under **Security**.

Go-Share also asks for your password again before sensitive actions like pairing a computer, rotating certificates, starting a device update rollout, emptying Trash, or creating mobile shortcut tokens.

#### Keeping devices updated

Automatic update checks are off by default, so Go-Share does not contact the internet unless you ask it to.

You can check or update from the **Software Updates** card in **LAN Mesh** (or the Settings drawer), or from a terminal:

```bash
go-share update --check
go-share update
```

To turn on scheduled checks or updates:

```bash
go-share update --auto check --interval 6h   # Notify only
go-share update --auto apply --interval 6h   # Download, verify, and update
go-share update --auto off                   # Back to offline
```

To update paired computers together, click **Update Mesh** or run `go-share mesh update --dry-run` first to preview the plan. Go-Share updates one computer at a time over your Wi-Fi, verifies the signature and health before moving to the next one, and rolls back automatically if a node fails to come back up.

---

### 5. Quick Fixes

| What you see | Try this first |
| :--- | :--- |
| Browser warns "Not Secure" | Run `go-share trust-ca` on your computer. On your phone, scan `go-share qr --trust` and install the profile. On iPhone, also enable full trust under **Settings → General → About → Certificate Trust Settings**. |
| `.local` link will not open on Windows or Android | Run `go-share qr --ip`, or open the `https://192.168.x.x:8443` address shown at startup. |
| Phone cannot reach a Windows PC | Allow `go-share.exe` inbound on Private networks in Windows Firewall (ports `8443` and `8080`, plus UDP `5353`). |
| Other devices cannot find a Mac | Open **System Settings → Privacy & Security → Local Network** and turn on Go-Share and your Terminal app. Run `go-share doctor` to check the rest. |
| Clipboard skips an item | Confirm **OS Auto-Sync** is on in **Universal Clipboard**. Password manager secrets and Explorer file copies are skipped on purpose. |

For logs, firewall commands, macOS settings, VPNs, and update errors, see the [Deep Troubleshooting Playbook](#12-deep-troubleshooting-playbook) in Part 2.

---

---

## Part 2: Technical Deep Dive & Reference

This section is for sysadmins, security reviewers, and deep troubleshooting.

---

### 6. Architecture, Post-Quantum Cryptography & Security Internals

Go-Share compiles to a single static pure-Go binary (`CGO_ENABLED=0`, zero third-party runtime dependencies in default `go.mod`) with an embedded air-gapped Next.js Web UI (`internal/webui/dist`).

#### 6.1 Dual-CA Active-Standby Mesh PKI

```text
  CA₁ (Founder Root CA · 5y · MaxPathLen=2)
   ├── CrossCert (90d rolling · MaxPathLen=1) ──▶ CA₂ (Standby Root CA)
   │                                               └── Signs Member Sub-CAs if CA₁ is offline
   ├── Sub-CA (Node A · 45d · MaxPathLen=0 · Critical RFC 5280 Name Constraints) ──▶ 30d Leaf
   └── Sub-CA (Node B · 45d · MaxPathLen=0 · Critical RFC 5280 Name Constraints) ──▶ 30d Leaf
```

* **3-Tier ECDSA P-384 Hierarchy (`internal/tlsutil`, `internal/mesh`):** Critical RFC 5280 Name Constraints restrict all Root and Sub-CAs to private LAN IP CIDRs (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, loopback, link-local) and `.local` / `localhost` DNS names. Under `--wan=overlay` (or deprecated `TLS_ALLOW_CGNAT=true`), constraints expand to include `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `.internal` (RFC 9476), and `.ts.net`.
* **Channel-Bound CSR Enrollment:** Newly paired peers complete TLS 1.3 `ExportKeyingMaterial` channel-bound CSR enrollment (`POST /api/v1/mesh/pki/challenge`, `/enroll`, `/renew`) to obtain a 45-day Sub-CA signed by `CA₁` (or Standby `CA₂`). Mobile clients trust `CA₁` once and automatically trust every subsequent peer.
* **Standby Failover & Zero-Downtime Rotation:** The first enrolled peer is elected Standby `CA₂` and receives a 90-day rolling Name-Constrained Cross-Certificate (`/api/v1/mesh/pki/standby-crosscert`). Root CA rotation (`go-share mesh rotate-root` / `go-share tls rotate-root`) issues a 90-day transition cross-certificate so existing mobile trust stores keep validating during the transition.
* **mDNS & Dynamic SAN Refresh:** RFC 6762 §6.7 / RFC 6763 / IPv6 mDNS responder (`_goshare._tcp.local.`). Leaf certificates refresh SANs automatically when LAN interfaces or DHCP leases change. On macOS, Go-Share also uses native Bonjour `/usr/bin/dns-sd -R` to preserve discoverability under `launchd`.
* **Clone / Duplicate NodeID Detection:** Ephemeral per-boot nonces flag copied signing keys on the LAN with an alert banner in `/security`.

#### 6.2 Hybrid Post-Quantum Cryptography & File Format (`GSHR` v2)

| Layer | Primitive / Standard | Details |
| :--- | :--- | :--- |
| **LAN Transport** | Hybrid PQC TLS 1.3 | `X25519MLKEM768` / `SecP384r1MLKEM1024` (`PQC_PROFILE=hybrid`, default); strict `PQC_PROFILE=cnsa2` available |
| **Node Identity, JWT & RPC** | FIPS 204 `ML-DSA-87` + `SHA-384` | Default `JWT_ALG=MLDSA87`; signs peer RPCs, file provenance manifests (`/.well-known/pqc-keys.json`), and hash-chained audit logs (`audit.jsonl`) |
| **Peer Blob Transfer** | FIPS 203 `ML-KEM-1024` | Encapsulates per-transfer session keys for `/api/v1/mesh/rpc/kem-key` → `/receive-blob` |
| **File Encryption (`GSHR` v2)** | Chunked `AES-256-GCM` + `HKDF-SHA384/512` | AAD binds header, chunk index, and final-chunk flag; supports Managed (`STORAGE_MASTER_KEY` wrapping random 256-bit DEK), Zero-Knowledge Passphrase, and Unencrypted modes |
| **Password & Key Derivation** | `PBKDF2-HMAC-SHA512` / `PBKDF2-HMAC-SHA256` | 210,000 iterations (`PBKDF2-HMAC-SHA512`) for login password hashes (verifies legacy SHA-256 hashes and flags rehash); 600,000 iterations (`PBKDF2-HMAC-SHA256`) for zero-knowledge file passphrases |
| **Camera Roll Dedup** | Client-side `SHA-384` | `POST /api/v1/files/dedup-check` skips existing media |
| **Storage Engine** | Embedded CRC32C WAL (`localdb`) | Default `DB_DRIVER=local`; optional `postgres` via `-tags postgres` (`make build-postgres`) and S3/MinIO/R2 via `STORAGE_DRIVER=s3` |

#### 6.3 High-Bandwidth Transfer Pipeline Performance

* **Adaptive Upload Chunking:** Resumable uploads scale across `4 → 8 → 16 → 32 MiB` LAN chunks (CLI `go-share send` / `watch` default to `--chunk-size 0`, enabling adaptive `4–32 MiB` chunking; default `MAX_UPLOAD_BYTES=10737418240` / `10 GiB`, `0` = unlimited).
* **Pooled AEAD Streaming:** `1 MiB` pooled AEAD streaming buffers maintain constant `O(1)` RAM (`~15 MiB` idle, `~22–32 MiB` active peak) while sustaining `1.27 GB/s` encrypted reads, `1.71 GB/s` unencrypted reads, and `522 MB/s` encrypted uploads over local HTTPS TLS 1.3.
* **Seekable Streaming & Batch ZIP:** HTTP `Range` decryption provides `O(1)` seeking on encrypted video/audio (`/api/v1/stream/{token}`); multi-file archives stream on the fly in `O(1)` RAM (`POST /api/v1/files/archive`, `GET /api/v1/folders/archive`).

#### 6.4 Universal RAM Clipboard v2 Internals

* **Volatile Storage:** Per-boot ephemeral `AES-256-GCM` key; ring holds up to 20 items (`16 MiB` cap per user), `128 KiB` UTF-8 text, and `8 MiB` PNG/JPEG/WebP images. Zero disk/WAL persistence; explicit memory zeroing on expiry, eviction, or mesh wipe tombstones.
* **Auto-Classification:** Tags `Secret` (AWS keys, JWTs, PEM blocks, `ghp_`/`sk-` tokens; 60s default TTL & masked), `Image`, `Link`, `Code`, `Color`, or `Text`.
* **Native Zero-Subprocess Bridges (`internal/clipbridge`):** Windows `user32.dll`, macOS Pasteboard, Linux Wayland (`wl-paste --watch`, zero shell invocation) / X11. `CLIPBOARD_SYNC=true` by default; UI pause/resume persisted with `0600` permissions.
* **Exclusions & Guards:** `A → B → A` echo-loop prevention; honors `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0`, `CanUploadToCloudClipboard=0`, `org.nspasteboard.ConcealedType`, `x-kde-passwordManagerHint=secret`; skips Windows Explorer `CF_HDROP` file drops; `ValidateImageDimensions` rejects image decompression bombs before pixel allocation.
* **Scoped Shortcut Tokens (`gsc_...`):** SHA-256 hashed on disk; restricted to `/api/v1/clipboard*` endpoints and return `401 Unauthorized` on files, mesh, WebDAV, and PKI routes.

#### 6.5 Session Hardening, Step-Up Auth & Offline Verification

* **Auth & Cookies:** 7-day refresh tokens live in `HttpOnly; SameSite=Strict; Path=/api/v1/auth` cookies (`Secure` over HTTPS). Access tokens stay in JS memory only (zero tokens in `localStorage`).
* **Sudo Step-Up (`X-GoShare-Sudo`):** `POST /api/v1/auth/verify-password` issues a 3-minute step-up token (5-attempt lockout) required by both Web UI and CLI for `mesh pair start`, `mesh unpair`, `mesh rotate-root`, `tls rotate-root`, update rollouts, emptying Trash, and minting `gsc_...` tokens.
* **Room Passphrases:** Salted constant-time SHA-256 with 10-attempt lockout (`POST /api/v1/rooms/{code}/unlock` issues opaque `X-Room-Token`).
* **Offline Post-Quantum Verification:**
  ```bash
  go-share verify --file ./archive.zip --manifest ./archive.zip.manifest.json \
    --pubkey https://<your-lan-ip>:8443/.well-known/pqc-keys.json
  go-share audit-verify --log ./data/audit/audit.jsonl \
    --pubkey https://<your-lan-ip>:8443/.well-known/pqc-keys.json
  go-share sign-file --file ./SHA384SUMS.txt
  ```

#### 6.6 Verifying Downloads & OS Security Prompts

Every GitHub Release publishes `SHA256SUMS.txt`, `SHA384SUMS.txt`, and GitHub SLSA Build Provenance Attestations (OIDC-signed) for all 6 binary archives and both GHCR container images:

```bash
# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
sha384sum -c --ignore-missing SHA384SUMS.txt

# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
shasum -a 384 -c --ignore-missing SHA384SUMS.txt

# SLSA Build Provenance (requires GitHub CLI `gh`)
gh attestation verify go-share_v0.4.0_darwin_arm64.tar.gz --repo Sambit003/go-share
gh attestation verify oci://ghcr.io/sambit003/go-share:latest --repo Sambit003/go-share
```

```powershell
# Windows PowerShell
(Get-FileHash .\go-share_v0.4.0_windows_amd64.zip -Algorithm SHA256).Hash
```

On macOS, browser-downloaded unsigned archives can be unquarantined after checksum verification via `xattr -dr com.apple.quarantine "$(command -v go-share)"`. On builds signed with an Apple Developer ID certificate (`codesign --options runtime --timestamp` + `xcrun notarytool`), macOS tracks permissions by the certificate's stable designated requirement instead of raw binary hash. That keeps Application Firewall (`socketfilterfw`) allow rules and Sequoia/Tahoe Local Network Privacy (TCC) grants intact across upgrades and background `launchd` agents.

On Windows prior to Authenticode / Trusted Signing provisioning, verify `SHA256SUMS.txt` or SLSA provenance and click **More info → Run anyway** (or use `scripts/install.ps1`, Scoop, or Winget).

---

### 7. Complete 32-Command CLI Reference

All 32 top-level commands (excluding `help` and internal `__update-restart`), verified against `cmd/server/*.go`. Bare `go-share [flags]` targets `serve`.

#### Server & Lifecycle

| Command | Purpose & Key Flags (Defaults) |
| :--- | :--- |
| `serve` | Run server (`--config`, `--data-dir`, `--auto-init=true`, `--no-auto-init=false`, `--insecure-http=false`, `-d`/`--detach=false`, `-q`/`--quiet=false`, `--verbose=false`, `--no-qr=false`, `--no-banner=false`, `--clip-sync=true`, `--log-file`, `--wan` `off\|overlay\|tsnet\|guest-funnel`, `--compat localsend`, `--quick=false`, `--quick-ttl=30m`, `--quick-file`) |
| `start` | Start server detached in background with rotating JSONL logs |
| `stop` | Gracefully stop background server (`--config`, `--timeout=10s`, `--force=false`) |
| `restart` | Drain and restart server (`--config`, `--data-dir`, `--log-file`, `--foreground=false`, `--force=false`, `--no-qr=false`, `--no-banner=false`, `--timeout=10s`) |
| `status` | Check health, node ID, reachable URLs, peers (`--url`, `--config`, `--interface`, `--timeout=3s`, `--qr=false`, `--trust=false`, `--mdns=false`, `--style`, `--no-color=false`, `--verbose=false`) |
| `qr` | Render terminal QR & connection card; defaults to `.local` (`--url`, `--config`, `--interface`, `--trust=false`, `--mdns=false`, `--portal=false`, `--ip=false`, `--style`, `--no-color=false`, `--no-banner=false`, `--verbose=false`, `--timeout=3s`) |
| `open` | Open Web Portal in default browser with zero-prompt one-time local sign-in via the `0600` loopback control socket (`--url`, `--config`, `--no-login=false`; disable auto-auth with `CLI_LOCAL_AUTH=false`) |
| `logs` | View or live-tail logs (`--config`, `--file`, `--url`, `-f`/`--follow=false`, `-n`/`--lines=100`, `--level=debug`, `--grep`, `--since`, `--json=false`, `--no-color=false`, `--path=false`, `--clear=false`, `--token`, `--email`, `--password`) |

#### Setup, Diagnostics & Backup

| Command | Purpose & Key Flags (Defaults) |
| :--- | :--- |
| `setup` | Resumable interactive setup wizard; aliases: `guide`, `welcome` (`--url`, `--config`, `--data-dir`, `--status=false`, `--reset=false`, `--no-color=false`) |
| `init` | Generate `0600` config & keys (`--config`, `--data-dir`, `--http-addr`, `--insecure-http=false`, `--db-driver=local`, `--storage-driver=local`, `--non-interactive=false`, `--force=false`) |
| `doctor` | Audit config perms, secrets, writability, CA trust, mDNS, macOS firewall (`--config`, `--healthcheck=false`, `--timeout=3s`) |
| `verify` | Offline ML-DSA-87 manifest check (`--file`, `--manifest`, `--pubkey`) |
| `audit-verify` | Offline SHA-384 hash-chain + ML-DSA-87 audit log check (`--log`, `--pubkey`) |
| `sign-file` | Sign local file with ML-DSA-87 (`--file`, `--key=./data/certs/signing-mldsa87.key`, `--out`) |
| `backup` | Create SHA-256 verified backup archive (`--output`, `--config`, `--data-dir`, `--include-blobs=true`, `--verbose=false`) |
| `restore` | Verify & restore backup archive (`--input`, `--target-dir=./restored-go-share`, `--force=false`, `--verbose=false`) |

#### Auth, TLS & LAN Mesh

| Command | Purpose & Key Flags (Defaults) |
| :--- | :--- |
| `login` | Authenticate CLI & cache credentials (`--url`, `--config`, `--email`, `--password-stdin=false`, `--ca`, `--insecure=false`) |
| `logout` | Remove saved CLI credentials (`--url`, `--all=false`, `--config`, `--ca`, `--insecure=false`) |
| `trust-ca` | Install Root CA into OS trust store (`--config`, `--ca`, `--url`, `--system=false` [macOS System.keychain], `--print-only=false`, `--verbose=false`) |
| `tls` | Subcommands: `enable` (`--config`, `--https-addr=:8443`, `--redirect-addr=:8080`), `rotate-root` (`--overlay=false`, `--verbose=false`) |
| `discover` | Browse mDNS LAN peers (`--timeout=2s`, `--service=_goshare._tcp.local.`) |
| `devices` | Subcommands: `list` (default), `rename [<id-or-name> <new-name>]` (interactive picker when no args; `--reset` restores a paired computer's default name). Common admin flags: `--url`, `--config`, `--token`, `--email`, `--password`, `--password-stdin=false`, `--json=false`, `--verbose=false` |
| `mesh` | Subcommands: `status`, `peers`, `pair start` (`--ttl=300`, `--no-qr=false`), `pair accept` (`--peer-url`, `--code`, `--pqc-fp`, `--root-ca-fp`), `rename [<node-id-or-name> <new-name>]` (interactive or direct, `--reset`), `unpair <NODE_ID>`, `rotate-root`, `update` (`--version`, `--peer`, `--dry-run=false`, `--force=false`). Common admin flags: `--url`, `--config`, `--token`, `--email`, `--password`, `--password-stdin=false`, `--json=false`, `--verbose=false` *(sudo-protected ops require `--password` or `GOSHARE_PASSWORD`)* |

#### Transfer, Sync, Clipboard & Beam

| Command | Purpose & Key Flags (Defaults) |
| :--- | :--- |
| `send` | Upload file/dir with adaptive 4–32 MiB chunks (`--to`, `--all=false`, `--token`, `--email`, `--password`, `--ca`, `--folder`, `--encryption=managed`, `--discover-timeout=2s`, `--chunk-size=0` [adaptive 4–32 MiB]) |
| `watch` | One-way auto-upload folder watcher (same transfer flags as `send`, plus `--interval=2s`, `--once=false`) |
| `sync` | Bidirectional folder sync respecting `.goshareignore` (`--to`, `--config`, `--all=false`, `--token`, `--email`, `--password`, `--folder`, `--encryption=managed`, `--discover-timeout=2s`, `--chunk-size`, `--interval=3s`, `--once=false`) |
| `clip` | Subcommands: `get` (`--url`, `--config`, `--token`, `--email`, `--password`), `set` (`+ --ttl=900`, `--gossip=true`), `sync` (`+ --interval=200ms`, `--ttl=1800`) |
| `beam` | Beam URL or note to paired browser (`--url`, `--config`, `--to`, `--all=false`, `--title`, `--note`, `--token`, `--email`, `--password`) |

#### Desktop, Updates & Version

| Command | Purpose & Key Flags (Defaults) |
| :--- | :--- |
| `context-menu` | Subcommands: `install`, `uninstall`, `status` (`--exe`, `--to`) |
| `tray` | Native system tray companion (`--config`, `--url`, `--auto-start-server=true`, `--install-autostart=false`, `--uninstall-autostart=false`, `--token`, `--email`, `--password`) |
| `update` | Self-update & policy config (`--repo=Sambit003/go-share`, `--version`, `--verify-key`, `--check=false`, `--force=false`, `--verbose=false`, `--restart=true`, `--auto` `off\|check\|apply\|mesh`, `--interval`, `--config`, `--url`, `--token`, `--email`, `--password`) |
| `version` | Print version & build info (aliases: `--version`, `-v`) |

---

### 8. REST API Reference

The machine-readable OpenAPI 3.1 specification is at [`api/openapi.yaml`](../api/openapi.yaml) (also served live at `GET /openapi.yaml`).

| Group | Endpoints |
| :--- | :--- |
| **Health, CA & Discovery** | `GET /healthz`, `GET /api/v1/health`, `GET /readyz`, `GET /openapi.yaml`, `GET /ca.crt`, `GET /ca.der`, `GET /ca.mobileconfig`, `GET /trust`, `GET /.well-known/pqc-keys.json` |
| **System & Admin** | `GET /api/v1/system/{network,crypto,audit,storage,logs,logs/stream}`, `GET/PATCH /api/v1/system/compat/localsend`, `GET/POST /api/v1/system/wan/guest-funnel`, `GET /api/v1/system/update`, `PATCH /api/v1/system/update/config`, `POST /api/v1/system/update/{check,rollout}`, `GET/POST /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}/role`, `POST /api/v1/compat/localsend/sessions/{id}/decision`, `POST /api/v1/compat/localsend/send` |
| **Auth, Mobile QR & Keys** | `GET /api/v1/auth/setup-status`, `POST /api/v1/auth/{register,login,refresh,logout,verify-password,mobile-qr,mobile-claim}`, `DELETE /api/v1/auth/mobile-qr/{handoffId}`, `GET /api/v1/auth/me`, `GET/POST /api/v1/auth/keys`, `GET /api/v1/users/{id}/public-key` |
| **Devices & Nearby** | `GET /api/v1/devices`, `PATCH/DELETE /api/v1/devices/{deviceId}`, `POST /api/v1/devices/{deviceId}/beam-file`, `GET /api/v1/nearby`, `POST /api/v1/nearby/scan` |
| **Files, Versions & Trash** | `GET/POST /api/v1/files`, `POST /api/v1/files/{archive,dedup-check}`, `GET/DELETE /api/v1/files/trash`, `GET/PATCH/DELETE /api/v1/files/{id}`, `GET/HEAD /api/v1/files/{id}/download`, `POST /api/v1/files/{id}/{stream-token,trash,restore,evict}`, `GET /api/v1/files/{id}/{thumbnail,versions,envelope,manifest}`, `GET /api/v1/files/{id}/versions/{versionId}/download`, `POST /api/v1/files/{id}/versions/{versionId}/restore`, `PUT /api/v1/files/{id}/envelopes/{recipientId}`, `GET/HEAD /api/v1/stream/{token}`, `GET /api/v1/folders/archive` |
| **Resumable Uploads** | `POST /api/v1/uploads`, `HEAD/GET/PATCH/DELETE /api/v1/uploads/{id}`, `POST /api/v1/uploads/{id}/complete` |
| **Shares, Links, Drop & Quick** | `GET/POST /api/v1/files/{id}/links`, `DELETE /api/v1/links/{linkId}`, `GET/POST /api/v1/files/{id}/shares`, `DELETE /api/v1/files/{id}/shares/{shareId}`, `GET /api/v1/shared-with-me`, `GET /api/v1/s/{token}`, `GET /api/v1/s/{token}/{manifest,qr}`, `GET/POST /api/v1/s/{token}/download`, `GET/POST /api/v1/drop-sessions`, `DELETE /api/v1/drop-sessions/{id}`, `GET /api/v1/drop/{pin}/info`, `POST /api/v1/drop/{pin}`, `POST /api/v1/drop/{pin}/text`, `POST /api/v1/drop/{pin}/uploads`, `PATCH/DELETE /api/v1/drop/{pin}/uploads/{uploadId}`, `POST /api/v1/drop/{pin}/uploads/{uploadId}/complete`, `GET /api/v1/quick/info`, `POST /api/v1/quick/{verify,upload}`, `GET /api/v1/quick/files/{id}` |
| **Clipboard v2 & Events** | `GET/POST /api/v1/clipboard`, `POST /api/v1/clipboard/image`, `GET /api/v1/clipboard/history`, `GET /api/v1/clipboard/items/{id}/content`, `POST /api/v1/clipboard/items/{id}/pin`, `DELETE /api/v1/clipboard/items/{id}`, `GET/POST /api/v1/clipboard/shortcut-tokens`, `DELETE /api/v1/clipboard/shortcut-tokens/{id}`, `GET /api/v1/events` *(SSE)* |
| **Broadcast Rooms** | `GET/POST /api/v1/rooms`, `GET/DELETE /api/v1/rooms/{code}`, `POST /api/v1/rooms/{code}/{unlock,messages,files}`, `GET /api/v1/rooms/{code}/{qr,events}`, `GET /api/v1/rooms/{code}/items/{itemId}/download` |
| **Mesh, PKI & Peer RPC** | `GET /api/v1/mesh/{self,peers,directory,pki/status,transfers,update/status}`, `POST /api/v1/mesh/pair/{start,accept,complete}`, `DELETE /api/v1/mesh/pair/start`, `PATCH/DELETE /api/v1/mesh/peers/{nodeId}`, `DELETE /api/v1/mesh/transfers/{id}`, `POST /api/v1/mesh/pki/{challenge,enroll,renew,standby-crosscert,rotate-root}`, `POST /api/v1/mesh/{push,broadcast,beam,update/apply}`, `POST /api/v1/mesh/rpc/{ping,kem-key,receive-blob,beam}`, `GET/HEAD /api/v1/mesh/rpc/files/{id}/download`, `POST /api/v1/mesh/sync/{users,catalog,clipboard}` |
| **WebDAV** | RFC 4918 WebDAV mounted at `/dav/` |

---

### 9. Environment Variables & OS Paths

#### Default OS Data & Config Locations

| OS | Config File (`go-share.env`) | Data Directory (`state`, `uploads`, `certs`, `logs`) |
| :--- | :--- | :--- |
| **Windows** | `%APPDATA%\go-share\go-share.env` | `%LOCALAPPDATA%\go-share\data\` |
| **macOS** | `~/Library/Application Support/go-share/go-share.env` | `~/Library/Application Support/go-share/data/` |
| **Linux** | `~/.config/go-share/go-share.env` | `~/.local/share/go-share/data/` |

#### Key Environment Variables

See [`.env.example`](../.env.example) for the full template. Environment variables always override `go-share.env`.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HTTP_ADDR` | `:8443` *(TLS)* / `:8080` | Primary server bind port (`:8443` HTTPS-first with `TLS_MODE=auto`; `:8080` with `TLS_MODE=off`) |
| `HTTP_REDIRECT_ADDR` | `:8080` | Plain HTTP → HTTPS redirect & `/trust` phone onboarding port |
| `BIND_MODE` | `lan` | `lan`, `loopback`, `all`, or `interface:<name>` |
| `PREFERRED_INTERFACE` | *(auto)* | Pin a specific interface (e.g. `en0`, `eth0`, `utun0`) as primary advertised URL/QR |
| `PUBLIC_BASE_URL` | *(auto)* | Explicit primary advertised/QR/share base URL (e.g. `https://10.0.0.5:8443` or `https://goshare-mac.local:8443`) |
| `LAN_ONLY` | `true` | Enforce private LAN / loopback (plus overlay CIDRs when `WAN_MODE=overlay\|tsnet`) |
| `TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs/IPs trusted for `X-Forwarded-For` / `X-Forwarded-Proto` |
| `TLS_MODE` | `auto` | `auto` (Dual-CA PQC LAN PKI), `custom`, or `off` |
| `WAN_MODE` | `off` | `off` (pure-LAN default), `overlay`, `tsnet` (`-tags tsnet`), or `guest-funnel` (`-tags tsnet`) |
| `TLS_ALLOW_CGNAT` | `false` | *(Deprecated)* Prefer `WAN_MODE=overlay` / `--wan=overlay` |
| `JWT_ALG` | `MLDSA87` | `MLDSA87` (FIPS 204 asymmetric JWT), `HS384`, or `HS256` |
| `PQC_PROFILE` | `hybrid` | `hybrid` (`X25519MLKEM768` / `SecP384r1MLKEM1024`) or `cnsa2` (strict) |
| `MAX_UPLOAD_BYTES` | `10737418240` *(10 GiB)* | Per-file upload cap in bytes (`0` = unlimited) |
| `DEFAULT_USER_QUOTA_BYTES` | `0` *(unlimited)* | Per-user vault quota in bytes (`0` = unlimited) |
| `MAX_TOTAL_STORAGE_BYTES` | `0` *(unlimited)* | Node-wide total storage cap in bytes (`0` = unlimited) |
| `AUDIT_LOG_PATH` | `<dataDir>/audit/audit.jsonl` | SHA-384 hash-chained, ML-DSA-87 signed audit log path |
| `LOG_FILE` | `<dataDir>/logs/server.log` | Rotating JSONL server log path (`off` / `none` to disable) |
| `CLIPBOARD_SYNC` | `true` | Start built-in native OS clipboard bridge active on boot (`--clip-sync=false` to disable) |
| `CLI_LOCAL_AUTH` | `true` | Allow automatic local CLI & `go-share open` one-time sign-in via the `0600` loopback control socket; set `false` on shared hosts |
| `AUTO_UPDATE_MODE` | `off` | `off` (zero outbound traffic under `--wan=off`), `check`, `apply`, or `mesh` |
| `AUTO_UPDATE_INTERVAL` | `6h` | Background release check cadence when enabled (minimum `15m`) |
| `AUTO_UPDATE_REPO` | `Sambit003/go-share` | GitHub release repository (`owner/repo`) |
| `AUTO_UPDATE_PUBKEY` | *(empty)* | Path or HTTPS URL to pinned ML-DSA-87 release public key (`GOSHARE_UPDATE_PUBKEY` fallback) |
| `AUTO_UPDATE_ALLOW_MESH` | `true` | Accept 1-by-1 LAN-relayed updates from paired mesh admins |
| `AUTO_UPDATE_ALLOW_UNPINNED_RELAY` | `false` | Permit mesh-relayed archives without a pinned ML-DSA-87 key (`false` recommended) |
| `DB_DRIVER` | `local` | `local` (embedded CRC32C WAL), `postgres` (`make build-postgres`), or `memory` |
| `STORAGE_DRIVER` | `local` | `local` filesystem or `s3` (AWS S3 / MinIO / Cloudflare R2) |

---

### 10. Optional WAN Modes, LocalSend & Building From Source

#### Optional WAN Modes (`--wan` / `WAN_MODE`)

For copy-paste recipes (Tailscale, Headscale, NetBird, `go-share-wan`, Guest Funnel, Caddy/Nginx), see [WAN_DEPLOYMENT.md](WAN_DEPLOYMENT.md).

`--wan=off` (default) allows pure LAN traffic only, blocks `100.64.0.0/10` CGNAT, and opens zero outbound coordination sockets.

`--wan=overlay` keeps the zero-dependency binary and works with a host Tailscale, Headscale, or NetBird daemon. It permits `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `.internal`, and `.ts.net` in both the IP allowlist and RFC 5280 Name Constraints (run `go-share tls rotate-root --overlay` once on existing pure-LAN nodes).

`--wan=tsnet` and `--wan=guest-funnel` require the optional `go-share-wan` binary (`make build-wan`, `-tags tsnet`), which embeds `tailscale.com/tsnet` with no host VPN daemon. `guest-funnel` exposes a separate mux strictly for `/s/<token>` and `/drop`.

`--quick` fails fast if combined with any WAN mode other than `off`.

#### LocalSend Compatibility Bridge (`--compat localsend`)

Opt-in interoperability lets standard LocalSend apps on your Wi-Fi discover and send files to your Go-Share node:

```bash
go-share serve --compat localsend
```

API routes: `GET/PATCH /api/v1/system/compat/localsend`, `POST /api/v1/compat/localsend/sessions/{id}/decision`, and `POST /api/v1/compat/localsend/send`.

#### Building From Source (Go 1.27+ & Node 22+)

```bash
git clone https://github.com/Sambit003/go-share.git
cd go-share

# 1. Build and embed the air-gapped Next.js Web UI into internal/webui/dist
cd web && npm ci && npm run build:embed && cd ..

# 2. Build the zero-dependency static Go binary
CGO_ENABLED=0 go build -ldflags "-s -w" -o go-share ./cmd/server
```

Optional build targets: `make build-postgres` (`-tags postgres`) and `make build-wan` (`-tags tsnet`, producing `./bin/go-share-wan`).

---

### 11. Production Deployment, Backups & Rolling Auto-Update Internals

#### Docker & Docker Compose (Multi-Arch GHCR)

Multi-arch (`linux/amd64` + `linux/arm64`) images are published on every release: `ghcr.io/sambit003/go-share:latest` (default `localdb`), `:latest-postgres`, and `:latest-wan`.

```bash
# Cross-platform standalone container
docker run --rm -p 8443:8443 -p 8080:8080 -v go-share-data:/var/lib/go-share ghcr.io/sambit003/go-share:latest

# Linux ONLY: single-node LAN appliance (`network_mode: host` for native mDNS + real LAN IP)
docker compose -f docker-compose.lan.yml up -d

# macOS / Windows Docker Desktop: bridge mode (publishes :8443 & :8080)
docker compose -f docker-compose.desktop.yml up -d

# Full cluster stack (PostgreSQL 16 + MinIO S3)
docker compose up -d --build
```

#### Hardened OS Service Templates (`deploy/`)

See [LAN_DEPLOYMENT.md](LAN_DEPLOYMENT.md) for deployment checklists and firewall rules. Templates are in [`deploy/systemd/go-share.service`](../deploy/systemd/go-share.service), [`deploy/launchd/com.goshare.server.plist`](../deploy/launchd/com.goshare.server.plist), and [`deploy/windows/install-service.ps1`](../deploy/windows/install-service.ps1).

#### Verified Backups & Restore

```bash
go-share backup --output ./go-share-backup.tar.gz
go-share restore --input ./go-share-backup.tar.gz --target-dir ./restored-node
```

#### Orchestrated Rolling Auto-Update Internals

`AUTO_UPDATE_MODE=off` parks the scheduler with zero outbound requests. When enabled, the updater verifies ML-DSA-87 signed `SHA384SUMS.manifest.json` if `AUTO_UPDATE_PUBKEY` / `GOSHARE_UPDATE_PUBKEY` is pinned, or direct GitHub `SHA384SUMS.txt`. Relayed updates without a pinned ML-DSA-87 key are rejected by default (`AUTO_UPDATE_ALLOW_UNPINNED_RELAY=false`).

During a mesh rollout, the coordinator downloads each target platform archive once and relays it over ML-DSA-87 signed LAN RPC (`POST /api/v1/mesh/update/apply`). Each node runs unconditional remote anti-downgrade checks, stages and smoke-tests (`version`), drains active transfers, keeps the old binary as `.prev`, and must report healthy before the next peer starts. Any failure triggers a circuit-breaker halt and automatic health-verified rollback to `.prev`. Manual rollouts require Admin role plus `X-GoShare-Sudo`.

---

### 12. Deep Troubleshooting Playbook

Start with `go-share doctor` and `go-share logs -f --level warn` (or `--json` piped to `jq`) to isolate the problem quickly.

#### 1. Browser / Phone Shows "Not Secure" or `tls: unknown certificate`
* **Fix:** Run `go-share trust-ca` on desktop, or scan `go-share qr --trust` on your phone (on iOS, enable full trust under **Settings → General → About → Certificate Trust Settings**).
* **Root cause & check:** The client TLS handshake rejects the per-node Sub-CA chain because `CA₁` is missing from the OS trust store. Verify with `go-share doctor` (`ca_trust` check) and `curl -sS http://<lan-ip>:8080/trust`.

#### 2. Firefox Ignores the Trusted OS Root CA
* **Fix:** Open `about:config` in Firefox, set `security.enterprise_roots.enabled` to `true`, and restart Firefox.
* **Root cause & check:** Firefox uses its bundled NSS certificate database by default instead of the OS keychain or CryptoAPI store.

#### 3. `.local` mDNS URL Fails on Windows or Android
* **Fix:** Run `go-share qr --ip` or open `https://<your-lan-ip>:8443` directly (or `https://127.0.0.1:8443` locally).
* **Root cause & check:** Router AP/client isolation, enterprise VLANs, or disabled multicast forwarding drop UDP `224.0.0.251:5353` / `ff02::fb:5353`. Check with `go-share discover --timeout 3s` and `go-share doctor` (`mdns_advertise`).

#### 4. Windows Firewall Blocks Phone / Peer Access
* **Fix:** Allow `go-share.exe` inbound on Private networks in Windows Defender Firewall.
* **Root cause & check:** Inbound TCP `8443` (HTTPS), TCP `8080` (`/trust` & redirect), and UDP `5353` (mDNS) are blocked by default firewall rules.

#### 5. macOS Cannot Discover Peers or Accept Connections
* **Fix:** Open **System Settings → Privacy & Security → Local Network** and turn on Go-Share and your terminal app (Terminal, iTerm2, Ghostty, or VS Code). If macOS Firewall is on, allow Go-Share through it.
* **Root cause & check:** On macOS Sequoia/Tahoe (15+), unsigned `launchd` agents may hit `EPERM` or `EHOSTUNREACH` on LAN sockets until granted Local Network access. With Application Firewall (`socketfilterfw`), both `--add` and `--unblockapp` are required (adding alone leaves TCP `:8443`/`:8080` blocked):
  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/go-share
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /usr/local/bin/go-share
  ```
  Use `/opt/homebrew/bin/go-share` for Apple Silicon Homebrew installs. Stealth Mode can also cause probes to time out (check with `go-share doctor`). macOS tracks unsigned binaries by code hash, so re-run both commands after upgrades unless running an Apple Developer ID signed build.

#### 6. Docker Desktop (macOS / Windows) Cannot Discover LAN Devices
* **Fix:** Switch from `docker-compose.lan.yml` to `docker-compose.desktop.yml`, or run the native macOS/Windows binary.
* **Root cause & check:** Docker Desktop runs inside a Linux VM where `network_mode: host` does not bridge UDP `224.0.0.251:5353` multicast to `en0` or Wi-Fi. `docker-compose.desktop.yml` publishes `:8443` and `:8080` and works with `PUBLIC_BASE_URL`.

#### 7. `.local` Breaks Over Tailscale / Headscale / NetBird VPN
* **Fix:** Use your VPN IP (`100.x.y.z`) or MagicDNS hostname (`<node>.ts.net` / `<node>.internal`) instead of `.local`.
* **Root cause & check:** RFC 6762 `.local` multicast is link-local and never crosses L3 TUN VPN interfaces (`NEPacketTunnelProvider` / `VpnService`). Run with `--wan=overlay` (or `WAN_MODE=overlay`) and execute `go-share tls rotate-root --overlay` once on existing pure-LAN nodes to add `100.64.0.0/10`, `.internal`, and `.ts.net` to Name Constraints and TLS SANs. On multi-homed hosts, set `PREFERRED_INTERFACE=<name>` or `PUBLIC_BASE_URL=<url>`, or run `go-share qr --interface <name>`.

#### 8. Shared Clipboard Skips Items or Does Not Sync
* **Fix:** Make sure **OS Auto-Sync** is turned on in **Universal Clipboard** and that the item is not from a password manager or Explorer file copy.
* **Root cause & check:** Confirm `CLIPBOARD_SYNC=true` (not overridden by `--clip-sync=false`) and inspect `go-share logs -n 100 --grep clip`. Intentional skips apply to `ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard=0`, `CF_HDROP`, `org.nspasteboard.ConcealedType`, `x-kde-passwordManagerHint=secret`, and oversized payloads (`>128 KiB` text / `>8 MiB` image).

#### 9. Rolling Mesh Update Halts or Rejects Relayed Archive
* **Fix:** Check the error card in **Software Updates**, confirm all peers are reachable, and verify password confirmation succeeded.
* **Root cause & check:** Common causes are missing `X-GoShare-Sudo` step-up (`--password` / `GOSHARE_PASSWORD` on CLI), remote anti-downgrade rejecting an older version, `AUTO_UPDATE_ALLOW_UNPINNED_RELAY=false` refusing a relayed archive without `AUTO_UPDATE_PUBKEY` / `GOSHARE_UPDATE_PUBKEY` pinned, or the circuit breaker halting the wave after a peer rolled back to `.prev`. Inspect with `go-share mesh update --dry-run` and `go-share logs --grep update`.

#### 10. Windows 11 Right-Click Menu Is Hidden
* **Fix:** Click **Show more options** (or press `Shift + Right-Click`) in File Explorer.
* **Root cause & check:** Classic HKCU Explorer verbs sit in the legacy menu. Check registration status with `go-share context-menu status`.
