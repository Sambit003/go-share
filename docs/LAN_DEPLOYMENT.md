# Go-Share Local-Network (LAN) Deployment Guide

This guide covers deploying **Go-Share** as a zero-dependency, post-quantum-ready encrypted file-sharing appliance on Linux, Raspberry Pi, macOS, Windows, and Docker.

---

## 1. 60-Second Quickstart (Any OS)

1. Download the binary for your platform from [GitHub Releases](https://github.com/Sambit003/go-share/releases) (and optionally verify `SHA384SUMS.txt` using `go-share verify`).
2. Start Go-Share — it **auto-initializes on first run** with zero manual config:

```bash
go-share
```

*(Pass `--auto-init=false` in strict IaC/container pipelines, or `go-share serve --insecure-http` if you explicitly want plain HTTP on `:8080`.)*

Go-Share will:
- Generate a `0600` config file with `JWT_ALG=MLDSA87` (FIPS 204 asymmetric JWT), a 256-bit `STORAGE_MASTER_KEY`, an absolute `AUDIT_LOG_PATH`, and a `10 GiB` default `MAX_UPLOAD_BYTES`
- Initialize a durable embedded database (`DB_DRIVER=local`) with CRC32C WAL + snapshot compaction
- Generate an **ML-DSA-87 (FIPS 204)** signing key for file provenance manifests and hash-chained audit logs
- Provision a **Name-Constrained 3-Tier LAN PKI Root CA** on `:8443` (with `:8080` HTTP redirect & `/trust` phone onboarding)
- Bind to your active private LAN interface, advertise `_goshare._tcp.local.` via mDNS (or native Bonjour on macOS), and print a **scannable terminal QR code** opening the embedded LAN Web Portal (`/`).

Run a quick pre-flight check any time with:

```bash
go-share doctor
go-share version
```

---

## 2. Linux & Raspberry Pi (`systemd`)

Go-Share ships static `linux/amd64` and `linux/arm64` binaries ideal for Raspberry Pi 4/5, ARM NAS devices, and Ubuntu/Debian/Fedora home servers.

```bash
# 1. Install binary
sudo install -m 0755 ./go-share /usr/local/bin/go-share

# 2. Install hardened systemd service unit
sudo install -m 0644 deploy/systemd/go-share.service /etc/systemd/system/go-share.service

# 3. Enable & start
sudo systemctl daemon-reload
sudo systemctl enable --now go-share
sudo systemctl status go-share
```

### Hybrid PQC LAN HTTPS Settings
Freshly auto-initialized nodes default to HTTPS-first on `:8443` with `:8080` redirect & `/trust` onboarding. To verify or customize `/var/lib/go-share/go-share.env`:

```env
HTTP_ADDR=:8443
HTTP_REDIRECT_ADDR=:8080
TLS_MODE=auto
PQC_PROFILE=hybrid
```

Then restart: `sudo systemctl restart go-share` (and trust locally with `go-share trust-ca` or scan `go-share qr --trust` on mobile).

---

## 3. macOS (`launchd`)

```bash
# 1. Install binary (or use /opt/homebrew/bin/go-share on Apple Silicon Homebrew installs)
sudo install -m 0755 ./go-share /usr/local/bin/go-share

# 2. Create private log directory & install LaunchAgent for the current user
mkdir -p -m 0700 ~/Library/Logs/go-share
mkdir -p ~/Library/LaunchAgents
cp deploy/launchd/com.goshare.server.plist ~/Library/LaunchAgents/
launchctl load -w ~/Library/LaunchAgents/com.goshare.server.plist
```

Logs are written to `~/Library/Logs/go-share/go-share.out.log` and `~/Library/Logs/go-share/go-share.err.log` (mode `0700`). If your binary lives at `/opt/homebrew/bin/go-share`, update `ProgramArguments` in the plist to match.

> **macOS Sequoia / Tahoe (15+) note:** Ensure **System Settings → Privacy & Security → Local Network** allows Go-Share (and allow incoming connections in macOS Application Firewall as shown in [Section 6](#macos-application-firewall--local-network-privacy)).

---

## 4. Windows (Background Service & Firewall)

Run PowerShell **as Administrator**:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 `
  -BinaryPath C:\Tools\go-share.exe `
  -DataDir C:\ProgramData\go-share `
  -Port 8443
```

This creates an HTTPS-first config (`TLS_MODE=auto`, `HTTP_ADDR=:8443`, `HTTP_REDIRECT_ADDR=:8080`), registers a startup task under `NT AUTHORITY\LOCAL SERVICE`, and opens **Private-profile-only** Windows Defender Firewall rules (TCP `8080` and `8443`, UDP `5353`). To uninstall cleanly:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 -Uninstall
```

---

## 5. Docker LAN Appliance

### Linux Only (`docker-compose.lan.yml` — Native mDNS & Real LAN IP Discovery)
> **Linux-only:** `docker-compose.lan.yml` uses `network_mode: host` so the container shares your host's network stack for UDP multicast (`224.0.0.251:5353`, auto-generating a collision-free `goshare-<hostname>.local` mDNS name) and real LAN IPv4 discovery. `network_mode: host` does **not** bridge mDNS multicast on macOS or Windows Docker Desktop — use `docker-compose.desktop.yml` below instead.

```bash
docker compose -f docker-compose.lan.yml up --build -d
docker logs -f go-share-lan
```

### Docker Desktop (macOS / Windows) — `docker-compose.desktop.yml`
Docker Desktop runs containers inside a Linux VM where `network_mode: host` does not bridge mDNS multicast to your Wi-Fi/Ethernet NIC. Use the cross-platform bridge-mode compose file (`docker-compose.desktop.yml`), which publishes **both** `:8443` (HTTPS) and `:8080` (HTTP redirect & `/trust` phone onboarding):

```bash
# Recommended: set PUBLIC_BASE_URL in docker-compose.desktop.yml (or environment) to your host's LAN IP
PUBLIC_BASE_URL=https://192.168.1.50:8443 docker compose -f docker-compose.desktop.yml up -d
```

Or run the published image directly with `docker run` (if building locally instead of pulling from GHCR, first run `docker build -t ghcr.io/sambit003/go-share:latest .`):

```bash
docker run -d --name go-share-lan \
  -p 8443:8443 \
  -p 8080:8080 \
  -v goshare_lan_data:/var/lib/go-share \
  -e HTTP_ADDR=:8443 \
  -e HTTP_REDIRECT_ADDR=:8080 \
  -e BIND_MODE=all \
  -e TLS_MODE=auto \
  -e PUBLIC_BASE_URL=https://192.168.1.50:8443 \
  -e DB_DRIVER=local \
  -e STORAGE_DRIVER=local \
  ghcr.io/sambit003/go-share:latest serve --auto-init --config=/var/lib/go-share/go-share.env --data-dir=/var/lib/go-share
```

---

## 6. Firewall Rules Reference

| Protocol | Port(s) | Purpose | Scope |
| :--- | :--- | :--- | :--- |
| **TCP** | `8080` (HTTP) / `8443` (HTTPS) | Web UI, REST API, resumable transfers | Private LAN only |
| **UDP** | `5353` | mDNS / DNS-SD (`_goshare._tcp.local.`) | Private LAN multicast (`224.0.0.251`) |

### Linux — UFW (Ubuntu / Debian / Raspberry Pi OS)
```bash
sudo ufw allow from 192.168.0.0/16 to any port 8443 proto tcp comment "Go-Share LAN HTTPS"
sudo ufw allow from 192.168.0.0/16 to any port 5353 proto udp comment "Go-Share mDNS"
```

### Linux — firewalld (Fedora / RHEL / Rocky)
```bash
sudo firewall-cmd --zone=home --add-port=8443/tcp --permanent
sudo firewall-cmd --zone=home --add-service=mdns --permanent
sudo firewall-cmd --reload
```

### macOS Application Firewall & Local Network Privacy
Allow incoming connections for `go-share` in **System Settings → Network → Firewall → Options**, or via `socketfilterfw` (note: **both** `--add` and `--unblockapp` are required):

```bash
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/go-share
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /usr/local/bin/go-share
```

*(On Apple Silicon Homebrew installs, replace `/usr/local/bin/go-share` with `/opt/homebrew/bin/go-share`.)*

Important macOS caveats:
- **Stealth Mode:** Firewall Stealth Mode can interfere with LAN probes; run `go-share doctor` to verify firewall and mDNS status.
- **Unsigned binary updates:** macOS tracks unsigned binaries by code hash, so replacing an unsigned `go-share` binary invalidates the firewall rule — re-run both `--add` and `--unblockapp` after upgrading.
- **macOS Sequoia / Tahoe (15+) Local Network Privacy:** Enable Go-Share (and your terminal app if running in foreground) under **System Settings → Privacy & Security → Local Network**. See [macOS Discovery & Firewall Troubleshooting](GUIDE.md#macos-discovery--firewall-troubleshooting) for full details.

### Windows Defender Firewall
Handled automatically by `deploy/windows/install-service.ps1` scoped strictly to `-Profile Private` (TCP `8080` and `8443`, UDP `5353`).

---

## 7. Trusting the Local Root CA (`/trust`)

When `TLS_MODE=auto` is enabled, Go-Share serves a guided onboarding page at `http://<lan-ip>:8080/trust` (printable via `go-share qr --trust`, and linked from the **Security** tab at `/security` in the embedded web portal) alongside `/ca.mobileconfig` (iOS/iPadOS), `/ca.der` (Android DER `.cer`), and `/ca.crt` (PEM).

Always verify that the **SHA-256** fingerprint displayed on `/trust` matches the `CA SHA256: XXXX XXXX … XXXX XXXX` printed on server startup or in the **Security** tab before trusting:

- **iOS / iPadOS (open `/trust` in Safari):**
  1. Scan `go-share qr --trust` (or open `http://<lan-ip>:8080/trust` in Safari) and tap **Download iOS Profile (`.mobileconfig`)** → tap **Allow**.
  2. Go to **Settings → Profile Downloaded** (or **General → VPN & Device Management**) and install the **Go-Share Local Root CA** profile.
  3. Go to **Settings → General → About → Certificate Trust Settings** and toggle **Full Trust** ON.
- **Android:**
  1. Open `http://<lan-ip>:8080/trust` and download the Root CA (`/ca.der` `.cer` or `/ca.crt`).
  2. Go to **Settings → Security & privacy → More security settings → Encryption & credentials → Install a certificate → CA certificate** and select the downloaded CA file.
- **macOS (Recommended — Zero-Sudo Login Keychain):**
  ```bash
  # Installs into ~/Library/Keychains/login.keychain-db with zero sudo (Touch ID / password prompt)
  go-share trust-ca

  # Optional: machine-wide install into /Library/Keychains/System.keychain (requires sudo)
  go-share trust-ca --system
  ```
  *(Manual equivalent for login keychain: `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db go-share-ca.crt`.)*
- **Windows:**
  ```powershell
  # Recommended 1-command install (Current User Root store, no admin required):
  go-share trust-ca

  # Or machine-wide manually as Administrator:
  Import-Certificate -FilePath .\go-share-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
  ```
- **Linux (Debian / Ubuntu):**
  ```bash
  go-share trust-ca
  # Or manually:
  sudo cp go-share-ca.crt /usr/local/share/ca-certificates/go-share-ca.crt
  sudo update-ca-certificates
  ```

> **Firefox note:** Enable `security.enterprise_roots.enabled = true` in `about:config` so Firefox uses your OS trust store.

---

## 8. Consistent Backups & Verified Restore

Create a compressed, SHA-256-verified archive of configuration, compacted local database state, TLS/signing keys, and encrypted file blobs:

```bash
go-share backup \
  --config /var/lib/go-share/go-share.env \
  --output ./go-share-backup-$(date +%F).tar.gz \
  --include-blobs=true
```

> **Security Warning:** Backup archives contain `go-share.env` (`STORAGE_MASTER_KEY`, `JWT_SECRET`) and private CA/signing keys. Encrypt or store them on trusted offline media.

Restore and verify every file's SHA-256 checksum against `MANIFEST.json`:

```bash
go-share restore \
  --input ./go-share-backup-2026-12-06.tar.gz \
  --target-dir /var/lib/go-share-restored
```

---

## 9. Scaling Up: Moving from Embedded `local` DB to PostgreSQL & S3

When outgrowing a single-node LAN appliance:
1. Build with PostgreSQL support: `make build-postgres` (or use `docker-compose.yml`).
2. Set `DB_DRIVER=postgres` (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_SSLMODE`) and optionally `STORAGE_DRIVER=s3` (`S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`).
3. Keep the same `STORAGE_MASTER_KEY` and `SIGNING_KEY_PATH` so existing encrypted file blobs and ML-DSA-87 manifests remain readable and verifiable without re-encryption.
