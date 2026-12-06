# Go-Share Local-Network (LAN) Deployment Guide

This guide covers deploying **Go-Share** as a zero-dependency, post-quantum-ready encrypted file-sharing appliance on Linux, Raspberry Pi, macOS, Windows, and Docker.

---

## 1. 60-Second Quickstart (Any OS)

1. Download the binary for your platform from [GitHub Releases](https://github.com/Sambit003/go-share/releases) (and optionally verify `SHA384SUMS.txt` using `go-share verify`).
2. Start Go-Share with automatic secure initialization:

```bash
go-share serve --auto-init
```

Go-Share will:
- Generate a 256-bit `JWT_SECRET` and 256-bit `STORAGE_MASTER_KEY` (`0600` config file)
- Initialize a durable embedded database (`DB_DRIVER=local`) with CRC32C WAL + snapshot compaction
- Generate an **ML-DSA-87 (FIPS 204)** signing key for file provenance manifests
- Bind to your active private LAN interface, advertise `_goshare._tcp.local.` via mDNS, and print a **scannable terminal QR code** opening the embedded LAN Web Portal (`/`).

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

### Enabling Automatic Hybrid PQC LAN HTTPS
Edit `/var/lib/go-share/go-share.env` (created on first run) and set:

```env
HTTP_ADDR=:8443
TLS_MODE=auto
PQC_PROFILE=hybrid
```

Then restart: `sudo systemctl restart go-share`.

---

## 3. macOS (`launchd`)

```bash
# 1. Install binary
sudo install -m 0755 ./go-share /usr/local/bin/go-share

# 2. Install LaunchAgent for the current user
mkdir -p ~/Library/LaunchAgents
cp deploy/launchd/com.goshare.server.plist ~/Library/LaunchAgents/
launchctl load -w ~/Library/LaunchAgents/com.goshare.server.plist
```

Logs are written to `/tmp/go-share.out.log` and `/tmp/go-share.err.log`.

---

## 4. Windows (Background Service & Firewall)

Run PowerShell **as Administrator**:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 `
  -BinaryPath C:\Tools\go-share.exe `
  -DataDir C:\ProgramData\go-share `
  -Port 8080
```

This creates the config, registers a startup task under `NT AUTHORITY\LOCAL SERVICE`, and opens **Private-profile-only** Windows Defender Firewall rules (TCP `8080`/`8443`, UDP `5353`). To uninstall cleanly:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 -Uninstall
```

---

## 5. Docker LAN Appliance (`docker-compose.lan.yml`)

### Linux Host (Recommended — Native mDNS & Real LAN IP Discovery)
```bash
docker compose -f docker-compose.lan.yml up --build -d
docker logs -f go-share-lan
```
`network_mode: host` allows UDP multicast (`224.0.0.251:5353`) for `goshare.local` discovery and reports your host's real LAN IPv4 address in the startup QR code and `/api/v1/system/network`.

### Docker Desktop (macOS / Windows)
Docker Desktop runs containers inside a Linux VM where `network_mode: host` does not bridge mDNS multicast to your Wi-Fi NIC. Use explicit port publishing and set `PUBLIC_BASE_URL` to your host's LAN IP:

```bash
docker run -d --name go-share-lan \
  -p 8443:8443 \
  -v goshare_lan_data:/var/lib/go-share \
  -e HTTP_ADDR=:8443 \
  -e BIND_MODE=all \
  -e TLS_MODE=auto \
  -e PUBLIC_BASE_URL=https://192.168.1.50:8443 \
  -e DB_DRIVER=local \
  -e STORAGE_DRIVER=local \
  go-share:latest serve --auto-init --config=/var/lib/go-share/go-share.env --data-dir=/var/lib/go-share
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

### macOS Application Firewall
Allow incoming connections for `/usr/local/bin/go-share` in **System Settings → Network → Firewall → Options** (or `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /usr/local/bin/go-share`).

### Windows Defender Firewall
Handled automatically by `deploy/windows/install-service.ps1` scoped strictly to `-Profile Private`.

---

## 7. Trusting the Local Root CA (`/ca.crt`)

When `TLS_MODE=auto` is enabled, Go-Share serves its **public** ECDSA P-384 Root CA certificate at `http(s)://<lan-host>/ca.crt` (and via the **LAN & Security** tab of the embedded web portal). Verify the SHA-384 fingerprint printed on startup before trusting:

- **iOS / iPadOS:**
  1. Open `/ca.crt` in Safari and tap **Allow** to download the configuration profile.
  2. Go to **Settings → General → VPN & Device Management** and install the Go-Share CA profile.
  3. Go to **Settings → General → About → Certificate Trust Settings** and toggle **Full Trust** ON.
- **Android:**
  1. Download `/ca.crt`.
  2. Go to **Settings → Security & privacy → More security settings → Encryption & credentials → Install a certificate → CA certificate** and select `go-share-ca.crt`.
- **macOS:**
  ```bash
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain go-share-ca.crt
  ```
- **Windows:**
  ```powershell
  Import-Certificate -FilePath .\go-share-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
  ```
- **Linux (Debian / Ubuntu):**
  ```bash
  sudo cp go-share-ca.crt /usr/local/share/ca-certificates/go-share-ca.crt
  sudo update-ca-certificates
  ```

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
