# Go-Share Zero-Domain WAN, Embedded `tsnet` & Guest Funnel Deployment Guide

This guide explains how to reach your **Go-Share** encrypted file vault, WebDAV drive, and RAM clipboard remotely over **Tailscale**, self-hosted **Headscale**, **NetBird**, an embedded zero-daemon **`-tags tsnet`** binary, public **Guest Funnel** (`--wan=guest-funnel`), or a **Caddy / Nginx** reverse proxy — with **$0 domain purchase** and **zero router port forwarding**.

---

## 1. Security Model & WAN Modes (`WAN_MODE` / `--wan`)

Go-Share enforces strict network, build-dependency, and PKI boundaries out of the box:

| Setting | Default (`--wan=off`) | `--wan=overlay` | `--wan=tsnet` (`-tags tsnet`) | `--wan=guest-funnel` (`-tags tsnet`) |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP IP Allowlist (`LAN_ONLY=true`)** | Pure-LAN CIDRs only (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, loopback, link-local). **`100.64.0.0/10` CGNAT is blocked.** | Pure-LAN CIDRs **plus** RFC 6598 CGNAT (`100.64.0.0/10`) and Tailscale IPv6 (`fd7a:115c:a1e0::/48`). **Public IPs stay blocked (`403`).** | Same overlay CIDRs as `--wan=overlay` across both local LAN and embedded tailnet HTTPS `:443`. | Main LAN server stays strictly pure-LAN; **physically separate Guest Funnel mux** serves public internet guests ONLY on `/s/<token>` & `/drop`. |
| **Dual-CA RFC 5280 Name Constraints** | Strictly `local`, `localhost`, and pure-LAN IP ranges (excludes `100.64.0.0/10`). | Adds `100.64.0.0/10` IP constraints plus `.internal` (RFC 9476) and `.ts.net` DNS constraints. | LAN uses Dual-CA PQC TLS; tailnet `:443` uses automatic MagicDNS green-padlock TLS (`ListenTLS`). | Main LAN uses Dual-CA PQC TLS; public Funnel `:443` uses automatic green-padlock HTTPS (`ListenFunnel`). |
| **Host VPN Daemon Required?** | No | Yes (host Tailscale / Headscale / NetBird) | **No** (embedded `tailscale.com/tsnet`) | **No** (embedded `tailscale.com/tsnet`) |
| **Default Binary Dependencies** | **0 third-party deps** (`CGO_ENABLED=0`) | **0 third-party deps** (`CGO_ENABLED=0`) | Optional `go-share-wan` (`make build-wan`) | Optional `go-share-wan` (`make build-wan`) |
| **`--quick` Compatibility** | Allowed (LAN-only) | **Blocked (fail-fast)** | **Blocked (fail-fast)** | **Blocked (fail-fast)** |

> **Immutable Invariants:**
> 1. `WAN_MODE` always defaults to `"off"` and `AUTO_UPDATE_MODE` defaults to `"off"` (zero outbound coordination or update-check sockets on pure-LAN nodes).
> 2. Default `go.mod` and `go-share` binaries remain **100% zero third-party dependencies** (`CGO_ENABLED=0`). `tailscale.com/tsnet` lives strictly behind `//go:build tsnet`.
> 3. `--quick` fails fast if combined with ANY non-`"off"` WAN mode (`overlay`, `tsnet`, or `guest-funnel`).

---

## 2. Why `.local` mDNS Does Not Resolve Over Mobile WAN

A common question when moving off Wi-Fi to 5G/LTE is why `https://goshare-studio.local:8443` stops resolving even while your VPN is connected:

1. **RFC 6762 Link-Local Reservation**: `.local` is reserved exclusively for Multicast DNS (`224.0.0.251:5353` / `ff02::fb:5353`, `IP_MULTICAST_TTL=255`). By specification, routers and VPN gateways never forward link-local multicast across subnets.
2. **Mobile OS L3 TUN Isolation**: Both iOS (`NEPacketTunnelProvider`) and Android (`VpnService`) create **Layer 3 TUN** interfaces that carry routed IP packets, not Layer 2 link-local multicast frames. Apple's `mDNSResponder` and Android's `NsdManager` always resolve `.local` on the local Wi-Fi link and never send `.local` queries down a WAN VPN tunnel.

**Solution**: Use `--wan=overlay` or `--wan=tsnet` and reach Go-Share over your overlay's private IP (`100.x.y.z`), Tailscale MagicDNS (`<node>.<tailnet>.ts.net`), or RFC 9476 private DNS (`<node>.internal`). For CLI transfers (`send`, `watch`, `sync`, `clip`, `beam`), Go-Share's app-layer `<node>.local` resolver probes LAN for `150 ms` and transparently fails over to ML-DSA-87 verified overlay addresses.

---

## 3. Copy-Paste Recipes (`--wan=overlay` — Zero-Dep Binary)

### Recipe A — Tailscale (Zero-CA Green Padlock via `tailscale serve`)

Use Tailscale's built-in HTTPS termination on your tailnet MagicDNS hostname (`$0` domain, zero mobile CA install needed on your tailnet devices):

```bash
# 1. Start Go-Share bound to loopback with --wan=overlay and your MagicDNS origin
WAN_MODE=overlay TLS_MODE=off BIND_MODE=loopback HTTP_ADDR=127.0.0.1:8080 \
  TRUSTED_PROXIES=127.0.0.1/32,::1/128 \
  PUBLIC_BASE_URL=https://goshare-box.tail1234.ts.net \
  go-share serve --wan=overlay

# 2. Publish exclusively inside your private Tailnet over HTTPS :443
tailscale serve --bg http://127.0.0.1:8080
```

### Recipe B — Tailscale Direct Overlay HTTPS (`:8443`, Hybrid PQC Dual-CA)

Prefer end-to-end Hybrid Post-Quantum TLS 1.3 directly to Go-Share on both LAN and Tailscale without a local proxy:

```bash
# 1. Start Go-Share with --wan=overlay (fresh nodes auto-generate overlay Name Constraints)
go-share serve --wan=overlay

# 2. Existing pure-LAN node? Rotate Root CA once (auto-backs up prior certs)
go-share tls rotate-root --overlay

# 3. Connect from any tailnet device via IP or MagicDNS
#    https://100.x.y.z:8443   or   https://goshare-box.tail1234.ts.net:8443
```

### Recipe C — Self-Hosted Headscale (Host Daemon + `--wan=overlay`)

Configure Headscale's `dns.base_domain` to an RFC 9476 private suffix such as `mesh.internal` (already permitted by Go-Share's `--wan=overlay` Name Constraints):

```bash
# 1. Join your Headscale server on the host (e.g. tailscale up --login-server https://hs.example.org)
# 2. Start Go-Share in overlay mode with your Headscale MagicDNS URL
PUBLIC_BASE_URL=https://studio.mesh.internal:8443 \
  go-share serve --wan=overlay

# 3. Existing pure-LAN node? Migrate the Root CA once with automatic backup
go-share tls rotate-root --overlay
```

### Recipe D — NetBird (WireGuard Mesh on `100.64.0.0/10`)

```bash
# 1. Ensure NetBird peer is connected (`netbird status` shows 100.x.y.z on wt0)
# 2. Start Go-Share in overlay mode (auto-includes 100.64.0.0/10 in ACL + TLS SANs)
go-share serve --wan=overlay

# 3. Existing pure-LAN node? Migrate the Root CA once
go-share tls rotate-root --overlay
```

---

## 4. Zero-Daemon Embedded WAN (`-tags tsnet`, `--wan=tsnet`)

If you deploy Go-Share on a NAS, restricted container, or workstation where you do not want to install a host Tailscale daemon, use the optional **`go-share-wan`** binary built with `-tags tsnet`.

### Building or Installing `go-share-wan`

- **From source (keeps repo `go.mod` 100% zero-dep via isolated `-modfile`)**:
  ```bash
  make build-wan
  # Produces ./bin/go-share-wan (CGO_ENABLED=0, -tags tsnet)
  ```
- **GitHub Releases**: Download `go-share-wan_vX.Y.Z_<os>_<arch>.tar.gz` (or `.zip` on Windows).
- **Container (GHCR)**: `ghcr.io/sambit003/go-share:latest-wan` (or `:vX.Y.Z-wan`).

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WAN_MODE` | `off` | `off`, `overlay`, `tsnet`, or `guest-funnel` |
| `TS_CONTROL_URL` | *(empty = Tailscale)* | Self-hosted **Headscale** control plane URL (e.g. `https://headscale.example.org`) |
| `TS_AUTHKEY` | *(empty)* | Optional reusable/pre-auth key for headless login. When omitted, Go-Share prints & renders a scannable **terminal QR code** for interactive login. |
| `TS_HOSTNAME` | `MDNS_HOSTNAME` / `NODE_NAME` | Node hostname registered on the tailnet |
| `TS_STATE_DIR` | `<dataDir>/tsnet` | Persistent `tsnet` state directory (enforced `0700`) |

### Tailscale (Interactive Terminal QR Login, Zero Host Daemon)

```bash
# Omit TS_AUTHKEY to scan the interactive login QR right in your terminal.
# Once authenticated, Go-Share serves MagicDNS green-padlock HTTPS on :443
# while keeping the local LAN listener active simultaneously for gigabit LAN speeds!
./bin/go-share-wan serve --wan=tsnet
```

### Self-Hosted Headscale (`TS_CONTROL_URL`, 100% Self-Hosted)

```bash
TS_CONTROL_URL=https://headscale.example.org \
TS_AUTHKEY=hskey-auth-xxxxxxxx \
TS_HOSTNAME=goshare-studio \
  ./bin/go-share-wan serve --wan=tsnet
```

---

## 5. Public External Guest Sharing (`--wan=guest-funnel`)

Use `--wan=guest-funnel` when you need to send a share link (`/s/<token>`) or receive a 6-digit PIN drop (`/drop`) from an **external guest** (client, vendor, friend) who is NOT on your Wi-Fi and NOT on your Tailnet — without buying a domain or exposing your private vault.

### Strict Physical Security Isolation (Invariant #4)

`--wan=guest-funnel` binds Tailscale Funnel (`srv.ListenFunnel("tcp", ":443")`) to a **physically separate `http.ServeMux`** (`internal/httpapi/guest_router.go`) that NEVER wraps or delegates to the primary Go-Share router:

- **Allowlisted ONLY**:
  - Share links: `GET /s`, `GET /s/{token}`, `GET /api/v1/s/{token}`, `GET /api/v1/s/{token}/manifest`, `GET /api/v1/s/{token}/qr`, `GET/POST /api/v1/s/{token}/download`
  - PIN Quick-Drop: `GET /drop`, `GET /api/v1/drop/{pin}/info`, `POST /api/v1/drop/{pin}`, `POST/PATCH/DELETE /api/v1/drop/{pin}/uploads/*`, `POST /api/v1/drop/{pin}/uploads/{uploadId}/complete`, `POST /api/v1/drop/{pin}/text`
  - Minimal static assets strictly needed by `/s` and `/drop`: `/_next/*`, `/s.txt`, `/drop.txt`, `/icon.svg`, `/logo.svg`, `/manifest.webmanifest`
- **Explicitly Unmounted (`404 Not Found`)**:
  `/`, `/dav/*`, `/clipboard`, `/api/v1/clipboard/*`, `/api/v1/auth/*` (including `/mobile-qr` and `/mobile-claim`), `/api/v1/files/*`, `/api/v1/uploads/*`, `/api/v1/mesh/*`, `/api/v1/system/*`, `/api/v1/admin/*`, `/api/v1/rooms/*`, `/api/v1/devices/*`, `/api/v1/nearby*`, `/api/v1/compat/*`, `/api/v1/quick/*`, `/trust`, `/ca.crt`, `/ca.der`, `/ca.mobileconfig`.

### Guardrails, Rate Limits & ML-DSA-87 Audit Logging

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FUNNEL_MAX_UPLOAD_BYTES` | `1073741824` (`1 GiB`) | Strict per-file upload cap on public guest drops (with rolling idle read deadline) |
| `FUNNEL_RATE_LIMIT_RPS` | `5` | General per-IP rate limit on public guest Funnel API requests |
| PIN / Password checks | `5 req/min/IP` | Hardened brute-force rate limit on `/drop/{pin}/info`, `/drop/{pin}`, `/drop/{pin}/text`, and passworded `/s/{token}/download` |

Every successful public Funnel download (`guest_funnel_download`) and drop (`guest_funnel_drop`) is recorded in Go-Share's hash-chained, **ML-DSA-87 signed audit log** with the guest's real client IP.

### Starting & Instant Admin Kill Switch

```bash
FUNNEL_MAX_UPLOAD_BYTES=1073741824 \
FUNNEL_RATE_LIMIT_RPS=5 \
  ./bin/go-share-wan serve --wan=guest-funnel
```

Administrators can inspect status or **immediately start/stop** the public Funnel listener at runtime without restarting Go-Share via the Web UI **Admin Drawer → Mesh & Net → Guest Funnel Kill Switch**, or directly via API:

```bash
# Check status (Admin only)
curl -H "Authorization: Bearer $ADMIN_JWT" https://localhost:8443/api/v1/system/wan/guest-funnel

# Instant kill switch — immediately close public Funnel listener
curl -X POST -H "Authorization: Bearer $ADMIN_JWT" -H "Content-Type: application/json" \
  -d '{"enabled":false}' https://localhost:8443/api/v1/system/wan/guest-funnel
```

---

## 6. Tailscale Funnel Bandwidth Note & Pluggable `GuestListener` Architecture

### Bandwidth Note: Direct Overlay vs. Tailscale Funnel

- **Team & multi-GB transfers**: Always prefer `--wan=overlay` or `--wan=tsnet` (direct peer-to-peer WireGuard over Tailscale, Headscale, or NetBird) for full line-rate speeds with zero relay caps.
- **Public external guest sharing (`--wan=guest-funnel`)**: Tailscale Funnel imposes **unpublished beta bandwidth caps** on relayed public traffic and should be reserved for lightweight external guest share links and drops rather than multi-GB team builds or raw video rushes.

### Pluggable `GuestListener` Extensibility (`internal/wan/guest_transport.go`)

`guest_router.go` is bound behind a minimal 3-method transport interface:

```go
type GuestListener interface {
    Start(ctx context.Context, handler http.Handler) (publicURL string, err error)
    Stop() error
    Status() GuestFunnelStatus
}
```

Tailscale Funnel (`internal/wan/funnel.go`, `//go:build tsnet`) is the default implementation. Because routing, rate limiting, upload caps, audit logging, and the Admin Kill Switch (`GuestFunnelController`) depend solely on `GuestListener`, a future tiny self-hostable guest-only Go relay binary (e.g. a minimal VPS HTTPS terminator) can plug in cleanly without touching routing or weakening Invariant #4.

---

## 7. Reverse Proxies (Caddy & Nginx)

When terminating TLS at **Caddy** or **Nginx** in front of Go-Share, always set:
- `TLS_MODE=off` and `BIND_MODE=loopback` (`HTTP_ADDR=127.0.0.1:8080`)
- `TRUSTED_PROXIES=127.0.0.1/32,::1/128` (or your proxy container's exact CIDR — never `0.0.0.0/0`)
- `PUBLIC_BASE_URL=https://files.example.com` so share links, QR codes, and WebDAV URLs always use `https://`
- Access policy:
  - **Private LAN/overlay proxy** (clients are RFC 1918 / `100.64.0.0/10`): keep `LAN_ONLY=true` with `--wan=overlay`.
  - **Public internet proxy** (clients connect from public IPs): explicitly set `LAN_ONLY=false` and ensure `REGISTRATION_MODE=first-user` (or `closed`) is enabled.

### Caddy (`Caddyfile`)

```caddyfile
files.example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

```bash
TLS_MODE=off BIND_MODE=loopback HTTP_ADDR=127.0.0.1:8080 \
  TRUSTED_PROXIES=127.0.0.1/32,::1/128 LAN_ONLY=false \
  PUBLIC_BASE_URL=https://files.example.com go-share serve
```

### Nginx (`go-share.conf`)

```nginx
server {
    listen 443 ssl http2;
    server_name files.example.com;

    # Allow multi-GB resumable vault uploads and unbuffered SSE/downloads
    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
    }
}
```

```bash
TLS_MODE=off BIND_MODE=loopback HTTP_ADDR=127.0.0.1:8080 \
  TRUSTED_PROXIES=127.0.0.1/32,::1/128 LAN_ONLY=false \
  PUBLIC_BASE_URL=https://files.example.com go-share serve
```

---

## 8. Migrating an Existing Pure-LAN Node to `--wan=overlay`

If you first initialized Go-Share with the default `--wan=off`, its existing Root CA embeds RFC 5280 Critical Name Constraints restricted to `local`, `localhost`, and pure-LAN IP ranges (excluding `100.64.0.0/10`). Even if you flip `--wan=overlay` on, browsers will reject overlay SANs signed under that older Root CA.

1. Run the 1-command overlay Root CA rotation:
   ```bash
   go-share tls rotate-root --overlay
   ```
   Go-Share automatically backs up your previous PKI files into `<TLS_CERTS_DIR>/backup-<timestamp>/` (mode `0700`, private keys `0600`) before generating the new overlay-constrained Root CA, Sub-CA, and leaf certificate.
2. Re-trust the new Root CA on your devices (`go-share trust-ca` on desktop, or scan `/trust` on mobile).

---

## 9. Orchestrated Rolling Auto-Update Across LAN & Overlay Meshes

Go-Share's built-in updater preserves the zero-outbound-traffic guarantee under `--wan=off` (`AUTO_UPDATE_MODE=off` by default) while allowing an internet-connected or overlay-connected admin node to keep an entire paired mesh up to date with **1-by-1 LAN/overlay-relayed rolling waves**.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AUTO_UPDATE_MODE` | `off` | `off` (zero outbound network traffic under `--wan=off`), `check` (notify only), `apply` (self-update), or `mesh` (1-by-1 rolling wave across paired peers) |
| `AUTO_UPDATE_INTERVAL` | `6h` | Background release check interval when enabled (minimum `15m`) |
| `AUTO_UPDATE_REPO` | `Sambit003/go-share` | GitHub release repository (`owner/repo`) |
| `AUTO_UPDATE_PUBKEY` | *(empty)* | Optional path or HTTPS URL to pinned ML-DSA-87 release public key (falls back to `GOSHARE_UPDATE_PUBKEY`) |
| `AUTO_UPDATE_ALLOW_MESH` | `true` | Allow this node to accept 1-by-1 relayed updates from paired mesh admins |
| `AUTO_UPDATE_ALLOW_UNPINNED_RELAY` | `false` | Permit relayed archives without a pinned ML-DSA-87 key (`false` recommended for WAN/overlay fleets) |

### Running & Managing Updates

- **Web UI:** Open the **Software Updates** card (`/nodes#software-updates`) or the **Settings drawer** to configure mode/interval, trigger checks, or start a rollout (protected by Admin role + **`X-GoShare-Sudo`** password step-up confirmation).
- **CLI:**
  ```bash
  go-share update --auto mesh --interval 6h --restart
  go-share mesh update --dry-run
  go-share mesh update --version v0.4.1 --peer home-nas
  go-share mesh update --force
  ```

### Security & Rollback Guarantees

- **Single-Fetch Relay:** The coordinator fetches and verifies release archives against **ML-DSA-87** (`SHA384SUMS.manifest.json`) or direct GitHub **SHA-384** (`SHA384SUMS.txt`), then streams them over ML-DSA-87 signed peer RPC (`/api/v1/mesh/update/apply`) — so LAN-only peers do not need outbound internet access.
- **Unconditional Remote Anti-Downgrade & Staged Smoke Test:** Target peers unconditionally reject remote downgrade attempts, smoke-test the staged binary before swapping, and keep the previous executable at `.prev`.
- **Circuit-Breaker Halt & Health-Verified Rollback:** Nodes update strictly one at a time. If a peer fails its post-restart health probe, it rolls back automatically to `.prev` and the coordinator halts the rollout immediately.

> See the complete **[Go-Share v0.4.x PDF Guidebook](Go-Share-Guidebook-v0.4.x.pdf)** and **[Setup & Usage Guidebook](GUIDE.md)** for full CLI and REST API references.
