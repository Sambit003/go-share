# Go-Share Zero-Domain WAN & Overlay Deployment Guide

This guide explains how to reach your **Go-Share** encrypted file vault, WebDAV drive, and RAM clipboard remotely over **Tailscale**, self-hosted **Headscale**, **NetBird**, or a **Caddy / Nginx** reverse proxy — with **$0 domain purchase** and **zero router port forwarding**.

---

## 1. Security Model: Pure-LAN Default (`--wan=off`) vs. Opt-In Overlay (`--wan=overlay`)

Go-Share enforces strict network and PKI boundaries out of the box:

| Setting | Default (`--wan=off`) | Opt-In (`--wan=overlay`) |
| :--- | :--- | :--- |
| **HTTP IP Allowlist (`LAN_ONLY=true`)** | Pure-LAN CIDRs only (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, loopback, link-local). **`100.64.0.0/10` CGNAT is blocked.** | Pure-LAN CIDRs **plus** RFC 6598 CGNAT (`100.64.0.0/10`) and Tailscale IPv6 (`fd7a:115c:a1e0::/48`). **Public internet IPs (`203.0.113.5`) remain blocked (`403 lan_access_denied`).** |
| **Dual-CA RFC 5280 Name Constraints** | Strictly `local`, `localhost`, and pure-LAN IP ranges (excludes `100.64.0.0/10`). | Adds `100.64.0.0/10` IP constraints plus `.internal` (RFC 9476) and `.ts.net` DNS constraints. **Arbitrary public domains (`example.com`) are still cryptographically rejected.** |
| **Advertised URLs & Leaf SANs** | Physical LAN interfaces only (excludes `tailscale0` / `utun*` / `wt0`). | Automatically includes overlay/VPN IPs (`100.x.y.z`, `fd7a:115c:a1e0::/48`) and permitted overlay hostnames. |
| **Outbound Cloud Connections** | Zero. | Zero (Go-Share speaks only over your local OS overlay interface). |

---

## 2. Why `.local` mDNS Does Not Resolve Over Mobile WAN

A common question when moving off Wi-Fi to 5G/LTE is why `https://goshare-studio.local:8443` stops resolving even while your VPN is connected:

1. **RFC 6762 Link-Local Reservation**: `.local` is reserved exclusively for Multicast DNS (`224.0.0.251:5353` / `ff02::fb:5353`, `IP_MULTICAST_TTL=255`). By specification, routers and VPN gateways never forward link-local multicast across subnets.
2. **Mobile OS L3 TUN Isolation**: Both iOS (`NEPacketTunnelProvider`) and Android (`VpnService`) create **Layer 3 TUN** interfaces that carry routed IP packets, not Layer 2 link-local multicast frames. Apple's `mDNSResponder` and Android's `NsdManager` always resolve `.local` on the local Wi-Fi link and never send `.local` queries down a WAN VPN tunnel.

**Solution**: Use `--wan=overlay` and reach Go-Share over your overlay's private IP (`100.x.y.z`), Tailscale MagicDNS (`<node>.<tailnet>.ts.net`), or RFC 9476 private DNS (`<node>.internal`).

---

## 3. Copy-Paste Recipes (`--wan=overlay`)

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

> **Why this works cleanly:** `tailscale serve` forwards client connections from `127.0.0.1` with `X-Forwarded-For: 100.x.y.z` and `X-Forwarded-Proto: https`. Because `TRUSTED_PROXIES` trusts loopback and `--wan=overlay` allows `100.64.0.0/10`, Go-Share validates the tailnet client IP, keeps `LAN_ONLY=true` blocking public IPs, and emits `https://goshare-box.tail1234.ts.net/...` on every share, drop, and WebDAV link.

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

### Recipe C — Self-Hosted Headscale (100% Open-Source Control Plane)

Configure Headscale's `dns.base_domain` to an RFC 9476 private suffix such as `mesh.internal` (already permitted by Go-Share's `--wan=overlay` Name Constraints):

```bash
# 1. Join your Headscale server on the host (e.g. tailscale up --login-server https://hs.example.org)
# 2. Start Go-Share in overlay mode with your Headscale MagicDNS URL
PUBLIC_BASE_URL=https://studio.mesh.internal:8443 \
  go-share serve --wan=overlay

# 3. Existing pure-LAN node? Migrate the Root CA once with automatic backup
go-share tls rotate-root --overlay
```

*(If your Headscale uses another private suffix like `home.arpa` or `office.lan`, pass it via overlay domain configuration; arbitrary public TLDs like `example.com` are always rejected by Go-Share's Dual-CA Name Constraints.)*

### Recipe D — NetBird (WireGuard Mesh on `100.64.0.0/10`)

NetBird assigns peers addresses inside `100.64.0.0/10` (`wt0`) and supports private DNS domains such as `netbird.selfhosted` or `.internal`:

```bash
# 1. Ensure NetBird peer is connected (`netbird status` shows 100.x.y.z on wt0)
# 2. Start Go-Share in overlay mode (auto-includes 100.64.0.0/10 in ACL + TLS SANs)
go-share serve --wan=overlay

# 3. Existing pure-LAN node? Migrate the Root CA once
go-share tls rotate-root --overlay
```

---

## 4. Reverse Proxies (Caddy & Nginx)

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

## 5. Migrating an Existing Pure-LAN Node to `--wan=overlay`

If you first initialized Go-Share with the default `--wan=off`, its existing Root CA embeds RFC 5280 Critical Name Constraints restricted to `local`, `localhost`, and pure-LAN IP ranges (excluding `100.64.0.0/10`). Even if you flip `--wan=overlay` on, browsers will reject overlay SANs signed under that older Root CA.

1. Run the 1-command overlay Root CA rotation:
   ```bash
   go-share tls rotate-root --overlay
   ```
   Go-Share automatically backs up your previous PKI files into `<TLS_CERTS_DIR>/backup-<timestamp>/` (mode `0700`, private keys `0600`) before generating the new overlay-constrained Root CA, Sub-CA, and leaf certificate.
2. Re-trust the new Root CA on your devices (`go-share trust-ca` on desktop, or scan `/trust` on mobile).

---

## 6. Bandwidth Note: Direct Overlay vs. Tailscale Funnel

- **Team / multi-GB transfers**: Always prefer `--wan=overlay` (direct peer-to-peer WireGuard over Tailscale, Headscale, or NetBird) for full line-rate speeds with zero relay caps.
- **Public guest sharing (Tailscale Funnel)**: Tailscale Funnel imposes unpublished beta bandwidth caps on relayed public traffic and should be reserved for lightweight external guest drops/shares rather than multi-GB team builds.
