<div align="center">

# Go-Share

**Local-Network-First, Post-Quantum-Ready Encrypted File-Sharing Server in Pure Go**

Zero-dependency core · Streaming Chunked AES-256-GCM (`GSHR` v2) · Hybrid PQC TLS 1.3 (`ML-KEM`) · mDNS/DNS-SD Discovery · Durable Embedded Storage

[![CI](https://github.com/Sambit003/go-share/actions/workflows/ci.yml/badge.svg)](https://github.com/Sambit003/go-share/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Core_Dependencies-0_(Pure_Stdlib)-2ECC71?style=flat)](go.mod)
[![PQC](https://img.shields.io/badge/Cryptography-NSA_CNSA_2.0_%7C_Hybrid_ML--KEM-7057FF?style=flat)](https://github.com/Sambit003/go-share/discussions/17)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1-6BA539?style=flat&logo=openapiinitiative&logoColor=white)](api/openapi.yaml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Issues](https://img.shields.io/github/issues/Sambit003/go-share)](https://github.com/Sambit003/go-share/issues)
[![Discussions](https://img.shields.io/github/discussions/Sambit003/go-share)](https://github.com/Sambit003/go-share/discussions)

[Quick Start](#-quick-start) · [Architecture](#-architecture) · [Cryptography](#-security--cryptography) · [CLI Reference](#-cli-reference) · [API Reference](#-api-reference) · [Roadmap](#-roadmap-v010)

</div>

---

## Overview

**Go-Share** is a self-hosted, single-binary encrypted file-sharing server built in pure Go (`net/http`, `crypto/*`, `log/slog`) with **zero third-party runtime dependencies** in its core build. It is designed from the ground up to run effortlessly as a **local-network-first appliance** (laptop, Raspberry Pi, home lab, or office LAN) while scaling cleanly to **PostgreSQL + S3/MinIO** when deployed in production clusters.

### Why Go-Share?

- **Zero-Friction First Run:** `go-share init` or `go-share serve --auto-init` atomically generates 256-bit `JWT_SECRET` and `STORAGE_MASTER_KEY` secrets (`0600`), provisions OS-standard config/data directories, and boots immediately with a durable embedded WAL database — no external Postgres or manual secret juggling required.
- **Built for the Local Network:** Automatically discovers and ranks active LAN/VPN interfaces (filtering out Docker/WSL virtual bridges), enforces a spoof-resistant `LAN_ONLY` CIDR allowlist, advertises `_goshare._tcp.local.` (`goshare.local`) via RFC 6762/6763 mDNS/DNS-SD, and auto-provisions a local ECDSA P-384 Root CA + dynamic LAN SAN TLS certificates with **Hybrid Post-Quantum TLS 1.3** (`X25519MLKEM768` / `SecP384r1MLKEM1024`).
- **Defense-in-Depth Cryptography:** Encrypts files in `O(chunkSize)` memory using the versioned **`GSHR` v2** streaming AEAD format (`AES-256-GCM + HKDF-SHA384/SHA512`), preventing nonce reuse, chunk reordering, truncation, and trailing-byte tampering.
- **Complete Sharing Workflows:** Supports expiring, download-capped (burn-after-reading), password-protected public share links alongside direct user-to-user collaboration (`viewer` / `editor` roles).

---

## Features

| Pillar | Capabilities |
| :--- | :--- |
| **Zero-Config Appliance** | `go-share init` interactive/headless setup, `serve --auto-init`, `doctor` hygiene audit, OS-standard paths (XDG / macOS App Support / Windows `%APPDATA%`), atomic `0600` secret creation |
| **Durable Embedded & Cloud DB** | `DB_DRIVER=local` crash-safe CRC32C WAL + atomic snapshot compaction + cross-platform lockfile (`flock` / `LockFileEx`); `DB_DRIVER=postgres` (`-tags postgres` with `pgx/v5`) and `memory` for tests |
| **LAN Networking & Discovery** | Smart NIC classification (RFC 1918 / ULA / Tailscale vs virtual bridges), `BIND_MODE`, `LAN_ONLY` CIDR guard, `TRUSTED_PROXIES` anti-spoofing, RFC 6762/6763 mDNS/DNS-SD (`goshare.local`) + `go-share discover` |
| **Hybrid PQC LAN HTTPS** | Automatic persistent ECDSA P-384 local Root CA (`GET /ca.crt`), 365-day dynamic LAN SAN leaf certs with atomic hot-reload, **Hybrid PQC TLS 1.3** (`X25519MLKEM768` & strict `SecP384r1MLKEM1024`), HSTS, HTTP→HTTPS redirect |
| **Streaming Encryption** | Versioned `GSHR` v2 (`AES-256-GCM + HKDF-SHA384/SHA512`, backward v1 decrypt), server-managed envelope encryption (`managed`), zero-knowledge passphrase mode (`passphrase`), dual `SHA-256` + `SHA-384` digests |
| **File Sharing** | High-entropy public share links (SHA-256 hashed tokens, TTL expiry, atomic `max_downloads` / one-time links, optional password, instant revoke) + direct email sharing (`viewer` / `editor`) |
| **Pluggable Blob Storage** | `STORAGE_DRIVER=local` (opaque UUID keys, atomic writes, POSIX/Windows path-traversal guards) and `STORAGE_DRIVER=s3` (pure-Go AWS SigV4 client for AWS S3, MinIO, Cloudflare R2) |
| **Production Ops & Observability** | Structured `log/slog` logging (auto-redacting share tokens, logging negotiated `tls_curve`), request IDs, panic recovery, CORS, token-bucket rate limiting, graceful shutdown, `/healthz`, `/readyz`, `/openapi.yaml` |

---

## Architecture

```mermaid
flowchart LR
    Client["LAN / HTTPS Clients\n(Browser, Mobile, CLI)"] -->|"Hybrid PQC TLS 1.3\n(X25519MLKEM768 / SecP384r1MLKEM1024)"| MW
    subgraph Server["cmd/server (Single Binary)"]
        MW["HTTP Middleware\nRequestID · Recovery · HSTS · CORS · Logging · LAN CIDR Guard · Rate Limit · JWT Auth"]
        API["internal/httpapi\nAuth · Files · Shares · System · /ca.crt · /openapi.yaml"]
        SVC["internal/service\nAuthService · FileService · ShareService"]
        CRYPTO["internal/crypto\nGSHR v2 Stream AEAD · Envelope Cipher · PBKDF2-SHA512"]
        LAN["LAN Stack\ninternal/lan · internal/discovery/mdns · internal/tlsutil"]
        MW --> API --> SVC
        SVC --> CRYPTO
    end

    SVC -->|"Metadata"| DB[("Repository\nlocaldb (WAL) · PostgreSQL · memory")]
    SVC -->|"Encrypted Blobs"| BLOB[("Storage Backend\nLocal FS · S3 / MinIO / R2")]
    LAN -.->|"UDP 5353 mDNS\n_goshare._tcp.local."| Client
```

### Project Layout

```text
go-share/
├── cmd/server/                 # CLI entrypoint (serve, init, doctor, discover) + -tags postgres driver
├── internal/
│   ├── auth/                   # HS256 access + refresh JWT manager with strict token-type isolation
│   ├── bootstrap/              # First-run secure config generation, OS path resolution, doctor audit
│   ├── config/                 # Typed env + .env configuration loader and validator
│   ├── crypto/                 # GSHR v1/v2 streaming AES-256-GCM, HKDF-SHA384/512, Envelope, PBKDF2-SHA512
│   ├── discovery/mdns/         # Pure-Go RFC 6762/6763 mDNS & DNS-SD responder and browser
│   ├── domain/                 # Entities (User, File, ShareLink, FileShare), UUIDv4, sentinel errors
│   ├── httpapi/                # REST router, handlers, middleware, JSON error envelope
│   ├── lan/                    # NIC classification, bind resolution, CIDR allowlist, trusted-proxy IP parser
│   ├── repository/
│   │   ├── localdb/            # Crash-safe CRC32C WAL + atomic snapshots + exclusive lockfile
│   │   ├── memory/             # Thread-safe in-memory store for fast tests
│   │   └── postgres/           # database/sql PostgreSQL implementation
│   ├── service/                # AuthService, FileService, ShareService business logic
│   ├── storage/                # LocalStorage & pure-Go AWS SigV4 S3Storage
│   └── tlsutil/                # Local ECDSA P-384 Root CA, dynamic LAN SAN certs & hybrid PQC TLS 1.3
├── migrations/                 # Idempotent PostgreSQL SQL migrations (embedded)
├── api/                        # Embedded OpenAPI 3.1 specification (served at /openapi.yaml)
├── Dockerfile                  # Multi-stage Go 1.26 Alpine production image (-tags postgres)
└── docker-compose.yml          # Full stack: Go-Share API + PostgreSQL 16 + MinIO
```

---

## Security & Cryptography

Go-Share aligns with **NSA CNSA 2.0** and **NIST FIPS 203 / 204** transition guidance:

| Security Boundary | Mechanism | Details |
| :--- | :--- | :--- |
| **Transport (LAN HTTPS)** | **Hybrid PQC TLS 1.3** | `PQC_PROFILE=hybrid` prefers `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`; `PQC_PROFILE=cnsa2` mandates TLS 1.3 + `SecP384r1MLKEM1024` only |
| **Data at Rest (`GSHR` v2)** | **Chunked AES-256-GCM** | 52-byte versioned header (`GSHR\x02`), HKDF-SHA384/SHA512 derived per-stream key, unique 96-bit per-chunk nonces (`noncePrefix \|\| uint32(idx)`), AAD binding `(header \|\| chunkIdx \|\| finalFlag)` |
| **Key Wrapping** | **Envelope / Passphrase** | `managed`: random 256-bit DEK wrapped by `STORAGE_MASTER_KEY` with `fileID` AAD; `passphrase`: zero-knowledge PBKDF2-wrapped DEK (server never persists passphrase) |
| **Passwords** | **PBKDF2-HMAC-SHA512** | Versioned PHC format (`$pbkdf2-sha512$i=210000$...`), constant-time verification, timing-equalized login, backward `$pbkdf2-sha256$` verification + `NeedsRehash()` |
| **Integrity Digests** | **Dual SHA-256 + SHA-384** | Computed in a single streaming upload pass and returned on file metadata & share link previews |
| **Network Isolation** | **LAN CIDR Allowlist** | Defaults to `LAN_ONLY=true` (RFC 1918, ULA, CGNAT/Tailscale, loopback); ignores `X-Forwarded-For` unless direct peer matches `TRUSTED_PROXIES` |

---

## Quick Start

### Prerequisites

- **Go 1.26+** (for local source builds) — or **Docker** for containerized deployment.

### Option 1: Zero-Setup Local LAN Appliance (Recommended)

```bash
# 1. Generate a secure config with random 256-bit secrets in your OS config dir
go run ./cmd/server init

# 2. Verify config permissions, key fingerprints, and directory writability
go run ./cmd/server doctor

# 3. Launch the server (durable local DB + local blob storage + mDNS discovery)
go run ./cmd/server serve
```

Or launch immediately in one command with automatic first-run config generation:

```bash
go run ./cmd/server serve --auto-init
```

### Option 2: Enable Automatic Hybrid Post-Quantum LAN HTTPS

Set `TLS_MODE=auto` in your generated `go-share.env` (or environment):

```bash
TLS_MODE=auto HTTP_ADDR=:8443 PQC_PROFILE=hybrid go run ./cmd/server serve
```

Go-Share will generate a persistent local ECDSA P-384 Root CA + LAN SAN certificate (`localhost`, `goshare.local`, and all discovered LAN IPs), negotiate **`X25519MLKEM768` / `SecP384r1MLKEM1024`** over TLS 1.3, and expose the public Root CA at `https://<lan-ip>:8443/ca.crt` for one-click LAN device trust.

### Option 3: Full Production Stack (Docker Compose: API + PostgreSQL 16 + MinIO)

```bash
docker compose up --build
```

- **API & OpenAPI Spec:** `http://localhost:8080` · `http://localhost:8080/openapi.yaml`
- **PostgreSQL 16:** `localhost:5432`
- **MinIO S3 API / Console:** `http://localhost:9000` · `http://localhost:9001`

### Building Native Binaries

```bash
# Default zero-dependency binary (localdb + local/S3 storage)
go build -o bin/go-share ./cmd/server

# With native PostgreSQL driver (pgx/v5)
go get github.com/jackc/pgx/v5/stdlib@v5.7.5
go build -tags postgres -o bin/go-share ./cmd/server
```

---

## CLI Reference

```text
go-share [serve]  [--config PATH] [--data-dir PATH] [--auto-init]
go-share init     [--config PATH] [--data-dir PATH] [--http-addr ADDR]
                  [--db-driver local|memory|postgres] [--storage-driver local|s3]
                  [--non-interactive] [--force]
go-share doctor   [--config PATH]
go-share discover [--timeout 2s] [--service _goshare._tcp]
go-share help
```

---

## API Reference

The complete OpenAPI 3.1 specification is embedded in the binary and served at `GET /openapi.yaml` (source: [api/openapi.yaml](api/openapi.yaml)).

| Method | Path | Auth | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/healthz` | Public | Liveness probe |
| `GET` | `/readyz` | Public | Readiness probe (database + storage health) |
| `GET` | `/openapi.yaml` | Public | Embedded OpenAPI 3.1 YAML specification |
| `GET` | `/ca.crt` | Public | Public local Root CA PEM certificate (`TLS_MODE=auto`) |
| `POST` | `/api/v1/auth/register` | Public | Create account and issue access + refresh JWT pair |
| `POST` | `/api/v1/auth/login` | Public | Authenticate with timing-equalized credential check |
| `POST` | `/api/v1/auth/refresh` | Public | Exchange refresh JWT for a fresh token pair |
| `GET` | `/api/v1/auth/me` | Bearer | Get authenticated user profile |
| `POST` | `/api/v1/files` | Bearer | Multipart upload (`file`, `description`, `encryption_mode`, `passphrase`) |
| `GET` | `/api/v1/files` | Bearer | Paginated, searchable (`?q=`), sortable list of owned files |
| `GET` | `/api/v1/files/{id}` | Bearer | File metadata (owner or shared collaborator) |
| `GET` | `/api/v1/files/{id}/download` | Bearer | Stream-download decrypted file (`X-File-Passphrase` for passphrase mode) |
| `PATCH` | `/api/v1/files/{id}` | Bearer | Update safe metadata (`name`, `description`; owner or `editor`) |
| `DELETE` | `/api/v1/files/{id}` | Bearer | Permanently delete metadata, shares, links, and stored blob |
| `POST` | `/api/v1/files/{id}/links` | Bearer | Create public share link (`expires_in_seconds`, `max_downloads`, `password`) |
| `GET` | `/api/v1/files/{id}/links` | Bearer | List share links for an owned file |
| `DELETE` | `/api/v1/links/{linkId}` | Bearer | Revoke a share link immediately |
| `POST` | `/api/v1/files/{id}/shares` | Bearer | Share file directly with another user by email (`viewer` / `editor`) |
| `GET` | `/api/v1/files/{id}/shares` | Bearer | List collaborators on an owned file |
| `DELETE` | `/api/v1/files/{id}/shares/{shareId}` | Bearer | Revoke a user-to-user share |
| `GET` | `/api/v1/shared-with-me` | Bearer | Paginated list of files shared directly with you |
| `GET` | `/api/v1/s/{token}` | Public | Safe metadata preview for an active share link |
| `GET` / `POST` | `/api/v1/s/{token}/download` | Public | Download via share link (`X-Link-Password` / `X-File-Passphrase` or JSON body) |
| `GET` | `/api/v1/system/network` | Bearer | Discovered LAN interfaces, `bind_mode`, `lan_only`, and reachable URLs |
| `GET` | `/api/v1/system/crypto` | Bearer | Active CNSA 2.0 / PQC crypto posture, TLS cert info & negotiated `tls_curve` |

---

## Configuration

All runtime settings are documented in [.env.example](.env.example). Environment variables always take precedence over `.env` / `go-share.env` files.

<details>
<summary><strong>View key configuration variables</strong></summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HTTP_ADDR` | `:8080` | Listen address / port |
| `BIND_MODE` | `lan` | `lan`, `loopback`, `all`, or `interface:<name>` |
| `LAN_ONLY` | `true` | Restrict access to private LAN/VPN/loopback CIDRs |
| `LAN_ALLOWED_CIDRS` | *(private defaults)* | Custom comma-separated allowlist CIDRs |
| `TRUSTED_PROXIES` | *(empty)* | Reverse-proxy CIDRs permitted to set `X-Forwarded-For` |
| `MDNS_ENABLED` | `true` | Advertise `_goshare._tcp.local.` via mDNS/DNS-SD |
| `MDNS_HOSTNAME` | `goshare` | Advertised `.local` hostname |
| `TLS_MODE` | `off` | `off`, `auto` (local Root CA + dynamic SANs), or `custom` |
| `PQC_PROFILE` | `hybrid` | `hybrid` (`X25519MLKEM768` + `SecP384r1MLKEM1024`) or `cnsa2` (strict `SecP384r1MLKEM1024`) |
| `HASH_ALGORITHM` | `sha384` | `sha384` or `sha512` for `GSHR` v2 HKDF |
| `JWT_SECRET` | *(required, ≥32B)* | HMAC signing key for access & refresh tokens |
| `STORAGE_MASTER_KEY` | *(optional, 32B hex/b64)* | Master key enabling server-managed envelope encryption |
| `DB_DRIVER` | `local` | `local` (embedded WAL+snapshot), `memory`, or `postgres` |
| `STORAGE_DRIVER` | `local` | `local` filesystem or `s3` (AWS S3 / MinIO / R2) |

</details>

---

## Testing & Verification

```bash
go vet ./...
go test -race -cover ./...
```

The test suite covers:
- Multi-chunk `GSHR` v1/v2 round-trips, RFC 5869 HKDF vectors, nonce/AAD tamper, suite-downgrade, chunk-reordering, and truncation attacks
- Real end-to-end TLS 1.3 handshakes asserting `X25519MLKEM768` (`hybrid`) and `SecP384r1MLKEM1024` (`cnsa2`) negotiation + classical client rejection in strict mode
- `localdb` + `memory` shared repository conformance, torn-tail WAL crash recovery, exclusive locking, and 20-goroutine concurrent burn-after-reading races
- LAN NIC ranking, `X-Forwarded-For` spoofing defense, mDNS wire encoding & browse round-trips, S3 SigV4 mock server, and full HTTP API integration flows

---

## Roadmap (`v0.1.0`)

Tracked live in **[Discussion #17: Map: v0.1.0 Local-Network-First & Post-Quantum Deployment Plan](https://github.com/Sambit003/go-share/discussions/17)**:

- **Phase 1 — Bootstrap, Embedded DB & PQC Foundation:** [#9](https://github.com/Sambit003/go-share/issues/9) · [#10](https://github.com/Sambit003/go-share/issues/10) · [#18](https://github.com/Sambit003/go-share/issues/18) *(Complete)*
- **Phase 2 — LAN Networking, mDNS & Hybrid PQC TLS 1.3:** [#11](https://github.com/Sambit003/go-share/issues/11) · [#12](https://github.com/Sambit003/go-share/issues/12) · [#13](https://github.com/Sambit003/go-share/issues/13) *(Complete)*
- **Phase 3 — End-to-End Post-Quantum Crypto (FIPS 203 & 204):** [#19](https://github.com/Sambit003/go-share/issues/19) (ML-KEM-1024 & HPKE recipient key wrapping) · [#20](https://github.com/Sambit003/go-share/issues/20) (ML-DSA-87 signatures for tokens, manifests & releases) *(Complete)*
- **Phase 4 — High-Speed LAN Transfer & Device Handoff:** [#14](https://github.com/Sambit003/go-share/issues/14) (Resumable chunked uploads & `O(1)` encrypted HTTP Range seeking) · [#15](https://github.com/Sambit003/go-share/issues/15) (Embedded LAN web portal, QR handoff & PIN quick-drop) *(Complete)*
- **Phase 5 — Packaging & Appliance Ops:** [#16](https://github.com/Sambit003/go-share/issues/16) (Cross-platform single-binary releases, hardened OS services, backup/restore CLI, LAN Docker profile & [LAN Deployment Guide](docs/LAN_DEPLOYMENT.md)) *(Complete)*

---

## Contributing

Contributions, security reviews, and issue reports are welcome!

1. Browse open issues in the [`v0.1.0` milestone](https://github.com/Sambit003/go-share/milestone/1) or join the [Discussions](https://github.com/Sambit003/go-share/discussions).
2. Branch off `main` (`git checkout -b feat/<issue>-short-name`).
3. Ensure `go vet ./...` and `go test -race ./...` pass cleanly before opening a Pull Request.

---

## Code Signing & Windows Trust

Go-Share release binaries for Windows embed PE version metadata + an `asInvoker` UAC manifest and support automated Authenticode signing in GitHub Actions for **Windows 11 Smart App Control** compatibility (supporting both [SignPath Foundation](https://signpath.org/) free open-source code signing and Microsoft Azure Artifact Signing).

- See **[CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)** for team roles, our zero-telemetry privacy policy, and setup instructions.
- *Free code signing on Windows provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) (pending/active upon OSS onboarding).*

---

## License

This project is licensed under the **GNU General Public License v3.0** — see the [LICENSE](LICENSE) file for full details.
