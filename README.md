# Go-Share

A production-grade, encrypted file-sharing REST API written in Go.

## Key Features

- **Streaming Chunked AES-256-GCM Encryption (`GSHR` v2, NSA CNSA 2.0 Aligned)**
  - Algorithm-agile `GSHR` v2 format with **HKDF-SHA384 / HKDF-SHA512** per-file key derivation (with full backward decryption of `GSHR` v1 streams), unique per-chunk 96-bit nonces (`noncePrefix || chunkIndex`), dual SHA-256 + SHA-384 integrity digests, and associated data binding the stream header, chunk index, and finality flag.
  - Constant `O(chunkSize)` memory streaming for both uploads and downloads.
  - Configurable `PQC_PROFILE` (`hybrid` default or `cnsa2` strict mode) targeting Go 1.26 native post-quantum primitives (`crypto/mlkem`, `crypto/hpke`, `crypto/mldsa`, hybrid PQC TLS 1.3).
  - **Envelope Encryption (`managed`)**: Random 256-bit per-file DEK wrapped with `STORAGE_MASTER_KEY` — clients never handle raw encryption keys.
  - **Zero-Knowledge Passphrase Mode (`passphrase`)**: Wraps the per-file DEK using PBKDF2-HMAC-SHA256 derived from a client-supplied passphrase that the server never stores.
- **Full File-Sharing Workflows**
  - **Public Share Links** (`/api/v1/files/{id}/links` & `/api/v1/s/{token}`): High-entropy random tokens (stored as SHA-256 hashes only), optional TTL expiration, atomic `max_downloads` enforcement (supports one-time burn-after-reading links), optional password protection, and instant revocation.
  - **User-to-User Sharing** (`/api/v1/files/{id}/shares` & `/api/v1/shared-with-me`): Share directly by email with `viewer` (read/download) or `editor` (read/download/update metadata) roles.
- **Pluggable Storage Backends**
  - **Local Filesystem (`STORAGE_DRIVER=local`)**: Opaque UUID object keys, path-containment guards, and atomic temp-file writes.
  - **S3-Compatible Object Storage (`STORAGE_DRIVER=s3`)**: Pure-Go AWS SigV4 client supporting AWS S3, MinIO, and Cloudflare R2.
- **Clean Layered Architecture & Production Ops**
  - Strict dependency injection (`cmd/server` -> `internal/httpapi` -> `internal/service` -> `internal/repository` / `internal/storage`).
  - Access + refresh HS256 JWT authentication, salted PBKDF2-HMAC-SHA512 password hashing (with backward PBKDF2-HMAC-SHA256 verification), constant-time verification, and timing-equalized login.
  - Structured `log/slog` logging (with automatic token redaction), request IDs, panic recovery, CORS, per-IP token-bucket rate limiting, graceful shutdown, `/healthz`, `/readyz`, and embedded OpenAPI 3.1 docs at `/openapi.yaml`.

## Quick Start

### 1. Zero-Setup Local Run (First-Run Auto-Bootstrap)

Generate a secure configuration file with cryptographically random 256-bit `JWT_SECRET` and `STORAGE_MASTER_KEY` in one command:

```bash
go run ./cmd/server init
go run ./cmd/server doctor
go run ./cmd/server serve
```

Or launch immediately with automatic first-run config generation:

```bash
go run ./cmd/server serve --auto-init
```

The API starts on `http://localhost:8080` and serves its OpenAPI 3.1 spec at `http://localhost:8080/openapi.yaml`.

### 2. Full Production-Like Stack (Docker Compose: API + PostgreSQL 16 + MinIO)

```bash
docker compose up --build
```

- API: `http://localhost:8080`
- PostgreSQL: `localhost:5432`
- MinIO S3 API: `http://localhost:9000` (Console: `http://localhost:9001`)

### 3. Building with PostgreSQL Support Natively

The default `go build ./cmd/server` compiles with zero third-party dependencies for fast local runs and tests. To include the `pgx/v5` PostgreSQL driver natively:

```bash
go build -tags postgres -o bin/go-share ./cmd/server
```

## API Overview

| Method | Path | Auth | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/healthz` | No | Liveness probe |
| `GET` | `/readyz` | No | Readiness probe (DB + storage) |
| `GET` | `/openapi.yaml` | No | OpenAPI 3.1 specification |
| `POST` | `/api/v1/auth/register` | No | Create account and issue access + refresh JWTs |
| `POST` | `/api/v1/auth/login` | No | Authenticate and issue tokens |
| `POST` | `/api/v1/auth/refresh` | No | Exchange refresh token for fresh token pair |
| `GET` | `/api/v1/auth/me` | Bearer | Current user profile |
| `POST` | `/api/v1/files` | Bearer | Multipart upload (`file`, `description`, `encryption_mode`, `passphrase`) |
| `GET` | `/api/v1/files` | Bearer | Paginated, searchable list of owned files |
| `GET` | `/api/v1/files/{id}` | Bearer | File metadata (owner or collaborator) |
| `GET` | `/api/v1/files/{id}/download` | Bearer | Stream-download decrypted file (`X-File-Passphrase` if passphrase mode) |
| `PATCH` | `/api/v1/files/{id}` | Bearer | Update safe metadata (`name`, `description`; owner or `editor`) |
| `DELETE` | `/api/v1/files/{id}` | Bearer | Permanently delete metadata, shares, links, and stored blob |
| `POST` | `/api/v1/files/{id}/links` | Bearer | Create public share link (TTL, max downloads, optional password) |
| `GET` | `/api/v1/files/{id}/links` | Bearer | List share links for an owned file |
| `DELETE` | `/api/v1/links/{linkId}` | Bearer | Revoke a share link |
| `POST` | `/api/v1/files/{id}/shares` | Bearer | Share file directly with another user (`viewer` / `editor`) |
| `GET` | `/api/v1/files/{id}/shares` | Bearer | List collaborators on a file |
| `DELETE` | `/api/v1/files/{id}/shares/{shareId}` | Bearer | Revoke a collaborator share |
| `GET` | `/api/v1/shared-with-me` | Bearer | List files shared directly with you |
| `GET` | `/api/v1/s/{token}` | No | Public metadata preview for an active share link |
| `GET` / `POST` | `/api/v1/s/{token}/download` | No | Download via share link (supports `X-Link-Password`/`X-File-Passphrase` or JSON body) |

## Configuration

See [.env.example](.env.example) for all supported environment variables.

Key security settings:
- `JWT_SECRET`: Required, minimum 32 bytes.
- `STORAGE_MASTER_KEY`: 32-byte hex (64 chars) or base64 key enabling server-managed envelope encryption (`openssl rand -hex 32`).

## Testing

```bash
go test -race -v ./...
```
