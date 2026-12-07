# Code Signing Policy

Go-Share publishes Windows release binaries (`go-share.exe`) built reproducibly from this public GitHub repository via GitHub Actions hosted runners (`.github/workflows/release.yml`).

> Free code signing on Windows is intended to be provided by [SignPath.io](https://about.signpath.io/), with certificates issued by the [SignPath Foundation](https://signpath.org/) (and the release workflow also supports Microsoft [Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/)).

---

## 1. Team Roles & Governance

To ensure that only reviewed, unmodified open-source builds from this repository are signed:

- **Committers / Authors:** Contributors who open pull requests against `Sambit003/go-share` (`main`).
- **Reviewers:** Repository maintainers (`@Sambit003`) who review pull requests and verify green CI checks (`test-and-build`) before merging to `main`.
- **Approvers:** Repository owner (`@Sambit003`) authorized to push signed release tags (`v*.*.*`) and approve release signing requests in SignPath.

All release binaries are built exclusively on GitHub-hosted runners directly from tagged commits on `main` — never from local developer workstations.

---

## 2. Privacy Policy

Go-Share is a **zero-cloud, local-network-first** file-sharing server and CLI:

- **Zero Telemetry:** Go-Share does **not** collect, phone home, or transmit analytics, crash reports, usage metrics, or personal information to any external or third-party server.
- **Local Network Only:** All file transfers, mDNS discovery (`_goshare._tcp.local.`), RAM clipboard sync, and ML-DSA-87 / ML-KEM-1024 mesh RPCs occur strictly on the user's local network (or user-configured private VPN/PostgreSQL/S3 endpoints).
- **No Hidden Background Services:** Go-Share only runs when invoked by the user (`go-share serve`) or explicitly registered by the user via `deploy/windows/install-service.ps1`.

---

## 3. Enabling Windows Smart App Control Trust

Windows 11 **Smart App Control (SAC)** in enforcement mode blocks unsigned downloaded executables regardless of code quality. Self-signed certificates cannot satisfy SAC — binaries must carry a valid **Authenticode** signature rooted in a Microsoft-trusted CA.

`.github/workflows/release.yml` automatically embeds Windows PE `VERSIONINFO` + UAC `asInvoker` manifest (`deploy/windows/winres.json`) and supports **two zero-YAML-edit signing providers**:

### Option A — SignPath Foundation (Free for Open Source)
1. Apply at [signpath.org/apply](https://signpath.org/) for `Sambit003/go-share` (GNU GPL v3.0, public repo, policy published here & in `README.md`).
2. Install the **SignPath GitHub App** on `Sambit003/go-share` and configure project slug `go-share` with signing policy `release-signing` (artifact configuration matching `go-share.exe` inside the `unsigned-windows-amd64` GitHub workflow artifact).
3. Add to GitHub **Settings → Secrets and variables → Actions**:
   - Secret: `SIGNPATH_API_TOKEN`
   - Variable: `SIGNPATH_ORGANIZATION_ID`
   - Optional Variables: `SIGNPATH_PROJECT_SLUG` (default `go-share`), `SIGNPATH_POLICY_SLUG` (default `release-signing`)
4. Push a release tag (`vX.Y.Z`) — the `build-windows` job automatically submits `go-share.exe` to SignPath, verifies `Get-AuthenticodeSignature`, and packages the signed binary + checksums.

### Option B — Microsoft Azure Artifact Signing (Microsoft Trusted Root)
1. Create an **Azure Artifact Signing** account, complete identity validation, and create a Public Trust certificate profile in Azure Portal.
2. Create an Entra ID app registration (or OIDC federated credential) with role **Artifact Signing Certificate Profile Signer**.
3. Add to GitHub **Settings → Secrets and variables → Actions**:
   - Secrets: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`
   - Variables: `AZURE_SIGNING_ENDPOINT` (e.g. `https://eus.codesigning.azure.net/`), `AZURE_SIGNING_ACCOUNT`, `AZURE_SIGNING_PROFILE`
4. Push a release tag (`vX.Y.Z`) — `azure/artifact-signing-action@v2` signs `go-share.exe` with SHA-256 + Microsoft RFC 3161 timestamp (`http://timestamp.acs.microsoft.com`).

### Accelerating Smart App Control / SmartScreen Cloud Reputation
After publishing a signed release, maintainers can optionally submit the signed `go-share.exe` as a **Software Developer** at [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission) to fast-track Microsoft Defender & Smart App Control cloud reputation.
