#!/bin/sh
# Go-Share verified cross-platform installer for Linux and macOS.
#
# Usage:
#   curl -fsSL https://go-share.sambitchakraborty.com/install.sh | sh
#   # or directly from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.sh | sh
#
# Environment variables:
#   GOSHARE_VERSION      Install a specific tag (e.g. v0.4.0). Defaults to latest GitHub release.
#   GOSHARE_INSTALL_DIR  Destination directory (defaults to /usr/local/bin if writable, else ~/.local/bin).
#   GOSHARE_REPO         GitHub owner/repo (default: Sambit003/go-share).
#   GOSHARE_TRUST_CA     Set to 1 to run `go-share trust-ca` automatically, 0 to skip prompt.
#   GOSHARE_API_BASE     Override GitHub API base URL (HTTPS required unless loopback).
#   GOSHARE_DOWNLOAD_BASE Override release download base URL (HTTPS required unless loopback).

set -eu

REPO="${GOSHARE_REPO:-Sambit003/go-share}"
VERSION="${GOSHARE_VERSION:-}"
INSTALL_DIR="${GOSHARE_INSTALL_DIR:-}"
TRUST_CA="${GOSHARE_TRUST_CA:-}"
API_BASE="${GOSHARE_API_BASE:-https://api.github.com}"
DOWNLOAD_BASE="${GOSHARE_DOWNLOAD_BASE:-https://github.com}"

TMP_DIR=""

info() {
  printf '%s\n' "$*"
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

cleanup() {
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
}

trap cleanup EXIT INT TERM

validate_url() {
  url="$1"
  case "${url}" in
    https://*)
      return 0
      ;;
    http://127.0.0.1:*|http://127.0.0.1/*|http://localhost:*|http://localhost/*|http://\[::1\]:*|http://\[::1\]/*)
      return 0
      ;;
    *)
      die "refusing insecure non-HTTPS URL: ${url}"
      ;;
  esac
}

validate_repo() {
  r="$1"
  case "${r}" in
    ""|*..*|*/*/*|/*|*/|*[!A-Za-z0-9._/-]*)
      die "invalid GOSHARE_REPO format (expected owner/repo): ${r}"
      ;;
    */*)
      owner="${r%%/*}"
      name="${r#*/}"
      if [ -z "${owner}" ] || [ -z "${name}" ] || [ "${owner}" = "." ] || [ "${name}" = "." ]; then
        die "invalid GOSHARE_REPO format (expected owner/repo): ${r}"
      fi
      ;;
    *)
      die "invalid GOSHARE_REPO format (expected owner/repo): ${r}"
      ;;
  esac
}

validate_version() {
  v="$1"
  case "${v}" in
    ""|*[!A-Za-z0-9._+-]*|*..*|*/*)
      die "invalid version string: ${v}"
      ;;
  esac
}

http_get() {
  url="$1"
  dest="$2"
  validate_url "${url}"

  if has_cmd curl; then
    case "${url}" in
      https://*)
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 1 \
          -H "User-Agent: go-share-installer" \
          -o "${dest}" "${url}"
        ;;
      *)
        curl -fsSL --retry 3 --retry-delay 1 \
          -H "User-Agent: go-share-installer" \
          -o "${dest}" "${url}"
        ;;
    esac
  elif has_cmd wget; then
    case "${url}" in
      https://*)
        wget -q --https-only --secure-protocol=TLSv1_2 \
          --header="User-Agent: go-share-installer" \
          -O "${dest}" "${url}"
        ;;
      *)
        wget -q --header="User-Agent: go-share-installer" \
          -O "${dest}" "${url}"
        ;;
    esac
  else
    die "neither curl nor wget was found on PATH; install one and retry"
  fi
}

detect_os() {
  uname_s="$(uname -s 2>/dev/null || echo unknown)"
  case "${uname_s}" in
    Linux)
      printf 'linux'
      ;;
    Darwin)
      printf 'darwin'
      ;;
    MINGW*|MSYS*|CYGWIN*)
      die "detected Windows shell (${uname_s}); use PowerShell installer instead: irm https://go-share.sambitchakraborty.com/install.ps1 | iex (or https://raw.githubusercontent.com/${REPO}/main/scripts/install.ps1)"
      ;;
    *)
      die "unsupported operating system: ${uname_s}"
      ;;
  esac
}

detect_arch() {
  uname_m="$(uname -m 2>/dev/null || echo unknown)"
  case "${uname_m}" in
    x86_64|amd64)
      printf 'amd64'
      ;;
    aarch64|arm64)
      printf 'arm64'
      ;;
    *)
      die "unsupported CPU architecture: ${uname_m} (supported: amd64, arm64)"
      ;;
  esac
}

resolve_version() {
  if [ -n "${VERSION}" ]; then
    case "${VERSION}" in
      v*) ;;
      *) VERSION="v${VERSION}" ;;
    esac
    validate_version "${VERSION}"
    return 0
  fi

  api_url="${API_BASE%/}/repos/${REPO}/releases/latest"
  release_json="${TMP_DIR}/release.json"
  info "Querying latest release for ${REPO}..."
  http_get "${api_url}" "${release_json}" || die "failed to query latest release from ${api_url}"

  tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${release_json}" | head -n 1)"
  if [ -z "${tag}" ]; then
    die "could not determine latest release tag from ${api_url}; set GOSHARE_VERSION=vX.Y.Z explicitly"
  fi
  validate_version "${tag}"
  VERSION="${tag}"
}

has_sha384_tool() {
  has_cmd sha384sum || has_cmd shasum || has_cmd openssl
}

compute_sha384() {
  file="$1"
  if has_cmd sha384sum; then
    sha384sum "${file}" | awk '{print tolower($1)}'
  elif has_cmd shasum; then
    shasum -a 384 "${file}" | awk '{print tolower($1)}'
  elif has_cmd openssl; then
    openssl dgst -sha384 "${file}" | awk '{print tolower($NF)}'
  else
    die "no SHA-384 tool found (need sha384sum, shasum, or openssl)"
  fi
}

compute_sha256() {
  file="$1"
  if has_cmd sha256sum; then
    sha256sum "${file}" | awk '{print tolower($1)}'
  elif has_cmd shasum; then
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  elif has_cmd openssl; then
    openssl dgst -sha256 "${file}" | awk '{print tolower($NF)}'
  else
    die "no SHA-256 tool found (need sha256sum, shasum, or openssl) — refusing unverified install"
  fi
}

lookup_expected_digest() {
  sums_file="$1"
  asset_name="$2"
  awk -v target="${asset_name}" '
    NF >= 2 {
      digest = tolower($1)
      sub(/\r$/, "", digest)
      name = $2
      sub(/\r$/, "", name)
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      n = split(name, parts, "/")
      base = parts[n]
      if (base == target) {
        print digest
        exit
      }
    }
  ' "${sums_file}"
}

verify_checksum() {
  archive_path="$1"
  sums_path="$2"
  asset_name="$3"
  algo="$4"
  expected_len="$5"
  sums_name="$6"

  expected="$(lookup_expected_digest "${sums_path}" "${asset_name}")"
  if [ -z "${expected}" ]; then
    die "${sums_name} does not contain an entry for ${asset_name}; aborting unverified install"
  fi
  case "${expected}" in
    *[!0-9a-f]*)
      die "invalid ${algo} digest in ${sums_name} for ${asset_name}: ${expected}"
      ;;
  esac
  if [ "${#expected}" -ne "${expected_len}" ]; then
    die "unexpected ${algo} digest length (${#expected}) in ${sums_name} for ${asset_name}"
  fi

  if [ "${algo}" = "SHA-384" ]; then
    actual="$(compute_sha384 "${archive_path}")"
  else
    actual="$(compute_sha256 "${archive_path}")"
  fi
  if [ "${actual}" != "${expected}" ]; then
    printf 'error: %s checksum verification FAILED for %s!\n' "${algo}" "${asset_name}" >&2
    printf '  expected: %s\n' "${expected}" >&2
    printf '  actual:   %s\n' "${actual}" >&2
    exit 1
  fi
  info "${algo} verified: ${actual}"
}

resolve_install_dir() {
  if [ -n "${INSTALL_DIR}" ]; then
    printf '%s' "${INSTALL_DIR}"
    return 0
  fi
  if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    printf '/usr/local/bin'
    return 0
  fi
  if [ -z "${HOME:-}" ]; then
    die "HOME is unset and /usr/local/bin is not writable; set GOSHARE_INSTALL_DIR explicitly"
  fi
  printf '%s/.local/bin' "${HOME}"
}

dir_in_path() {
  target_dir="$1"
  case ":${PATH:-}:" in
    *":${target_dir}:"*) return 0 ;;
    *) return 1 ;;
  esac
}

default_config_path() {
  os="$1"
  case "${os}" in
    darwin)
      printf '%s/Library/Application Support/go-share/go-share.env' "${HOME:-}"
      ;;
    *)
      printf '%s/go-share/go-share.env' "${XDG_CONFIG_HOME:-${HOME:-}/.config}"
      ;;
  esac
}

maybe_trust_ca() {
  bin_path="$1"
  os="$2"

  should_trust="0"
  if [ "${TRUST_CA}" = "1" ]; then
    should_trust="1"
  elif [ "${TRUST_CA}" = "0" ]; then
    should_trust="0"
  elif [ -z "${CI:-}" ] && [ -t 1 ] && ( exec </dev/tty ) 2>/dev/null; then
    printf '\n'
    printf 'Trust the local Go-Share Root CA now for padlock LAN HTTPS? [y/N] '
    answer=""
    if IFS= read -r answer </dev/tty; then
      case "${answer}" in
        y|Y|yes|YES) should_trust="1" ;;
      esac
    fi
  fi

  if [ "${should_trust}" = "1" ]; then
    cfg_path="$(default_config_path "${os}")"
    if [ -n "${HOME:-}" ] && [ ! -f "${cfg_path}" ]; then
      info "Initializing default Go-Share configuration..."
      "${bin_path}" init --non-interactive >/dev/null 2>&1 || true
    fi
    info "Running go-share trust-ca..."
    if ! "${bin_path}" trust-ca; then
      warn "go-share trust-ca did not complete; you can run it later with: ${bin_path} trust-ca"
    fi
  fi
}

main() {
  if ! has_cmd tar; then
    die "tar is required to extract the release archive"
  fi

  validate_repo "${REPO}"

  OS="$(detect_os)"
  ARCH="$(detect_arch)"

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/go-share-install.XXXXXX")"

  resolve_version

  ARCHIVE_NAME="go-share_${VERSION}_${OS}_${ARCH}.tar.gz"
  BASE_RELEASE_URL="${DOWNLOAD_BASE%/}/${REPO}/releases/download/${VERSION}"
  ARCHIVE_URL="${BASE_RELEASE_URL}/${ARCHIVE_NAME}"
  SUMS384_URL="${BASE_RELEASE_URL}/SHA384SUMS.txt"
  SUMS256_URL="${BASE_RELEASE_URL}/SHA256SUMS.txt"

  ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
  SUMS384_PATH="${TMP_DIR}/SHA384SUMS.txt"
  SUMS256_PATH="${TMP_DIR}/SHA256SUMS.txt"

  info "Installing Go-Share ${VERSION} (${OS}/${ARCH})..."
  info "Downloading ${ARCHIVE_NAME}..."
  http_get "${ARCHIVE_URL}" "${ARCHIVE_PATH}" || die "failed to download ${ARCHIVE_URL}"

  VERIFIED="0"
  if has_sha384_tool; then
    info "Downloading SHA384SUMS.txt..."
    if http_get "${SUMS384_URL}" "${SUMS384_PATH}" 2>/dev/null; then
      verify_checksum "${ARCHIVE_PATH}" "${SUMS384_PATH}" "${ARCHIVE_NAME}" "SHA-384" 96 "SHA384SUMS.txt"
      VERIFIED="1"
    else
      rm -f "${SUMS384_PATH}"
      warn "SHA384SUMS.txt unavailable for ${VERSION}; falling back to SHA256SUMS.txt"
    fi
  else
    warn "no SHA-384 tool found locally; falling back to SHA256SUMS.txt"
  fi

  if [ "${VERIFIED}" != "1" ]; then
    info "Downloading SHA256SUMS.txt..."
    http_get "${SUMS256_URL}" "${SUMS256_PATH}" || die "failed to download ${SUMS256_URL}"
    verify_checksum "${ARCHIVE_PATH}" "${SUMS256_PATH}" "${ARCHIVE_NAME}" "SHA-256" 64 "SHA256SUMS.txt"
  fi

  EXTRACT_DIR="${TMP_DIR}/extract"
  mkdir -p "${EXTRACT_DIR}"
  tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}"

  BIN_SRC="${EXTRACT_DIR}/go-share_${VERSION}_${OS}_${ARCH}/go-share"
  if [ ! -f "${BIN_SRC}" ] || [ -L "${BIN_SRC}" ]; then
    BIN_SRC="$(find "${EXTRACT_DIR}" -maxdepth 3 -type f -name "go-share" | head -n 1 || true)"
  fi
  if [ -z "${BIN_SRC}" ] || [ ! -f "${BIN_SRC}" ] || [ -L "${BIN_SRC}" ]; then
    die "extracted archive ${ARCHIVE_NAME} did not contain a go-share binary"
  fi

  TARGET_DIR="$(resolve_install_dir)"
  mkdir -p "${TARGET_DIR}"
  TARGET_PATH="${TARGET_DIR}/go-share"
  STAGED_PATH="${TARGET_DIR}/.go-share.install.$$"

  cp "${BIN_SRC}" "${STAGED_PATH}"
  chmod 0755 "${STAGED_PATH}"
  mv -f "${STAGED_PATH}" "${TARGET_PATH}"

  if [ "${OS}" = "darwin" ] && has_cmd xattr; then
    xattr -d com.apple.quarantine "${TARGET_PATH}" 2>/dev/null || true
  fi

  info ""
  info "Installed go-share to: ${TARGET_PATH}"
  if "${TARGET_PATH}" version >/dev/null 2>&1; then
    info "Version: $("${TARGET_PATH}" version)"
  fi

  if ! dir_in_path "${TARGET_DIR}"; then
    warn "${TARGET_DIR} is not currently on your PATH."
    info ""
    info "Add it to your shell profile (~/.zshrc or ~/.bashrc):"
    info "  export PATH=\"${TARGET_DIR}:\$PATH\""
  fi

  maybe_trust_ca "${TARGET_PATH}" "${OS}"

  info ""
  info "Next steps:"
  info "  Guided first-time setup:        go-share setup"
  info "  Start in background + QR:       go-share start"
  info "  Check status or updates:        go-share status  |  go-share update"
}

main "$@"
