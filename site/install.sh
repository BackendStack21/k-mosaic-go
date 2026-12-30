#!/bin/sh
# kMOSAIC v3 CLI & TUI installer — https://k-mosaic.21no.de/install.sh
# Downloads, SHA-256 verifies, and installs precompiled k-mosaic-cli (all 14
# OS/arch targets) and/or k-mosaic-tui (all 9 Linux/macOS targets) binaries
# from GitHub Releases.
#
# Usage:
#   curl -fsSL https://k-mosaic.21no.de/install.sh | sh
#   curl -fsSL https://k-mosaic.21no.de/install.sh | sh -s -- --all
#   curl -fsSL https://k-mosaic.21no.de/install.sh | sh -s -- --tui
#
# Optional environment variables:
#   KMOSAIC_INSTALL      Component to install: cli (default), tui, or all
#   KMOSAIC_VERSION      Release tag to install (default: latest, e.g. v3.0.0)
#   KMOSAIC_INSTALL_DIR  Destination directory (default: /usr/local/bin if writable, else ~/.local/bin)
#   KMOSAIC_REPO         GitHub owner/repo (default: BackendStack21/k-mosaic-go)
#   KMOSAIC_DRY_RUN      If "1", print detected target and URLs without downloading

set -eu

REPO="${KMOSAIC_REPO:-BackendStack21/k-mosaic-go}"
VERSION="${KMOSAIC_VERSION:-latest}"
INSTALL_MODE="${KMOSAIC_INSTALL:-cli}"
DRY_RUN="${KMOSAIC_DRY_RUN:-0}"

say() {
  printf '%s\n' "$*"
}

fail() {
  printf 'k-mosaic install error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

validate_repo() {
  case "$1" in
    */*/*|/*|*/|""|*[!A-Za-z0-9._/-]*|*..*)
      fail "invalid GitHub repository format: $1 (expected owner/repo)"
      ;;
    */*)
      return 0
      ;;
    *)
      fail "invalid GitHub repository format: $1 (expected owner/repo)"
      ;;
  esac
}

validate_install_mode() {
  case "$1" in
    cli|tui|all) return 0 ;;
    *) fail "invalid KMOSAIC_INSTALL mode: $1 (expected cli, tui, or all)" ;;
  esac
}

detect_os() {
  raw_os="${KMOSAIC_OS_OVERRIDE:-$(uname -s)}"
  case "$raw_os" in
    Linux*)                 printf 'linux' ;;
    Darwin*)                printf 'darwin' ;;
    FreeBSD*)               printf 'freebsd' ;;
    MINGW*|MSYS*|CYGWIN*)   printf 'windows' ;;
    *) fail "unsupported operating system: $raw_os (build from source with: go install github.com/${REPO}/v3/cmd/k-mosaic-cli@latest)" ;;
  esac
}

detect_arch() {
  raw_arch="${KMOSAIC_ARCH_OVERRIDE:-$(uname -m)}"
  case "$raw_arch" in
    x86_64|amd64)           printf 'amd64' ;;
    aarch64|arm64)          printf 'arm64' ;;
    i386|i486|i586|i686|x86) printf '386' ;;
    armv7l|armv7*)          printf 'armv7' ;;
    riscv64)                printf 'riscv64' ;;
    ppc64le)                printf 'ppc64le' ;;
    s390x)                  printf 's390x' ;;
    *) fail "unsupported CPU architecture: $raw_arch (build from source with: go install github.com/${REPO}/v3/cmd/k-mosaic-cli@latest)" ;;
  esac
}

validate_target_pair() {
  os="$1"
  arch="$2"
  case "${os}/${arch}" in
    linux/amd64|linux/arm64|linux/386|linux/armv7|linux/riscv64|linux/ppc64le|linux/s390x|\
    darwin/amd64|darwin/arm64|\
    freebsd/amd64|freebsd/arm64|\
    windows/amd64|windows/arm64|windows/386)
      return 0
      ;;
    *)
      fail "no precompiled release binary for ${os}/${arch} (build from source with: go install github.com/${REPO}/v3/cmd/k-mosaic-cli@latest)"
      ;;
  esac
}

validate_tui_target() {
  os="$1"
  arch="$2"
  case "${os}/${arch}" in
    linux/amd64|linux/arm64|linux/386|linux/armv7|linux/riscv64|linux/ppc64le|linux/s390x|\
    darwin/amd64|darwin/arm64)
      return 0
      ;;
    *)
      fail "k-mosaic-tui requires Linux or macOS (kTerminalUI); use k-mosaic-cli on ${os}/${arch}"
      ;;
  esac
}

validate_tag() {
  case "$1" in
    v[0-9]*.[0-9]*.[0-9]*)
      case "$1" in
        *[!A-Za-z0-9._-]*|*..*)
          fail "invalid release tag: $1"
          ;;
      esac
      return 0
      ;;
    *)
      fail "invalid release tag format: $1 (expected vX.Y.Z)"
      ;;
  esac
}

validate_sha256_hex() {
  case "$1" in
    *[!0-9a-f]*)
      return 1
      ;;
  esac
  [ "${#1}" -eq 64 ]
}

resolve_latest_tag() {
  url="https://github.com/${REPO}/releases/latest"
  if need_cmd curl; then
    eff_url="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$url")" || fail "failed to resolve latest release from $url"
  elif need_cmd wget; then
    eff_url="$(wget -q --https-only --spider --max-redirect=5 -S "$url" 2>&1 | awk '/^[[:space:]]*[Ll]ocation:/ {loc=$2} END {gsub(/\r/, "", loc); print loc}')" || fail "failed to resolve latest release from $url"
  else
    fail "curl or wget is required to download k-mosaic binaries"
  fi
  tag="${eff_url##*/}"
  tag="${tag%%[?#]*}"
  if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
    fail "no published GitHub release found for ${REPO}; install from source with: go install github.com/${REPO}/v3/cmd/k-mosaic-cli@latest"
  fi
  printf '%s' "$tag"
}

download_file() {
  src_url="$1"
  dst_path="$2"
  case "$src_url" in
    https://*) ;;
    *) fail "refusing non-HTTPS URL: $src_url" ;;
  esac
  if need_cmd curl; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dst_path" "$src_url" || fail "download failed: $src_url"
  elif need_cmd wget; then
    wget -q --secure-protocol=TLSv1_2 --max-redirect=5 -O "$dst_path" "$src_url" || fail "download failed: $src_url"
  else
    fail "curl or wget is required to download k-mosaic binaries"
  fi
}

compute_sha256() {
  file_path="$1"
  if need_cmd sha256sum; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif need_cmd shasum; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  elif need_cmd openssl; then
    openssl dgst -sha256 "$file_path" | awk '{print tolower($NF)}'
  else
    fail "cannot verify SHA-256 checksum: none of sha256sum, shasum, or openssl is installed"
  fi
}

choose_install_dir() {
  if [ -n "${KMOSAIC_INSTALL_DIR:-}" ]; then
    printf '%s' "$KMOSAIC_INSTALL_DIR"
    return 0
  fi
  if [ -w "/usr/local/bin" ]; then
    printf '/usr/local/bin'
  else
    [ -n "${HOME:-}" ] || fail "HOME is not set; set KMOSAIC_INSTALL_DIR explicitly"
    printf '%s/.local/bin' "$HOME"
  fi
}

install_component() {
  comp="$1"
  bin_name="$2"
  ext="$3"
  archive="$4"
  archive_url="${BASE_URL}/${archive}"

  say "Installing ${comp} ${TAG} for ${OS}/${ARCH}..."
  download_file "$archive_url" "${WORK_DIR}/${archive}"

  expected_sum="$(awk -v name="$archive" '{sub(/\r$/, ""); if ($2 == name || $2 == "*" name) {print tolower($1); exit}}' "${WORK_DIR}/SHA256SUMS")"
  if [ -z "$expected_sum" ] || ! validate_sha256_hex "$expected_sum"; then
    fail "valid SHA-256 checksum entry for ${archive} not found in SHA256SUMS"
  fi
  actual_sum="$(compute_sha256 "${WORK_DIR}/${archive}")"
  if ! validate_sha256_hex "$actual_sum"; then
    fail "failed to compute valid SHA-256 digest for ${archive}"
  fi
  if [ "$actual_sum" != "$expected_sum" ]; then
    fail "SHA-256 checksum mismatch for ${archive} (expected ${expected_sum}, got ${actual_sum})"
  fi
  say "SHA-256 integrity matched (${comp}): ${actual_sum}"

  # Optional publisher authenticity check via GitHub SLSA Build Provenance (A-2).
  if [ "${VERIFY_ATTESTATION:-0}" = "1" ]; then
    need_cmd gh || fail "--verify-attestation requires the GitHub CLI (gh)"
    gh attestation verify "${WORK_DIR}/${archive}" --repo "${REPO}" >/dev/null || \
      fail "SLSA provenance attestation verification failed for ${archive}"
    say "Verified SLSA build provenance (${comp}) for ${REPO}"
  elif need_cmd gh; then
    say "Tip: pass --verify-attestation (or KMOSAIC_VERIFY_ATTESTATION=1) to verify GitHub SLSA provenance."
  fi

  ext_dir="${WORK_DIR}/extract_${comp}"
  mkdir -p "$ext_dir"
  if [ "$ext" = "zip" ]; then
    need_cmd unzip || fail "unzip is required to extract ${archive}"
    unzip -q -o "${WORK_DIR}/${archive}" "${bin_name}" -d "$ext_dir"
  else
    need_cmd tar || fail "tar is required to extract ${archive}"
    tar -xzf "${WORK_DIR}/${archive}" -C "$ext_dir" "${bin_name}"
  fi

  if [ ! -f "${ext_dir}/${bin_name}" ] || [ -L "${ext_dir}/${bin_name}" ]; then
    fail "expected regular binary ${bin_name} not found inside ${archive}"
  fi

  mkdir -p "$INSTALL_DIR"
  STAGED_BIN="$(mktemp "${INSTALL_DIR}/.${bin_name}.tmp.XXXXXX")"
  cat "${ext_dir}/${bin_name}" > "$STAGED_BIN"
  chmod 0755 "$STAGED_BIN"
  mv -f "$STAGED_BIN" "${INSTALL_DIR}/${bin_name}"
  STAGED_BIN=""

  say "Installed ${bin_name} to ${INSTALL_DIR}/${bin_name}"
  "${INSTALL_DIR}/${bin_name}" version || true
}

main() {
  VERIFY_ATTESTATION="${KMOSAIC_VERIFY_ATTESTATION:-0}"
  for arg in "$@"; do
    case "$arg" in
      --dry-run)            DRY_RUN=1 ;;
      --cli)                INSTALL_MODE="cli" ;;
      --tui)                INSTALL_MODE="tui" ;;
      --all)                INSTALL_MODE="all" ;;
      --verify-attestation) VERIFY_ATTESTATION=1 ;;
      -h|--help)
        say "kMOSAIC v3 installer (https://k-mosaic.21no.de/install.sh)"
        say "Usage: curl -fsSL https://k-mosaic.21no.de/install.sh | sh [-s -- --cli|--tui|--all] [--verify-attestation]"
        say "Options:"
        say "  --cli                 Install k-mosaic-cli (default; 14 OS/arch targets)"
        say "  --tui                 Install k-mosaic-tui (Linux & macOS; 9 targets)"
        say "  --all                 Install both k-mosaic-cli and k-mosaic-tui (Linux & macOS)"
        say "  --verify-attestation  Verify GitHub SLSA build provenance via gh (authenticity)"
        say "  --dry-run             Print detected OS/arch and release asset URLs without installing"
        say "Note: SHA256SUMS checks download integrity; use --verify-attestation for publisher authenticity."
        say "Env: KMOSAIC_INSTALL, KMOSAIC_VERSION, KMOSAIC_INSTALL_DIR, KMOSAIC_REPO, KMOSAIC_VERIFY_ATTESTATION"
        exit 0
        ;;
      *) fail "unknown argument: $arg" ;;
    esac
  done

  validate_repo "$REPO"
  validate_install_mode "$INSTALL_MODE"
  OS="$(detect_os)"
  ARCH="$(detect_arch)"
  validate_target_pair "$OS" "$ARCH"

  if [ "$INSTALL_MODE" = "tui" ] || [ "$INSTALL_MODE" = "all" ]; then
    validate_tui_target "$OS" "$ARCH"
  fi

  if [ "$OS" = "windows" ]; then
    CLI_EXT="zip"
    CLI_BIN="k-mosaic-cli.exe"
  else
    CLI_EXT="tar.gz"
    CLI_BIN="k-mosaic-cli"
  fi

  if [ "$VERSION" = "latest" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      TAG="latest"
      TAG_LABEL="<tag>"
      BASE_URL="https://github.com/${REPO}/releases/latest/download"
    else
      TAG="$(resolve_latest_tag)"
      validate_tag "$TAG"
      TAG_LABEL="$TAG"
      BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
    fi
  else
    TAG="$VERSION"
    validate_tag "$TAG"
    TAG_LABEL="$TAG"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  fi

  INSTALL_DIR="$(choose_install_dir)"
  CLI_ARCHIVE="k-mosaic-cli_${TAG_LABEL}_${OS}_${ARCH}.${CLI_EXT}"
  TUI_ARCHIVE="k-mosaic-tui_${TAG_LABEL}_${OS}_${ARCH}.tar.gz"
  SUMS_URL="${BASE_URL}/SHA256SUMS"

  if [ "$DRY_RUN" = "1" ]; then
    say "mode=${INSTALL_MODE}"
    say "target=${OS}/${ARCH}"
    if [ "$INSTALL_MODE" = "cli" ] || [ "$INSTALL_MODE" = "all" ]; then
      say "cli_archive=${CLI_ARCHIVE}"
      say "cli_url=${BASE_URL}/${CLI_ARCHIVE}"
    fi
    if [ "$INSTALL_MODE" = "tui" ] || [ "$INSTALL_MODE" = "all" ]; then
      say "tui_archive=${TUI_ARCHIVE}"
      say "tui_url=${BASE_URL}/${TUI_ARCHIVE}"
    fi
    say "checksums_url=${SUMS_URL}"
    say "install_dir=${INSTALL_DIR}"
    exit 0
  fi

  WORK_DIR="$(mktemp -d)"
  STAGED_BIN=""
  cleanup() {
    rm -rf "$WORK_DIR"
    if [ -n "$STAGED_BIN" ]; then
      rm -f "$STAGED_BIN"
    fi
  }
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM

  download_file "$SUMS_URL" "${WORK_DIR}/SHA256SUMS"

  if [ "$INSTALL_MODE" = "cli" ] || [ "$INSTALL_MODE" = "all" ]; then
    install_component "k-mosaic-cli" "$CLI_BIN" "$CLI_EXT" "$CLI_ARCHIVE"
  fi
  if [ "$INSTALL_MODE" = "tui" ] || [ "$INSTALL_MODE" = "all" ]; then
    install_component "k-mosaic-tui" "k-mosaic-tui" "tar.gz" "$TUI_ARCHIVE"
  fi

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      say ""
      say "Note: ${INSTALL_DIR} is not on your PATH. Add it with:"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

main "$@"
