#!/bin/sh
# kMOSAIC v3 CLI installer — https://k-mosaic.21no.de/install.sh
# Downloads, SHA-256 verifies, and installs the precompiled k-mosaic-cli binary
# for your OS and CPU architecture from GitHub Releases.
#
# Usage:
#   curl -fsSL https://k-mosaic.21no.de/install.sh | sh
#
# Optional environment variables:
#   KMOSAIC_VERSION      Release tag to install (default: latest, e.g. v3.0.0)
#   KMOSAIC_INSTALL_DIR  Destination directory (default: /usr/local/bin if writable, else ~/.local/bin)
#   KMOSAIC_REPO         GitHub owner/repo (default: BackendStack21/k-mosaic-go)
#   KMOSAIC_DRY_RUN      If "1", print detected target and URLs without downloading

set -eu

REPO="${KMOSAIC_REPO:-BackendStack21/k-mosaic-go}"
VERSION="${KMOSAIC_VERSION:-latest}"
DRY_RUN="${KMOSAIC_DRY_RUN:-0}"

say() {
  printf '%s\n' "$*"
}

fail() {
  printf 'k-mosaic-cli install error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

validate_repo() {
  case "$1" in
    */*/*|/*|*/|""|*[!A-Za-z0-9._/-]*|*..* )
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
    fail "curl or wget is required to download k-mosaic-cli"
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
  if need_cmd curl; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dst_path" "$src_url" || fail "download failed: $src_url"
  elif need_cmd wget; then
    wget -q --https-only -O "$dst_path" "$src_url" || fail "download failed: $src_url"
  else
    fail "curl or wget is required to download k-mosaic-cli"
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

main() {
  for arg in "$@"; do
    case "$arg" in
      --dry-run) DRY_RUN=1 ;;
      -h|--help)
        say "k-mosaic-cli installer (https://k-mosaic.21no.de/install.sh)"
        say "Usage: curl -fsSL https://k-mosaic.21no.de/install.sh | sh"
        say "Options: --dry-run  Print detected OS/arch and release asset URLs without installing"
        say "Env: KMOSAIC_VERSION, KMOSAIC_INSTALL_DIR, KMOSAIC_REPO"
        exit 0
        ;;
      *) fail "unknown argument: $arg" ;;
    esac
  done

  validate_repo "$REPO"
  OS="$(detect_os)"
  ARCH="$(detect_arch)"
  validate_target_pair "$OS" "$ARCH"

  if [ "$OS" = "windows" ]; then
    EXT="zip"
    BIN_NAME="k-mosaic-cli.exe"
  else
    EXT="tar.gz"
    BIN_NAME="k-mosaic-cli"
  fi

  if [ "$VERSION" = "latest" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      TAG="latest"
      ARCHIVE="k-mosaic-cli_<tag>_${OS}_${ARCH}.${EXT}"
      BASE_URL="https://github.com/${REPO}/releases/latest/download"
    else
      TAG="$(resolve_latest_tag)"
      validate_tag "$TAG"
      ARCHIVE="k-mosaic-cli_${TAG}_${OS}_${ARCH}.${EXT}"
      BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
    fi
  else
    TAG="$VERSION"
    validate_tag "$TAG"
    ARCHIVE="k-mosaic-cli_${TAG}_${OS}_${ARCH}.${EXT}"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  fi

  INSTALL_DIR="$(choose_install_dir)"
  ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
  SUMS_URL="${BASE_URL}/SHA256SUMS"

  if [ "$DRY_RUN" = "1" ]; then
    say "target=${OS}/${ARCH}"
    say "archive=${ARCHIVE}"
    say "archive_url=${ARCHIVE_URL}"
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

  say "Installing k-mosaic-cli ${TAG} for ${OS}/${ARCH}..."
  download_file "$ARCHIVE_URL" "${WORK_DIR}/${ARCHIVE}"
  download_file "$SUMS_URL" "${WORK_DIR}/SHA256SUMS"

  EXPECTED_SUM="$(awk -v name="$ARCHIVE" '{sub(/\r$/, ""); if ($2 == name || $2 == "*" name) {print tolower($1); exit}}' "${WORK_DIR}/SHA256SUMS")"
  if [ -z "$EXPECTED_SUM" ] || ! validate_sha256_hex "$EXPECTED_SUM"; then
    fail "valid SHA-256 checksum entry for ${ARCHIVE} not found in SHA256SUMS"
  fi
  ACTUAL_SUM="$(compute_sha256 "${WORK_DIR}/${ARCHIVE}")"
  if ! validate_sha256_hex "$ACTUAL_SUM"; then
    fail "failed to compute valid SHA-256 digest for ${ARCHIVE}"
  fi
  if [ "$ACTUAL_SUM" != "$EXPECTED_SUM" ]; then
    fail "SHA-256 checksum mismatch for ${ARCHIVE} (expected ${EXPECTED_SUM}, got ${ACTUAL_SUM})"
  fi
  say "Verified SHA-256: ${ACTUAL_SUM}"

  mkdir -p "${WORK_DIR}/extract"
  if [ "$EXT" = "zip" ]; then
    need_cmd unzip || fail "unzip is required to extract ${ARCHIVE}"
    unzip -q -o "${WORK_DIR}/${ARCHIVE}" "${BIN_NAME}" -d "${WORK_DIR}/extract"
  else
    need_cmd tar || fail "tar is required to extract ${ARCHIVE}"
    tar -xzf "${WORK_DIR}/${ARCHIVE}" -C "${WORK_DIR}/extract" "${BIN_NAME}"
  fi

  if [ ! -f "${WORK_DIR}/extract/${BIN_NAME}" ] || [ -L "${WORK_DIR}/extract/${BIN_NAME}" ]; then
    fail "expected regular binary ${BIN_NAME} not found inside ${ARCHIVE}"
  fi

  mkdir -p "$INSTALL_DIR"
  STAGED_BIN="$(mktemp "${INSTALL_DIR}/.${BIN_NAME}.tmp.XXXXXX")"
  cat "${WORK_DIR}/extract/${BIN_NAME}" > "$STAGED_BIN"
  chmod 0755 "$STAGED_BIN"
  mv -f "$STAGED_BIN" "${INSTALL_DIR}/${BIN_NAME}"
  STAGED_BIN=""

  say "Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"
  "${INSTALL_DIR}/${BIN_NAME}" version || true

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
