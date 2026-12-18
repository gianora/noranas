#!/usr/bin/env bash
# ==============================================================================
# NoraNAS - Linux Installer for Ubuntu / Debian (including WSL)
#
# Usage:
#   bash install.sh                 # interactive install
#   sudo bash install.sh -y         # non-interactive (uses env/defaults)
#   sudo bash install.sh --uninstall
#
# Environment variables:
#   NORANAS_INSTALL_DIR   app binary directory (default: /opt/noranas)
#   NORANAS_DATA_DIR      database/secret directory (default: /var/lib/noranas)
#   NORANAS_NAS_DIR       NAS storage root (default: /srv/nas)
#   NORANAS_PORT          web UI port (default: 5000)
#   NORANAS_HOST          bind address (default: 0.0.0.0)
#   NORANAS_USER          service user (default: invoking user)
#   NORANAS_BINARY        path to an existing Linux binary (skip build)
#   NORANAS_DOWNLOAD_URL  release archive URL for standalone installs
#   WFS_ADMIN_PASSWORD    initial admin password for a fresh database
#
# Release/package mode (recommended for end users):
#   Place the Linux binary named `NoraNAS` next to install.sh and run
#   `bash install.sh`. The installer uses that binary and only installs
#   runtime packages (no compiler or build tools). Use `--from-source` to
#   force building from source instead.
# ==============================================================================
set -euo pipefail

INSTALL_DIR="${NORANAS_INSTALL_DIR:-/opt/noranas}"
DATA_DIR="${NORANAS_DATA_DIR:-/var/lib/noranas}"
NAS_DIR="${NORANAS_NAS_DIR:-/srv/nas}"
APP_PORT="${NORANAS_PORT:-5000}"
APP_HOST="${NORANAS_HOST:-0.0.0.0}"
if [[ ! "$APP_HOST" =~ ^[A-Za-z0-9.:_-]+$ || "$APP_HOST" == *..* || "$APP_HOST" == .* || "$APP_HOST" == *. ]]; then
    APP_HOST="0.0.0.0"
    printf "\033[33m[WARN]\033[0m Invalid NORANAS_HOST value; falling back to 0.0.0.0\n" >&2
fi
ENV_FILE="/etc/noranas/noranas.env"
SERVICE_NAME="noranas"
FORCE_USER="${NORANAS_USER:-}"
BINARY_SRC="${NORANAS_BINARY:-}"
CLI_ADMIN_PW=""
NON_INTERACTIVE=0
DO_UNINSTALL=0
PURGE_DATA=0
SKIP_DEPS=0
INSTALL_SAMBA=1
SAMBA_FORCED=0
FORCE_SOURCE=0
DOWNLOAD_RELEASE=0
TMP_BUILD=""
TMP_DL=""
TMP_SUDO=""

C_RESET="\033[0m"
C_BOLD="\033[1m"
C_CYAN="\033[36m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_RED="\033[31m"
C_DIM="\033[2m"

info() { printf "${C_CYAN}[INFO]${C_RESET} %s\n" "$*"; }
ok()   { printf "${C_GREEN}[ OK ]${C_RESET} %s\n" "$*"; }
warn() { printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*"; }
err()  { printf "${C_RED}[ERR ]${C_RESET} %s\n" "$*" >&2; }

cleanup() {
    if [[ -n "${TMP_BUILD:-}" && -d "$TMP_BUILD" ]]; then
        rm -rf "$TMP_BUILD" 2>/dev/null || true
    fi
    if [[ -n "${TMP_DL:-}" && -d "$TMP_DL" ]]; then
        rm -rf "$TMP_DL" 2>/dev/null || true
    fi
    if [[ -n "${TMP_SUDO:-}" && -f "$TMP_SUDO" ]]; then
        rm -f "$TMP_SUDO" 2>/dev/null || true
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
NoraNAS Installer (Ubuntu / Debian / WSL)

Usage:
  bash install.sh [options]

Options:
  -y, --yes                 Non-interactive mode (use defaults/env values)
  --install-dir <path>      Application binary directory (default: /opt/noranas)
  --data-dir <path>         Database/secret directory (default: /var/lib/noranas)
  --dir, --nas-dir <path>   NAS storage root directory (default: /srv/nas)
  --port <port>             Web UI port (default: 5000)
  --host <addr>             Bind address (default: 0.0.0.0)
  --user <name>             Service user (default: invoking user)
  --binary <path>           Use an existing Linux binary (skip build)
  --from-source             Build from source (requires Rust toolchain)
  --admin-password <pw>     Initial admin password for fresh install
  --no-samba                Do not install/configure Samba
  --skip-deps               Skip apt-get package installation
  --uninstall               Remove service, env, sudoers, and app binary
  --purge-data              With --uninstall: also remove database directory
                            (NAS files in --nas-dir are never removed)
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)              NON_INTERACTIVE=1; shift ;;
        --uninstall)           DO_UNINSTALL=1; shift ;;
        --purge-data)          PURGE_DATA=1; shift ;;
        --skip-deps)           SKIP_DEPS=1; shift ;;
        --no-samba)            INSTALL_SAMBA=0; SAMBA_FORCED=1; shift ;;
        --port)                APP_PORT="${2:?Missing port}"; shift 2 ;;
        --host)                APP_HOST="${2:?Missing host}"; shift 2 ;;
        --dir|--nas-dir)       NAS_DIR="${2:?Missing NAS directory}"; shift 2 ;;
        --install-dir)         INSTALL_DIR="${2:?Missing install directory}"; shift 2 ;;
        --data-dir)            DATA_DIR="${2:?Missing data directory}"; shift 2 ;;
        --user)                FORCE_USER="${2:?Missing username}"; shift 2 ;;
        --binary)              BINARY_SRC="${2:?Missing binary path}"; shift 2 ;;
        --from-source)         FORCE_SOURCE=1; shift ;;
        --admin-password)      CLI_ADMIN_PW="${2:?Missing password}"; shift 2 ;;
        -h|--help)             usage; exit 0 ;;
        *) err "Unknown option: $1"; usage; exit 1 ;;
    esac
done

# ------------------------------------------------------------------------------
# Privilege and user resolution
# ------------------------------------------------------------------------------
if [[ "$EUID" -eq 0 ]]; then
    SUDO=""
else
    if ! command -v sudo >/dev/null 2>&1; then
        err "This installer requires root privileges or sudo."
        exit 1
    fi
    SUDO="sudo"
    info "Requesting sudo access once for system setup..."
    sudo -v
fi

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    CALL_USER="$SUDO_USER"
elif [[ "$EUID" -ne 0 ]]; then
    CALL_USER="$(id -un)"
else
    CALL_USER="root"
fi

if [[ -n "$FORCE_USER" ]]; then
    if ! id -u "$FORCE_USER" >/dev/null 2>&1; then
        err "Service user '${FORCE_USER}' does not exist."
        exit 1
    fi
    if [[ "$EUID" -ne 0 && "$FORCE_USER" != "$CALL_USER" ]]; then
        err "--user can only be used as root."
        exit 1
    fi
    RUN_USER="$FORCE_USER"
else
    RUN_USER="$CALL_USER"
fi
RUN_GROUP="$(id -gn "$RUN_USER")"
RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
CALL_HOME="$(getent passwd "$CALL_USER" | cut -d: -f6)"
[[ -n "$RUN_HOME" ]] || RUN_HOME="/home/${RUN_USER}"
[[ -n "$CALL_HOME" ]] || CALL_HOME="/root"

run_as_call_user() {
    local cmd="$1"
    if [[ "$EUID" -eq 0 && "$CALL_USER" != "root" ]]; then
        runuser -u "$CALL_USER" -- env HOME="$CALL_HOME" USER="$CALL_USER" bash -lc "$cmd"
    else
        env HOME="$CALL_HOME" USER="$CALL_USER" bash -lc "$cmd"
    fi
}

run_as_service_user() {
    if [[ "$EUID" -eq 0 && "$RUN_USER" != "root" ]]; then
        runuser -u "$RUN_USER" -- env HOME="$RUN_HOME" "$@"
    else
        env HOME="$RUN_HOME" "$@"
    fi
}

ask_input() {
    local prompt="$1" default_val="$2" reply=""
    if [[ "$NON_INTERACTIVE" -eq 1 || ! -r /dev/tty ]]; then
        printf "%s" "$default_val"
        return 0
    fi
    printf "${C_BOLD}%s${C_RESET} ${C_DIM}[%s]${C_RESET}: " "$prompt" "$default_val" > /dev/tty
    IFS= read -r reply < /dev/tty || true
    printf "%s" "${reply:-$default_val}"
}

ask_yes_no() {
    local prompt="$1" default_yn="$2" hint="Y/n" reply=""
    [[ "$default_yn" == "N" ]] && hint="y/N"
    if [[ "$NON_INTERACTIVE" -eq 1 || ! -r /dev/tty ]]; then
        [[ "$default_yn" == "Y" ]] && return 0 || return 1
    fi
    printf "${C_BOLD}%s${C_RESET} ${C_DIM}[%s]${C_RESET}: " "$prompt" "$hint" > /dev/tty
    IFS= read -r reply < /dev/tty || true
    reply="${reply:-$default_yn}"
    [[ "$reply" =~ ^[Yy]$ ]]
}

ask_password() {
    local prompt="$1" pw1="" pw2=""
    if [[ "$NON_INTERACTIVE" -eq 1 || ! -r /dev/tty ]]; then
        return 0
    fi
    while true; do
        printf "${C_BOLD}%s${C_RESET}: " "$prompt" > /dev/tty
        IFS= read -rs pw1 < /dev/tty || true
        printf "\n" > /dev/tty
        if [[ ${#pw1} -lt 8 ]]; then
            printf "${C_YELLOW}Password must be at least 8 characters.${C_RESET}\n" > /dev/tty
            continue
        fi
        printf "${C_BOLD}Confirm Admin password${C_RESET}: " > /dev/tty
        IFS= read -rs pw2 < /dev/tty || true
        printf "\n" > /dev/tty
        if [[ "$pw1" != "$pw2" ]]; then
            printf "${C_YELLOW}Passwords do not match. Please try again.${C_RESET}\n" > /dev/tty
            continue
        fi
        printf "%s" "$pw1"
        return 0
    done
}

gen_password() {
    dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n' | cut -c1-12
}

validate_path() {
    local name="$1" value="$2"
    if [[ -z "$value" || "$value" == "/" ]]; then
        err "${name} must not be empty or root '/'."
        exit 1
    fi
    if [[ "$value" =~ [[:space:]] || "$value" == *\"* || "$value" == *$'\n'* ]]; then
        err "${name} must not contain spaces, quotes, or newlines: ${value}"
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# Uninstall mode
# ------------------------------------------------------------------------------
if [[ "$DO_UNINSTALL" -eq 1 ]]; then
    printf "\n${C_BOLD}${C_YELLOW}NoraNAS - Uninstall${C_RESET}\n"
    info "Removes systemd service (${SERVICE_NAME}), env file, sudoers, and ${INSTALL_DIR}."
    info "NAS files in ${NAS_DIR} are NOT touched."
    if [[ "$PURGE_DATA" -eq 1 ]]; then
        warn "Data directory ${DATA_DIR} (database/secret) will also be removed (--purge-data)."
    else
        info "Database directory ${DATA_DIR} is kept (use --purge-data to remove it)."
    fi
    if [[ "$NON_INTERACTIVE" -eq 0 && -r /dev/tty ]]; then
        if ! ask_yes_no "Proceed with uninstall?" "N"; then
            info "Uninstall cancelled."
            exit 0
        fi
    fi

    if [[ -f /var/tmp/noranas-fallback.pid ]]; then
        FPID="$(cat /var/tmp/noranas-fallback.pid 2>/dev/null || true)"
        if [[ -n "$FPID" ]] && kill -0 "$FPID" 2>/dev/null; then
            $SUDO kill "$FPID" 2>/dev/null || true
        fi
        $SUDO rm -f /var/tmp/noranas-fallback.pid
    fi
    $SUDO systemctl disable --now "${SERVICE_NAME}" >/dev/null 2>&1 || true
    $SUDO rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    $SUDO systemctl daemon-reload >/dev/null 2>&1 || true
    $SUDO rm -f /etc/sudoers.d/noranas
    $SUDO rm -f "$ENV_FILE"
    $SUDO rmdir /etc/noranas 2>/dev/null || true
    if [[ -d "$INSTALL_DIR" ]]; then
        $SUDO rm -rf "$INSTALL_DIR"
    fi
    if [[ "$PURGE_DATA" -eq 1 ]]; then
        validate_path "DATA_DIR" "$DATA_DIR"
        if [[ -d "$DATA_DIR" ]]; then
            $SUDO rm -rf "$DATA_DIR"
        fi
        ok "NoraNAS, service, and data directory removed."
    else
        ok "NoraNAS and service removed. Database preserved in ${DATA_DIR}; NAS data untouched in ${NAS_DIR}."
    fi
    exit 0
fi

# ------------------------------------------------------------------------------
# Validation / OS check / interactive setup
# ------------------------------------------------------------------------------
INSTALL_DIR="${INSTALL_DIR%/}"
DATA_DIR="${DATA_DIR%/}"
NAS_DIR="${NAS_DIR%/}"
[[ -n "$INSTALL_DIR" ]] || INSTALL_DIR="/opt/noranas"
[[ -n "$DATA_DIR" ]] || DATA_DIR="/var/lib/noranas"
[[ -n "$NAS_DIR" ]] || NAS_DIR="/srv/nas"
validate_path "INSTALL_DIR" "$INSTALL_DIR"
validate_path "DATA_DIR" "$DATA_DIR"
validate_path "NAS_DIR" "$NAS_DIR"
if [[ "$FORCE_SOURCE" -eq 1 ]]; then
    BINARY_SRC=""
fi
if [[ -n "$BINARY_SRC" ]]; then
    if [[ "$BINARY_SRC" != /* ]]; then
        BINARY_SRC="$(pwd)/${BINARY_SRC}"
    fi
    validate_path "BINARY" "$BINARY_SRC"
fi

if ! command -v apt-get >/dev/null 2>&1; then
    err "This installer currently supports Ubuntu / Debian (apt-get)."
    exit 1
fi

printf "\n${C_BOLD}${C_CYAN}==============================================================${C_RESET}\n"
printf "${C_BOLD}  NoraNAS Installer - Linux / WSL                            ${C_RESET}\n"
printf "${C_CYAN}==============================================================${C_RESET}\n\n"

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

# Simple release mode: if a Linux ELF binary named `NoraNAS` sits next to this
# script, use it automatically instead of installing Rust and building source.
if [[ -z "$BINARY_SRC" && "$FORCE_SOURCE" -eq 0 && -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/NoraNAS" ]]; then
    BINARY_SRC="${SCRIPT_DIR}/NoraNAS"
    validate_path "BINARY" "$BINARY_SRC"
fi
SOURCE_TREE_OK=0
if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/Cargo.toml" && -f "${SCRIPT_DIR}/src/main.rs" ]]; then
    SOURCE_TREE_OK=1
fi
if [[ -n "$BINARY_SRC" ]]; then
    BUILD_FROM_SOURCE=0
elif [[ "$FORCE_SOURCE" -eq 1 || "$SOURCE_TREE_OK" -eq 1 ]]; then
    BUILD_FROM_SOURCE=1
else
    # Standalone installer (downloaded or piped via curl): use the release archive.
    BUILD_FROM_SOURCE=0
    DOWNLOAD_RELEASE=1
fi

IS_FRESH_DB=1
if [[ -f "${DATA_DIR}/settings.db" || -f "${INSTALL_DIR}/settings.db" ]]; then
    IS_FRESH_DB=0
fi

NAS_DIR="$(ask_input "1. NAS storage root folder" "$NAS_DIR")"
NAS_DIR="${NAS_DIR%/}"
[[ -n "$NAS_DIR" ]] || NAS_DIR="/srv/nas"
validate_path "NAS_DIR" "$NAS_DIR"

while true; do
    APP_PORT="$(ask_input "2. Web Portal port" "$APP_PORT")"
    if [[ "$APP_PORT" =~ ^[0-9]+$ ]] && (( APP_PORT >= 1 && APP_PORT <= 65535 )); then
        break
    fi
    if [[ "$NON_INTERACTIVE" -eq 1 || ! -r /dev/tty ]]; then
        err "Invalid port: ${APP_PORT}"
        exit 1
    fi
    warn "Port must be a number between 1 and 65535."
done

if [[ "$SAMBA_FORCED" -eq 0 ]]; then
    if ask_yes_no "3. Install Samba (SMB) and enable Disk/Samba management?" "Y"; then
        INSTALL_SAMBA=1
    else
        INSTALL_SAMBA=0
    fi
fi

ADMIN_PASSWORD="${CLI_ADMIN_PW:-${WFS_ADMIN_PASSWORD:-}}"
GENERATED_PW=0
if [[ "$IS_FRESH_DB" -eq 1 ]]; then
    if [[ -z "$ADMIN_PASSWORD" && "$NON_INTERACTIVE" -eq 0 && -r /dev/tty ]]; then
        ADMIN_PASSWORD="$(ask_password "4. Create new Admin password (username: admin)")"
    fi
    if [[ -z "$ADMIN_PASSWORD" ]]; then
        ADMIN_PASSWORD="$(gen_password)"
        GENERATED_PW=1
    fi
    if [[ ${#ADMIN_PASSWORD} -lt 8 ]]; then
        err "Admin password must be at least 8 characters."
        exit 1
    fi
else
    info "Existing database detected. Preserving existing accounts and settings."
fi

# ------------------------------------------------------------------------------
# Step 1: System dependencies
# ------------------------------------------------------------------------------
SYSTEMD_ACTIVE=0
if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    SYSTEMD_ACTIVE=1
fi

if [[ "$SKIP_DEPS" -eq 0 ]]; then
    info "Installing required system packages..."
    if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        PKGS=(build-essential pkg-config curl ca-certificates sudo)
    else
        PKGS=(curl ca-certificates sudo)
    fi
    if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
        PKGS+=(samba samba-common-bin samba-vfs-modules)
    fi
    APT_LOG="$(mktemp)"
    if ! $SUDO apt-get update -qq >"$APT_LOG" 2>&1; then
        tail -40 "$APT_LOG" >&2 || true
        rm -f "$APT_LOG"
        err "apt-get update failed."
        exit 1
    fi
    if ! DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq "${PKGS[@]}" >>"$APT_LOG" 2>&1; then
        tail -40 "$APT_LOG" >&2 || true
        rm -f "$APT_LOG"
        err "apt-get install failed."
        exit 1
    fi
    rm -f "$APT_LOG"
    ok "System packages ready."
else
    info "Skipping system package installation (--skip-deps)."
fi

# ------------------------------------------------------------------------------
# Step 2: Build or locate Linux binary
# ------------------------------------------------------------------------------
if [[ -n "$BINARY_SRC" ]]; then
    if [[ ! -f "$BINARY_SRC" ]]; then
        err "Binary not found: ${BINARY_SRC}"
        exit 1
    fi
    if [[ "$(head -c 4 "$BINARY_SRC" | od -An -tx1 | tr -d ' \n')" != "7f454c46" ]]; then
        err "Binary is not a Linux ELF executable: ${BINARY_SRC}"
        exit 1
    fi
    BUILT_BIN="$BINARY_SRC"
    info "Using Linux binary: ${BUILT_BIN}"
elif [[ "$DOWNLOAD_RELEASE" -eq 1 ]]; then
    info "Downloading the latest NoraNAS release..."
    if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
        err "curl and tar are required to download the release archive. Install them or pass --binary <path>."
        exit 1
    fi
    TMP_DL="$(mktemp -d /var/tmp/noranas-release.XXXXXX)"
    DOWNLOAD_URL="${NORANAS_DOWNLOAD_URL:-https://github.com/gianora/noranas/releases/latest/download/noranas-linux-x64.tar.gz}"
    if ! curl -fsSL "$DOWNLOAD_URL" -o "${TMP_DL}/noranas-linux-x64.tar.gz"; then
        err "Failed to download the release archive from: ${DOWNLOAD_URL}"
        err "Download it manually from GitHub Releases, extract it, then run: bash install.sh"
        exit 1
    fi
    if ! tar -xzf "${TMP_DL}/noranas-linux-x64.tar.gz" -C "$TMP_DL"; then
        err "Failed to extract the release archive."
        exit 1
    fi
    BUILT_BIN="$(find "$TMP_DL" -maxdepth 3 -type f -name NoraNAS | head -n 1)"
    if [[ -z "$BUILT_BIN" || ! -f "$BUILT_BIN" ]]; then
        err "The release archive does not contain the NoraNAS binary."
        exit 1
    fi
    if [[ "$(head -c 4 "$BUILT_BIN" | od -An -tx1 | tr -d ' \n')" != "7f454c46" ]]; then
        err "The downloaded file is not a Linux ELF executable."
        exit 1
    fi
    PKG_DIR="$(dirname "$BUILT_BIN")"
    if [[ -f "${PKG_DIR}/install.sh" ]]; then
        SCRIPT_DIR="$PKG_DIR"
    fi
    info "Using Linux binary: ${BUILT_BIN}"
else
    if [[ -z "$SCRIPT_DIR" || ! -f "${SCRIPT_DIR}/Cargo.toml" || ! -f "${SCRIPT_DIR}/src/main.rs" ]]; then
        err "Source tree not found next to install.sh. Run from the NoraNAS repo, pass --binary <path>, or use the standalone installer."
        exit 1
    fi
    if [[ "$SKIP_DEPS" -eq 1 ]] && ! run_as_call_user 'if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi; command -v cargo >/dev/null 2>&1'; then
        err "cargo/rustc not found and --skip-deps was set."
        exit 1
    fi
    if ! run_as_call_user 'if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi; command -v cargo >/dev/null 2>&1'; then
        info "Installing Rust toolchain (rustup, minimal stable) for ${CALL_USER}..."
        run_as_call_user "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable"
    fi
    info "Building NoraNAS release binary for Linux (may take a few minutes)..."
    TMP_BUILD="$(mktemp -d /var/tmp/noranas-build.XXXXXX)"
    CALL_GROUP="$(id -gn "$CALL_USER")"
    if [[ "$EUID" -eq 0 && "$CALL_USER" != "root" ]]; then
        chown -R "${CALL_USER}:${CALL_GROUP}" "$TMP_BUILD"
    fi
    tar -C "$SCRIPT_DIR" \
        --exclude=./target --exclude=./NAS_Data --exclude=./.noranas --exclude=./.git \
        -cf - . | run_as_call_user "tar -C '${TMP_BUILD}' -xf -"
    run_as_call_user "set -e; cd '${TMP_BUILD}'; if [ -f \"\$HOME/.cargo/env\" ]; then . \"\$HOME/.cargo/env\"; fi; cargo build --release --locked"
    BUILT_BIN="${TMP_BUILD}/target/release/NoraNAS"
    if [[ ! -f "$BUILT_BIN" ]]; then
        err "Build did not produce ${BUILT_BIN}"
        exit 1
    fi
    ok "Linux release binary built."
fi

# ------------------------------------------------------------------------------
# Step 3: Prepare app/data/NAS directories
# ------------------------------------------------------------------------------
if [[ "$SYSTEMD_ACTIVE" -eq 1 ]] && $SUDO systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    info "Stopping running NoraNAS service..."
    $SUDO systemctl stop "${SERVICE_NAME}" || true
fi
if [[ -f /var/tmp/noranas-fallback.pid ]]; then
    FPID="$(cat /var/tmp/noranas-fallback.pid 2>/dev/null || true)"
    if [[ -n "$FPID" ]] && kill -0 "$FPID" 2>/dev/null; then
        $SUDO kill "$FPID" 2>/dev/null || true
        sleep 1
    fi
    $SUDO rm -f /var/tmp/noranas-fallback.pid
fi

info "Preparing directories..."
$SUDO mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$NAS_DIR" /etc/noranas

# Seamless upgrade from Python NoraNAS installation if /opt/noranas/settings.db exists.
if [[ -f "${INSTALL_DIR}/settings.db" && ! -f "${DATA_DIR}/settings.db" ]]; then
    info "Migrating existing settings.db from ${INSTALL_DIR} to ${DATA_DIR}..."
    $SUDO cp -f "${INSTALL_DIR}/settings.db" "${DATA_DIR}/settings.db"
    for pair in \
        "rush_shared_links.json:rush_shared_links.json" \
        "rush_upload_links.json:rush_upload_links.json" \
        "shared_links.json:rush_shared_links.json" \
        "shared_upload_links.json:rush_upload_links.json"; do
        src_name="${pair%%:*}"
        dst_name="${pair##*:}"
        if [[ -f "${INSTALL_DIR}/${src_name}" && ! -f "${DATA_DIR}/${dst_name}" ]]; then
            $SUDO cp -f "${INSTALL_DIR}/${src_name}" "${DATA_DIR}/${dst_name}"
        fi
    done
    for wf in "${INSTALL_DIR}"/custom_wallpaper.*; do
        [[ -f "$wf" ]] || continue
        wbase="${wf##*/}"
        if [[ ! -f "${DATA_DIR}/${wbase}" ]]; then
            $SUDO cp -f "$wf" "${DATA_DIR}/${wbase}"
        fi
    done
    IS_FRESH_DB=0
fi

if [[ "$(readlink -f "$BUILT_BIN")" != "$(readlink -f "${INSTALL_DIR}/NoraNAS" 2>/dev/null || true)" ]]; then
    $SUDO install -m 0755 -o root -g root "$BUILT_BIN" "${INSTALL_DIR}/NoraNAS.new"
    $SUDO mv -f "${INSTALL_DIR}/NoraNAS.new" "${INSTALL_DIR}/NoraNAS"
fi
$SUDO chown root:root "${INSTALL_DIR}/NoraNAS"
$SUDO chmod 0755 "${INSTALL_DIR}/NoraNAS"
$SUDO chmod 0755 "$INSTALL_DIR"
if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/install.sh" && "$(readlink -f "${SCRIPT_DIR}/install.sh")" != "$(readlink -f "${INSTALL_DIR}/install.sh" 2>/dev/null || true)" ]]; then
    $SUDO install -m 0755 -o root -g root "${SCRIPT_DIR}/install.sh" "${INSTALL_DIR}/install.sh.new"
    $SUDO mv -f "${INSTALL_DIR}/install.sh.new" "${INSTALL_DIR}/install.sh"
fi
$SUDO chown -R "${RUN_USER}:${RUN_GROUP}" "$DATA_DIR"
$SUDO chown "${RUN_USER}:${RUN_GROUP}" "$NAS_DIR"
$SUDO chmod 0750 "$DATA_DIR"
$SUDO chmod 0775 "$NAS_DIR"
ok "Binary installed at ${INSTALL_DIR}/NoraNAS"

# ------------------------------------------------------------------------------
# Step 4: Environment file & database initialization
# ------------------------------------------------------------------------------
info "Writing environment configuration..."
$SUDO tee "$ENV_FILE" >/dev/null <<EOF
NORANAS_DB_PATH=${DATA_DIR}/settings.db
NORANAS_SECRET_KEY=${DATA_DIR}/.secret_key
NORANAS_SHARED_DIR=${NAS_DIR}
NORANAS_HOST=${APP_HOST}
NORANAS_PORT=${APP_PORT}
NORANAS_NO_BROWSER=1
NORANAS_NO_TRAY=1
NORANAS_SKIP_SETUP=1
EOF
$SUDO chown "root:${RUN_GROUP}" "$ENV_FILE"
$SUDO chmod 0640 "$ENV_FILE"

if [[ "$IS_FRESH_DB" -eq 1 ]]; then
    INIT_FRESH=1
else
    INIT_FRESH=0
fi
info "Initializing database (${DATA_DIR}/settings.db)..."
run_as_service_user env \
    "NORANAS_DB_PATH=${DATA_DIR}/settings.db" \
    "NORANAS_SECRET_KEY=${DATA_DIR}/.secret_key" \
    "WFS_INIT_DIR=${NAS_DIR}" \
    "WFS_INIT_PORT=${APP_PORT}" \
    "WFS_FRESH=${INIT_FRESH}" \
    "WFS_INIT_PW=${ADMIN_PASSWORD}" \
    "${INSTALL_DIR}/NoraNAS" --init-setup
$SUDO chown -R "${RUN_USER}:${RUN_GROUP}" "$DATA_DIR"
ok "Database ready."

# ------------------------------------------------------------------------------
# Step 5: Scoped sudoers for Samba & Multi-Disk (non-root service user)
# ------------------------------------------------------------------------------
if [[ "$RUN_USER" != "root" ]]; then
    info "Configuring sudo permissions for Disk & Samba management..."
    SUDO_CMDS=()
    for bin in true mkdir rmdir chown cp mount umount testparm smbpasswd pdbedit smbstatus useradd; do
        bin_path="$(type -P "$bin" 2>/dev/null || true)"
        if [[ -n "$bin_path" ]]; then
            SUDO_CMDS+=("$bin_path")
        fi
    done
    SYSTEMCTL_BIN="$(type -P systemctl 2>/dev/null || true)"
    if [[ -n "$SYSTEMCTL_BIN" ]]; then
        for act in start stop restart reload; do
            SUDO_CMDS+=("${SYSTEMCTL_BIN} ${act} smbd")
        done
    fi
    if [[ ${#SUDO_CMDS[@]} -gt 0 ]]; then
        JOINED_CMDS="$(IFS=, ; echo "${SUDO_CMDS[*]}")"
        TMP_SUDO="$(mktemp)"
        printf "# Managed by NoraNAS installer\n%s ALL=(ALL) NOPASSWD: %s\n" "$RUN_USER" "$JOINED_CMDS" > "$TMP_SUDO"
        VISUDO_BIN="$(command -v visudo 2>/dev/null || true)"
        if [[ -z "$VISUDO_BIN" && -x /usr/sbin/visudo ]]; then
            VISUDO_BIN="/usr/sbin/visudo"
        fi
        VALID_SUDO=0
        if [[ -n "$VISUDO_BIN" ]]; then
            if $SUDO "$VISUDO_BIN" -cf "$TMP_SUDO" >/dev/null 2>&1; then
                VALID_SUDO=1
            else
                warn "Sudoers validation failed; skipping auto-sudoers."
            fi
        else
            VALID_SUDO=1
            warn "visudo not found; installing sudoers without validation."
        fi
        if [[ "$VALID_SUDO" -eq 1 ]]; then
            $SUDO cp -f "$TMP_SUDO" /etc/sudoers.d/noranas
            $SUDO chown root:root /etc/sudoers.d/noranas
            $SUDO chmod 0440 /etc/sudoers.d/noranas
            ok "Sudo permissions configured (/etc/sudoers.d/noranas)."
        fi
        rm -f "$TMP_SUDO"
        TMP_SUDO=""
    fi
else
    $SUDO rm -f /etc/sudoers.d/noranas
    info "Service runs as root; no sudoers file needed."
fi

# ------------------------------------------------------------------------------
# Step 6: Samba service
# ------------------------------------------------------------------------------
if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
    # On a brand-new installation, create the Samba account for the default
    # `admin` user with the same password as the Web Portal admin so SMB login
    # works out of the box. Existing databases are left untouched.
    if [[ "$IS_FRESH_DB" -eq 1 && -n "$ADMIN_PASSWORD" ]]; then
        info "Preparing default Samba account for admin..."
        if ! id -u admin >/dev/null 2>&1; then
            $SUDO useradd -M -s /usr/sbin/nologin admin >/dev/null 2>&1 || true
        fi
        if id -u admin >/dev/null 2>&1 && $SUDO bash -c 'command -v smbpasswd >/dev/null 2>&1'; then
            if printf '%s\n%s\n' "$ADMIN_PASSWORD" "$ADMIN_PASSWORD" | $SUDO smbpasswd -a -s admin >/dev/null 2>&1; then
                $SUDO smbpasswd -e admin >/dev/null 2>&1 || true
                ok "Default Samba account 'admin' created (same password as Web Portal admin)."
            else
                warn "Could not create Samba account 'admin' automatically. Use Samba -> Users -> Sync to Samba."
            fi
        else
            warn "Samba tools not available yet; skip automatic admin Samba account."
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        $SUDO systemctl enable smbd >/dev/null 2>&1 || true
        if [[ "$SYSTEMD_ACTIVE" -eq 1 ]]; then
            $SUDO systemctl start smbd >/dev/null 2>&1 || true
        fi
    fi
    ok "Samba service configured."
fi

# ------------------------------------------------------------------------------
# Step 7: systemd unit
# ------------------------------------------------------------------------------
info "Installing systemd service..."
$SUDO tee "/etc/systemd/system/${SERVICE_NAME}.service" >/dev/null <<EOF
[Unit]
Description=NoraNAS - Self-Hosted Web & Samba NAS Portal
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${INSTALL_DIR}/NoraNAS --no-tray --skip-setup
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
$SUDO chmod 0644 "/etc/systemd/system/${SERVICE_NAME}.service"

if [[ "$SYSTEMD_ACTIVE" -eq 1 ]]; then
    $SUDO systemctl daemon-reload
    $SUDO systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    if ! $SUDO systemctl restart "${SERVICE_NAME}"; then
        warn "systemd failed to start ${SERVICE_NAME}."
        $SUDO systemctl status "${SERVICE_NAME}" --no-pager -l 2>&1 | tail -20 || true
    else
        ok "Service ${SERVICE_NAME} started and enabled on boot."
    fi
else
    warn "systemd is not active on this host (common in minimal WSL/containers)."
    warn "Unit file installed; starting temporary background process for this session."
    $SUDO touch /var/tmp/noranas-linux.log
    case "$RUN_USER" in
        root) $SUDO chown root:root /var/tmp/noranas-linux.log ;;
        *)    $SUDO chown "${RUN_USER}:${RUN_GROUP}" /var/tmp/noranas-linux.log ;;
    esac
    if [[ "$EUID" -eq 0 && "$RUN_USER" != "root" ]]; then
        runuser -u "$RUN_USER" -- env HOME="$RUN_HOME" bash -c "set -a; . '${ENV_FILE}'; set +a; cd '${INSTALL_DIR}'; nohup '${INSTALL_DIR}/NoraNAS' --no-tray --skip-setup >>/var/tmp/noranas-linux.log 2>&1 </dev/null & echo \$! > /var/tmp/noranas-fallback.pid"
    else
        bash -c "set -a; . '${ENV_FILE}'; set +a; cd '${INSTALL_DIR}'; nohup '${INSTALL_DIR}/NoraNAS' --no-tray --skip-setup >>/var/tmp/noranas-linux.log 2>&1 </dev/null & echo \$! > /var/tmp/noranas-fallback.pid"
    fi
fi

# ------------------------------------------------------------------------------
# Step 8: Optional UFW firewall rules
# ------------------------------------------------------------------------------
if command -v ufw >/dev/null 2>&1; then
    if $SUDO ufw status 2>/dev/null | grep -qi "Status: active"; then
        if ask_yes_no "UFW firewall is active. Open port ${APP_PORT}/tcp$( [[ "$INSTALL_SAMBA" -eq 1 ]] && echo ' and Samba (445/tcp)' )?" "Y"; then
            $SUDO ufw allow "${APP_PORT}/tcp" >/dev/null 2>&1 || true
            if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
                $SUDO ufw allow samba >/dev/null 2>&1 || $SUDO ufw allow 445/tcp >/dev/null 2>&1 || true
            fi
            ok "UFW firewall rules applied."
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Step 9: Health check & summary
# ------------------------------------------------------------------------------
CHECK_HOST="$APP_HOST"
if [[ "$CHECK_HOST" == "0.0.0.0" || "$CHECK_HOST" == "::" ]]; then
    CHECK_HOST="127.0.0.1"
fi
info "Waiting for web server on ${CHECK_HOST}:${APP_PORT}..."
READY=0
for _ in $(seq 1 30); do
    if curl -fsS -o /dev/null "http://${CHECK_HOST}:${APP_PORT}/healthz" 2>/dev/null; then
        READY=1
        break
    fi
    sleep 1
done

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
LAN_IP="${LAN_IP:-127.0.0.1}"

printf "\n${C_BOLD}${C_GREEN}==============================================================${C_RESET}\n"
if [[ "$READY" -eq 1 ]]; then
    printf "${C_BOLD}${C_GREEN}  Installation Complete! NoraNAS is RUNNING                   ${C_RESET}\n"
else
    printf "${C_BOLD}${C_YELLOW}  Installation finished, but health check failed               ${C_RESET}\n"
fi
printf "${C_GREEN}==============================================================${C_RESET}\n"
printf "  Web Portal URL  : ${C_BOLD}http://%s:%s${C_RESET}\n" "$LAN_IP" "$APP_PORT"
printf "  Local URL       : http://127.0.0.1:%s\n" "$APP_PORT"
printf "  NAS Root Folder : %s\n" "$NAS_DIR"
printf "  App Directory   : %s\n" "$INSTALL_DIR"
printf "  Data Directory  : %s\n" "$DATA_DIR"
printf "  Service User    : %s\n" "$RUN_USER"
if [[ "$IS_FRESH_DB" -eq 1 ]]; then
    printf "  Admin Username  : ${C_BOLD}admin${C_RESET}\n"
    if [[ "$GENERATED_PW" -eq 1 ]]; then
        printf "  Admin Password  : ${C_BOLD}${C_YELLOW}%s${C_RESET} (auto-generated, save this!)\n" "$ADMIN_PASSWORD"
    else
        printf "  Admin Password  : (the password you provided)\n"
    fi
fi
printf "\n  ${C_DIM}Useful commands:${C_RESET}\n"
if [[ "$SYSTEMD_ACTIVE" -eq 1 ]]; then
    printf "    sudo systemctl status %s\n" "$SERVICE_NAME"
    printf "    sudo systemctl restart %s\n" "$SERVICE_NAME"
    printf "    sudo journalctl -u %s -f\n" "$SERVICE_NAME"
else
    printf "    # WSL: enable systemd in /etc/wsl.conf ([boot] systemd=true), then 'wsl --shutdown' and reopen\n"
    printf "    sudo systemctl enable --now %s\n" "$SERVICE_NAME"
    printf "    # Temporary fallback log: /var/tmp/noranas-linux.log\n"
fi
UNINSTALL_CMD="sudo bash ${INSTALL_DIR}/install.sh --uninstall"
[[ "$INSTALL_DIR" != "/opt/noranas" ]] && UNINSTALL_CMD+=" --install-dir ${INSTALL_DIR}"
[[ "$DATA_DIR" != "/var/lib/noranas" ]] && UNINSTALL_CMD+=" --data-dir ${DATA_DIR}"
[[ "$NAS_DIR" != "/srv/nas" ]] && UNINSTALL_CMD+=" --nas-dir ${NAS_DIR}"
printf "    %s\n" "$UNINSTALL_CMD"
printf "${C_GREEN}==============================================================${C_RESET}\n\n"

if [[ "$READY" -ne 1 ]]; then
    if [[ "$SYSTEMD_ACTIVE" -eq 1 ]]; then
        $SUDO systemctl status "$SERVICE_NAME" --no-pager -l 2>&1 | tail -20 || true
        $SUDO journalctl -u "$SERVICE_NAME" --no-pager -n 20 2>&1 || true
    else
        tail -20 /var/tmp/noranas-linux.log 2>/dev/null || true
    fi
    exit 1
fi
