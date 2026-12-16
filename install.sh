#!/usr/bin/env bash
# ==============================================================================
# NoraNAS - 1-Line Interactive Installer for Ubuntu / Debian Linux
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/gianora/noranas/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/gianora/noranas/main/install.sh | bash -s -- --uninstall
# ==============================================================================
set -euo pipefail

REPO_URL="${NORANAS_REPO_URL:-https://github.com/gianora/noranas}"
BRANCH="${NORANAS_BRANCH:-main}"
VERSION="${NORANAS_VERSION:-}"
INSTALL_DIR="${NORANAS_INSTALL_DIR:-/opt/noranas}"
NAS_DIR="${NORANAS_NAS_DIR:-/srv/nas}"
APP_PORT="${NORANAS_PORT:-5000}"
SERVICE_NAME="noranas"
NON_INTERACTIVE=0
DO_UNINSTALL=0
TMP_WORK=""

cleanup_tmp() {
    if [[ -n "${TMP_WORK:-}" && -d "$TMP_WORK" ]]; then
        rm -rf "$TMP_WORK"
    fi
}
trap cleanup_tmp EXIT

# Colors
C_RESET="\033[0m"
C_BOLD="\033[1m"
C_CYAN="\033[36m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_RED="\033[31m"
C_DIM="\033[2m"

info()  { printf "${C_CYAN}[INFO]${C_RESET} %s\n" "$*"; }
ok()    { printf "${C_GREEN}[ OK ]${C_RESET} %s\n" "$*"; }
warn()  { printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*"; }
err()   { printf "${C_RED}[ERR ]${C_RESET} %s\n" "$*" >&2; }

# Parse CLI flags
while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)        NON_INTERACTIVE=1; shift ;;
        --uninstall)     DO_UNINSTALL=1; shift ;;
        --port)          APP_PORT="${2:?Missing port}"; shift 2 ;;
        --dir|--nas-dir) NAS_DIR="${2:?Missing NAS directory}"; shift 2 ;;
        --install-dir)   INSTALL_DIR="${2:?Missing install directory}"; shift 2 ;;
        --repo)          REPO_URL="${2:?Missing repo URL}"; shift 2 ;;
        --branch)        BRANCH="${2:?Missing branch}"; shift 2 ;;
        --version)       VERSION="${2:?Missing release tag}"; shift 2 ;;
        -h|--help)
            cat <<EOF
NoraNAS Installer (Ubuntu / Debian)

Usage:
  bash install.sh [options]

Options:
  --dir <path>          NAS storage root directory (default: /srv/nas)
  --port <port>         Web UI port (default: 5000)
  --install-dir <path>  Application directory (default: /opt/noranas)
  --repo <url>          GitHub repository URL
  --version <tag>       Specific release tag to install (e.g. v3.1.6)
  --branch <name>       Branch fallback when not installing a release (default: main)
  -y, --yes             Non-interactive mode (uses defaults or env vars)
  --uninstall           Remove service, sudoers, and app files (keeps NAS data safe)
EOF
            exit 0
            ;;
        *) err "Unknown option: $1"; exit 1 ;;
    esac
done

# Helper: prompt via /dev/tty so interactive prompts work even with `curl ... | bash`
ask_input() {
    local prompt="$1"
    local default_val="$2"
    local reply=""
    if [[ "$NON_INTERACTIVE" -eq 1 ]] || [[ ! -r /dev/tty ]]; then
        printf "%s" "$default_val"
        return 0
    fi
    printf "${C_BOLD}%s${C_RESET} ${C_DIM}[%s]${C_RESET}: " "$prompt" "$default_val" > /dev/tty
    IFS= read -r reply < /dev/tty || true
    printf "%s" "${reply:-$default_val}"
}

ask_yes_no() {
    local prompt="$1"
    local default_yn="$2" # Y or N
    local hint="Y/n"
    [[ "$default_yn" == "N" ]] && hint="y/N"
    if [[ "$NON_INTERACTIVE" -eq 1 ]] || [[ ! -r /dev/tty ]]; then
        [[ "$default_yn" == "Y" ]] && return 0 || return 1
    fi
    local reply=""
    printf "${C_BOLD}%s${C_RESET} ${C_DIM}[%s]${C_RESET}: " "$prompt" "$hint" > /dev/tty
    IFS= read -r reply < /dev/tty || true
    reply="${reply:-$default_yn}"
    [[ "$reply" =~ ^[Yy]$ ]]
}

ask_password() {
    local prompt="$1"
    local pw1="" pw2=""
    if [[ "$NON_INTERACTIVE" -eq 1 ]] || [[ ! -r /dev/tty ]]; then
        printf "%s" "${WFS_ADMIN_PASSWORD:-}"
        return 0
    fi
    while true; do
        printf "${C_BOLD}%s${C_RESET}: " "$prompt" > /dev/tty
        IFS= read -rs pw1 < /dev/tty || true
        printf "\n" > /dev/tty
        if [[ ${#pw1} -lt 4 ]]; then
            printf "${C_YELLOW}Password must be at least 4 characters.${C_RESET}\n" > /dev/tty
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

# Privilege wrapper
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

# Determine service user (prefer invoking non-root user so NAS ownership stays clean)
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    RUN_USER="$SUDO_USER"
elif [[ "$EUID" -ne 0 ]]; then
    RUN_USER="$(id -un)"
else
    RUN_USER="root"
fi
RUN_GROUP="$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"

# ==============================================================================
# UNINSTALL MODE (Never deletes user NAS data!)
# ==============================================================================
if [[ "$DO_UNINSTALL" -eq 1 ]]; then
    printf "\n${C_BOLD}${C_YELLOW}NoraNAS - Uninstall${C_RESET}\n"
    info "This removes the systemd service, scoped sudoers, and ${INSTALL_DIR}."
    info "Your NAS files in ${NAS_DIR} will NOT be touched."
    if ! ask_yes_no "Proceed with uninstall?" "N"; then
        info "Uninstall cancelled."
        exit 0
    fi
    $SUDO systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
    $SUDO rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    $SUDO systemctl daemon-reload 2>/dev/null || true
    $SUDO rm -f /etc/sudoers.d/noranas /etc/sudoers.d/file-station-disks /etc/sudoers.d/file-station-nas
    if [[ -d "$INSTALL_DIR" ]]; then
        $SUDO rm -rf "$INSTALL_DIR"
    fi
    ok "NoraNAS removed cleanly. Your NAS data remains untouched."
    exit 0
fi

# ==============================================================================
# BANNER & OS CHECK
# ==============================================================================
printf "\n${C_BOLD}${C_CYAN}==============================================================${C_RESET}\n"
printf "${C_BOLD}  NoraNAS - Self-Hosted Web & Samba NAS Installer             ${C_RESET}\n"
printf "${C_CYAN}==============================================================${C_RESET}\n\n"

if ! command -v apt-get >/dev/null 2>&1; then
    err "This script currently supports Ubuntu / Debian (apt-get)."
    err "For other distros, install Python 3.9+ and run: pip install -r requirements.txt && python3 app.py"
    exit 1
fi

# ==============================================================================
# SHORT INTERACTIVE SETUP
# ==============================================================================
NAS_DIR="$(ask_input "1. NAS storage root folder" "$NAS_DIR")"
NAS_DIR="${NAS_DIR%/}"
[[ -z "$NAS_DIR" ]] && NAS_DIR="/srv/nas"

while true; do
    APP_PORT="$(ask_input "2. Web Portal port" "$APP_PORT")"
    if [[ "$APP_PORT" =~ ^[0-9]+$ ]] && (( APP_PORT >= 1 && APP_PORT <= 65535 )); then
        break
    fi
    warn "Port must be a number between 1 and 65535."
    APP_PORT="5000"
done

INSTALL_SAMBA=0
if ask_yes_no "3. Install Samba (SMB) & enable 1-click Disk/Samba management?" "Y"; then
    INSTALL_SAMBA=1
fi

IS_FRESH_DB=1
if [[ -f "${INSTALL_DIR}/settings.db" ]]; then
    IS_FRESH_DB=0
    info "Existing database detected (${INSTALL_DIR}/settings.db). Keeping your current accounts & settings."
fi

ADMIN_PASSWORD=""
GENERATED_PW=0
if [[ "$IS_FRESH_DB" -eq 1 ]]; then
    ADMIN_PASSWORD="$(ask_password "4. Create new Admin password (username: admin)")"
    if [[ -z "$ADMIN_PASSWORD" ]]; then
        ADMIN_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 12 || echo 'AdminNas2026')"
        GENERATED_PW=1
    fi
fi

# ==============================================================================
# STEP 1: SYSTEM DEPENDENCIES
# ==============================================================================
info "Installing required system packages (python3, venv, curl, tar)..."
$SUDO apt-get update -qq
PKGS=(python3 python3-venv python3-pip curl ca-certificates tar)
if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
    PKGS+=(samba samba-common-bin)
fi
DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq "${PKGS[@]}"
ok "System packages ready."

# ==============================================================================
# STEP 2: DOWNLOAD CLEAN RUNTIME FILES (NO GIT CLONE, NO REPO CLUTTER)
# ==============================================================================
REPO_BASE="${REPO_URL%.git}"
REPO_BASE="${REPO_BASE%/}"

resolve_latest_release_tag() {
    local base_url="$1"
    local eff_url tag
    eff_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${base_url}/releases/latest" 2>/dev/null || true)"
    tag="${eff_url##*/}"
    if [[ "$eff_url" == *"/releases/tag/"* && -n "$tag" && "$tag" != "latest" ]]; then
        printf "%s" "$tag"
    fi
}

copy_runtime_files() {
    local src_dir="$1"
    local dst_dir="$2"
    $SUDO mkdir -p "$dst_dir"
    for f in app.py requirements.txt install.sh image.jpg LICENSE; do
        if [[ -f "${src_dir}/${f}" ]]; then
            $SUDO cp -f "${src_dir}/${f}" "${dst_dir}/${f}"
        fi
    done
    for d in nas_modules templates static; do
        if [[ -d "${src_dir}/${d}" ]]; then
            $SUDO rm -rf "${dst_dir}/${d}"
            $SUDO cp -a "${src_dir}/${d}" "${dst_dir}/${d}"
            $SUDO find "${dst_dir}/${d}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
        fi
    done
    if [[ -f "${dst_dir}/install.sh" ]]; then
        $SUDO chmod +x "${dst_dir}/install.sh"
    fi
}

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && "$SCRIPT_DIR" == "$INSTALL_DIR" && -f "${INSTALL_DIR}/app.py" ]]; then
    info "Installing in-place at ${INSTALL_DIR}."
elif [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/app.py" ]]; then
    info "Copying clean runtime files from ${SCRIPT_DIR} to ${INSTALL_DIR}..."
    copy_runtime_files "$SCRIPT_DIR" "$INSTALL_DIR"
else
    if [[ -f "${INSTALL_DIR}/app.py" ]]; then
        info "Updating existing NoraNAS runtime files in ${INSTALL_DIR} (keeping settings.db & NAS data)..."
    fi

    TMP_WORK="$(mktemp -d)"
    ARCHIVE_FILE="${TMP_WORK}/noranas.tar.gz"
    EXTRACT_DIR="${TMP_WORK}/extract"
    mkdir -p "$EXTRACT_DIR"

    DOWNLOADED=0
    TARGET_TAG="$VERSION"
    if [[ -z "$TARGET_TAG" && "$BRANCH" == "main" ]]; then
        TARGET_TAG="$(resolve_latest_release_tag "$REPO_BASE")"
    fi

    if [[ -n "$TARGET_TAG" ]]; then
        RELEASE_URL="${REPO_BASE}/releases/download/${TARGET_TAG}/noranas-${TARGET_TAG}-linux.tar.gz"
        info "Downloading NoraNAS ${TARGET_TAG} Linux package..."
        if curl -fsSL "$RELEASE_URL" -o "$ARCHIVE_FILE"; then
            DOWNLOADED=1
        else
            if [[ -n "$VERSION" ]]; then
                err "Failed to download release ${VERSION} from ${RELEASE_URL}"
                exit 1
            fi
            warn "Release asset ${TARGET_TAG} unavailable; falling back to clean branch package (${BRANCH})."
        fi
    fi

    if [[ "$DOWNLOADED" -eq 0 ]]; then
        BRANCH_URL="${REPO_BASE}/archive/refs/heads/${BRANCH}.tar.gz"
        info "Downloading NoraNAS (${BRANCH}) package..."
        curl -fsSL "$BRANCH_URL" -o "$ARCHIVE_FILE"
    fi

    tar -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR"

    SRC_ROOT="$EXTRACT_DIR"
    if [[ ! -f "${SRC_ROOT}/app.py" ]]; then
        FIRST_SUB="$(find "$EXTRACT_DIR" -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)"
        if [[ -n "$FIRST_SUB" && -f "${FIRST_SUB}/app.py" ]]; then
            SRC_ROOT="$FIRST_SUB"
        fi
    fi

    if [[ ! -f "${SRC_ROOT}/app.py" ]]; then
        err "Downloaded archive does not contain app.py."
        exit 1
    fi

    copy_runtime_files "$SRC_ROOT" "$INSTALL_DIR"
    rm -rf "$TMP_WORK"
    TMP_WORK=""
fi

$SUDO chown -R "${RUN_USER}:${RUN_GROUP}" "$INSTALL_DIR"
ok "Clean runtime files ready in ${INSTALL_DIR}."

# ==============================================================================
# STEP 3: ISOLATED PYTHON VIRTUALENV
# ==============================================================================
info "Creating isolated Python virtual environment & installing dependencies..."
if [[ ! -d "${INSTALL_DIR}/.venv" ]]; then
    $SUDO -u "$RUN_USER" python3 -m venv "${INSTALL_DIR}/.venv"
fi
$SUDO -u "$RUN_USER" "${INSTALL_DIR}/.venv/bin/python" -m pip install --no-cache-dir --disable-pip-version-check --quiet --upgrade pip
$SUDO -u "$RUN_USER" "${INSTALL_DIR}/.venv/bin/python" -m pip install --no-cache-dir --disable-pip-version-check --quiet -r "${INSTALL_DIR}/requirements.txt"
ok "Python dependencies installed."

# ==============================================================================
# STEP 4: NAS STORAGE ROOT & INITIAL DATABASE / ADMIN PASSWORD
# ==============================================================================
info "Preparing NAS storage root at ${NAS_DIR}..."
$SUDO mkdir -p "$NAS_DIR"
$SUDO chown "${RUN_USER}:${RUN_GROUP}" "$NAS_DIR"
$SUDO chmod 775 "$NAS_DIR"

info "Configuring settings.db (NAS directory, port, and admin credentials)..."
$SUDO -u "$RUN_USER" env \
    WFS_INIT_DIR="$NAS_DIR" \
    WFS_INIT_PORT="$APP_PORT" \
    WFS_INIT_PW="$ADMIN_PASSWORD" \
    WFS_FRESH="$IS_FRESH_DB" \
    "${INSTALL_DIR}/.venv/bin/python" - <<PYEOF
import os, sys
sys.path.insert(0, "${INSTALL_DIR}")
os.chdir("${INSTALL_DIR}")
import app as wfs
from nas_modules import database as db

nas_dir = os.environ["WFS_INIT_DIR"]
app_port = os.environ["WFS_INIT_PORT"]
admin_pw = os.environ.get("WFS_INIT_PW", "")
is_fresh = os.environ.get("WFS_FRESH", "0") == "1"

wfs.set_setting("directory", nas_dir)
wfs.set_setting("port", app_port)
db.init_nas_tables(wfs.get_setting("login_pin", "4321"), nas_dir)

if is_fresh and admin_pw:
    wfs.set_setting("login_pin", wfs.hash_pin_value(admin_pw))
    admin_u = db.get_user_by_username("admin")
    if admin_u:
        db.update_user(admin_u["id"], password=admin_pw)
PYEOF
ok "Database initialized securely."

# ==============================================================================
# STEP 5: SCOPED SUDOERS FOR DISK BIND-MOUNT & SAMBA (NON-ROOT SAFE)
# ==============================================================================
if [[ "$INSTALL_SAMBA" -eq 1 && "$RUN_USER" != "root" ]]; then
    info "Configuring scoped passwordless sudo for Disk & Samba management..."
    SUDO_CMDS=()
    for bin in mkdir chown cp mount umount systemctl testparm smbpasswd pdbedit smbcontrol smbstatus useradd tee; do
        bin_path="$(command -v "$bin" 2>/dev/null || true)"
        if [[ -n "$bin_path" ]]; then
            SUDO_CMDS+=("$bin_path")
        fi
    done
    if [[ ${#SUDO_CMDS[@]} -gt 0 ]]; then
        JOINED_CMDS="$(IFS=, ; echo "${SUDO_CMDS[*]}")"
        TMP_SUDO="$(mktemp)"
        printf "# Managed by NoraNAS installer\n%s ALL=(ALL) NOPASSWD: %s\n" "$RUN_USER" "$JOINED_CMDS" > "$TMP_SUDO"
        if $SUDO visudo -cf "$TMP_SUDO" >/dev/null 2>&1; then
            $SUDO install -m 0440 "$TMP_SUDO" /etc/sudoers.d/noranas
            ok "Scoped sudoers validated & installed (/etc/sudoers.d/noranas)."
        else
            warn "Sudoers validation failed; skipping auto-sudoers."
        fi
        rm -f "$TMP_SUDO"
    fi
fi

if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
    $SUDO systemctl enable --now smbd nmbd 2>/dev/null || $SUDO systemctl enable --now smbd 2>/dev/null || true
    ok "Samba service enabled."
fi

# ==============================================================================
# STEP 6: SYSTEMD SERVICE (AUTO-START ON BOOT)
# ==============================================================================
info "Creating systemd service (${SERVICE_NAME}.service)..."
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
ExecStart=${INSTALL_DIR}/.venv/bin/python ${INSTALL_DIR}/app.py
Restart=always
RestartSec=3
Environment=PYTHONUNBUFFERED=1
Environment=MALLOC_ARENA_MAX=2
Environment=NORANAS_THREADS=8

[Install]
WantedBy=multi-user.target
EOF

$SUDO systemctl daemon-reload
$SUDO systemctl enable "${SERVICE_NAME}"
$SUDO systemctl restart "${SERVICE_NAME}"
ok "Service ${SERVICE_NAME} started and enabled on boot."

# ==============================================================================
# STEP 7: OPTIONAL UFW FIREWALL RULE
# ==============================================================================
if command -v ufw >/dev/null 2>&1; then
    if $SUDO ufw status 2>/dev/null | grep -qi "Status: active"; then
        if ask_yes_no "UFW firewall is active. Open port ${APP_PORT}/tcp$( [[ "$INSTALL_SAMBA" -eq 1 ]] && echo ' and Samba (445/tcp)' )?" "Y"; then
            $SUDO ufw allow "${APP_PORT}/tcp" >/dev/null
            if [[ "$INSTALL_SAMBA" -eq 1 ]]; then
                $SUDO ufw allow samba >/dev/null 2>&1 || $SUDO ufw allow 445/tcp >/dev/null
            fi
            ok "UFW firewall rules applied."
        fi
    fi
fi

# ==============================================================================
# STEP 8: HEALTH CHECK & SUMMARY
# ==============================================================================
info "Waiting for web server to respond on port ${APP_PORT}..."
READY=0
for _ in $(seq 1 15); do
    if curl -fsS -o /dev/null "http://127.0.0.1:${APP_PORT}/login" 2>/dev/null; then
        READY=1
        break
    fi
    sleep 1
done

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
LAN_IP="${LAN_IP:-localhost}"

printf "\n${C_BOLD}${C_GREEN}==============================================================${C_RESET}\n"
if [[ "$READY" -eq 1 ]]; then
    printf "${C_BOLD}${C_GREEN}  Installation Complete! NoraNAS is RUNNING                   ${C_RESET}\n"
else
    printf "${C_BOLD}${C_YELLOW}  Installed, but service is still starting up                 ${C_RESET}\n"
fi
printf "${C_GREEN}==============================================================${C_RESET}\n"
printf "  Web Portal URL  : ${C_BOLD}http://%s:%s${C_RESET}\n" "$LAN_IP" "$APP_PORT"
printf "  NAS Root Folder : %s\n" "$NAS_DIR"
printf "  App Directory   : %s\n" "$INSTALL_DIR"
printf "  Service User    : %s\n" "$RUN_USER"
if [[ "$IS_FRESH_DB" -eq 1 ]]; then
    printf "  Admin Username  : ${C_BOLD}admin${C_RESET}\n"
    if [[ "$GENERATED_PW" -eq 1 ]]; then
        printf "  Admin Password  : ${C_BOLD}${C_YELLOW}%s${C_RESET} (auto-generated, save this!)\n" "$ADMIN_PASSWORD"
    else
        printf "  Admin Password  : (the password you just created)\n"
    fi
fi
printf "\n  ${C_DIM}Useful commands:${C_RESET}\n"
printf "    sudo systemctl status %s\n" "$SERVICE_NAME"
printf "    sudo systemctl restart %s\n" "$SERVICE_NAME"
printf "    sudo journalctl -u %s -f\n" "$SERVICE_NAME"
printf "    bash %s/install.sh --uninstall\n" "$INSTALL_DIR"
printf "${C_GREEN}==============================================================${C_RESET}\n\n"
