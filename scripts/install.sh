#!/usr/bin/env bash
# =============================================================================
#  Firmware Playground installer
#
#  Installs Firmware Playground natively on a Linux host, with everything it
#  needs: system packages, Python 3.12+, Node.js 22.12+, PostgreSQL, the
#  backend virtual environment, the production frontend build, an nginx site
#  for the web UI and a systemd service for the API.
#
#  Usage:
#    sudo ./scripts/install.sh [options]
#    curl -fsSL https://raw.githubusercontent.com/iant89/Firmware-Playground/main/scripts/install.sh | sudo bash -s -- [options]
#
#  Run with --help for the full list of options. The script is idempotent:
#  running it again upgrades the installation in place and keeps the data,
#  the database and its credentials.
#
#  Supported package managers: apt (Debian, Ubuntu), dnf (Fedora, RHEL and
#  derivatives), pacman (Arch) and zypper (openSUSE).
# =============================================================================

set -Eeuo pipefail
umask 022

readonly INSTALLER_VERSION="1.0.0"
readonly APP_NAME="Firmware Playground"
readonly SERVICE_NAME="firmware-playground"
readonly MIN_PYTHON="3.12"
readonly MIN_NODE="22.12.0"
readonly MIN_POSTGRES_NUM=140000
readonly NODE_DIST="https://nodejs.org/dist/latest-v22.x"

# ----------------------------------------------------------------------------
#  Defaults (each one can be changed with an option)
# ----------------------------------------------------------------------------
PREFIX="/opt/firmware-playground"
DATA_DIR="/var/lib/firmware-playground"
CONFIG_DIR="/etc/firmware-playground"
LOG_DIR="/var/log/firmware-playground"
REPO_URL="https://github.com/iant89/Firmware-Playground.git"
REPO_REF="main"
SOURCE_DIR=""
SERVICE_USER="firmware-playground"
WEB_PORT=8000
API_PORT=8080
DB_NAME="firmware_playground"
DB_USER="firmware_playground"
WITH_BINWALK=0
WITH_GHIDRA=0
WITH_RUST=0
RUST_TOOLCHAIN="1.97.0"
GHIDRA_URL=""
GHIDRA_SHA256=""
WITH_NGINX=1
WITH_SERVICE=1
ASSUME_YES=0
COLOR_MODE="auto"

# ----------------------------------------------------------------------------
#  Runtime state
# ----------------------------------------------------------------------------
MAIN_PID=$$
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
START_TIME=$SECONDS
LOG_FILE=""
CHILD_PID=""
STEP_NO=0
STEP_TOTAL=10
TTY=0
PM=""
OS_ID=""
OS_NAME=""
ARCH=""
HAS_SYSTEMD=0
PYTHON_BIN=""
NODE_BIN_DIR=""
SOURCE_KIND=""
SOURCE_DESC=""
SOURCE_REV=""
NGINX_USER=""
ENV_FILE=""
APP_DIR=""
VENV_DIR=""
WARNINGS=()

# ============================================================================
#  Console output
# ============================================================================

ui_init() {
    local use_color=0
    [[ -t 1 ]] && TTY=1
    case "$COLOR_MODE" in
        always) use_color=1 ;;
        never)  use_color=0 ;;
        *)      [[ $TTY -eq 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]] && use_color=1 ;;
    esac

    if (( use_color )); then
        C_RESET=$'\033[0m';  C_BOLD=$'\033[1m';  C_DIM=$'\033[2m'
        C_RED=$'\033[31m';   C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
        C_BLUE=$'\033[34m';  C_CYAN=$'\033[36m';  C_GRAY=$'\033[90m'
    else
        C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""
        C_YELLOW=""; C_BLUE=""; C_CYAN=""; C_GRAY=""
    fi

    # Unicode glyphs when the terminal can show them, ASCII otherwise.
    local charmap
    charmap="$(locale charmap 2>/dev/null || true)"
    if [[ "$charmap" == "UTF-8" ]]; then
        G_OK="✔"; G_FAIL="✖"; G_WARN="▲"; G_SKIP="–"; G_INFO="•"; G_ARROW="›"
        G_BAR="│"; G_RULE="─"
        SPINNER=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
    else
        G_OK="+"; G_FAIL="x"; G_WARN="!"; G_SKIP="-"; G_INFO="*"; G_ARROW=">"
        G_BAR="|"; G_RULE="-"
        SPINNER=("|" "/" "-" "\\")
    fi
}

repeat() { local s="" i; for ((i = 0; i < $2; i++)); do s+="$1"; done; printf '%s' "$s"; }

log() { [[ -n "$LOG_FILE" ]] && printf '[%(%Y-%m-%d %H:%M:%S)T] %s\n' -1 "$*" >>"$LOG_FILE" || true; }

fmt_duration() {
    local s=$1
    if (( s < 1 )); then printf '<1s'
    elif (( s < 60 )); then printf '%ds' "$s"
    else printf '%dm %02ds' $((s / 60)) $((s % 60)); fi
}

banner() {
    local rule; rule="$(repeat "$G_RULE" 66)"
    printf '\n'
    printf '  %s%s%s\n' "$C_BLUE" "$rule" "$C_RESET"
    printf '   %s%s%s  %s%s%s\n' "$C_BOLD" "${APP_NAME^^}" "$C_RESET" "$C_GRAY" "installer v$INSTALLER_VERSION" "$C_RESET"
    printf '   %sFirmware reverse-engineering and analysis workbench%s\n' "$C_DIM" "$C_RESET"
    printf '  %s%s%s\n' "$C_BLUE" "$rule" "$C_RESET"
}

section() {
    STEP_NO=$((STEP_NO + 1))
    printf '\n  %s[%d/%d]%s %s%s%s\n' "$C_CYAN" "$STEP_NO" "$STEP_TOTAL" "$C_RESET" "$C_BOLD" "$1" "$C_RESET"
    log "=== [$STEP_NO/$STEP_TOTAL] $1"
}

_line() { # glyph-color glyph label detail
    printf '    %s%s%s %-44s %s%s%s\n' "$1" "$2" "$C_RESET" "$3" "$C_GRAY" "${4:-}" "$C_RESET"
}
ok()   { _line "$C_GREEN"  "$G_OK"   "$1" "${2:-}"; log "OK    $1 ${2:-}"; }
skip() { _line "$C_GRAY"   "$G_SKIP" "$1" "${2:-}"; log "SKIP  $1 ${2:-}"; }
info() { _line "$C_BLUE"   "$G_INFO" "$1" "${2:-}"; log "INFO  $1 ${2:-}"; }
warn() {
    _line "$C_YELLOW" "$G_WARN" "$1" "${2:-}"
    WARNINGS+=("$1${2:+ ($2)}")
    log "WARN  $1 ${2:-}"
}
kv() { printf '   %s%-14s%s %s\n' "$C_GRAY" "$1" "$C_RESET" "$2"; }

die() {
    local msg="$1" hint="${2:-}"
    [[ $TTY -eq 1 ]] && { printf '\r\033[K'; tput cnorm 2>/dev/null || true; }
    log "FATAL $msg"
    printf '\n  %s%s Installation failed%s\n' "$C_RED$C_BOLD" "$G_FAIL" "$C_RESET" >&2
    printf '  %s%s%s %s\n' "$C_RED" "$G_BAR" "$C_RESET" "$msg" >&2
    [[ -n "$hint" ]] && printf '  %s%s%s %s\n' "$C_RED" "$G_BAR" "$C_RESET" "$hint" >&2
    [[ -n "$LOG_FILE" ]] && printf '  %s%s%s Full log: %s\n' "$C_RED" "$G_BAR" "$C_RESET" "$LOG_FILE" >&2
    printf '\n' >&2
    exit 1
}

# Runs a command (or shell function) with its output captured in the log, a
# spinner on a terminal, and a single status line when it finishes.
#   run_step [--soft] "Label" command [args...]
# With --soft, a failure is reported as a warning and the install continues.
run_step() {
    local soft=0
    [[ "$1" == "--soft" ]] && { soft=1; shift; }
    local label="$1"; shift
    local started=$SECONDS rc=0 mark=0

    [[ -n "$LOG_FILE" && -f "$LOG_FILE" ]] && mark=$(wc -l <"$LOG_FILE")
    log "----- $label"
    log "\$ $*"

    if (( TTY )); then
        ( "$@" ) >>"$LOG_FILE" 2>&1 </dev/null 9>&- &
        CHILD_PID=$!
        local i=0 n=${#SPINNER[@]}
        tput civis 2>/dev/null || true
        while kill -0 "$CHILD_PID" 2>/dev/null; do
            printf '\r    %s%s%s %s %s%s%s\033[K' "$C_CYAN" "${SPINNER[i % n]}" "$C_RESET" \
                "$label" "$C_GRAY" "$(fmt_duration $((SECONDS - started)))" "$C_RESET"
            i=$((i + 1))
            sleep 0.1
        done
        wait "$CHILD_PID" || rc=$?
        CHILD_PID=""
        printf '\r\033[K'
        tput cnorm 2>/dev/null || true
    else
        ( "$@" ) >>"$LOG_FILE" 2>&1 </dev/null 9>&- || rc=$?
    fi

    local took; took="$(fmt_duration $((SECONDS - started)))"
    if (( rc == 0 )); then
        ok "$label" "$took"
        return 0
    fi

    log "exit status $rc"
    if (( soft )); then
        warn "$label" "failed, see log"
        return 0
    fi
    _line "$C_RED" "$G_FAIL" "$label" "exit status $rc"
    {
        printf '\n      %sLast lines of output:%s\n' "$C_GRAY" "$C_RESET"
        tail -n +"$((mark + 1))" "$LOG_FILE" | grep -v '^\[.*\] \(-----\|\$ \|exit status\)' | tail -n 15 |
            sed "s/^/      ${C_GRAY}${G_BAR}${C_RESET} /"
    } >&2
    die "Step \"$label\" did not complete."
}

on_err() {
    local rc=$? line=$1
    [[ $BASHPID -eq $MAIN_PID ]] || return 0
    die "Unexpected error (exit status $rc) at line $line." "This is a bug in the installer. Please report it with the log file."
}

on_interrupt() {
    [[ -n "$CHILD_PID" ]] && kill "$CHILD_PID" 2>/dev/null || true
    [[ $TTY -eq 1 ]] && { printf '\r\033[K'; tput cnorm 2>/dev/null || true; }
    log "Interrupted by user"
    printf '\n  %s%s Installation interrupted.%s Run the installer again to resume; it is safe to re-run.\n\n' \
        "$C_YELLOW" "$G_WARN" "$C_RESET" >&2
    exit 130
}

on_exit() { [[ $TTY -eq 1 ]] && tput cnorm 2>/dev/null || true; }

# ============================================================================
#  Options
# ============================================================================

usage() {
    cat <<EOF
$APP_NAME installer v$INSTALLER_VERSION

Installs $APP_NAME and all of its dependencies on this host.

Usage: sudo $0 [options]

Installation
  --prefix DIR           Install directory                 (default: $PREFIX)
  --data-dir DIR         Project and analysis data          (default: $DATA_DIR)
  --source DIR           Install from this local checkout instead of cloning.
                         Default: the checkout this script is in, if any.
  --repo URL             Git repository to clone            (default: $REPO_URL)
  --ref REF              Branch or tag to install           (default: $REPO_REF)

Network
  --web-port PORT        Port nginx serves the web UI on    (default: $WEB_PORT)
  --api-port PORT        Local port for the API             (default: $API_PORT)

Database
  --db-name NAME         PostgreSQL database                (default: $DB_NAME)
  --db-user NAME         PostgreSQL role                    (default: $DB_USER)

Optional components
  --with-binwalk         Install Binwalk and the extractors it calls
  --with-rust            Build the Rust performance layer (installs a private
                         Rust $RUST_TOOLCHAIN toolchain under the install dir)
  --with-ghidra          Install Ghidra and a JDK 21 (needs the two options below)
  --ghidra-url URL       Ghidra release zip from
                         https://github.com/NationalSecurityAgency/ghidra/releases
  --ghidra-sha256 HASH   SHA-256 of that zip, from the release page
  --no-nginx             Do not configure nginx (the frontend is still built)
  --no-service           Do not install or start the API service

General
  -y, --yes              Do not ask for confirmation
  --no-color             Plain output (also honours NO_COLOR)
  -h, --help             Show this help
  -V, --version          Show the installer version

Examples
  sudo ./scripts/install.sh
  sudo ./scripts/install.sh --with-binwalk --web-port 80 -y
EOF
}

need_arg() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "Option $1 needs a value."; }

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --prefix)        need_arg "$@"; PREFIX="$2"; shift 2 ;;
            --data-dir)      need_arg "$@"; DATA_DIR="$2"; shift 2 ;;
            --source)        need_arg "$@"; SOURCE_DIR="$2"; shift 2 ;;
            --repo)          need_arg "$@"; REPO_URL="$2"; shift 2 ;;
            --ref)           need_arg "$@"; REPO_REF="$2"; shift 2 ;;
            --web-port)      need_arg "$@"; WEB_PORT="$2"; shift 2 ;;
            --api-port)      need_arg "$@"; API_PORT="$2"; shift 2 ;;
            --db-name)       need_arg "$@"; DB_NAME="$2"; shift 2 ;;
            --db-user)       need_arg "$@"; DB_USER="$2"; shift 2 ;;
            --with-binwalk)  WITH_BINWALK=1; shift ;;
            --with-ghidra)   WITH_GHIDRA=1; shift ;;
            --with-rust)     WITH_RUST=1; shift ;;
            --ghidra-url)    need_arg "$@"; GHIDRA_URL="$2"; shift 2 ;;
            --ghidra-sha256) need_arg "$@"; GHIDRA_SHA256="$2"; shift 2 ;;
            --no-nginx)      WITH_NGINX=0; shift ;;
            --no-service)    WITH_SERVICE=0; shift ;;
            -y|--yes)        ASSUME_YES=1; shift ;;
            --no-color)      COLOR_MODE="never"; shift ;;
            --color)         COLOR_MODE="always"; shift ;;
            -h|--help)       usage; exit 0 ;;
            -V|--version)    echo "$INSTALLER_VERSION"; exit 0 ;;
            *)               ui_init; die "Unknown option: $1" "Run with --help to see the available options." ;;
        esac
    done

    local p
    for p in "$WEB_PORT" "$API_PORT"; do
        [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 )) || die "Invalid port: $p"
    done
    [[ "$WEB_PORT" != "$API_PORT" ]] || die "--web-port and --api-port must differ."
    [[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "Invalid database name: $DB_NAME" "Use lowercase letters, digits and underscores."
    [[ "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "Invalid database role: $DB_USER" "Use lowercase letters, digits and underscores."
    [[ "$PREFIX" == /* && "$DATA_DIR" == /* ]] || die "--prefix and --data-dir must be absolute paths."
    if (( WITH_GHIDRA )); then
        [[ -n "$GHIDRA_URL" && -n "$GHIDRA_SHA256" ]] ||
            die "--with-ghidra needs --ghidra-url and --ghidra-sha256." "Both are on https://github.com/NationalSecurityAgency/ghidra/releases"
        [[ "$GHIDRA_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || die "--ghidra-sha256 must be a 64-character hex digest."
    fi

    APP_DIR="$PREFIX/app"
    VENV_DIR="$PREFIX/venv"
    ENV_FILE="$CONFIG_DIR/$SERVICE_NAME.env"
}

# ============================================================================
#  Helpers
# ============================================================================

have() { command -v "$1" >/dev/null 2>&1; }

version_ge() { # version_ge 3.12.1 3.12  ->  true
    [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}

as_user() { # as_user USER command...   (from /, so the user's lack of access to $PWD is harmless)
    local u="$1"; shift
    if have runuser; then (cd / && runuser -u "$u" -- "$@"); else (cd / && su -s /bin/sh "$u" -c "$(printf '%q ' "$@")"); fi
}

pg_psql() { as_user postgres psql -X -q -v ON_ERROR_STOP=1 "$@"; }

ensure_root() {
    (( EUID == 0 )) && return 0
    if have sudo && [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
        printf '  Administrator rights are needed. Re-running with sudo...\n'
        exec sudo --preserve-env=NO_COLOR,TERM bash "$SCRIPT_PATH" "$@"
    fi
    die "This installer must run as root." "Run it with sudo, for example: curl -fsSL <url> | sudo bash -s"
}

acquire_lock() {
    have flock || return 0
    local lock="/run/$SERVICE_NAME-install.lock"
    [[ -d /run && -w /run ]] || lock="/tmp/$SERVICE_NAME-install.lock"
    exec 9>"$lock"
    flock -n 9 || die "Another installation is already running." "Lock file: $lock"
}

init_log() {
    mkdir -p "$LOG_DIR"
    chmod 0750 "$LOG_DIR"
    LOG_FILE="$LOG_DIR/install-$(date +%Y%m%d-%H%M%S).log"
    : >"$LOG_FILE"
    chmod 0640 "$LOG_FILE"
    log "$APP_NAME installer v$INSTALLER_VERSION"
    log "Command line: $0 ${ORIGINAL_ARGS[*]:-}"
}

confirm() {
    (( ASSUME_YES )) && return 0
    local answer="" tty_in=""
    if [[ -t 0 ]]; then tty_in=/dev/stdin
    elif [[ -r /dev/tty ]] && (: </dev/tty) 2>/dev/null; then tty_in=/dev/tty
    else return 0; fi   # no terminal at all (CI, provisioning): proceed
    printf '\n  %sProceed with the installation?%s [Y/n] ' "$C_BOLD" "$C_RESET"
    read -r answer <"$tty_in" || true
    case "${answer,,}" in
        ""|y|yes) return 0 ;;
        *) printf '\n  Installation cancelled. Nothing was changed.\n\n'; exit 0 ;;
    esac
}

host_address() {
    local ip=""
    have hostname && ip="$(hostname -I 2>/dev/null | awk '{print $1}')" || true
    [[ -n "$ip" ]] || ip="localhost"
    printf '%s' "$ip"
}

port_in_use() {
    if have ss; then ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
    else (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; fi
}

# ============================================================================
#  Step 1: pre-flight checks
# ============================================================================

detect_platform() {
    [[ "$(uname -s)" == "Linux" ]] || die "Only Linux is supported (found $(uname -s))."
    ARCH="$(uname -m)"
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        OS_ID="$(. /etc/os-release && echo "${ID:-linux}")"
        OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-${NAME:-Linux}}")"
    else
        OS_ID="linux"; OS_NAME="Linux"
    fi

    if   have apt-get; then PM="apt"
    elif have dnf;     then PM="dnf"
    elif have pacman;  then PM="pacman"
    elif have zypper;  then PM="zypper"
    else die "No supported package manager found." "Supported: apt, dnf, pacman and zypper."; fi

    [[ -d /run/systemd/system ]] && HAS_SYSTEMD=1 || true
}

preflight() {
    section "Pre-flight checks"
    detect_platform
    ok "Operating system" "$OS_NAME ($ARCH)"
    ok "Package manager" "$PM"
    ok "Privileges" "root"
    if (( HAS_SYSTEMD )); then ok "Init system" "systemd"
    else warn "Init system" "no systemd; services will be started directly"; fi

    case "$ARCH" in
        x86_64|aarch64) ;;
        *) warn "CPU architecture" "$ARCH is untested; Python wheels may need compiling" ;;
    esac

    local mem_kb
    mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
    if (( mem_kb >= 2 * 1024 * 1024 )); then ok "Memory" "$((mem_kb / 1024)) MiB"
    else warn "Memory" "$((mem_kb / 1024)) MiB; 2 GiB or more is recommended"; fi

    local probe="$PREFIX" free_kb
    while [[ ! -d "$probe" ]]; do probe="$(dirname "$probe")"; done
    free_kb="$(df -Pk "$probe" | awk 'NR == 2 {print $4}')"
    if (( free_kb >= 3 * 1024 * 1024 )); then ok "Free disk space" "$((free_kb / 1024 / 1024)) GiB on $probe"
    else warn "Free disk space" "$((free_kb / 1024)) MiB on $probe; 3 GiB or more is recommended"; fi

    resolve_source
    ok "Source" "$SOURCE_DESC"

    if (( WITH_NGINX )) && port_in_use "$WEB_PORT" && ! grep -qs "$SERVICE_NAME" /etc/nginx/conf.d/$SERVICE_NAME.conf /etc/nginx/sites-enabled/$SERVICE_NAME 2>/dev/null; then
        warn "Web port $WEB_PORT" "already in use by another program"
    fi

    if have curl; then
        local target ok_all=1
        for target in https://pypi.org/simple/pip/ https://registry.npmjs.org/react; do
            curl -fsS -o /dev/null --max-time 10 "$target" 2>>"$LOG_FILE" || ok_all=0
        done
        if (( ok_all )); then ok "Network access" "PyPI and npm reachable"
        else warn "Network access" "PyPI or npm did not answer; the install may fail"; fi
    fi
}

resolve_source() {
    if [[ -z "$SOURCE_DIR" && -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
        local candidate
        candidate="$(cd "$(dirname "$SCRIPT_PATH")/.." 2>/dev/null && pwd || true)"
        if [[ -n "$candidate" && -f "$candidate/backend/pyproject.toml" && -f "$candidate/frontend/package.json" && "$candidate" != "$APP_DIR" ]]; then
            SOURCE_DIR="$candidate"
        fi
    fi

    if [[ -n "$SOURCE_DIR" ]]; then
        SOURCE_DIR="$(cd "$SOURCE_DIR" 2>/dev/null && pwd)" || die "Source directory not found: $SOURCE_DIR"
        [[ -f "$SOURCE_DIR/backend/pyproject.toml" && -f "$SOURCE_DIR/frontend/package.json" ]] ||
            die "$SOURCE_DIR is not a $APP_NAME checkout."
        SOURCE_KIND="local"
        # safe.directory: the checkout usually belongs to the user who ran sudo, not root.
        if have git && git -c safe.directory='*' -C "$SOURCE_DIR" rev-parse --git-dir >/dev/null 2>&1; then
            SOURCE_REV="$(git -c safe.directory='*' -C "$SOURCE_DIR" rev-parse --short HEAD 2>/dev/null || true)"
        fi
        SOURCE_DESC="local checkout $SOURCE_DIR${SOURCE_REV:+ @ $SOURCE_REV}"
    else
        SOURCE_KIND="git"
        SOURCE_DESC="$REPO_URL ($REPO_REF)"
    fi
}

show_plan() {
    printf '\n  %sInstallation plan%s\n' "$C_BOLD" "$C_RESET"
    kv "Install dir" "$PREFIX"
    kv "Data dir" "$DATA_DIR"
    kv "Config" "$ENV_FILE"
    kv "Database" "$DB_NAME (role $DB_USER) on local PostgreSQL"
    if (( WITH_NGINX )); then kv "Web UI" "nginx on port $WEB_PORT"; else kv "Web UI" "not served (--no-nginx)"; fi
    kv "API" "127.0.0.1:$API_PORT (proxied by nginx at /api)"
    local extras=()
    (( WITH_BINWALK )) && extras+=("Binwalk")
    (( WITH_GHIDRA )) && extras+=("Ghidra")
    (( WITH_RUST )) && extras+=("Rust performance layer")
    kv "Optional" "${extras[*]:-none (see --with-binwalk, --with-ghidra, --with-rust)}"
    kv "Log" "$LOG_FILE"
}

# ============================================================================
#  Step 2: system packages
# ============================================================================

pm_refresh() {
    case "$PM" in
        apt)    apt-get update -q ;;
        dnf)    dnf -y makecache ;;
        pacman) pacman -Sy --noconfirm ;;
        zypper) zypper --non-interactive --gpg-auto-import-keys refresh ;;
    esac
}

pm_install() {
    case "$PM" in
        apt)    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y -q --no-install-recommends \
                    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" ;;
        dnf)    dnf install -y "$@" ;;
        pacman) pacman -S --needed --noconfirm "$@" ;;
        zypper) zypper --non-interactive install --no-recommends "$@" ;;
    esac
}

pm_available() {
    case "$PM" in
        apt)    apt-cache show "$1" >/dev/null 2>&1 ;;
        dnf)    dnf -q info "$1" >/dev/null 2>&1 ;;
        pacman) pacman -Si "$1" >/dev/null 2>&1 ;;
        zypper) zypper --non-interactive info "$1" 2>/dev/null | grep -q '^Name' ;;
    esac
}

base_packages() {
    case "$PM" in
        apt)    echo "ca-certificates curl git rsync tar xz-utils unzip openssl procps build-essential pkg-config python3 python3-venv python3-dev postgresql postgresql-contrib" ;;
        dnf)    echo "ca-certificates curl git-core rsync tar xz unzip openssl procps-ng gcc gcc-c++ make pkgconf-pkg-config python3 python3-devel postgresql-server postgresql-contrib" ;;
        pacman) echo "ca-certificates curl git rsync tar xz unzip openssl procps-ng base-devel python postgresql" ;;
        zypper) echo "ca-certificates curl git rsync tar xz unzip openssl procps gcc gcc-c++ make pkg-config python3 python3-devel postgresql-server postgresql-contrib" ;;
    esac
    (( WITH_NGINX )) && echo "nginx"
    return 0
}

binwalk_packages() {
    case "$PM" in
        apt)    echo "binwalk squashfs-tools p7zip-full cpio" ;;
        dnf)    echo "binwalk squashfs-tools p7zip p7zip-plugins cpio" ;;
        pacman) echo "binwalk squashfs-tools 7zip cpio" ;;
        zypper) echo "binwalk squashfs 7zip cpio" ;;
    esac
}

jdk_package() {
    case "$PM" in
        apt)    echo "openjdk-21-jdk-headless" ;;
        dnf)    echo "java-21-openjdk-devel" ;;
        pacman) echo "jdk21-openjdk" ;;
        zypper) echo "java-21-openjdk-devel" ;;
    esac
}

install_optional_packages() { # installs each package on its own so one missing package does not block the rest
    local pkg failed=()
    for pkg in "$@"; do
        pm_install "$pkg" || failed+=("$pkg")
    done
    (( ${#failed[@]} == 0 )) || { echo "Not installed: ${failed[*]}"; return 1; }
}

system_packages() {
    section "System packages"
    run_step "Refreshing package index ($PM)" pm_refresh
    # shellcheck disable=SC2046
    run_step "Installing base packages" pm_install $(base_packages)
    if (( WITH_BINWALK )); then
        # shellcheck disable=SC2046
        run_step --soft "Installing Binwalk and extractors" install_optional_packages $(binwalk_packages)
    else
        skip "Binwalk" "not requested (--with-binwalk)"
    fi
    if (( WITH_GHIDRA )); then
        run_step "Installing JDK 21 for Ghidra" pm_install "$(jdk_package)"
    else
        skip "Ghidra" "not requested (--with-ghidra)"
    fi
}

# ============================================================================
#  Step 3: language runtimes
# ============================================================================

find_python() {
    local cand path ver
    for cand in python3.14 python3.13 python3.12 python3; do
        path="$(command -v "$cand" 2>/dev/null)" || continue
        ver="$("$path" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null)" || continue
        version_ge "$ver" "$MIN_PYTHON" || continue
        "$path" -c 'import venv, ensurepip' >/dev/null 2>&1 || continue
        PYTHON_BIN="$path"
        return 0
    done
    return 1
}

python_upgrade_candidates() {
    case "$PM" in
        apt)    echo "python3.13 python3.13-venv python3.13-dev|python3.12 python3.12-venv python3.12-dev" ;;
        dnf)    echo "python3.13 python3.13-devel|python3.12 python3.12-devel" ;;
        zypper) echo "python313 python313-devel|python312 python312-devel" ;;
        pacman) echo "python" ;;
    esac
}

install_newer_python() {
    local set first sets
    IFS='|' read -r -a sets <<<"$(python_upgrade_candidates)"
    for set in "${sets[@]}"; do
        read -r first _ <<<"$set"
        if pm_available "$first"; then
            # shellcheck disable=SC2086
            pm_install $set && return 0
        fi
    done
    if [[ "$PM" == "apt" && "$OS_ID" == "ubuntu" ]]; then
        echo "Adding the deadsnakes PPA for a newer Python"
        pm_install software-properties-common gnupg
        add-apt-repository -y ppa:deadsnakes/ppa
        apt-get update -q
        pm_install python3.12 python3.12-venv python3.12-dev && return 0
    fi
    return 1
}

install_node_runtime() {
    local arch tmp file target="$PREFIX/runtime/node"
    case "$ARCH" in
        x86_64)  arch="x64" ;;
        aarch64) arch="arm64" ;;
        armv7l)  arch="armv7l" ;;
        ppc64le) arch="ppc64le" ;;
        s390x)   arch="s390x" ;;
        *) echo "No official Node.js build for $ARCH"; return 1 ;;
    esac
    tmp="$(mktemp -d)"
    curl -fsSL --retry 3 -o "$tmp/SHASUMS256.txt" "$NODE_DIST/SHASUMS256.txt"
    file="$(grep -oE "node-v22\.[0-9]+\.[0-9]+-linux-${arch}\.tar\.xz" "$tmp/SHASUMS256.txt" | head -n1)"
    [[ -n "$file" ]] || { echo "No Node.js 22 build listed for linux-$arch"; return 1; }
    echo "Downloading $file"
    curl -fsSL --retry 3 -o "$tmp/$file" "$NODE_DIST/$file"
    (cd "$tmp" && grep " $file\$" SHASUMS256.txt | sha256sum -c -)
    rm -rf "$target.new"
    mkdir -p "$target.new"
    tar -xJf "$tmp/$file" -C "$target.new" --strip-components=1 --no-same-owner
    rm -rf "$target" "$tmp"
    mv "$target.new" "$target"
}

runtimes() {
    section "Language runtimes"

    if ! find_python; then
        run_step "Installing Python $MIN_PYTHON or newer" install_newer_python
        find_python || die "No Python $MIN_PYTHON or newer with venv support could be installed." \
            "$OS_NAME does not offer Python $MIN_PYTHON+. Install it (with the venv module) and re-run, or use Docker (see README.md)."
    fi
    local pyver
    pyver="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
    # Debian and Ubuntu ship venv and the headers for each Python version as separate packages.
    if [[ "$PM" == "apt" && "$PYTHON_BIN" == /usr/bin/* ]] && pm_available "python$pyver-venv"; then
        run_step --soft "Installing Python $pyver venv and headers" pm_install "python$pyver-venv" "python$pyver-dev"
    fi
    ok "Python" "$("$PYTHON_BIN" --version 2>&1 | awk '{print $2}') at $PYTHON_BIN"

    local node_ver=""
    if have node && have npm; then node_ver="$(node -p 'process.versions.node' 2>/dev/null || true)"; fi
    if [[ -n "$node_ver" ]] && version_ge "$node_ver" "$MIN_NODE"; then
        NODE_BIN_DIR="$(dirname "$(command -v node)")"
        ok "Node.js" "$node_ver at $NODE_BIN_DIR (system)"
    elif [[ -x "$PREFIX/runtime/node/bin/node" ]] &&
         version_ge "$("$PREFIX/runtime/node/bin/node" -p 'process.versions.node')" "$MIN_NODE"; then
        NODE_BIN_DIR="$PREFIX/runtime/node/bin"
        ok "Node.js" "$("$NODE_BIN_DIR/node" -p 'process.versions.node') (private runtime)"
    else
        [[ -n "$node_ver" ]] && info "System Node.js $node_ver is too old" "needs $MIN_NODE or newer"
        mkdir -p "$PREFIX/runtime"
        run_step "Installing private Node.js 22 runtime" install_node_runtime
        NODE_BIN_DIR="$PREFIX/runtime/node/bin"
        ok "Node.js" "$("$NODE_BIN_DIR/node" -p 'process.versions.node') at $NODE_BIN_DIR"
    fi
}

# ============================================================================
#  Step 4: application source
# ============================================================================

readonly RSYNC_EXCLUDES=(
    --exclude=.git/ --exclude=node_modules/ --exclude=.venv/ --exclude=__pycache__/
    --exclude=.pytest_cache/ --exclude=/frontend/dist/ --exclude=/frontend/.vendor-build/
    --exclude=/data/ --exclude=/backend/data/ --exclude=/backend/.env --exclude='*.part'
)

fetch_git_source() {
    local cache="$PREFIX/src"
    if [[ -d "$cache/.git" ]]; then
        git -C "$cache" remote set-url origin "$REPO_URL"
        git -C "$cache" fetch --depth 1 origin "$REPO_REF"
        git -C "$cache" checkout --force --detach FETCH_HEAD
        git -C "$cache" clean -fdx
    else
        rm -rf "$cache"
        git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$cache"
    fi
}

sync_source() {
    local from="$1"
    mkdir -p "$APP_DIR"
    rsync -a --delete "${RSYNC_EXCLUDES[@]}" "$from/" "$APP_DIR/"
    chown -R root:root "$APP_DIR"
    chmod -R u+rwX,go+rX,go-w "$APP_DIR"
}

create_service_user() {
    if ! getent group "$SERVICE_USER" >/dev/null; then
        groupadd --system "$SERVICE_USER"
    fi
    if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
        local nologin; nologin="$(command -v nologin || echo /usr/sbin/nologin)"
        useradd --system --gid "$SERVICE_USER" --home-dir "$DATA_DIR" --no-create-home \
            --shell "$nologin" --comment "$APP_NAME" "$SERVICE_USER"
    fi
    mkdir -p "$DATA_DIR" "$CONFIG_DIR" "$PREFIX/bin"
    chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
    chmod 0750 "$DATA_DIR"
    chmod 0755 "$CONFIG_DIR"
}

application_source() {
    section "Application source"
    mkdir -p "$PREFIX"
    chmod 0755 "$PREFIX"
    if [[ "$SOURCE_KIND" == "git" ]]; then
        run_step "Fetching $REPO_REF from $(basename "$REPO_URL" .git)" fetch_git_source
        SOURCE_REV="$(git -C "$PREFIX/src" rev-parse --short HEAD)"
        run_step "Copying application files" sync_source "$PREFIX/src"
    else
        run_step "Copying application files" sync_source "$SOURCE_DIR"
    fi
    printf '%s\n' "${SOURCE_REV:-unknown}" >"$PREFIX/.revision"
    ok "Revision" "${SOURCE_REV:-unknown (not a git checkout)}"
    run_step "Creating service account and directories" create_service_user
}

# ============================================================================
#  Step 5: PostgreSQL
# ============================================================================

pg_data_dir() {
    case "$PM" in
        pacman) echo "/var/lib/postgres/data" ;;
        *)      echo "/var/lib/pgsql/data" ;;
    esac
}

pg_bin() { # locate a PostgreSQL server binary that may live outside PATH
    local name="$1" found
    found="$(command -v "$name" 2>/dev/null || true)"
    [[ -n "$found" ]] || found="$(ls -1d /usr/lib/postgresql/*/bin/"$name" /usr/lib/postgresql*/bin/"$name" /usr/pgsql-*/bin/"$name" 2>/dev/null | sort -V | tail -n1 || true)"
    [[ -n "$found" ]] || return 1
    echo "$found"
}

pg_initialize() {
    [[ "$PM" == "apt" ]] && return 0      # Debian and Ubuntu create a cluster on install
    local dir; dir="$(pg_data_dir)"
    [[ -f "$dir/PG_VERSION" ]] && return 0
    if (( HAS_SYSTEMD )) && have postgresql-setup; then
        postgresql-setup --initdb
    else
        local initdb; initdb="$(pg_bin initdb)" || { echo "initdb not found"; return 1; }
        mkdir -p "$dir"; chown postgres:postgres "$dir"; chmod 0700 "$dir"
        as_user postgres "$initdb" -D "$dir" --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256
    fi
}

pg_start() {
    if (( HAS_SYSTEMD )); then
        systemctl enable --now postgresql
    elif [[ "$PM" == "apt" ]] && have pg_lsclusters; then
        local ver name status
        while read -r ver name _ status _; do
            [[ "$status" == online* ]] || pg_ctlcluster "$ver" "$name" start
        done < <(pg_lsclusters --no-header)
    else
        local pg_ctl dir; pg_ctl="$(pg_bin pg_ctl)"; dir="$(pg_data_dir)"
        as_user postgres "$pg_ctl" status -D "$dir" >/dev/null 2>&1 ||
            as_user postgres "$pg_ctl" start -w -D "$dir" -l "$dir/postgresql.log"
    fi
    local i
    for i in $(seq 1 30); do
        as_user postgres psql -X -tAc 'SELECT 1' >/dev/null 2>&1 && return 0
        sleep 1
    done
    echo "PostgreSQL did not accept connections within 30 seconds"
    return 1
}

read_existing_password() {
    [[ -r "$ENV_FILE" ]] || return 1
    local url
    url="$(grep -E '^FP_DATABASE_URL=' "$ENV_FILE" | tail -n1 | cut -d= -f2-)"
    [[ "$url" =~ ^postgresql\+asyncpg://${DB_USER}:([0-9a-f]+)@ ]] || return 1
    printf '%s' "${BASH_REMATCH[1]}"
}

configure_database() {
    local pw="$1"
    # Role and database. Names are validated in parse_args and the password is hex.
    if [[ "$(pg_psql -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" == "1" ]]; then
        pg_psql -c "ALTER ROLE \"$DB_USER\" WITH LOGIN PASSWORD '$pw'"
    else
        pg_psql -c "CREATE ROLE \"$DB_USER\" WITH LOGIN PASSWORD '$pw'"
    fi
    if [[ "$(pg_psql -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" != "1" ]]; then
        pg_psql -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\" ENCODING 'UTF8' TEMPLATE template0"
    fi
    pg_psql -c "ALTER DATABASE \"$DB_NAME\" OWNER TO \"$DB_USER\""
    # Global search needs pg_trgm. Create it as the superuser so the migration's
    # CREATE EXTENSION IF NOT EXISTS is a no-op on every PostgreSQL build.
    pg_psql -d "$DB_NAME" -c "CREATE EXTENSION IF NOT EXISTS pg_trgm"

    # Password logins from localhost for this role. Some distributions (Fedora,
    # RHEL) default to ident for TCP, which would refuse the service.
    local hba tmp
    hba="$(pg_psql -tAc 'SHOW hba_file')"
    tmp="$(mktemp)"
    {
        echo "# BEGIN $SERVICE_NAME (managed by the $APP_NAME installer)"
        printf 'host    %-20s %-20s 127.0.0.1/32    scram-sha-256\n' "$DB_NAME" "$DB_USER"
        printf 'host    %-20s %-20s ::1/128         scram-sha-256\n' "$DB_NAME" "$DB_USER"
        echo "# END $SERVICE_NAME"
        sed "/^# BEGIN $SERVICE_NAME/,/^# END $SERVICE_NAME/d" "$hba"
    } >"$tmp"
    cat "$tmp" >"$hba"      # keeps the file's owner and mode
    rm -f "$tmp"
    pg_psql -tAc 'SELECT pg_reload_conf()' >/dev/null

    PGPASSWORD="$pw" psql -X -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME" -tAc 'SELECT 1' >/dev/null
}

database() {
    section "PostgreSQL"
    run_step "Initializing database cluster" pg_initialize
    run_step "Starting PostgreSQL" pg_start

    local num
    num="$(pg_psql -tAc 'SHOW server_version_num')"
    (( num >= MIN_POSTGRES_NUM )) ||
        die "PostgreSQL $(pg_psql -tAc 'SHOW server_version') is too old." "$APP_NAME needs PostgreSQL 14 or newer."
    ok "PostgreSQL server" "$(pg_psql -tAc 'SHOW server_version' | awk '{print $1}')"

    local pw
    if pw="$(read_existing_password)"; then
        info "Reusing existing database credentials" "$ENV_FILE"
    else
        pw="$(openssl rand -hex 24)"
    fi
    run_step "Creating role, database and access rules" configure_database "$pw"
    DB_PASSWORD="$pw"
}

# ============================================================================
#  Step 6: configuration
# ============================================================================

write_config() {
    section "Configuration"
    local tmp; tmp="$(mktemp)"
    {
        echo "# $APP_NAME configuration, written by the installer on $(date -u '+%Y-%m-%d %H:%M UTC')."
        echo "# Every FP_* setting is listed in README.md. Restart the service after a change."
        echo "FP_DATABASE_URL=postgresql+asyncpg://$DB_USER:$DB_PASSWORD@127.0.0.1:5432/$DB_NAME"
        echo "FP_DATA_DIR=$DATA_DIR"
        (( WITH_GHIDRA )) && echo "FP_GHIDRA_INSTALL_DIR=$PREFIX/ghidra"
        # Keep any setting an administrator added by hand.
        if [[ -r "$ENV_FILE" ]]; then
            grep -vE '^(#|FP_DATABASE_URL=|FP_DATA_DIR=|FP_GHIDRA_INSTALL_DIR=|[[:space:]]*$)' "$ENV_FILE" || true
        fi
    } >"$tmp"
    install -m 0640 -o root -g "$SERVICE_USER" "$tmp" "$ENV_FILE"
    rm -f "$tmp"
    ok "Environment file" "$ENV_FILE"

    # The backend also reads .env from its working directory; point it at the same file
    # so running uvicorn by hand uses the installed configuration.
    ln -sfn "$ENV_FILE" "$APP_DIR/backend/.env"
    ok "Backend .env link" "$APP_DIR/backend/.env"

    cat >"$PREFIX/bin/$SERVICE_NAME-api" <<EOF
#!/usr/bin/env bash
# Starts the $APP_NAME API in the foreground. Generated by the installer.
set -euo pipefail
set -a
. "$ENV_FILE"
set +a
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME="$DATA_DIR"
cd "$APP_DIR/backend"
exec "$VENV_DIR/bin/uvicorn" app.main:create_app --factory --host 127.0.0.1 --port "$API_PORT" --proxy-headers "\$@"
EOF
    chmod 0755 "$PREFIX/bin/$SERVICE_NAME-api"
    ok "API launcher" "$PREFIX/bin/$SERVICE_NAME-api"
}

# ============================================================================
#  Step 7: backend
# ============================================================================

create_venv() {
    if [[ -x "$VENV_DIR/bin/python" ]]; then
        local have_ver want_ver
        have_ver="$("$VENV_DIR/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true)"
        want_ver="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
        if [[ "$have_ver" == "$want_ver" ]]; then
            echo "Keeping existing virtual environment (Python $have_ver)"
            return 0
        fi
        echo "Recreating virtual environment (Python $have_ver -> $want_ver)"
        rm -rf "$VENV_DIR"
    fi
    "$PYTHON_BIN" -m venv "$VENV_DIR"
}

pip_install() {
    export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PIP_PROGRESS_BAR=off
    "$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel
    "$VENV_DIR/bin/python" -m pip install --requirement "$APP_DIR/backend/requirements.txt"
}

verify_backend() {
    cd "$APP_DIR/backend"
    PYTHONDONTWRITEBYTECODE=1 "$VENV_DIR/bin/python" - <<'PY'
import importlib
for name in ("app.main", "fastapi", "sqlalchemy", "asyncpg", "alembic", "lief", "capstone", "elftools", "yara", "numpy"):
    importlib.import_module(name)
print("all backend modules import")
PY
}

rust_env() { # a toolchain private to this install, so the host's own Rust setup is left alone
    export RUSTUP_HOME="$PREFIX/rust/rustup" CARGO_HOME="$PREFIX/rust/cargo"
    export PATH="$CARGO_HOME/bin:$PATH"
}

install_rust_toolchain() {
    rust_env
    if [[ -x "$CARGO_HOME/bin/rustup" ]]; then
        rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal
        rustup default "$RUST_TOOLCHAIN"
    else
        curl --proto '=https' --tlsv1.2 -fsSL --retry 3 https://sh.rustup.rs |
            sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$RUST_TOOLCHAIN"
    fi
    cargo --version
}

build_native() { # builds backend/native into a wheel and installs it into the venv
    rust_env
    export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PIP_PROGRESS_BAR=off
    have cargo || { echo "No Rust toolchain"; return 1; }
    local tmp; tmp="$(mktemp -d)"
    "$VENV_DIR/bin/python" -m pip install --requirement "$APP_DIR/backend/native/requirements-build.txt"
    CARGO_TARGET_DIR="$tmp/target" "$VENV_DIR/bin/maturin" build --release --locked --compatibility linux \
        --interpreter "$VENV_DIR/bin/python" --manifest-path "$APP_DIR/backend/native/Cargo.toml" --out "$tmp/wheels"
    "$VENV_DIR/bin/python" -m pip install --force-reinstall --no-deps "$tmp"/wheels/fp_native-*.whl
    rm -rf "$tmp"
    cd "$APP_DIR/backend"
    "$VENV_DIR/bin/python" -c 'from app import native; assert native.available(), native.reason; print("fp_native", native.ext.__version__)'
}

native_status() { # prints the fp_native version, or nothing when it does not load
    (cd "$APP_DIR/backend" && "$VENV_DIR/bin/python" -c 'from app import native; print(native.ext.__version__ if native.available() else "")' 2>/dev/null) || true
}

backend() {
    section "Backend"
    run_step "Creating Python virtual environment" create_venv
    run_step "Installing Python dependencies" pip_install
    run_step "Verifying backend imports" verify_backend
    if (( WITH_RUST )); then
        run_step --soft "Installing Rust $RUST_TOOLCHAIN toolchain" install_rust_toolchain
        run_step --soft "Building the Rust performance layer" build_native
    fi
    local native_ver; native_ver="$(native_status)"
    if [[ -n "$native_ver" ]]; then ok "Rust performance layer" "fp_native $native_ver"
    elif (( WITH_RUST )); then warn "Rust performance layer" "not loaded; the Python implementations are used"
    else skip "Rust performance layer" "not requested (--with-rust); the Python implementations are used"; fi
    ok "Dependencies" "$("$VENV_DIR/bin/python" -m pip list --format=freeze 2>/dev/null | wc -l | tr -d ' ') packages in $VENV_DIR"
}

# ============================================================================
#  Step 8: frontend
# ============================================================================

npm_env() {
    export PATH="$NODE_BIN_DIR:$PATH"
    export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false npm_config_loglevel=warn
    export npm_config_cache="$PREFIX/.cache/npm"
}

npm_ci()    { npm_env; cd "$APP_DIR/frontend"; npm ci; }
npm_build() { npm_env; cd "$APP_DIR/frontend"; npm run build; test -f dist/index.html; }

frontend() {
    section "Frontend"
    run_step "Installing npm packages" npm_ci
    run_step "Building production bundle" npm_build
    ok "Static files" "$APP_DIR/frontend/dist ($(du -sh "$APP_DIR/frontend/dist" | cut -f1))"
}

# ============================================================================
#  Step 9: optional tools
# ============================================================================

install_ghidra() {
    local tmp; tmp="$(mktemp -d)"
    curl -fsSL --retry 3 -o "$tmp/ghidra.zip" "$GHIDRA_URL"
    echo "$GHIDRA_SHA256  $tmp/ghidra.zip" | sha256sum -c -
    unzip -q "$tmp/ghidra.zip" -d "$tmp/unpacked"
    local top; top="$(find "$tmp/unpacked" -mindepth 1 -maxdepth 1 -type d -name 'ghidra_*' | head -n1)"
    [[ -n "$top" && -x "$top/support/analyzeHeadless" ]] || { echo "The zip does not look like a Ghidra release"; return 1; }
    rm -rf "$PREFIX/ghidra"
    mv "$top" "$PREFIX/ghidra"
    chown -R root:root "$PREFIX/ghidra"
    rm -rf "$tmp"
}

optional_tools() {
    section "Analysis tools"
    if (( WITH_GHIDRA )); then
        run_step "Downloading and verifying Ghidra" install_ghidra
    fi
    local tool
    local tools=(binwalk 7z unsquashfs)
    (( WITH_GHIDRA )) && tools+=(java)
    for tool in "${tools[@]}"; do
        if have "$tool"; then ok "${tool}" "$(command -v "$tool")"
        else skip "${tool}" "not installed"; fi
    done
    if [[ -x "$PREFIX/ghidra/support/analyzeHeadless" ]]; then ok "Ghidra" "$PREFIX/ghidra"
    else skip "Ghidra" "not installed; decompiled code is unavailable"; fi
}

# ============================================================================
#  Step 10: services
# ============================================================================

write_systemd_unit() {
    cat >"/etc/systemd/system/$SERVICE_NAME.service" <<EOF
# Managed by the $APP_NAME installer. Local changes belong in a drop-in:
#   systemctl edit $SERVICE_NAME
[Unit]
Description=$APP_NAME API
Documentation=https://github.com/iant89/Firmware-Playground
After=network-online.target postgresql.service
Wants=network-online.target postgresql.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$APP_DIR/backend
EnvironmentFile=$ENV_FILE
Environment=PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ExecStart=$VENV_DIR/bin/uvicorn app.main:create_app --factory --host 127.0.0.1 --port $API_PORT --proxy-headers
Restart=on-failure
RestartSec=5
TimeoutStopSec=30

# Firmware is hostile input; extractors and analyzers also run with their own limits.
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME.service"
    systemctl restart "$SERVICE_NAME.service"
}

start_api_direct() {
    local pidfile="/run/$SERVICE_NAME-api.pid"
    if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        kill "$(cat "$pidfile")"
        sleep 2
    fi
    touch "$LOG_DIR/api.log"
    chown "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR/api.log"
    # A clean environment, as systemd would give it, so nothing of root's (HOME, ~/.postgresql) leaks in.
    local clean_env=(env -i "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" "HOME=$DATA_DIR" "LANG=C.UTF-8")
    if have setpriv; then
        setsid "${clean_env[@]}" setpriv --reuid="$SERVICE_USER" --regid="$SERVICE_USER" --init-groups \
            "$PREFIX/bin/$SERVICE_NAME-api" >>"$LOG_DIR/api.log" 2>&1 </dev/null &
    else
        setsid "${clean_env[@]}" runuser -u "$SERVICE_USER" -- "$PREFIX/bin/$SERVICE_NAME-api" >>"$LOG_DIR/api.log" 2>&1 </dev/null &
    fi
    echo $! >"$pidfile"
}

api_alive() {
    if (( HAS_SYSTEMD )); then
        ! systemctl is-failed --quiet "$SERVICE_NAME"
    else
        kill -0 "$(cat "/run/$SERVICE_NAME-api.pid" 2>/dev/null)" 2>/dev/null
    fi
}

wait_api() {
    local deadline=$((SECONDS + 90)) healthy=0
    while (( SECONDS < deadline )); do
        if curl -fsS -o /dev/null --max-time 3 "http://127.0.0.1:$API_PORT/api/health"; then healthy=1; break; fi
        api_alive || { echo "The API process exited during startup."; break; }
        sleep 1
    done
    (( healthy )) || {
        echo "The API did not answer on /api/health."
        if (( HAS_SYSTEMD )); then journalctl -u "$SERVICE_NAME" -n 40 --no-pager 2>/dev/null || true
        else tail -n 40 "$LOG_DIR/api.log" 2>/dev/null || true; fi
        return 1
    }
}

detect_nginx_user() {
    NGINX_USER="$(awk '$1 == "user" {gsub(";", "", $2); print $2; exit}' /etc/nginx/nginx.conf 2>/dev/null || true)"
    if [[ -z "$NGINX_USER" ]]; then
        local u; for u in www-data nginx http wwwrun; do id -u "$u" >/dev/null 2>&1 && { NGINX_USER="$u"; break; }; done
    fi
}

nginx_site_path() {
    if [[ -d /etc/nginx/sites-available ]]; then echo "/etc/nginx/sites-available/$SERVICE_NAME"
    else echo "/etc/nginx/conf.d/$SERVICE_NAME.conf"; fi
}

configure_nginx() {
    local site; site="$(nginx_site_path)"
    mkdir -p "$(dirname "$site")"
    # Listen on IPv6 too, unless the kernel has it switched off (nginx -t fails on [::] then).
    local listen6=""
    [[ -e /proc/net/if_inet6 ]] && listen6="listen [::]:$WEB_PORT;"
    cat >"$site" <<EOF
# $APP_NAME web UI and API proxy. Managed by the installer; re-running it overwrites this file.
upstream ${SERVICE_NAME//-/_}_api {
    server 127.0.0.1:$API_PORT;
    keepalive 16;
}

server {
    listen $WEB_PORT;
    $listen6
    server_name _;

    root $APP_DIR/frontend/dist;
    index index.html;

    # Firmware uploads stream straight through to the API; the API enforces its own size limit.
    client_max_body_size 0;

    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy same-origin always;

    location /api/ {
        proxy_pass http://${SERVICE_NAME//-/_}_api;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
    }

    location /ws/ {
        proxy_pass http://${SERVICE_NAME//-/_}_api;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_read_timeout 3600s;
    }

    location /assets/ {
        expires 1y;
        add_header Cache-Control "public, immutable";
        try_files \$uri =404;
    }

    location / {
        try_files \$uri /index.html;
    }
}
EOF
    if [[ -d /etc/nginx/sites-enabled ]]; then
        ln -sfn "$site" "/etc/nginx/sites-enabled/$SERVICE_NAME"
    fi

    # SELinux: let nginx read the bundle and connect to the API.
    if have getenforce && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]; then
        have setsebool && setsebool -P httpd_can_network_connect 1
        have chcon && chcon -R -t httpd_sys_content_t "$APP_DIR/frontend/dist"
    fi

    # On hosts with IPv6 switched off, the stock Debian/Ubuntu default site cannot bind
    # [::]:80 and nginx refuses to start at all. Disable just that one line.
    local default_site=/etc/nginx/sites-enabled/default
    if [[ ! -e /proc/net/if_inet6 && -f "$default_site" ]] && grep -qE '^\s*listen \[::\]:80 default_server;' "$default_site"; then
        echo "IPv6 is unavailable: commenting out 'listen [::]:80' in $default_site"
        # Edit the symlink's target (sites-available), so the backup is not loaded as a site.
        sed -i.fp-backup -E 's/^(\s*)(listen \[::\]:80 default_server;)/\1# \2  # disabled by the Firmware Playground installer (no IPv6)/' \
            "$(readlink -f "$default_site")"
    fi

    nginx -t
    if (( HAS_SYSTEMD )); then
        systemctl enable nginx
        systemctl reload-or-restart nginx
    elif pgrep -x nginx >/dev/null; then
        nginx -s reload
    else
        nginx
    fi
}

services() {
    section "Services"
    if (( ! WITH_SERVICE )); then
        skip "API service" "not requested (--no-service)"
    elif (( HAS_SYSTEMD )); then
        run_step "Installing systemd unit $SERVICE_NAME" write_systemd_unit
    else
        run_step "Starting API (no systemd)" start_api_direct
        warn "API is not supervised" "it will not restart after a reboot"
    fi

    if (( WITH_SERVICE )); then
        run_step "Waiting for the API and database migrations" wait_api
    fi

    if (( WITH_NGINX )); then
        detect_nginx_user
        run_step "Configuring nginx on port $WEB_PORT" configure_nginx
        if (( WITH_SERVICE )); then
            run_step "Checking web UI end to end" \
                bash -c "curl -fsS -o /dev/null http://127.0.0.1:$WEB_PORT/ && curl -fsS http://127.0.0.1:$WEB_PORT/api/health"
        fi
    else
        skip "nginx" "not requested (--no-nginx)"
    fi
}

# ============================================================================
#  Summary
# ============================================================================

summary() {
    local took rule host
    took="$(fmt_duration $((SECONDS - START_TIME)))"
    rule="$(repeat "$G_RULE" 66)"
    host="$(host_address)"
    log "Installation finished in $took"

    printf '\n  %s%s%s\n' "$C_GREEN" "$rule" "$C_RESET"
    printf '   %s%s %s is installed%s  %s(%s)%s\n' "$C_GREEN$C_BOLD" "$G_OK" "$APP_NAME" "$C_RESET" "$C_GRAY" "$took" "$C_RESET"
    printf '  %s%s%s\n\n' "$C_GREEN" "$rule" "$C_RESET"

    if (( WITH_NGINX )); then
        local url="http://$host"; [[ "$WEB_PORT" == "80" ]] || url+=":$WEB_PORT"
        kv "Web UI" "$C_BOLD$url$C_RESET"
    fi
    kv "API" "http://127.0.0.1:$API_PORT/api  (local only)"
    kv "Revision" "$(cat "$PREFIX/.revision" 2>/dev/null || echo unknown)"
    kv "Install dir" "$PREFIX"
    kv "Data dir" "$DATA_DIR"
    kv "Config" "$ENV_FILE"
    kv "Database" "$DB_NAME on 127.0.0.1:5432 (role $DB_USER)"
    kv "Install log" "$LOG_FILE"

    printf '\n  %sNext steps%s\n' "$C_BOLD" "$C_RESET"
    if (( WITH_SERVICE && HAS_SYSTEMD )); then
        printf '   %s%s%s Service status    %ssystemctl status %s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "$SERVICE_NAME" "$C_RESET"
        printf '   %s%s%s Follow API logs   %sjournalctl -u %s -f%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "$SERVICE_NAME" "$C_RESET"
    elif (( WITH_SERVICE )); then
        printf '   %s%s%s API log           %s%s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "$LOG_DIR/api.log" "$C_RESET"
        printf '   %s%s%s Start after boot  %s%s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "re-run this installer, or: sudo -u $SERVICE_USER $PREFIX/bin/$SERVICE_NAME-api" "$C_RESET"
    else
        printf '   %s%s%s Start the API     %s%s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "sudo -u $SERVICE_USER $PREFIX/bin/$SERVICE_NAME-api" "$C_RESET"
    fi
    printf '   %s%s%s Change settings   %s%s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "$ENV_FILE" "$C_RESET"
    printf '   %s%s%s Upgrade           %s%s%s\n' "$C_CYAN" "$G_ARROW" "$C_RESET" "$C_DIM" "re-run this installer (data and credentials are kept)" "$C_RESET"

    if (( ${#WARNINGS[@]} )); then
        printf '\n  %s%s %d warning(s)%s\n' "$C_YELLOW" "$G_WARN" "${#WARNINGS[@]}" "$C_RESET"
        local w; for w in "${WARNINGS[@]}"; do printf '   %s%s%s %s\n' "$C_YELLOW" "$G_INFO" "$C_RESET" "$w"; done
    fi
    printf '\n'
}

# ============================================================================
#  Main
# ============================================================================

main() {
    ORIGINAL_ARGS=("$@")
    ui_init
    parse_args "$@"
    ensure_root "$@"
    trap 'on_err $LINENO' ERR
    trap on_interrupt INT TERM
    trap on_exit EXIT
    acquire_lock
    init_log

    banner
    preflight
    show_plan
    confirm

    system_packages
    runtimes
    application_source
    database
    write_config
    backend
    frontend
    optional_tools
    services
    summary
}

main "$@"
