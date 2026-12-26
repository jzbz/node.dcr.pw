#!/usr/bin/env bash
#
# dcroxide + Arti Tor Node Installation Script
# Builds dcroxide and Arti from source and configures both as hardened systemd
# services, serving Decred peers over both clearnet (IPv4/IPv6) and Tor (v3 .onion).
#
# Usage:
#   curl -fsSL https://node.dcr.pw/dcroxide.sh | sudo bash     # as a non-root user
#   curl -fsSL https://node.dcr.pw/dcroxide.sh | bash          # as root (no sudo needed)
#
# Minimal images (LXC/Docker) often ship without curl or sudo. As root:
#   apt-get update && apt-get install -y curl                  # then run the root line above
#   wget -qO- https://node.dcr.pw/dcroxide.sh | bash           # or skip curl entirely
# sudo is installed by the script itself when it is missing.
#
# Note: dcroxide (https://github.com/jzbz/dcroxide) is beta software (not yet
# independently audited). Release builds abort on panic (so systemd supervision
# is required) and use their own on-disk format at /var/lib/dcroxide (cannot
# reuse a dcrd data dir).
#
# Optional environment overrides (pass after `sudo env`, or inline as root —
# putting VAR=value before `curl` sets it only for curl, and sudo resets env:
#   curl -fsSL https://node.dcr.pw/dcroxide.sh | sudo env DCROXIDE_REF=<commit> bash):
#   DCROXIDE_REF=master           Git branch, tag, or full commit SHA to build
#   DCROXIDE_REPO=...             Override git repository URL for dcroxide
#   DCROXIDE_SKIP_VERIFY=1        Skip SSH commit signature verification (NOT recommended)
#   ARTI_VERSION=2.9.0            Arti crates.io version to build (or "latest")
#   ARTI_SOCKS_PORT=9150          Local loopback SOCKS5 port for Arti (127.0.0.1:<port>)
#   DCROXIDE_EXTERNAL_IP=...      Comma- or space-separated public clearnet IP(s) to advertise
#   DCROXIDE_BAN_DURATION=1s      Host ban duration in dcroxide.conf (short by default so one
#                                 malformed Tor frame cannot ban 127.0.0.1 for 24h)
#   DCROXIDE_MAX_SAME_IP=32       Max concurrent connections per IP in dcroxide.conf (raised from
#                                 default 5 so inbound Arti onion peers on 127.0.0.1 aren't capped)
#   DCROXIDE_MEMORY_MAX=...       Optional systemd MemoryMax= cap for dcroxide (e.g. 6G)
#   DCROXIDE_SKIP_REBUILD=1       Skip rebuilding dcroxide when that commit is already installed
#   DCROXIDE_FORCE_REBUILD=1      Force a fresh rebuild of both dcroxide and arti
#   DCROXIDE_ALLOW_DOWNGRADE=1    Allow rolling back when tracking the default master branch
#   DCROXIDE_SKIP_SPACE_CHECK=1   Skip the free-disk-space preflight check

set -Eeuo pipefail

export LC_ALL=C

# --- Configuration ---
readonly DCROXIDE_USER="dcroxide"
readonly DCROXIDE_HOME="/var/lib/dcroxide"
readonly DCROXIDE_CONF="${DCROXIDE_HOME}/dcroxide.conf"
readonly DCROXIDE_CONF_MARKER="; Managed by dcroxide.sh"

readonly ARTI_USER="arti"
readonly ARTI_HOME="/var/lib/arti"
readonly ARTI_CACHE="/var/cache/arti"
readonly ARTI_CONF_DIR="/etc/arti"
readonly ARTI_CONF="${ARTI_CONF_DIR}/arti.toml"
readonly ARTI_CONF_MARKER="# Managed by dcroxide.sh"
readonly ARTI_HS_NICKNAME="dcroxide"

readonly P2P_PORT="9108"
readonly LOG_FILE="/var/log/dcroxide_setup.log"
readonly BIN_DIR="/usr/local/bin"

readonly DEFAULT_DCROXIDE_REPO="https://github.com/jzbz/dcroxide.git"
readonly DEFAULT_DCROXIDE_REF="master"
readonly DEFAULT_ARTI_VERSION="2.9.0"
readonly DEFAULT_ARTI_SOCKS_PORT="9150"
readonly DEFAULT_BAN_DURATION="1s"
readonly DEFAULT_MAX_SAME_IP="32"

# Pinned SSH commit-signing key fingerprint for jzbz/dcroxide. The public key
# is embedded below and re-verified against this fingerprint at runtime.
readonly DCROXIDE_SIGNER_FPR="SHA256:8wZ4zcZPqtTamgB5/KKoDlcs3oW0kbo6NshvUpRuvcU"

# Unprivileged build account and persistent build cache for incremental upgrades.
readonly BUILD_USER="dcroxide-build"
readonly RUST_HOME="/opt/rust"
readonly RUSTUP_HOME="${RUST_HOME}/rustup"
readonly CARGO_HOME="${RUST_HOME}/cargo"
readonly RUSTUP_VERSION="1.29.3"
readonly RUSTUP_SHA256_AMD64="b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55"
readonly RUSTUP_SHA256_ARM64="9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282"

readonly BUILD_CACHE="/var/cache/dcroxide-build"
readonly BUILD_HOME="${BUILD_CACHE}/home"
readonly SRC_DIR="${BUILD_HOME}/dcroxide-src"
readonly DCROXIDE_TARGET_DIR="${BUILD_HOME}/target-dcroxide"
readonly ARTI_TARGET_DIR="${BUILD_HOME}/target-arti"
readonly ARTI_STAGE_DIR="${BUILD_HOME}/arti-root"
readonly ALLOWED_SIGNERS_FILE="${BUILD_CACHE}/.allowed_signers"
readonly STAMP_FILE="${BUILD_CACHE}/installed-dcroxide.stamp"

# Arti features: rustls-ring + static-sqlite avoid system OpenSSL/SQLite dev
# packages while onion-service-service enables v3 onion hosting and `arti hss`.
readonly ARTI_FEATURES="tokio,rustls-ring,static-sqlite,dns-proxy,harden,compression,bridge-client,pt-client,onion-service-client,onion-service-service,vanguards"

# Total footprint the mainnet chain needs (~28 GiB with existsaddrindex on).
# Data already in $DCROXIDE_HOME counts toward it, so a synced node only needs
# MIN_FREE_GB of headroom.
readonly MIN_DISK_GB=32
readonly MIN_FREE_GB=6
readonly MIN_BUILD_FREE_GB=5
readonly MIN_RUST_FREE_GB=2

# Runtime configuration (resolved from environment overrides).
DCROXIDE_REPO_URL="${DCROXIDE_REPO:-$DEFAULT_DCROXIDE_REPO}"
DCROXIDE_GIT_REF="${DCROXIDE_REF:-$DEFAULT_DCROXIDE_REF}"
ARTI_VER="${ARTI_VERSION:-$DEFAULT_ARTI_VERSION}"
SOCKS_PORT="${ARTI_SOCKS_PORT:-$DEFAULT_ARTI_SOCKS_PORT}"
BAN_DURATION="${DCROXIDE_BAN_DURATION:-$DEFAULT_BAN_DURATION}"
MAX_SAME_IP="${DCROXIDE_MAX_SAME_IP:-$DEFAULT_MAX_SAME_IP}"

# Populated at runtime.
TMP_DIR=""
STAGE_DIR=""
APT_UPDATED=0
PACMAN_UPDATED=0
TOOLCHAIN_READY=0
RUST_TARGET=""
RUSTUP_SHA256=""
CARGO_JOBS=""
DCROXIDE_COMMIT=""
DCROXIDE_COMMIT_TS=""
DCROXIDE_SHORT_REV=""
ONION_ADDR=""
CLEARNET_EXTERNAL_IPS=()
STAGED_DCROXIDE_BINS=()
STAGED_ARTI_BIN=""

# Set to 1 when binaries, configs, or systemd units actually change, so no-op
# reruns don't needlessly bounce healthy services.
NEEDS_DCROXIDE_RESTART=0
NEEDS_ARTI_RESTART=0
# Set to 1 while this run has a previously running service stopped, so a
# failure in that window can bring it back up instead of leaving it offline.
STOPPED_DCROXIDE=0
STOPPED_ARTI=0
# Cached result of container systemd-sandboxing probe.
SANDBOX_PROBED=0
USE_NS_SANDBOX=1
USE_PROC_SANDBOX=1
SANDBOX_WARNING=""

dcroxide_allowed_signers() {
    # Pinned SSH signing key for jzbz/dcroxide (fingerprint $DCROXIDE_SIGNER_FPR).
    # Re-checked at runtime via `ssh-keygen -lf` before verifying commits.
    cat <<'SIGNERS_EOF'
jz@jz.bz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDlDsc53uiYi5ri8ZjfdeATGy4w1cK20u+0wdrcS5FmJ
SIGNERS_EOF
}

# --- Logging & Error Handling ---
append_log() {
    dd of="$LOG_FILE" oflag=append,nofollow conv=notrunc status=none
}

log_message() {
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') - $1"
    printf '%s\n' "$line"
    printf '%s\n' "$line" | append_log
}

redact_url() {
    local url="$1"
    if [[ "$url" =~ ^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]+@(.*)$ ]]; then
        printf '%s***@%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    else
        printf '%s' "$url"
    fi
}

die() {
    log_message "ERROR: $1"
    exit 1
}

# Breadcrumbs for plain `set -e` failures that don't go through die().
# (`set -E` above makes this trap fire inside functions too.)
on_error() {
    trap - ERR  # avoid any chance of recursion while logging
    log_message "ERROR: '${3}' failed (exit ${1}) at line ${2}."
}
trap 'on_error "$?" "$LINENO" "$BASH_COMMAND"' ERR

cleanup() {
    # Cleanup is best-effort: don't let a failing log write abort service
    # recovery or temp-file removal.
    set +e
    trap - ERR

    rm -f \
        "${BIN_DIR}/.dcroxide.new" \
        "${BIN_DIR}/.addblock.new" \
        "${BIN_DIR}/.promptsecret.new" \
        "${BIN_DIR}/.gencerts.new" \
        "${BIN_DIR}/.arti.new" \
        "${BIN_DIR}/.dcroxide-status.sh.new" \
        "${ARTI_CONF_DIR}/.arti.toml.new" \
        "${DCROXIDE_HOME}/.dcroxide.conf.new" \
        "/etc/systemd/system/.arti.service.new" \
        "/etc/systemd/system/.dcroxide.service.new" \
        "$ALLOWED_SIGNERS_FILE" \
        "${STAMP_FILE}.new" \
        "${BUILD_CACHE}/rustup-init" \
        2>/dev/null || true

    if [ -n "${STAGE_DIR:-}" ] && [ -d "$STAGE_DIR" ]; then
        rm -rf "$STAGE_DIR" 2>/dev/null || true
    fi

    # A failure or signal after a service was stopped must not leave it offline.
    # start_or_restart_unit clears STOPPED_* before restarting, so if it is still
    # 1 here we aborted early (checking $? is unreliable on SIGINT/SIGTERM/SIGHUP).
    if [ "$STOPPED_ARTI" -eq 1 ]; then
        log_message "Setup aborted while arti was stopped; starting it again..." || true
        if systemctl start arti.service >/dev/null 2>&1; then
            log_message "arti service is running again." || true
        else
            log_message "Warning: could not restart arti. Inspect with: journalctl -u arti -e" || true
        fi
    fi
    if [ "$STOPPED_DCROXIDE" -eq 1 ]; then
        log_message "Setup aborted while dcroxide was stopped; starting it again..." || true
        if systemctl start dcroxide.service >/dev/null 2>&1; then
            log_message "dcroxide service is running again." || true
        else
            log_message "Warning: could not restart dcroxide. Inspect with: journalctl -u dcroxide -e" || true
        fi
    fi

    if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
        log_message "Cleaning up temporary directory: $TMP_DIR" || true
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

# --- Preflight & Validation ---
require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "This script must be run as root: use 'sudo bash' or a root shell." >&2
        exit 1
    fi
}

require_systemd() {
    if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
        die "This installer requires a systemd-based system."
    fi
}

is_valid_port() {
    [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 ))
}

validate_inputs() {
    local val
    for val in "$DCROXIDE_REPO_URL" "$DCROXIDE_GIT_REF" "$ARTI_VER" "$SOCKS_PORT" "$BAN_DURATION" "$MAX_SAME_IP" "${DCROXIDE_EXTERNAL_IP:-}" "${DCROXIDE_MEMORY_MAX:-}"; do
        if [[ "$val" == *[[:cntrl:]]* ]]; then
            die "Environment overrides must not contain control characters or newlines."
        fi
    done

    [[ "$DCROXIDE_REPO_URL" =~ ^https://[^[:space:]]+$ ]] \
        || die "Invalid DCROXIDE_REPO '$(redact_url "$DCROXIDE_REPO_URL")' (expected an https:// URL)."

    [[ "$DCROXIDE_GIT_REF" =~ ^[A-Za-z0-9._/-]+$ ]] && [[ "$DCROXIDE_GIT_REF" != -* ]] && [[ "$DCROXIDE_GIT_REF" != *".."* ]] \
        || die "Invalid DCROXIDE_REF '${DCROXIDE_GIT_REF}'."

    if [ "$ARTI_VER" != "latest" ]; then
        [[ "$ARTI_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
            || die "Invalid ARTI_VERSION '${ARTI_VER}' (expected e.g. ${DEFAULT_ARTI_VERSION} or 'latest')."
    fi

    is_valid_port "$SOCKS_PORT" \
        || die "Invalid ARTI_SOCKS_PORT '${SOCKS_PORT}' (expected 1-65535)."
    if [ "$SOCKS_PORT" = "$P2P_PORT" ] || [ "$SOCKS_PORT" = "9109" ]; then
        die "ARTI_SOCKS_PORT (${SOCKS_PORT}) must not collide with dcroxide P2P (${P2P_PORT}) or RPC (9109)."
    fi

    [[ "$BAN_DURATION" =~ ^[1-9][0-9]*(s|m|h)$ ]] \
        || die "Invalid DCROXIDE_BAN_DURATION '${BAN_DURATION}' (expected e.g. 1s, 10m, 24h)."

    if ! [[ "$MAX_SAME_IP" =~ ^(0|[1-9][0-9]{0,4})$ ]] || (( 10#$MAX_SAME_IP > 65535 )); then
        die "Invalid DCROXIDE_MAX_SAME_IP '${MAX_SAME_IP}' (expected 0-65535)."
    fi

    if [ -n "${DCROXIDE_MEMORY_MAX:-}" ]; then
        [[ "$DCROXIDE_MEMORY_MAX" =~ ^[1-9][0-9]*([KMGTP]B?|%)?$ ]] \
            || die "Invalid DCROXIDE_MEMORY_MAX '${DCROXIDE_MEMORY_MAX}' (expected e.g. 6G or 75%)."
    fi
}

check_conflicting_services() {
    if systemctl is-active --quiet dcrd.service 2>/dev/null \
        || systemctl is-enabled --quiet dcrd.service 2>/dev/null; then
        die "dcrd.service is active or enabled on TCP port ${P2P_PORT}. Stop and disable it first ('systemctl disable --now dcrd') before installing dcroxide."
    fi
    if [ -d "${DCROXIDE_HOME}/data/mainnet/blocks_ffldb/metadata" ]; then
        die "${DCROXIDE_HOME}/data/mainnet/blocks_ffldb/metadata looks like a dcrd metadata store. dcroxide cannot reuse a dcrd data directory; remove or move it before continuing."
    fi
}

check_disk_space() {
    if [ "${DCROXIDE_SKIP_SPACE_CHECK:-0}" = "1" ]; then
        log_message "Skipping disk space check (DCROXIDE_SKIP_SPACE_CHECK=1)."
        return 0
    fi

    local target avail_gb chain_gb need_gb data_mount
    if [ -d "$DCROXIDE_HOME" ]; then
        target="$DCROXIDE_HOME"
    else
        target=$(dirname "$DCROXIDE_HOME")
    fi
    avail_gb=$(df -Pk "$target" 2>/dev/null | awk 'NR==2 {print int($4/1024/1024)}') || true
    data_mount=$(df -Pk "$target" 2>/dev/null | awk 'NR==2 {print $6}') || true
    if [ -z "${avail_gb:-}" ]; then
        log_message "Warning: could not determine free space on ${target}; continuing."
        return 0
    fi

    chain_gb=0
    if [ -d "$DCROXIDE_HOME" ]; then
        # Trailing slash dereferences a symlinked $DCROXIDE_HOME while -x keeps du on one filesystem.
        chain_gb=$(du -sxk "${DCROXIDE_HOME}/" 2>/dev/null | awk '{print int($1/1024/1024)}') || true
        [ -n "${chain_gb:-}" ] || chain_gb=0
    fi

    need_gb=$(( MIN_DISK_GB - chain_gb ))
    if [ "$need_gb" -lt "$MIN_FREE_GB" ]; then
        need_gb=$MIN_FREE_GB
    fi

    if [ "$avail_gb" -lt "$need_gb" ]; then
        if [ "$chain_gb" -gt 0 ]; then
            die "Only ${avail_gb} GB free on ${target}, and ${need_gb} GB is needed alongside the ${chain_gb} GB of chain data already there (mainnet needs ~${MIN_DISK_GB} GB total plus build space). Free up space, or set DCROXIDE_SKIP_SPACE_CHECK=1 to proceed anyway."
        fi
        die "Only ${avail_gb} GB free on ${target}. Building from source and syncing mainnet needs ~${MIN_DISK_GB} GB. Free up space, or set DCROXIDE_SKIP_SPACE_CHECK=1 to proceed anyway."
    fi

    if [ "$chain_gb" -gt 0 ]; then
        log_message "Disk space check passed (${avail_gb} GB free on ${target}, ${chain_gb} GB already used by existing chain data)."
    else
        log_message "Disk space check passed (${avail_gb} GB free on ${target})."
    fi

    # If the build cache lives on a separate mount, verify room for Rust + Cargo artifacts.
    local build_target build_mount build_avail_gb
    if [ -d "$BUILD_CACHE" ]; then
        build_target="$BUILD_CACHE"
    else
        build_target=$(dirname "$BUILD_CACHE")
    fi
    build_mount=$(df -Pk "$build_target" 2>/dev/null | awk 'NR==2 {print $6}') || true
    if [ -n "${build_mount:-}" ] && [ "$build_mount" != "${data_mount:-}" ]; then
        build_avail_gb=$(df -Pk "$build_target" 2>/dev/null | awk 'NR==2 {print int($4/1024/1024)}') || true
        if [ -n "${build_avail_gb:-}" ] && [ "$build_avail_gb" -lt "$MIN_BUILD_FREE_GB" ]; then
            die "Only ${build_avail_gb} GB free on ${build_target} (build cache mount); at least ${MIN_BUILD_FREE_GB} GB is recommended for building from source. Free up space, or set DCROXIDE_SKIP_SPACE_CHECK=1."
        fi
    fi

    # If the Rust toolchain lives on a separate mount, verify room for toolchains and Cargo cache.
    local rust_target rust_mount rust_avail_gb
    if [ -d "$RUST_HOME" ]; then
        rust_target="$RUST_HOME"
    else
        rust_target=$(dirname "$RUST_HOME")
    fi
    rust_mount=$(df -Pk "$rust_target" 2>/dev/null | awk 'NR==2 {print $6}') || true
    if [ -n "${rust_mount:-}" ] && [ "$rust_mount" != "${data_mount:-}" ] && [ "$rust_mount" != "${build_mount:-}" ]; then
        rust_avail_gb=$(df -Pk "$rust_target" 2>/dev/null | awk 'NR==2 {print int($4/1024/1024)}') || true
        if [ -n "${rust_avail_gb:-}" ] && [ "$rust_avail_gb" -lt "$MIN_RUST_FREE_GB" ]; then
            die "Only ${rust_avail_gb} GB free on ${rust_target} (Rust toolchain mount); at least ${MIN_RUST_FREE_GB} GB is recommended. Free up space, or set DCROXIDE_SKIP_SPACE_CHECK=1."
        fi
    fi
}

# --- Packages & System Tools ---
pkg_manager() {
    local m
    for m in apt-get dnf yum pacman; do
        if command -v "$m" >/dev/null 2>&1; then
            echo "$m"
            return 0
        fi
    done
    return 1
}

# Map a required command to the package(s) that provide it for the detected manager.
pkgs_for_cmd() {
    local mgr="$1" cmd="$2"
    case "$cmd" in
        cc)
            case "$mgr" in
                apt-get) echo "build-essential" ;;
                dnf | yum | pacman) echo "gcc make" ;;
                *) echo "gcc" ;;
            esac
            ;;
        pkg-config)
            case "$mgr" in
                apt-get) echo "pkg-config" ;;
                dnf | yum) echo "pkgconf-pkg-config" ;;
                pacman) echo "pkgconf" ;;
                *) echo "pkg-config" ;;
            esac
            ;;
        ip)
            case "$mgr" in
                dnf | yum) echo "iproute" ;;
                *) echo "iproute2" ;;
            esac
            ;;
        ssh-keygen)
            case "$mgr" in
                apt-get) echo "openssh-client" ;;
                dnf | yum) echo "openssh-clients" ;;
                pacman) echo "openssh" ;;
                *) echo "openssh-client" ;;
            esac
            ;;
        sha256sum | install) echo "coreutils" ;;
        find) echo "findutils" ;;
        *) echo "$cmd" ;;
    esac
}

install_pkgs() {
    local mgr
    mgr=$(pkg_manager) || return 1
    case "$mgr" in
        apt-get)
            if [ "$APT_UPDATED" -eq 0 ]; then
                DEBIAN_FRONTEND=noninteractive apt-get update -qq || return 1
                APT_UPDATED=1
            fi
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@"
            ;;
        dnf) dnf install -y "$@" ;;
        yum) yum install -y "$@" ;;
        # `-Sy <pkg>` risks a partial upgrade on Arch; a full sync+upgrade is supported.
        pacman)
            if [ "$PACMAN_UPDATED" -eq 0 ]; then
                pacman -Syu --needed --noconfirm "$@" || return 1
                PACMAN_UPDATED=1
            else
                pacman -S --needed --noconfirm "$@"
            fi
            ;;
    esac
}

group_exists() {
    if command -v getent >/dev/null 2>&1; then
        getent group "$1" >/dev/null 2>&1
    else
        grep -q "^${1}:" /etc/group 2>/dev/null
    fi
}

install_dependencies() {
    log_message "Checking required dependencies..."
    local required=(curl git cc pkg-config ip ssh-keygen sha256sum find install)
    if [ "$ARTI_VER" = "latest" ]; then
        required+=(jq)
    fi
    local missing_pkgs=()
    local mgr="" cmd pkgs pkg need_ca_certs=0

    mgr=$(pkg_manager) || true

    # Minimal container images sometimes lack root CA certificates.
    if [ ! -d /etc/ssl/certs ] || [ -z "$(ls -A /etc/ssl/certs 2>/dev/null || true)" ]; then
        missing_pkgs+=(ca-certificates)
        need_ca_certs=1
    fi

    for cmd in "${required[@]}"; do
        if command -v "$cmd" >/dev/null 2>&1; then
            log_message "'$cmd' is already installed."
        else
            log_message "'$cmd' is missing."
            pkgs=$(pkgs_for_cmd "$mgr" "$cmd")
            for pkg in $pkgs; do
                [[ " ${missing_pkgs[*]-} " == *" $pkg "* ]] || missing_pkgs+=("$pkg")
            done
        fi
    done

    if [ ${#missing_pkgs[@]} -gt 0 ]; then
        log_message "Installing missing packages: ${missing_pkgs[*]}"
        [ -n "$mgr" ] \
            || die "Could not detect a package manager. Please install: ${missing_pkgs[*]}"
        install_pkgs "${missing_pkgs[@]}" || true
        for cmd in "${required[@]}"; do
            command -v "$cmd" >/dev/null 2>&1 || die "Failed to install '$cmd'."
        done
        if [ "$need_ca_certs" -eq 1 ] && { [ ! -d /etc/ssl/certs ] || [ -z "$(ls -A /etc/ssl/certs 2>/dev/null || true)" ]; }; then
            die "Failed to install 'ca-certificates' (/etc/ssl/certs is still empty)."
        fi
        log_message "All build dependencies installed successfully."
    fi

    # Check account management tools up front before spending time compiling.
    if ! group_exists "$BUILD_USER" || ! group_exists "$DCROXIDE_USER" || ! group_exists "$ARTI_USER"; then
        command -v groupadd >/dev/null 2>&1 \
            || die "'groupadd' is missing. Install it (package 'passwd', 'shadow-utils' or 'shadow') and rerun."
    fi
    if ! id -u "$BUILD_USER" >/dev/null 2>&1 || ! id -u "$DCROXIDE_USER" >/dev/null 2>&1 || ! id -u "$ARTI_USER" >/dev/null 2>&1; then
        command -v useradd >/dev/null 2>&1 \
            || die "'useradd' is missing. Install it (package 'passwd', 'shadow-utils' or 'shadow') and rerun."
    fi
    if ! command -v runuser >/dev/null 2>&1 && ! command -v su >/dev/null 2>&1; then
        die "Neither 'runuser' nor 'su' is installed; one is required to run build and key provisioning steps unprivileged."
    fi

    install_sudo_if_missing
}

install_sudo_if_missing() {
    command -v sudo >/dev/null 2>&1 && return 0
    log_message "'sudo' is missing; installing it for non-root administration."
    if install_pkgs sudo >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
        log_message "'sudo' installed."
    else
        log_message "Warning: could not install sudo; run administration commands as root instead."
    fi
}

detect_arch() {
    local machine
    machine=$(uname -m)
    case "$machine" in
        x86_64)
            RUST_TARGET="x86_64-unknown-linux-gnu"
            RUSTUP_SHA256="$RUSTUP_SHA256_AMD64"
            ;;
        aarch64 | arm64)
            RUST_TARGET="aarch64-unknown-linux-gnu"
            RUSTUP_SHA256="$RUSTUP_SHA256_ARM64"
            ;;
        *)
            die "Unsupported architecture: $machine"
            ;;
    esac
    log_message "Detected architecture: $machine ($RUST_TARGET)"
}

https_curl() {
    local url="$1"; shift
    curl -sSfL --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --retry 3 --connect-timeout 15 --speed-limit 1024 --speed-time 60 \
        "$@" "$url"
}

# --- Privilege Drop Helper ---
sh_quote() {
    printf "'%s'" "${1//\'/\'\\\'\'}"
}

run_as_user() {
    local user="$1" home="$2"
    shift 2
    local -a base_env=(
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        "HOME=${home}"
        "USER=${user}"
        "LOGNAME=${user}"
        "LC_ALL=C"
    )
    local var
    for var in http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY SSL_CERT_FILE SSL_CERT_DIR; do
        if [ -n "${!var:-}" ]; then
            base_env+=("${var}=${!var}")
        fi
    done

    if command -v runuser >/dev/null 2>&1; then
        ( cd "$home" && runuser -u "$user" -- env -i "${base_env[@]}" "$@" )
    else
        local cmd arg
        cmd="cd $(sh_quote "$home") && exec env -i"
        for arg in "${base_env[@]}" "$@"; do
            cmd+=" $(sh_quote "$arg")"
        done
        su -s /bin/sh "$user" -c "$cmd"
    fi
}

ensure_owned_dir() {
    local dir="$1" mode="$2" user="$3"
    local need_chown=0
    if [ -d "$dir" ]; then
        local owner
        owner=$(stat -c '%U:%G' "$dir" 2>/dev/null || true)
        [ "$owner" = "${user}:${user}" ] || need_chown=1
    fi
    install -d -m "$mode" -o "$user" -g "$user" "$dir"
    if [ "$need_chown" -eq 1 ]; then
        chown -R "${user}:${user}" "$dir"
    fi
}

ensure_stage_dir() {
    if [ -z "$STAGE_DIR" ]; then
        STAGE_DIR=$(mktemp -d "${BUILD_CACHE}/.stage.XXXXXX")
        chmod 0700 "$STAGE_DIR"
    fi
}

stage_built_binary() {
    local src="$1" dest="$2"
    # Copy bytes as BUILD_USER into root-owned STAGE_DIR so root never
    # dereferences a symlink inside a build-user-owned directory.
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        sh -c '[ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] && exec cat -- "$1"' sh "$src" \
        > "$dest" \
        || die "Expected built binary '${dest##*/}' missing or invalid at ${src}."
    chmod 0755 "$dest"
}

# --- Rust Toolchain & Source Builds ---
setup_build_user() {
    if ! group_exists "$BUILD_USER"; then
        log_message "Creating system group '${BUILD_USER}'..."
        groupadd -r "$BUILD_USER"
    fi
    if ! id -u "$BUILD_USER" >/dev/null 2>&1; then
        log_message "Creating system user '${BUILD_USER}'..."
        useradd -r -g "$BUILD_USER" -M -d "$BUILD_HOME" -s /usr/sbin/nologin "$BUILD_USER"
    else
        log_message "User '${BUILD_USER}' already exists."
    fi

    # Top-level BUILD_CACHE is root-owned (holds STAMP_FILE, STAGE_DIR, and
    # transient ALLOWED_SIGNERS_FILE); BUILD_HOME and RUST_HOME are owned by
    # BUILD_USER so git, rustup, and cargo (build.rs/proc-macros) never run as root.
    install -d -m 0755 -o root -g root "$BUILD_CACHE"
    ensure_owned_dir "$BUILD_HOME" 0700 "$BUILD_USER"
    ensure_owned_dir "$RUST_HOME" 0755 "$BUILD_USER"
}

ensure_rust_toolchain() {
    if [ ! -x "${CARGO_HOME}/bin/rustup" ] || [ ! -x "${CARGO_HOME}/bin/cargo" ]; then
        log_message "Installing Rust toolchain (${RUST_TARGET}) under ${RUST_HOME} via SHA-256 verified rustup-init..."
        local installer="${TMP_DIR}/rustup-init"
        https_curl "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${RUST_TARGET}/rustup-init" \
            --max-filesize 67108864 \
            -o "$installer" \
            || die "Failed to download rustup-init ${RUSTUP_VERSION}."

        printf '%s  %s\n' "$RUSTUP_SHA256" "$installer" | sha256sum -c --status - \
            || die "rustup-init ${RUSTUP_VERSION} failed SHA-256 verification."
        install -m 0755 -o "$BUILD_USER" -g "$BUILD_USER" "$installer" "${BUILD_CACHE}/rustup-init"
        run_as_user "$BUILD_USER" "$BUILD_HOME" \
            env -u RUSTUP_TOOLCHAIN RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
            "${BUILD_CACHE}/rustup-init" -y --profile minimal --default-toolchain stable --no-modify-path \
            || die "rustup-init failed."
        rm -f "${BUILD_CACHE}/rustup-init"
    else
        log_message "Ensuring stable Rust toolchain is up to date..."
        local toolchains
        toolchains=$(run_as_user "$BUILD_USER" "$BUILD_HOME" \
            env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
            "${CARGO_HOME}/bin/rustup" toolchain list 2>/dev/null || true)
        if grep -q '^stable' <<<"$toolchains"; then
            run_as_user "$BUILD_USER" "$BUILD_HOME" \
                env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
                "${CARGO_HOME}/bin/rustup" update stable --no-self-update >/dev/null
        else
            run_as_user "$BUILD_USER" "$BUILD_HOME" \
                env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
                "${CARGO_HOME}/bin/rustup" toolchain install stable --profile minimal >/dev/null
        fi
    fi

    local rustc_ver
    rustc_ver=$(run_as_user "$BUILD_USER" "$BUILD_HOME" \
        env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
        "${CARGO_HOME}/bin/rustc" +stable --version 2>/dev/null \
        || run_as_user "$BUILD_USER" "$BUILD_HOME" \
            env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
            "${CARGO_HOME}/bin/rustc" --version)
    log_message "Rust toolchain ready (${rustc_ver})."
}

configure_cargo_jobs() {
    local mem_kb
    mem_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)
    if [[ "$mem_kb" =~ ^[0-9]+$ ]] && [ "$mem_kb" -gt 0 ]; then
        if [ "$mem_kb" -lt 2621440 ]; then
            CARGO_JOBS=1
            log_message "Under 2.5 GiB RAM detected: limiting Cargo to 1 build job to avoid OOM."
        elif [ "$mem_kb" -lt 4718592 ]; then
            CARGO_JOBS=2
            log_message "Under 4.5 GiB RAM detected: limiting Cargo to 2 build jobs to avoid OOM."
        elif [ "$mem_kb" -lt 8388608 ] && systemctl is-active --quiet dcroxide.service 2>/dev/null; then
            CARGO_JOBS=2
            log_message "Limiting Cargo to 2 build jobs while dcroxide.service is active."
        fi
    fi
}

prepare_build_env() {
    [ "$TOOLCHAIN_READY" -eq 0 ] || return 0
    ensure_rust_toolchain
    configure_cargo_jobs
    TOOLCHAIN_READY=1
}

verify_dcroxide_commit() {
    local commit="$1"
    if [ "${DCROXIDE_SKIP_VERIFY:-0}" = "1" ]; then
        log_message "WARNING: DCROXIDE_SKIP_VERIFY=1 set; skipping dcroxide commit signature verification."
        return 0
    fi

    local ssh_keygen_bin
    ssh_keygen_bin=$(type -P ssh-keygen) \
        || die "Could not resolve absolute path for ssh-keygen."

    local staged_signers="${TMP_DIR}/allowed_signers"
    dcroxide_allowed_signers > "$staged_signers"
    install -m 0644 -o root -g root "$staged_signers" "$ALLOWED_SIGNERS_FILE"

    # Defense in depth: confirm the embedded SSH key matches the pinned fingerprint.
    local got_fpr
    got_fpr=$("$ssh_keygen_bin" -lf "$ALLOWED_SIGNERS_FILE" 2>/dev/null | awk 'NR==1 {print $2}') || true
    [ "$got_fpr" = "$DCROXIDE_SIGNER_FPR" ] \
        || die "Embedded dcroxide signing key fingerprint mismatch (got ${got_fpr:-none})."

    log_message "Verifying SSH commit signature on ${DCROXIDE_GIT_REF} (${commit:0:8})..."
    local verify_rc=0 sig_info=""
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
        -c gpg.format=ssh -c "gpg.ssh.program=${ssh_keygen_bin}" \
        -c "gpg.ssh.allowedSignersFile=${ALLOWED_SIGNERS_FILE}" \
        verify-commit "$commit" >/dev/null 2>&1 || verify_rc=$?

    sig_info=$(run_as_user "$BUILD_USER" "$BUILD_HOME" \
        env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
        -c gpg.format=ssh -c "gpg.ssh.program=${ssh_keygen_bin}" \
        -c "gpg.ssh.allowedSignersFile=${ALLOWED_SIGNERS_FILE}" \
        -c log.showSignature=false \
        log -1 --format='%G? %GF' "$commit" 2>/dev/null || true)

    rm -f "$ALLOWED_SIGNERS_FILE"

    if [ "$verify_rc" -eq 0 ] && [ "$sig_info" = "G ${DCROXIDE_SIGNER_FPR}" ]; then
        log_message "Commit signature verification passed (${DCROXIDE_SIGNER_FPR})."
    else
        die "Commit signature for '${DCROXIDE_GIT_REF}' is invalid, missing, or not signed by the pinned dcroxide key (${sig_info:-unverified}; requires git >= 2.34 for SSH signatures). Aborting. (Set DCROXIDE_SKIP_VERIFY=1 only for custom unsigned forks.)"
    fi
}

sync_dcroxide_source() {
    local safe_url
    safe_url=$(redact_url "$DCROXIDE_REPO_URL")
    log_message "Fetching dcroxide source (${safe_url} @ ${DCROXIDE_GIT_REF})..."

    if [ -d "${SRC_DIR}/.git" ]; then
        run_as_user "$BUILD_USER" "$BUILD_HOME" \
            git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null remote set-url origin "$DCROXIDE_REPO_URL"
    else
        rm -rf "$SRC_DIR"
        install -d -m 0700 -o "$BUILD_USER" -g "$BUILD_USER" "$SRC_DIR"
        run_as_user "$BUILD_USER" "$BUILD_HOME" \
            git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null init -q
        run_as_user "$BUILD_USER" "$BUILD_HOME" \
            git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null remote add origin "$DCROXIDE_REPO_URL"
    fi

    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null fetch --depth 1 origin "$DCROXIDE_GIT_REF" \
        || die "Failed to fetch '${DCROXIDE_GIT_REF}' from ${safe_url}."

    local fetch_sha fetch_ts
    fetch_sha=$(run_as_user "$BUILD_USER" "$BUILD_HOME" \
        env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
        rev-parse --verify 'FETCH_HEAD^{commit}' 2>/dev/null) \
        || die "Could not resolve fetched ref '${DCROXIDE_GIT_REF}' to a commit."
    [[ "$fetch_sha" =~ ^[0-9a-f]{40}$ ]] \
        || die "Unexpected commit SHA '${fetch_sha}' for '${DCROXIDE_GIT_REF}'."

    verify_dcroxide_commit "$fetch_sha"

    fetch_ts=$(run_as_user "$BUILD_USER" "$BUILD_HOME" \
        env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
        log -1 --format='%ct' "$fetch_sha" 2>/dev/null || true)
    [[ "$fetch_ts" =~ ^[0-9]+$ ]] || fetch_ts=0

    # Refuse silent rollbacks when tracking the moving default branch; explicit
    # DCROXIDE_REF pins or DCROXIDE_ALLOW_DOWNGRADE=1 still allow downgrading.
    if [ -z "${DCROXIDE_REF:-}" ] && [ "${DCROXIDE_ALLOW_DOWNGRADE:-0}" != "1" ] && [ -f "$STAMP_FILE" ]; then
        local prev_ts=""
        prev_ts=$(awk 'NR==1 && $2 ~ /^ts=[0-9]+$/ { sub(/^ts=/, "", $2); print $2 }' "$STAMP_FILE" 2>/dev/null || true)
        if [[ "$prev_ts" =~ ^[0-9]+$ ]] && [ "$fetch_ts" -gt 0 ] && [ "$fetch_ts" -lt "$prev_ts" ]; then
            die "Refusing to downgrade dcroxide from commit timestamp ${prev_ts} to older commit ${fetch_sha:0:8} (${fetch_ts}). Pin DCROXIDE_REF=<commit> or set DCROXIDE_ALLOW_DOWNGRADE=1 to override."
        fi
    fi

    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null checkout -q --detach "$fetch_sha"
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null reset -q --hard "$fetch_sha"
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        git -C "$SRC_DIR" -c core.fsmonitor=false -c core.hooksPath=/dev/null clean -fdx -q

    DCROXIDE_COMMIT="$fetch_sha"
    DCROXIDE_COMMIT_TS="$fetch_ts"
    DCROXIDE_SHORT_REV="${fetch_sha:0:8}"
    log_message "dcroxide source checked out at commit ${DCROXIDE_SHORT_REV} (${DCROXIDE_COMMIT})."
}

compute_dcroxide_stamp() {
    local b h
    printf 'commit=%s ts=%s\n' "$DCROXIDE_COMMIT" "$DCROXIDE_COMMIT_TS"
    for b in dcroxide addblock promptsecret gencerts; do
        h=$(sha256sum "${BIN_DIR}/${b}" | awk '{print $1}')
        printf '%s  %s\n' "$h" "$b"
    done
}

dcroxide_stamp_matches() {
    local b
    for b in dcroxide addblock promptsecret gencerts; do
        [ -x "${BIN_DIR}/${b}" ] || return 1
    done
    [ -f "$STAMP_FILE" ] || return 1

    local expected
    expected=$(compute_dcroxide_stamp)
    [ "$(cat "$STAMP_FILE" 2>/dev/null || true)" = "$expected" ]
}

record_dcroxide_stamp() {
    local b
    for b in dcroxide addblock promptsecret gencerts; do
        [ -x "${BIN_DIR}/${b}" ] || return 0
    done
    install -d -m 0755 -o root -g root "$BUILD_CACHE"
    compute_dcroxide_stamp > "${STAMP_FILE}.new"
    chmod 0644 "${STAMP_FILE}.new"
    mv -f "${STAMP_FILE}.new" "$STAMP_FILE"
}

build_or_stage_dcroxide() {
    if [ "${DCROXIDE_FORCE_REBUILD:-0}" != "1" ] \
        && [ "${DCROXIDE_SKIP_REBUILD:-0}" = "1" ] \
        && dcroxide_stamp_matches; then
        log_message "dcroxide ${DCROXIDE_SHORT_REV} is already installed and DCROXIDE_SKIP_REBUILD=1; skipping build."
        return 0
    fi

    prepare_build_env

    local -a cargo_env=(env -u RUSTUP_TOOLCHAIN "RUSTUP_HOME=${RUSTUP_HOME}" "CARGO_HOME=${CARGO_HOME}" "CARGO_TARGET_DIR=${DCROXIDE_TARGET_DIR}")
    if [ -n "$CARGO_JOBS" ]; then
        cargo_env+=("CARGO_BUILD_JOBS=${CARGO_JOBS}")
    fi

    log_message "Ensuring Rust toolchain pinned by dcroxide..."
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        sh -c 'cd "$1" && shift && exec "$@"' sh "$SRC_DIR" \
        "${cargo_env[@]}" "${CARGO_HOME}/bin/cargo" --version >/dev/null \
        || die "Failed to prepare Rust toolchain specified by dcroxide."

    log_message "Building dcroxide (${DCROXIDE_SHORT_REV}, profile dist) as '${BUILD_USER}' — this may take several minutes..."
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        sh -c 'cd "$1" && shift && exec "$@"' sh "$SRC_DIR" \
        "${cargo_env[@]}" "${CARGO_HOME}/bin/cargo" build --locked --profile dist -p dcroxide-node \
        || die "Failed to build dcroxide from source."

    ensure_stage_dir
    local b src dest
    for b in dcroxide addblock promptsecret gencerts; do
        src="${DCROXIDE_TARGET_DIR}/dist/${b}"
        dest="${STAGE_DIR}/${b}"
        stage_built_binary "$src" "$dest"
        STAGED_DCROXIDE_BINS+=("$dest")
    done
    log_message "dcroxide build succeeded."
}

resolve_arti_version() {
    if [ "$ARTI_VER" = "latest" ]; then
        log_message "Fetching latest stable Arti version from crates.io..."
        ARTI_VER=$(https_curl "https://crates.io/api/v1/crates/arti" \
            --max-filesize 5242880 \
            -H "User-Agent: node.dcr.pw-dcroxide-sh" \
            | jq -er '.crate.max_stable_version // .crate.max_version') \
            || die "Failed to resolve latest Arti version from crates.io (set ARTI_VERSION=${DEFAULT_ARTI_VERSION} to pin)."
        [[ "$ARTI_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
            || die "Unexpected Arti version from crates.io: '${ARTI_VER}'."
        log_message "Latest Arti version is ${ARTI_VER}."
    else
        log_message "Using Arti version: ${ARTI_VER}"
    fi
}

arti_already_installed() {
    [ -x "${BIN_DIR}/arti" ] || return 1
    local probe_user="$BUILD_USER" probe_home="$BUILD_HOME"
    if id -u "$ARTI_USER" >/dev/null 2>&1 && [ -d "$ARTI_HOME" ]; then
        probe_user="$ARTI_USER"
        probe_home="$ARTI_HOME"
    fi
    local first_line
    first_line=$(run_as_user "$probe_user" "$probe_home" \
        "${BIN_DIR}/arti" --version 2>/dev/null | head -n1) || return 1
    local escaped_ver="${ARTI_VER//./\\.}"
    grep -iqE "^arti[[:space:]]+${escaped_ver}([[:space:]]|\$)" <<<"$first_line" || return 1
    run_as_user "$probe_user" "$probe_home" \
        "${BIN_DIR}/arti" hss --help >/dev/null 2>&1 || return 1
}

build_or_stage_arti() {
    if [ "${DCROXIDE_FORCE_REBUILD:-0}" != "1" ] && arti_already_installed; then
        log_message "Arti ${ARTI_VER} (with onion service support) is already installed; skipping build."
        return 0
    fi

    prepare_build_env

    rm -rf "$ARTI_STAGE_DIR"
    install -d -m 0700 -o "$BUILD_USER" -g "$BUILD_USER" "$ARTI_STAGE_DIR" "$ARTI_TARGET_DIR"

    local -a cargo_env=(env "RUSTUP_TOOLCHAIN=stable" "RUSTUP_HOME=${RUSTUP_HOME}" "CARGO_HOME=${CARGO_HOME}" "CARGO_TARGET_DIR=${ARTI_TARGET_DIR}")
    if [ -n "$CARGO_JOBS" ]; then
        cargo_env+=("CARGO_BUILD_JOBS=${CARGO_JOBS}")
    fi

    log_message "Building Arti ${ARTI_VER} from source as '${BUILD_USER}' (with Tor v3 onion service support) — this may take several minutes..."
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        "${cargo_env[@]}" "${CARGO_HOME}/bin/cargo" install \
        --locked \
        --force \
        --root "$ARTI_STAGE_DIR" \
        --version "$ARTI_VER" \
        --no-default-features \
        --features "$ARTI_FEATURES" \
        arti \
        || die "Failed to build Arti ${ARTI_VER} from source."

    local built="${ARTI_STAGE_DIR}/bin/arti"
    run_as_user "$BUILD_USER" "$BUILD_HOME" \
        sh -c '[ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] && exec "$1" hss --help' sh "$built" >/dev/null 2>&1 \
        || die "Built Arti binary missing or lacks 'hss' onion-service support at ${built}."

    ensure_stage_dir
    local dest="${STAGE_DIR}/arti"
    stage_built_binary "$built" "$dest"
    STAGED_ARTI_BIN="$dest"
    log_message "Arti ${ARTI_VER} build succeeded."
}

# --- Users, Directories & Atomic Binary Swaps ---
setup_users_and_dirs() {
    # Arti service account and fs-mistrust-compliant (0700) state/cache dirs.
    if ! group_exists "$ARTI_USER"; then
        log_message "Creating system group '${ARTI_USER}'..."
        groupadd -r "$ARTI_USER"
    fi
    if ! id -u "$ARTI_USER" >/dev/null 2>&1; then
        log_message "Creating system user '${ARTI_USER}'..."
        useradd -r -g "$ARTI_USER" -M -d "$ARTI_HOME" -s /usr/sbin/nologin "$ARTI_USER"
    else
        log_message "User '${ARTI_USER}' already exists."
    fi

    ensure_owned_dir "$ARTI_HOME" 0700 "$ARTI_USER"
    ensure_owned_dir "$ARTI_CACHE" 0700 "$ARTI_USER"
    install -d -m 0755 -o root -g root "$ARTI_CONF_DIR"

    # dcroxide service account and data directory.
    if ! group_exists "$DCROXIDE_USER"; then
        log_message "Creating system group '${DCROXIDE_USER}'..."
        groupadd -r "$DCROXIDE_USER"
    fi
    if ! id -u "$DCROXIDE_USER" >/dev/null 2>&1; then
        log_message "Creating system user '${DCROXIDE_USER}'..."
        useradd -r -g "$DCROXIDE_USER" -M -d "$DCROXIDE_HOME" -s /usr/sbin/nologin "$DCROXIDE_USER"
    else
        log_message "User '${DCROXIDE_USER}' already exists."
    fi

    # On btrfs, disable copy-on-write on the empty data directory before first
    # start (recommended by dcroxide's docs/operating.md). Harmless no-op elsewhere.
    local was_empty=0
    if [ ! -d "$DCROXIDE_HOME" ] || [ -z "$(ls -A "$DCROXIDE_HOME" 2>/dev/null || true)" ]; then
        was_empty=1
    fi
    ensure_owned_dir "$DCROXIDE_HOME" 0700 "$DCROXIDE_USER"
    if [ "$was_empty" -eq 1 ] && command -v chattr >/dev/null 2>&1; then
        chattr +C "$DCROXIDE_HOME" 2>/dev/null || true
    fi

    run_as_user "$DCROXIDE_USER" "$DCROXIDE_HOME" mkdir -p logs/mainnet
    log_message "Directories configured securely at ${DCROXIDE_HOME} and ${ARTI_HOME}."
}

dcroxide_binaries_unchanged() {
    local path
    for path in "${STAGED_DCROXIDE_BINS[@]}"; do
        cmp -s "$path" "${BIN_DIR}/${path##*/}" || return 1
    done
}

install_arti_binary() {
    [ -n "$STAGED_ARTI_BIN" ] || return 0
    if [ -x "${BIN_DIR}/arti" ] && cmp -s "$STAGED_ARTI_BIN" "${BIN_DIR}/arti"; then
        log_message "Installed arti binary already matches built ${ARTI_VER}; leaving it in place."
        return 0
    fi

    if systemctl is-active --quiet arti.service 2>/dev/null; then
        log_message "Stopping arti service to swap binary..."
        STOPPED_ARTI=1
        systemctl stop arti.service
    fi

    install -m 0755 -o root -g root "$STAGED_ARTI_BIN" "${BIN_DIR}/.arti.new"
    mv -f "${BIN_DIR}/.arti.new" "${BIN_DIR}/arti"
    NEEDS_ARTI_RESTART=1
    log_message "Installed ${BIN_DIR}/arti (${ARTI_VER})."
}

install_dcroxide_binaries() {
    if [ ${#STAGED_DCROXIDE_BINS[@]} -eq 0 ]; then
        return 0
    fi
    if dcroxide_binaries_unchanged; then
        log_message "Installed dcroxide binaries already match ${DCROXIDE_SHORT_REV}; leaving them in place."
        record_dcroxide_stamp
        return 0
    fi

    if systemctl is-active --quiet dcroxide.service 2>/dev/null; then
        log_message "Stopping dcroxide service to swap binaries..."
        STOPPED_DCROXIDE=1
        systemctl stop dcroxide.service
    fi

    local path b
    # Stage every binary next to its destination before moving any into place,
    # so a copy failure (e.g. ENOSPC) never leaves a mixed-version set.
    for path in "${STAGED_DCROXIDE_BINS[@]}"; do
        b="${path##*/}"
        install -m 0755 -o root -g root "$path" "${BIN_DIR}/.${b}.new"
    done
    for path in "${STAGED_DCROXIDE_BINS[@]}"; do
        b="${path##*/}"
        mv -f "${BIN_DIR}/.${b}.new" "${BIN_DIR}/${b}"
        log_message "Installed ${BIN_DIR}/${b}."
    done

    [ -x "${BIN_DIR}/dcroxide" ] || die "dcroxide binary missing from ${BIN_DIR} after install."
    record_dcroxide_stamp
    NEEDS_DCROXIDE_RESTART=1
    log_message "dcroxide binaries installed successfully."
}

# --- Arti Configuration & Tor v3 Onion Service Provisioning ---
write_arti_config() {
    if [ -f "$ARTI_CONF" ] && ! grep -qF "$ARTI_CONF_MARKER" "$ARTI_CONF"; then
        log_message "${ARTI_CONF} was customized manually; leaving it untouched."
        if ! grep -qF "[onion_services.\"${ARTI_HS_NICKNAME}\"]" "$ARTI_CONF" \
            && ! grep -qF "[onion_services.${ARTI_HS_NICKNAME}]" "$ARTI_CONF"; then
            log_message "Warning: ${ARTI_CONF} does not appear to define [onion_services.\"${ARTI_HS_NICKNAME}\"]."
        fi
        return 0
    fi

    local staged="${TMP_DIR}/arti.toml"
    cat > "$staged" <<EOF
${ARTI_CONF_MARKER} — remove this line to keep manual edits across reruns.

[proxy]
socks_listen = "127.0.0.1:${SOCKS_PORT}"
dns_listen = 0

[storage]
cache_dir = "${ARTI_CACHE}"
state_dir = "${ARTI_HOME}"

[onion_services."${ARTI_HS_NICKNAME}"]
enabled = true
max_concurrent_streams_per_circuit = 8
proxy_ports = [
    ["${P2P_PORT}", "127.0.0.1:${P2P_PORT}"],
]
EOF

    if [ -f "$ARTI_CONF" ] && cmp -s "$staged" "$ARTI_CONF"; then
        log_message "Arti configuration at ${ARTI_CONF} is up to date."
    else
        install -m 0644 -o root -g root "$staged" "${ARTI_CONF_DIR}/.arti.toml.new"
        mv -f "${ARTI_CONF_DIR}/.arti.toml.new" "$ARTI_CONF"
        NEEDS_ARTI_RESTART=1
        log_message "Arti configuration installed/updated at ${ARTI_CONF}."
    fi
}

ensure_onion_address() {
    log_message "Provisioning/reading Tor v3 onion address for '${ARTI_HS_NICKNAME}'..."
    local raw_out
    raw_out=$(run_as_user "$ARTI_USER" "$ARTI_HOME" \
        "${BIN_DIR}/arti" hss -c "$ARTI_CONF" -l error \
        --nickname "$ARTI_HS_NICKNAME" onion-address --generate if-needed 2>&1) \
        || die "Failed to provision/read Tor v3 onion address from Arti: ${raw_out}"

    ONION_ADDR=$(printf '%s\n' "$raw_out" \
        | tr -d '\r' \
        | awk '{gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 ~ /^[a-z2-7]{56}\.onion$/) { print; exit }}')

    [[ "$ONION_ADDR" =~ ^[a-z2-7]{56}\.onion$ ]] \
        || die "Could not parse a valid Tor v3 .onion address from Arti output: ${raw_out}"

    log_message "Tor v3 onion address: ${ONION_ADDR}:${P2P_PORT}"
}

# --- Clearnet IP Detection & dcroxide Configuration ---
is_valid_ipv4() {
    local ip="$1" o
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
        [[ "$o" =~ ^0[0-9] ]] && return 1
        (( 10#$o <= 255 )) || return 1
    done
    return 0
}

expand_ipv6() {
    local ip="${1,,}" _out_var="${2:-}"
    [[ "$ip" == *:* && "$ip" =~ ^[0-9a-f:]+$ ]] || return 1
    [[ "$ip" == *:::* ]] && return 1
    [[ "$ip" =~ ^:[^:] || "$ip" =~ [^:]:$ || "$ip" == ":" ]] && return 1

    local left="" right="" g
    local -a lgroups=() rgroups=() full=()
    local IFS=':'

    if [[ "$ip" == *::* ]]; then
        left="${ip%%::*}"
        right="${ip#*::}"
        [[ "$right" == *::* ]] && return 1
        [[ -n "$left" ]] && read -ra lgroups <<< "$left"
        [[ -n "$right" ]] && read -ra rgroups <<< "$right"
        (( ${#lgroups[@]} + ${#rgroups[@]} < 8 )) || return 1
    else
        read -ra lgroups <<< "$ip"
        (( ${#lgroups[@]} == 8 )) || return 1
    fi

    for g in ${lgroups[@]+"${lgroups[@]}"}; do
        [[ -n "$g" ]] && (( ${#g} <= 4 )) || return 1
        printf -v g '%04x' "$((16#$g))"
        full+=("$g")
    done
    local i pad=$(( 8 - ${#lgroups[@]} - ${#rgroups[@]} ))
    for (( i = 0; i < pad; i++ )); do
        full+=("0000")
    done
    for g in ${rgroups[@]+"${rgroups[@]}"}; do
        [[ -n "$g" ]] && (( ${#g} <= 4 )) || return 1
        printf -v g '%04x' "$((16#$g))"
        full+=("$g")
    done

    if [[ -n "$_out_var" ]]; then
        printf -v "$_out_var" '%s' "${full[*]}"
    fi
    return 0
}

is_valid_ipv6() {
    expand_ipv6 "$1"
}

is_nonroutable() {
    local addr="${1,,}"
    if is_valid_ipv4 "$addr"; then
        local o1 o2 o3
        IFS='.' read -r o1 o2 o3 _ <<< "$addr"
        local b1=$((10#$o1)) b2=$((10#$o2)) b3=$((10#$o3))
        (( b1 == 0 || b1 == 10 || b1 == 127 || b1 >= 224 )) && return 0
        (( b1 == 100 && b2 >= 64 && b2 <= 127 )) && return 0             # RFC 6598 CGNAT
        (( b1 == 169 && b2 == 254 )) && return 0                         # RFC 3927 link-local
        (( b1 == 172 && b2 >= 16 && b2 <= 31 )) && return 0              # RFC 1918 private
        (( b1 == 192 && b2 == 168 )) && return 0                         # RFC 1918 private
        (( b1 == 192 && b2 == 0 && b3 == 2 )) && return 0                # RFC 5737 TEST-NET-1
        (( b1 == 198 && (b2 == 18 || b2 == 19) )) && return 0            # RFC 2544 benchmark
        (( b1 == 198 && b2 == 51 && b3 == 100 )) && return 0             # RFC 5737 TEST-NET-2
        (( b1 == 203 && b2 == 0 && b3 == 113 )) && return 0              # RFC 5737 TEST-NET-3
        return 1
    fi

    local expanded=""
    expand_ipv6 "$addr" expanded || return 0
    local -a g=()
    IFS=':' read -ra g <<< "$expanded"
    local g0=$((16#${g[0]})) g1=$((16#${g[1]})) g2=$((16#${g[2]})) g3=$((16#${g[3]})) g4=$((16#${g[4]})) g5=$((16#${g[5]}))

    # ::/96 covers unspecified (::), loopback (::1), and deprecated IPv4-compat.
    if [[ "${g[0]}:${g[1]}:${g[2]}:${g[3]}:${g[4]}:${g[5]}" == "0000:0000:0000:0000:0000:0000" ]]; then
        return 0
    fi
    # ::ffff:0:0/96 IPv4-mapped IPv6: unmap and apply IPv4 rules.
    if [[ "${g[0]}:${g[1]}:${g[2]}:${g[3]}:${g[4]}:${g[5]}" == "0000:0000:0000:0000:0000:ffff" ]]; then
        local hi=$((16#${g[6]})) lo=$((16#${g[7]}))
        is_nonroutable "$((hi >> 8)).$((hi & 255)).$((lo >> 8)).$((lo & 255))"
        return $?
    fi

    (( g0 == 0x0100 && g1 == 0x0000 && g2 == 0x0000 && g3 == 0x0000 )) && return 0         # RFC 6666 discard-only (100::/64)
    (( g0 == 0x0064 && g1 == 0xff9b && g2 == 0x0000 && g3 == 0x0000 && g4 == 0x0000 && g5 == 0x0000 )) && return 0 # RFC 6052 NAT64 (64:ff9b::/96)
    (( g0 == 0x0064 && g1 == 0xff9b && g2 == 0x0001 )) && return 0                         # RFC 8215 local-use NAT64 (64:ff9b:1::/48)
    (( (g0 & 0xfe00) == 0xfc00 )) && return 0                            # RFC 4193 ULA (fc00::/7)
    (( (g0 & 0xffc0) == 0xfe80 )) && return 0                            # RFC 4291 link-local (fe80::/10)
    (( (g0 & 0xffc0) == 0xfec0 )) && return 0                            # RFC 3879 deprecated site-local (fec0::/10)
    (( (g0 & 0xff00) == 0xff00 )) && return 0                            # multicast (ff00::/8)
    (( g0 == 0x2002 )) && return 0                                       # RFC 3964 6to4 (2002::/16)
    (( g0 == 0x2001 && g1 == 0x0000 )) && return 0                       # RFC 4380 Teredo (2001::/32)
    (( g0 == 0x2001 && g1 == 0x0002 && g2 == 0x0000 )) && return 0       # RFC 5180 benchmarking (2001:2::/48)
    (( g0 == 0x2001 && (g1 & 0xfff0) == 0x0010 )) && return 0            # RFC 4843 ORCHID (2001:10::/28)
    (( g0 == 0x2001 && (g1 & 0xfff0) == 0x0020 )) && return 0            # RFC 7343 ORCHIDv2 (2001:20::/28)
    (( g0 == 0x2001 && g1 == 0x0db8 )) && return 0                       # RFC 3849 documentation (2001:db8::/32)
    (( g0 == 0x3fff && (g1 & 0xf000) == 0x0000 )) && return 0            # RFC 9637 documentation (3fff::/20)
    return 1
}

is_valid_hostname() {
    local h="$1"
    (( ${#h} <= 253 )) || return 1
    [[ "$h" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,63}|[Xx][Nn]--[A-Za-z0-9-]{1,58}[A-Za-z0-9])$ ]]
}

validate_external_ip_entry() {
    local entry="$1" host port
    if [[ "$entry" =~ ^\[([^]]+)\]:([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        is_valid_ipv6 "$host" && is_valid_port "$port"
        return $?
    fi
    if is_valid_ipv6 "$entry"; then
        return 0
    fi
    if [[ "$entry" =~ ^([^:]+):([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        { is_valid_ipv4 "$host" || is_valid_hostname "$host"; } && is_valid_port "$port"
        return $?
    fi
    is_valid_ipv4 "$entry" || is_valid_hostname "$entry"
}

detect_local_public_ipv4() {
    command -v ip >/dev/null 2>&1 || return 0
    local ip=""
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{
        for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }
    }' || true)
    if [ -n "$ip" ] && is_valid_ipv4 "$ip" && ! is_nonroutable "$ip"; then
        printf '%s\n' "$ip"
        return 0
    fi

    while IFS= read -r ip; do
        if [ -n "$ip" ] && is_valid_ipv4 "$ip" && ! is_nonroutable "$ip"; then
            printf '%s\n' "$ip"
            return 0
        fi
    done < <(
        ip -4 -o addr show scope global 2>/dev/null | awk '
            /(^|[ \t])(deprecated|tentative)([ \t\\]|$)/ { next }
            {
                for (i = 1; i <= NF; i++) {
                    if ($i == "inet") {
                        addr = $(i + 1)
                        sub(/\/.*/, "", addr)
                        print addr
                        break
                    }
                }
            }
        '
    )
}

detect_local_public_ipv6() {
    command -v ip >/dev/null 2>&1 || return 0
    local route_info dev="" src="" candidate=""
    route_info=$(
        ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '
            NR == 1 {
                d = ""; s = ""
                for (i = 1; i <= NF; i++) {
                    if ($i == "dev") d = $(i + 1)
                    else if ($i == "src") s = $(i + 1)
                }
                if (d != "" || s != "") print d "\t" s
                exit
            }
        ' || true
    )
    if [ -n "$route_info" ]; then
        IFS=$'\t' read -r dev src <<< "$route_info"
    fi

    local -a permanent_addrs=()
    local -a addr_cmd=(ip -6 -o addr show scope global)
    [ -n "$dev" ] && addr_cmd=(ip -6 -o addr show dev "$dev" scope global)

    while IFS= read -r candidate; do
        if [ -n "$candidate" ] && is_valid_ipv6 "$candidate" && ! is_nonroutable "$candidate"; then
            permanent_addrs+=("$candidate")
        fi
    done < <(
        "${addr_cmd[@]}" 2>/dev/null | awk '
            /(^|[ \t])(temporary|deprecated|tentative)([ \t\\]|$)/ { next }
            {
                for (i = 1; i <= NF; i++) {
                    if ($i == "inet6") {
                        addr = $(i + 1)
                        sub(/\/.*/, "", addr)
                        print addr
                        break
                    }
                }
            }
        '
    )

    if [ ${#permanent_addrs[@]} -eq 0 ]; then
        return 0
    fi
    if [ -n "$src" ]; then
        for candidate in "${permanent_addrs[@]}"; do
            if [ "${candidate,,}" = "${src,,}" ]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        done
    fi
    printf '%s\n' "${permanent_addrs[0]}"
}

resolve_clearnet_external_ips() {
    CLEARNET_EXTERNAL_IPS=()

    if [ -n "${DCROXIDE_EXTERNAL_IP:-}" ]; then
        local normalized entry
        local -a entries=()
        normalized="${DCROXIDE_EXTERNAL_IP//,/ }"
        IFS=' ' read -r -a entries <<< "$normalized"
        for entry in ${entries[@]+"${entries[@]}"}; do
            [ -n "$entry" ] || continue
            validate_external_ip_entry "$entry" \
                || die "Invalid DCROXIDE_EXTERNAL_IP entry: '${entry}'"
            if { is_valid_ipv4 "$entry" || is_valid_ipv6 "$entry"; } && is_nonroutable "$entry"; then
                log_message "Warning: DCROXIDE_EXTERNAL_IP '${entry}' is non-routable; dcroxide's address manager will skip it."
            fi
            CLEARNET_EXTERNAL_IPS+=("$entry")
        done
        log_message "Using configured clearnet externalip(s): ${CLEARNET_EXTERNAL_IPS[*]}"
        return 0
    fi

    # Detect routable local interface addresses only (never contact 3rd-party IP
    # lookup services, matching dcrd/dcroxide behavior).
    local pub_v4 pub_v6
    pub_v4=$(detect_local_public_ipv4 || true)
    pub_v6=$(detect_local_public_ipv6 || true)
    [ -n "$pub_v4" ] && CLEARNET_EXTERNAL_IPS+=("$pub_v4")
    [ -n "$pub_v6" ] && CLEARNET_EXTERNAL_IPS+=("$pub_v6")

    if [ ${#CLEARNET_EXTERNAL_IPS[@]} -gt 0 ]; then
        log_message "Detected routable clearnet interface IP(s): ${CLEARNET_EXTERNAL_IPS[*]}"
    else
        log_message "No routable public IP found on local interfaces (NAT/private host); advertising Tor v3 onion address only. Set DCROXIDE_EXTERNAL_IP=<ip> if port ${P2P_PORT} is forwarded."
    fi
}

write_dcroxide_config() {
    # Inspect and read DCROXIDE_CONF strictly as DCROXIDE_USER so root never
    # opens or races symlinks inside a directory owned by the service account.
    local conf_state=0
    run_as_user "$DCROXIDE_USER" "$DCROXIDE_HOME" \
        sh -c '
            conf="$1" marker="$2" onion="$3"
            if [ -L "$conf" ]; then exit 10; fi
            if [ ! -e "$conf" ]; then exit 0; fi
            if [ ! -f "$conf" ]; then exit 11; fi
            if ! grep -qF -- "$marker" "$conf"; then
                if grep -qF -- "$onion" "$conf"; then exit 20; else exit 21; fi
            fi
            exit 0
        ' sh "$DCROXIDE_CONF" "$DCROXIDE_CONF_MARKER" "$ONION_ADDR" || conf_state=$?

    case "$conf_state" in
        0)  ;;
        10) die "${DCROXIDE_CONF} is a symlink; refusing to read or overwrite it." ;;
        11) die "${DCROXIDE_CONF} is not a regular file; refusing to read or overwrite it." ;;
        20)
            log_message "${DCROXIDE_CONF} was customized manually; leaving it untouched."
            return 0
            ;;
        21)
            log_message "${DCROXIDE_CONF} was customized manually; leaving it untouched."
            log_message "Note: add 'externalip=${ONION_ADDR}' and 'onion=127.0.0.1:${SOCKS_PORT}' to ${DCROXIDE_CONF} to advertise your Tor v3 address."
            return 0
            ;;
        *)  die "Failed to inspect ${DCROXIDE_CONF} (exit ${conf_state})." ;;
    esac

    local staged="${TMP_DIR}/dcroxide.conf"
    {
        cat <<EOF
[Application Options]

${DCROXIDE_CONF_MARKER} — remove this line to keep manual edits across reruns.

; Accept incoming peer connections on all IPv4 and IPv6 interfaces (clearnet
; peers as well as loopback streams forwarded from the local Arti onion service).
listen=:${P2P_PORT}

; Dial outbound .onion peers through the local Arti SOCKS5 proxy with per-peer
; circuit isolation while keeping IPv4/IPv6 clearnet traffic direct.
onion=127.0.0.1:${SOCKS_PORT}
torisolation=1

; All inbound onion peers arrive through Arti from 127.0.0.1, and dcroxide/dcrd
; key both host bans and per-IP connection limits on the bare peer IP. A short
; ban duration keeps maxpeers, misbehavior scoring, and immediate disconnects
; intact while preventing one malformed Tor frame from banning 127.0.0.1 for 24
; hours, and raising maxsameip (default 5) keeps inbound Tor peers and crawlers
; from hitting the per-IP cap on 127.0.0.1.
banduration=${BAN_DURATION}
maxsameip=${MAX_SAME_IP}

; Advertise reachable clearnet and Tor v3 onion addresses to peers.
; Setting any externalip disables automatic local-interface enumeration, so
; routable clearnet IPs are listed alongside the .onion address.
EOF
        local ext_ip
        for ext_ip in ${CLEARNET_EXTERNAL_IPS[@]+"${CLEARNET_EXTERNAL_IPS[@]}"}; do
            printf 'externalip=%s\n' "$ext_ip"
        done
        printf 'externalip=%s\n' "$ONION_ADDR"
    } > "$staged"

    if run_as_user "$DCROXIDE_USER" "$DCROXIDE_HOME" \
        sh -c '[ -f "$1" ] && [ ! -L "$1" ] && cmp -s - "$1"' sh "$DCROXIDE_CONF" < "$staged"; then
        log_message "dcroxide configuration at ${DCROXIDE_CONF} is up to date."
    else
        # Write and rename as DCROXIDE_USER so root never creates files inside
        # a directory owned by the service account.
        run_as_user "$DCROXIDE_USER" "$DCROXIDE_HOME" \
            sh -c 'rm -f "$1" && umask 077 && cat > "$1" && mv -f "$1" "$2"' sh \
            "${DCROXIDE_HOME}/.dcroxide.conf.new" "$DCROXIDE_CONF" < "$staged"
        NEEDS_DCROXIDE_RESTART=1
        log_message "dcroxide configuration installed/updated at ${DCROXIDE_CONF}."
    fi
}

# --- Systemd Sandboxing & Units ---
container_type() {
    command -v systemd-detect-virt >/dev/null 2>&1 || return 1
    systemd-detect-virt --container 2>/dev/null
}

systemd_version() {
    local v
    v=$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}') || true
    if [[ "${v:-}" =~ ^[0-9]+$ ]]; then
        echo "$v"
    else
        echo 0
    fi
}

systemd_sandbox_works() {
    command -v systemd-run >/dev/null 2>&1 || return 1
    local true_bin sver
    true_bin=$(type -P true) || return 1
    sver=$(systemd_version)
    local -a opts=(--quiet --wait)
    if [ "$sver" -ge 236 ]; then
        opts+=(--collect)
    fi
    systemd-run "${opts[@]}" "$@" -- "$true_bin" >/dev/null 2>&1
}

# Single source of truth for mount/device/kernel/UTS and /proc sandbox
# directives shared by probe_systemd_sandbox() and render_sandbox_directives().
sandbox_ns_directives() {
    local rw_paths="$1"
    printf '%s\n' \
        ProtectSystem=strict \
        "ReadWritePaths=${rw_paths}" \
        ProtectHome=true \
        PrivateTmp=true \
        PrivateDevices=true \
        ProtectClock=true \
        ProtectControlGroups=true \
        ProtectKernelLogs=true \
        ProtectKernelModules=true \
        ProtectKernelTunables=true \
        ProtectHostname=true
}

readonly -a SANDBOX_PROC_DIRECTIVES=(
    ProtectProc=invisible
    ProcSubset=pid
)

probe_systemd_sandbox() {
    [ "$SANDBOX_PROBED" -eq 0 ] || return 0
    SANDBOX_PROBED=1
    SANDBOX_WARNING=""

    local ctype=""
    if ctype=$(container_type); then
        local sver prop
        sver=$(systemd_version)
        local -a ns_props=(
            -p "User=${DCROXIDE_USER}"
            -p "Group=${DCROXIDE_USER}"
            -p NoNewPrivileges=true
        )
        # Skip properties that older systemd-run versions reject as unknown;
        # when sver is 0 (unparseable version), probe all directives before emitting.
        while IFS= read -r prop; do
            case "$prop" in
                ProtectHostname=*)   [ "$sver" -ne 0 ] && [ "$sver" -lt 242 ] && continue ;;
                ProtectKernelLogs=*) [ "$sver" -ne 0 ] && [ "$sver" -lt 244 ] && continue ;;
                ProtectClock=*)      [ "$sver" -ne 0 ] && [ "$sver" -lt 245 ] && continue ;;
            esac
            ns_props+=(-p "$prop")
        done < <(sandbox_ns_directives "$DCROXIDE_HOME")

        local -a proc_props=()
        for prop in "${SANDBOX_PROC_DIRECTIVES[@]}"; do
            proc_props+=(-p "$prop")
        done

        if [ "$sver" -eq 0 ] || [ "$sver" -ge 247 ]; then
            if systemd_sandbox_works "${ns_props[@]}" "${proc_props[@]}"; then
                : # full hardening works inside this container
            elif systemd_sandbox_works "${ns_props[@]}"; then
                USE_PROC_SANDBOX=0
                SANDBOX_WARNING="Container (${ctype}) restricts private /proc mounts; ProtectProc/ProcSubset hardening was omitted."
                log_message "$SANDBOX_WARNING"
            else
                USE_NS_SANDBOX=0
                USE_PROC_SANDBOX=0
                SANDBOX_WARNING="Container (${ctype}) restricts mount/namespace sandboxing; mount/UTS/proc directives were omitted (enable LXC nesting and rerun for full hardening)."
                log_message "$SANDBOX_WARNING"
            fi
        elif ! systemd_sandbox_works "${ns_props[@]}"; then
            USE_NS_SANDBOX=0
            USE_PROC_SANDBOX=0
            SANDBOX_WARNING="Container (${ctype}) restricts mount/namespace sandboxing; mount/UTS/proc directives were omitted (enable LXC nesting and rerun for full hardening)."
            log_message "$SANDBOX_WARNING"
        fi
    fi
}

render_sandbox_directives() {
    local rw_paths="$1" strict_proc_and_resources="${2:-0}"
    cat <<'EOF'
# --- Security hardening ---
NoNewPrivileges=true
EOF
    if [ "$USE_NS_SANDBOX" -eq 1 ]; then
        sandbox_ns_directives "$rw_paths"
        if [ "$USE_PROC_SANDBOX" -eq 1 ]; then
            if [ "$strict_proc_and_resources" -eq 1 ]; then
                echo "# /proc hardening (systemd >= 247; older versions log a warning and ignore)."
                printf '%s\n' "${SANDBOX_PROC_DIRECTIVES[@]}"
            else
                cat <<'EOF'
# /proc hardening (systemd >= 247; older versions log a warning and ignore).
# ProcSubset=pid is omitted for Arti: secmem-proc's rustix-linux-procfs check
# rejects subset=pid (/proc st_nlink == 2) when reading /proc/self/status, and
# tor-memquota reads /proc/meminfo to size its memory quota.
ProtectProc=invisible
EOF
            fi
        else
            cat <<'EOF'
# /proc hardening omitted: container restricts private procfs mounts.
EOF
        fi
    else
        cat <<'EOF'
# Mount/UTS/proc namespace hardening omitted: container restricts mount
# namespaces (enable nesting in LXC and rerun for full hardening).
EOF
    fi
    cat <<'EOF'
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
EOF
    if [ "$strict_proc_and_resources" -eq 1 ]; then
        cat <<'EOF'
SystemCallFilter=~@privileged @resources
EOF
    else
        cat <<'EOF'
# @resources is kept for Arti: secmem-proc's harden_process calls
# setrlimit(RLIMIT_CORE, 0) at startup and aborts on EPERM.
SystemCallFilter=~@privileged
EOF
    fi
    cat <<'EOF'
CapabilityBoundingSet=
UMask=0077
MemoryDenyWriteExecute=true
EOF
}

write_arti_service() {
    probe_systemd_sandbox
    local unit="/etc/systemd/system/arti.service"
    local staged="${TMP_DIR}/arti.service"

    log_message "Rendering arti systemd unit..."
    {
        cat <<EOF
[Unit]
Description=Arti Tor proxy and onion service
Documentation=https://arti.torproject.org
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=${ARTI_USER}
Group=${ARTI_USER}
ExecStart=${BIN_DIR}/arti proxy -c ${ARTI_CONF}
Restart=on-failure
RestartSec=5
TimeoutStopSec=60
LimitNOFILE=65536

EOF
        render_sandbox_directives "${ARTI_HOME} ${ARTI_CACHE}" 0
        cat <<'EOF'

[Install]
WantedBy=multi-user.target
EOF
    } > "$staged"

    if [ -f "$unit" ] && cmp -s "$staged" "$unit"; then
        log_message "arti systemd unit is up to date."
    else
        install -m 0644 -o root -g root "$staged" "/etc/systemd/system/.arti.service.new"
        mv -f "/etc/systemd/system/.arti.service.new" "$unit"
        NEEDS_ARTI_RESTART=1
        log_message "arti systemd unit installed/updated."
    fi
}

write_dcroxide_service() {
    probe_systemd_sandbox
    local unit="/etc/systemd/system/dcroxide.service"
    local staged="${TMP_DIR}/dcroxide.service"

    log_message "Rendering dcroxide systemd unit..."
    {
        cat <<EOF
[Unit]
Description=Decred full-node daemon (dcroxide)
Documentation=https://github.com/jzbz/dcroxide
After=network-online.target arti.service
Wants=network-online.target arti.service

[Service]
Type=exec
User=${DCROXIDE_USER}
Group=${DCROXIDE_USER}
ExecStart=${BIN_DIR}/dcroxide --appdata=${DCROXIDE_HOME}
Restart=on-failure
RestartSec=5
TimeoutStopSec=180
LimitNOFILE=65536
EOF
        if [ -n "${DCROXIDE_MEMORY_MAX:-}" ]; then
            printf 'MemoryMax=%s\n' "$DCROXIDE_MEMORY_MAX"
        fi
        printf '\n'
        render_sandbox_directives "$DCROXIDE_HOME" 1
        cat <<'EOF'

[Install]
WantedBy=multi-user.target
EOF
    } > "$staged"

    if [ -f "$unit" ] && cmp -s "$staged" "$unit"; then
        log_message "dcroxide systemd unit is up to date."
    else
        install -m 0644 -o root -g root "$staged" "/etc/systemd/system/.dcroxide.service.new"
        mv -f "/etc/systemd/system/.dcroxide.service.new" "$unit"
        NEEDS_DCROXIDE_RESTART=1
        log_message "dcroxide systemd unit installed/updated."
    fi
}

write_status_script() {
    local staged="${TMP_DIR}/dcroxide-status.sh"
    local clearnet_summary=":${P2P_PORT}"
    if [ ${#CLEARNET_EXTERNAL_IPS[@]} -gt 0 ]; then
        clearnet_summary="${CLEARNET_EXTERNAL_IPS[*]} (port ${P2P_PORT})"
    fi

    log_message "Creating status script at ${BIN_DIR}/dcroxide-status.sh..."
    {
        printf '#!/usr/bin/env bash\n'
        printf 'DCROXIDE_REV=%q\n' "$DCROXIDE_SHORT_REV"
        printf 'ARTI_VERSION=%q\n' "$ARTI_VER"
        printf 'ONION_PEER_ADDR=%q\n' "${ONION_ADDR}:${P2P_PORT}"
        printf 'CLEARNET_ADDRS=%q\n' "$clearnet_summary"
    } > "$staged"

    cat >> "$staged" <<'EOF'
set -euo pipefail

cat <<'ART'

    ██████╗  ██████╗██████╗  ██████╗ ██╗  ██╗██╗██████╗ ███████╗
    ██╔══██╗██╔════╝██╔══██╗██╔═══██╗╚██╗██╔╝██║██╔══██╗██╔════╝
    ██║  ██║██║     ██████╔╝██║   ██║ ╚███╔╝ ██║██║  ██║█████╗
    ██║  ██║██║     ██╔══██╗██║   ██║ ██╔██╗ ██║██║  ██║██╔══╝
    ██████╔╝╚██████╗██║  ██║╚██████╔╝██╔╝ ██╗██║██████╔╝███████╗
    ╚═════╝  ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝
ART

printf ' d c r o x i d e   %s   +   a r t i   %s\n' "$DCROXIDE_REV" "$ARTI_VERSION"
echo "====================================================="
printf ' Clearnet P2P: %s\n' "$CLEARNET_ADDRS"
printf ' Tor v3 P2P:   %s\n' "$ONION_PEER_ADDR"
echo ""

can_read_journal() {
    [ "$(id -u)" -eq 0 ] && return 0
    local groups
    groups=$(id -nG 2>/dev/null || true)
    [[ " ${groups} " == *" systemd-journal "* || " ${groups} " == *" adm "* ]]
}

if command -v journalctl >/dev/null 2>&1 && can_read_journal; then
    echo "Monitoring dcroxide and arti service logs (Ctrl-C to exit)..."
    echo ""
    exec journalctl -u dcroxide -u arti -f --no-pager
fi

LOG_FILE="/var/lib/dcroxide/logs/mainnet/dcroxide.log"
if [ -r "$LOG_FILE" ]; then
    exec tail -f "$LOG_FILE"
fi

echo "Error: insufficient permissions to read dcroxide/arti logs. Try:" >&2
echo "  sudo journalctl -u dcroxide -u arti -f" >&2
echo "  sudo tail -f $LOG_FILE" >&2
exit 1
EOF

    install -m 0755 -o root -g root "$staged" "${BIN_DIR}/.dcroxide-status.sh.new"
    mv -f "${BIN_DIR}/.dcroxide-status.sh.new" "${BIN_DIR}/dcroxide-status.sh"
}

# --- Service Startup & Summary ---
start_or_restart_unit() {
    local unit="$1" needs_restart="$2"
    log_message "Enabling ${unit}..."
    systemctl enable "$unit" >/dev/null 2>&1 || systemctl enable "$unit"

    if systemctl is-active --quiet "$unit" && [ "$needs_restart" -eq 0 ]; then
        log_message "${unit} is already running and nothing changed; leaving it untouched."
        return 0
    fi

    log_message "(Re)starting ${unit}..."
    if [ "$unit" = "arti.service" ]; then
        STOPPED_ARTI=0
    elif [ "$unit" = "dcroxide.service" ]; then
        STOPPED_DCROXIDE=0
    fi

    systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    systemctl restart "$unit" || true

    # Under Type=exec, is-active turns true right after execve(), before the
    # daemon finishes startup checks; confirm it stays active briefly.
    local _
    for _ in $(seq 1 15); do
        if systemctl is-active --quiet "$unit"; then
            sleep 2
            if systemctl is-active --quiet "$unit"; then
                log_message "${unit} started successfully."
                return 0
            fi
        fi
        systemctl is-failed --quiet "$unit" && break
        sleep 1
    done

    log_message "${unit} failed to start; recent journal entries follow:"
    local jout
    jout=$(journalctl -u "$unit" -n 25 --no-pager 2>/dev/null || true)
    if [ -n "$jout" ]; then
        printf '%s\n' "$jout" >&2
        printf '%s\n' "$jout" | append_log 2>/dev/null || true
    fi
    die "${unit} failed to start. Inspect with: journalctl -u ${unit%.service} -e"
}

start_services() {
    systemctl daemon-reload
    start_or_restart_unit "arti.service" "$NEEDS_ARTI_RESTART"
    start_or_restart_unit "dcroxide.service" "$NEEDS_DCROXIDE_RESTART"
}

print_summary() {
    log_message "Installation complete."
    local clearnet_line
    if [ ${#CLEARNET_EXTERNAL_IPS[@]} -gt 0 ]; then
        clearnet_line="0.0.0.0:${P2P_PORT} / [::]:${P2P_PORT} (advertising: ${CLEARNET_EXTERNAL_IPS[*]})"
    else
        clearnet_line="0.0.0.0:${P2P_PORT} / [::]:${P2P_PORT} (NAT/private host — set DCROXIDE_EXTERNAL_IP=<ip> if port-forwarded)"
    fi

    cat <<SUMMARY

✅ Installation complete! dcroxide (${DCROXIDE_SHORT_REV}) and Arti (${ARTI_VER}) are running.
   - Clearnet P2P:        ${clearnet_line}
   - Tor v3 P2P (.onion): ${ONION_ADDR}:${P2P_PORT}
   - Arti SOCKS5 proxy:   127.0.0.1:${SOCKS_PORT}
   - Host ban duration:   ${BAN_DURATION} (keeps onion ingress from being locked out via 127.0.0.1; also applies to clearnet)
   - Max same-IP peers:   ${MAX_SAME_IP} (allows concurrent inbound Arti onion peers on 127.0.0.1; also applies to clearnet)
   - Firewall note:       allow inbound TCP ${P2P_PORT} for clearnet peers (Tor onion needs no inbound port)
   - Check status:        systemctl status dcroxide arti
   - Live monitor:        dcroxide-status.sh
   - View logs:           journalctl -u dcroxide -f
                          journalctl -u arti -f
   - Config files:        ${DCROXIDE_CONF}
                          ${ARTI_CONF}
   - Installed binaries:  dcroxide, addblock, promptsecret, gencerts, arti

SUMMARY
    if [ -n "$SANDBOX_WARNING" ]; then
        printf '⚠️  Note: %s\n\n' "$SANDBOX_WARNING"
    fi
}

# --- Main ---
main() {
    require_root
    require_systemd

    umask 022
    if [ -L "$LOG_FILE" ] || ! append_log </dev/null 2>/dev/null; then
        echo "ERROR: Refusing to follow symlink or unable to open ${LOG_FILE}." >&2
        exit 1
    fi
    log_message "Starting dcroxide + Arti node setup..."

    TMP_DIR=$(mktemp -d)
    log_message "Using temporary directory: $TMP_DIR"

    validate_inputs
    check_conflicting_services
    check_disk_space
    install_dependencies
    detect_arch
    setup_build_user

    # Fetch and compile while any existing services stay up, so a build failure
    # never costs downtime. The Rust toolchain is prepared lazily only if a
    # build is actually needed.
    sync_dcroxide_source
    build_or_stage_dcroxide
    resolve_arti_version
    build_or_stage_arti

    setup_users_and_dirs
    install_arti_binary
    install_dcroxide_binaries
    write_arti_config
    ensure_onion_address
    resolve_clearnet_external_ips
    write_dcroxide_config
    write_arti_service
    write_dcroxide_service
    write_status_script
    start_services
    print_summary
}

main "$@"
