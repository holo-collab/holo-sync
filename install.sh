#!/bin/sh
set -eu

REPO="${HOLO_SYNC_REPO:-holo-collab/holo-sync}"
VERSION="${HOLO_SYNC_VERSION:-latest}"
BASE_URL="${HOLO_SYNC_BASE_URL:-}"
if [ -z "$BASE_URL" ]; then
    if [ "$VERSION" = "latest" ]; then
        BASE_URL="https://github.com/$REPO/releases/latest/download"
    else
        BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
    fi
fi

say() { printf '%s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

has_cmd() { command -v "$1" >/dev/null 2>&1; }

fetch_to_file() {
    url="$1"
    out="$2"
    accept="${3:-}"
    if has_cmd curl; then
        if [ -n "$accept" ]; then
            curl -fsSL --connect-timeout 10 -H "Accept: $accept" "$url" -o "$out"
        else
            curl -fsSL --connect-timeout 10 "$url" -o "$out"
        fi
    elif has_cmd wget; then
        if [ -n "$accept" ]; then
            wget -qO "$out" -T 12 --header="Accept: $accept" "$url"
        else
            wget -qO "$out" -T 12 "$url"
        fi
    elif has_cmd uclient-fetch; then
        if [ -n "$accept" ]; then
            uclient-fetch -qO "$out" -T 12 --header="Accept: $accept" "$url"
        else
            uclient-fetch -qO "$out" -T 12 "$url"
        fi
    else
        die "Need curl, wget, or uclient-fetch to download files."
    fi
}

fetch_stdout() {
    url="$1"
    if has_cmd curl; then
        curl -fsSL --connect-timeout 10 "$url"
    elif has_cmd wget; then
        wget -qO- -T 12 "$url"
    elif has_cmd uclient-fetch; then
        uclient-fetch -qO- -T 12 "$url"
    else
        return 1
    fi
}

RELEASE_JSON_CACHE=""
download_release_asset() {
    _name="$1"
    _dest="$2"
    if fetch_to_file "$BASE_URL/$_name" "$_dest" 2>/dev/null; then
        return 0
    fi
    [ -z "${HOLO_SYNC_BASE_URL:-}" ] || return 1
    if [ -z "$RELEASE_JSON_CACHE" ]; then
        if [ "$VERSION" = "latest" ]; then
            _api="https://api.github.com/repos/$REPO/releases/latest"
        else
            _api="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
        fi
        RELEASE_JSON_CACHE=$(fetch_stdout "$_api" 2>/dev/null || true)
    fi
    [ -n "$RELEASE_JSON_CACHE" ] || return 1
    _asset_api=$(printf '%s' "$RELEASE_JSON_CACHE" | tr ',{}' '\n\n\n' | awk -F'"' -v n="$_name" '
        /\/releases\/assets\// { u = $4 }
        $2 == "name" && $4 == n { print u; exit }
    ')
    [ -n "$_asset_api" ] || return 1
    fetch_to_file "$_asset_api" "$_dest" "application/octet-stream"
}

calc_sha256() {
    file="$1"
    if has_cmd sha256sum; then
        sha256sum "$file" | awk '{print $1}'
    elif has_cmd shasum; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif has_cmd openssl; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        return 1
    fi
}

gen_key() {
    if [ -r /dev/urandom ]; then
        LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true
    elif has_cmd openssl; then
        openssl rand -hex 12
    else
        printf 'holo_%s_%s\n' "$(date +%s)" "$$"
    fi
}

TTY_INPUT=""
if [ -t 0 ]; then
    TTY_INPUT="/dev/stdin"
elif [ -r /dev/tty ]; then
    TTY_INPUT="/dev/tty"
fi

ask() {
    _prompt="$1"
    _default="${2:-}"
    _ans=""
    if [ "${HOLO_SYNC_NONINTERACTIVE:-0}" = "1" ] || [ -z "$TTY_INPUT" ]; then
        printf '%s' "$_default"
        return 0
    fi
    if [ -n "$_default" ]; then
        printf '%s [%s]: ' "$_prompt" "$_default" >/dev/tty 2>/dev/null || printf '%s [%s]: ' "$_prompt" "$_default" >&2
    else
        printf '%s: ' "$_prompt" >/dev/tty 2>/dev/null || printf '%s: ' "$_prompt" >&2
    fi
    IFS= read -r _ans <"$TTY_INPUT" || _ans=""
    if [ -z "$_ans" ]; then
        printf '%s' "$_default"
    else
        printf '%s' "$_ans"
    fi
}

ask_yes_no() {
    _prompt="$1"
    _def="$2"
    if [ "$_def" = "y" ]; then
        _hint="Y/n"
    else
        _hint="y/N"
    fi
    _raw=$(ask "$_prompt ($_hint)" "$_def")
    case "$_raw" in
        [Yy]*) printf '1' ;;
        *) printf '0' ;;
    esac
}

detect_platform() {
    OS_KIND=""
    ASSET_PLAT=""
    ARCH_RAW=$(uname -m 2>/dev/null || echo "unknown")

    if [ -f /etc/openwrt_release ]; then
        OS_KIND="openwrt"
        OWRT_ARCH=$(sed -n "s/^DISTRIB_ARCH='\(.*\)'/\1/p" /etc/openwrt_release | head -n1 || true)
        case "$OWRT_ARCH" in
            mipsel_24kc*) ASSET_PLAT="openwrt-mipsel_24kc" ;;
            aarch64*) ASSET_PLAT="linux-aarch64" ;;
            x86_64*) ASSET_PLAT="linux-x86_64" ;;
            *)
                case "$ARCH_RAW" in
                    aarch64|arm64) ASSET_PLAT="linux-aarch64" ;;
                    x86_64|amd64) ASSET_PLAT="linux-x86_64" ;;
                    *) ASSET_PLAT="openwrt-$OWRT_ARCH" ;;
                esac
                ;;
        esac
        return 0
    fi

    if [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux/files/usr ]; then
        OS_KIND="termux"
        case "$ARCH_RAW" in
            aarch64|arm64) ASSET_PLAT="android-arm64" ;;
            *) ASSET_PLAT="android-$ARCH_RAW" ;;
        esac
        return 0
    fi

    UNAME_S=$(uname -s 2>/dev/null || echo "unknown")
    case "$UNAME_S" in
        Linux)
            OS_KIND="linux"
            case "$ARCH_RAW" in
                x86_64|amd64) ASSET_PLAT="linux-x86_64" ;;
                aarch64|arm64) ASSET_PLAT="linux-aarch64" ;;
                *) ASSET_PLAT="linux-$ARCH_RAW" ;;
            esac
            ;;
        Darwin)
            OS_KIND="macos"
            case "$ARCH_RAW" in
                arm64|aarch64) ASSET_PLAT="macos-arm64" ;;
                x86_64|amd64) ASSET_PLAT="macos-x86_64" ;;
                *) ASSET_PLAT="macos-$ARCH_RAW" ;;
            esac
            ;;
        *)
            die "Unsupported OS: $UNAME_S ($ARCH_RAW)"
            ;;
    esac
}

detect_lan_ip() {
    if [ "$OS_KIND" = "openwrt" ] && has_cmd uci; then
        _ip=$(uci -q get network.lan.ipaddr 2>/dev/null | awk '{print $1}' || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    if has_cmd ip; then
        _ip=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -n1 || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    if [ "$OS_KIND" = "macos" ] && has_cmd ipconfig; then
        for _iface in en0 en1; do
            _ip=$(ipconfig getifaddr "$_iface" 2>/dev/null || true)
            if [ -n "$_ip" ]; then
                printf '%s' "$_ip"
                return 0
            fi
        done
    fi
    if has_cmd hostname; then
        _ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    printf '127.0.0.1'
}

read_service_logs() {
    case "$OS_KIND" in
        openwrt)
            logread 2>/dev/null | grep "holo-sync" | tail -n 80 || true
            ;;
        termux)
            tail -n 80 "$HOME/holo-sync/holo-sync.log" 2>/dev/null || true
            ;;
        macos)
            tail -n 80 "$HOME/Library/Logs/holo-sync.log" 2>/dev/null || true
            ;;
        linux)
            if [ "$(id -u)" -eq 0 ] && has_cmd journalctl && systemctl is-active --quiet holo-sync 2>/dev/null; then
                journalctl -u holo-sync -n 80 --no-pager 2>/dev/null || true
            elif has_cmd journalctl && systemctl --user is-active --quiet holo-sync 2>/dev/null; then
                journalctl --user -u holo-sync -n 80 --no-pager 2>/dev/null || true
            else
                tail -n 80 "$HOME/.local/share/holo-sync/holo-sync.log" 2>/dev/null || true
            fi
            ;;
    esac
}

uninstall_holo_sync() {
    detect_platform
    say "Stopping and removing holo-sync ($OS_KIND)..."
    case "$OS_KIND" in
        openwrt)
            /etc/init.d/holo-sync stop 2>/dev/null || true
            /etc/init.d/holo-sync disable 2>/dev/null || true
            rm -f /etc/init.d/holo-sync /usr/bin/holo-sync-server /etc/config/holo-sync
            say "Removed binary and service. Database kept at /srv/holo-sync/ if present."
            ;;
        termux)
            if [ -f "$HOME/holo-sync/holo-sync.pid" ]; then
                kill "$(cat "$HOME/holo-sync/holo-sync.pid")" 2>/dev/null || true
            fi
            rm -f "$PREFIX/bin/holo-sync-server" "$HOME/.termux/boot/holo-sync.sh" "$HOME/holo-sync/start.sh" "$HOME/holo-sync/stop.sh" "$HOME/holo-sync/holo-sync.env"
            say "Removed binary and Termux scripts. Database kept in $HOME/holo-sync/."
            ;;
        macos)
            launchctl unload "$HOME/Library/LaunchAgents/dev.holomanga.holo-sync.plist" 2>/dev/null || true
            rm -f "$HOME/Library/LaunchAgents/dev.holomanga.holo-sync.plist" "$HOME/.local/bin/holo-sync-server" /usr/local/bin/holo-sync-server
            say "Removed binary and LaunchAgent. Database kept in $HOME/Library/Application Support/holo-sync/."
            ;;
        linux)
            if [ "$(id -u)" -eq 0 ] && has_cmd systemctl; then
                systemctl disable --now holo-sync 2>/dev/null || true
                rm -f /etc/systemd/system/holo-sync.service /usr/local/bin/holo-sync-server /etc/holo-sync/holo-sync.env
                systemctl daemon-reload 2>/dev/null || true
            else
                if [ -f "$HOME/.local/share/holo-sync/holo-sync.pid" ]; then
                    kill "$(cat "$HOME/.local/share/holo-sync/holo-sync.pid")" 2>/dev/null || true
                    rm -f "$HOME/.local/share/holo-sync/holo-sync.pid"
                fi
                systemctl --user disable --now holo-sync 2>/dev/null || true
                rm -f "$HOME/.config/systemd/user/holo-sync.service" "$HOME/.local/bin/holo-sync-server" "$HOME/.config/holo-sync/holo-sync.env"
                systemctl --user daemon-reload 2>/dev/null || true
            fi
            say "Removed binary and service files. Sync DB directory was kept."
            ;;
    esac
    exit 0
}

for arg in "$@"; do
    case "$arg" in
        --uninstall) uninstall_holo_sync ;;
        -h|--help)
            cat <<'EOF'
holo-sync interactive installer

Usage:
  sh install.sh               Interactive guided install & first-time setup
  sh install.sh --uninstall   Remove holo-sync service and binary (keeps DB)

Environment overrides for automated runs:
  HOLO_SYNC_VERSION=latest|v0.x.y
  HOLO_SYNC_MODE=1|2|3        1=LAN only, 2=Tailscale, 3=Cloudflare Tunnel
  HOLO_SYNC_NONINTERACTIVE=1  Accept defaults / env values without prompting
EOF
            exit 0
            ;;
    esac
done

[ "${HOLO_SYNC_UNINSTALL:-0}" = "1" ] && uninstall_holo_sync

detect_platform
LAN_IP=$(detect_lan_ip)

# Pre-load existing config so re-running install.sh preserves vault DB, access key & cache settings.
EXISTING_ENV=""
EXISTING_ACCESS_KEY=""
EXISTING_DB=""
EXISTING_CACHE_MODE=""
EXISTING_CACHE_DIR=""
EXISTING_CACHE_MAX_GB=""
EXISTING_S3_ENDPOINT=""
EXISTING_S3_BUCKET=""
EXISTING_S3_REGION=""
EXISTING_S3_ACCESS_KEY=""
EXISTING_S3_SECRET_KEY=""
for _cand in "/etc/holo-sync/holo-sync.env" "$HOME/.config/holo-sync/holo-sync.env" "$HOME/holo-sync/holo-sync.env" "$HOME/Library/Application Support/holo-sync/holo-sync.env"; do
    if [ -f "$_cand" ]; then
        EXISTING_ENV="$_cand"
        break
    fi
done
if [ -n "$EXISTING_ENV" ]; then
    say "Found existing config at $EXISTING_ENV — preserving vault DB & keys as defaults."
    _get_env() { sed -n "s/^$1='\(.*\)'\$/\1/p; s/^$1=\"\(.*\)\"\$/\1/p; s/^$1=\([^'\"]*\)\$/\1/p" "$EXISTING_ENV" | head -n1 || true; }
    EXISTING_ACCESS_KEY=$(_get_env SYNC_ACCESS_KEY)
    EXISTING_DB=$(_get_env SYNC_DB)
    EXISTING_CACHE_MODE=$(_get_env SYNC_CACHE_MODE)
    EXISTING_CACHE_DIR=$(_get_env SYNC_CACHE_DIR)
    EXISTING_CACHE_MAX_GB=$(_get_env SYNC_CACHE_MAX_GB)
    EXISTING_S3_ENDPOINT=$(_get_env SYNC_CACHE_S3_ENDPOINT)
    EXISTING_S3_BUCKET=$(_get_env SYNC_CACHE_S3_BUCKET)
    EXISTING_S3_REGION=$(_get_env SYNC_CACHE_S3_REGION)
    EXISTING_S3_ACCESS_KEY=$(_get_env SYNC_CACHE_S3_ACCESS_KEY)
    EXISTING_S3_SECRET_KEY=$(_get_env SYNC_CACHE_S3_SECRET_KEY)
elif [ "$OS_KIND" = "openwrt" ] && has_cmd uci && uci -q get holo-sync.main >/dev/null 2>&1; then
    say "Found existing OpenWrt config (holo-sync.main) — preserving DB & access key as defaults."
    EXISTING_ACCESS_KEY=$(uci -q get holo-sync.main.access_key 2>/dev/null || true)
    EXISTING_DB=$(uci -q get holo-sync.main.db 2>/dev/null || true)
fi
[ -n "$EXISTING_DB" ] && DB_PATH="${HOLO_SYNC_DB:-$EXISTING_DB}"

say ""
say "============================================================"
say "  holo-sync Interactive Setup (3 Steps)"
say "  Detected: $OS_KIND ($ASSET_PLAT) | LAN IP: $LAN_IP"
say "============================================================"
say ""
say "Step 1/3 — Media Cache Storage (zero-upload E2EE):"
say "  1) None — Sync only              (recommended for OpenWrt routers / low RAM)"
say "  2) Local disk cache (E2EE)       (best for NAS / PC / Linux / macOS; LRU GB cap)"
say "  3) S3 / Cloudflare R2 cache (E2EE) (offload cache to R2 / Backblaze / MinIO)"
say ""

CACHE_MODE="${HOLO_SYNC_CACHE_MODE:-}"
while [ -z "$CACHE_MODE" ]; do
    _def_cm="1"
    [ "$OS_KIND" = "linux" ] || [ "$OS_KIND" = "macos" ] && _def_cm="2"
    [ "$EXISTING_CACHE_MODE" = "none" ] && _def_cm="1"
    [ "$EXISTING_CACHE_MODE" = "disk" ] && _def_cm="2"
    [ "$EXISTING_CACHE_MODE" = "s3" ] && _def_cm="3"
    _cpick=$(ask "Choose cache mode (1, 2, or 3)" "$_def_cm")
    case "$_cpick" in
        1) CACHE_MODE="none" ;;
        2) CACHE_MODE="disk" ;;
        3) CACHE_MODE="s3" ;;
        *) say "Please enter 1, 2, or 3." ;;
    esac
done

CACHE_DIR=""
CACHE_MAX_GB="10"
S3_ENDPOINT=""
S3_BUCKET=""
S3_REGION="auto"
S3_ACCESS_KEY=""
S3_SECRET_KEY=""

if [ "$CACHE_MODE" = "disk" ]; then
    if [ "$OS_KIND" = "openwrt" ] || [ "$OS_KIND" = "termux" ]; then
        say "Note: low-RAM mode caps cached objects at 8 MB and serializes upstream fetches."
    fi
    if [ -n "$EXISTING_CACHE_DIR" ]; then
        _def_cd="$EXISTING_CACHE_DIR"
    elif [ "$OS_KIND" = "openwrt" ]; then
        _def_cd="/srv/holo-sync/cache"
    elif [ "$OS_KIND" = "termux" ]; then
        _def_cd="$HOME/holo-sync/cache"
    elif [ "$OS_KIND" = "macos" ]; then
        _def_cd="$HOME/Library/Application Support/holo-sync/cache"
    else
        _def_cd="$HOME/.local/share/holo-sync/cache"
        [ "$(id -u)" -eq 0 ] && _def_cd="/var/lib/holo-sync/cache"
    fi
    CACHE_DIR="${HOLO_SYNC_CACHE_DIR:-$(ask "Local cache folder path" "$_def_cd")}"
    CACHE_MAX_GB="${HOLO_SYNC_CACHE_MAX_GB:-$(ask "Max disk cache size in GB (LRU auto-eviction)" "${EXISTING_CACHE_MAX_GB:-10}")}"
elif [ "$CACHE_MODE" = "s3" ]; then
    S3_ENDPOINT="${HOLO_SYNC_S3_ENDPOINT:-$(ask "S3 / R2 endpoint (https://...)" "$EXISTING_S3_ENDPOINT")}"
    S3_BUCKET="${HOLO_SYNC_S3_BUCKET:-$(ask "Bucket name" "${EXISTING_S3_BUCKET:-holo-sync-cache}")}"
    S3_REGION="${HOLO_SYNC_S3_REGION:-$(ask "Region" "${EXISTING_S3_REGION:-auto}")}"
    S3_ACCESS_KEY="${HOLO_SYNC_S3_ACCESS_KEY:-$(ask "S3 Access Key ID" "$EXISTING_S3_ACCESS_KEY")}"
    S3_SECRET_KEY="${HOLO_SYNC_S3_SECRET_KEY:-$(ask "S3 Secret Access Key" "$EXISTING_S3_SECRET_KEY")}"
fi

say ""
say "Step 2/3 — Access Outside Home Network:"
say "  1) Local Wi-Fi / LAN only"
say "  2) Private anywhere via Tailscale (connects over your tailnet)"
say "  3) Public HTTPS via Cloudflare    (free *.trycloudflare.com or domain)"
say ""

MODE="${HOLO_SYNC_MODE:-}"
while [ -z "$MODE" ]; do
    _pick=$(ask "Choose option (1, 2, or 3)" "2")
    case "$_pick" in
        1|2|3) MODE="$_pick" ;;
        *) say "Please enter 1, 2, or 3." ;;
    esac
done

case "$MODE" in
    1) VARIANT="lan" ;;
    2) VARIANT="tailscale" ;;
    3) VARIANT="cloudflare" ;;
esac

PORT="${HOLO_SYNC_PORT:-$(ask "HTTP port to listen on" "8787")}"

ENABLE_LAN="${HOLO_SYNC_ENABLE_LAN:-1}"
if [ -z "${HOLO_SYNC_ENABLE_LAN:-}" ] && { [ "$MODE" = "2" ] || [ "$MODE" = "3" ]; }; then
    ENABLE_LAN=$(ask_yes_no "Also allow fast direct sync on your home LAN ($LAN_IP:$PORT)?" "y")
fi

if [ "$ENABLE_LAN" = "1" ]; then
    if [ "$OS_KIND" = "openwrt" ]; then
        BIND_ADDR="${HOLO_SYNC_BIND:-$LAN_IP:$PORT}"
    else
        BIND_ADDR="${HOLO_SYNC_BIND:-0.0.0.0:$PORT}"
    fi
else
    BIND_ADDR="none"
fi

TS_ENABLED="0"
TS_HOSTNAME=""
TS_AUTH_KEY=""
CF_QUICK="0"
CF_TOKEN=""

if [ "$MODE" = "2" ]; then
    TS_ENABLED="1"
    say ""
    say "--- Tailscale Setup ---"
    say "You can either paste a Tailscale auth key (tskey-auth-...),"
    say "OR leave it blank and click the login link shown after startup."
    TS_HOSTNAME="${HOLO_SYNC_TS_HOSTNAME:-$(ask "Node name inside Tailscale" "holo-sync")}"
    TS_AUTH_KEY="${HOLO_SYNC_TS_AUTH_KEY:-$(ask "Tailscale auth key (optional, Enter to approve via link)" "")}"
fi

if [ "$MODE" = "3" ]; then
    say ""
    say "--- Cloudflare Tunnel Setup ---"
    say "  1) Quick Tunnel (instant free https://*.trycloudflare.com URL; changes on restart)"
    say "  2) Named Tunnel (paste Cloudflare Zero Trust tunnel token for permanent domain)"
    if [ -n "${HOLO_SYNC_CF_TOKEN:-}" ]; then
        CF_TOKEN="$HOLO_SYNC_CF_TOKEN"
    elif [ "${HOLO_SYNC_CF_QUICK:-0}" = "1" ]; then
        CF_QUICK="1"
    else
        _cf_pick=$(ask "Choose Cloudflare mode (1 or 2)" "1")
        if [ "$_cf_pick" = "2" ]; then
            CF_TOKEN=$(ask "Paste your Cloudflare Tunnel token" "")
            [ -n "$CF_TOKEN" ] || die "Named Tunnel token cannot be empty."
        else
            CF_QUICK="1"
        fi
    fi
fi

say ""
say "Step 3/3 — Server Protection (Access Key & Vault Limit)"
say "An Access Key locks the door so nobody else who sees your URL"
say "can store vaults on your device. (Separate from your client Sync Passphrase.)"
if [ "${HOLO_SYNC_ACCESS_KEY+set}" = "set" ]; then
    ACCESS_KEY="$HOLO_SYNC_ACCESS_KEY"
elif [ -n "$EXISTING_ACCESS_KEY" ]; then
    ACCESS_KEY=$(ask "Access Key (Enter to keep existing, or type 'none')" "$EXISTING_ACCESS_KEY")
else
    DEFAULT_KEY=$(gen_key)
    ACCESS_KEY=$(ask "Access Key (Enter for generated key, or type 'none')" "$DEFAULT_KEY")
fi
if [ "$ACCESS_KEY" = "none" ] || [ "$ACCESS_KEY" = "NONE" ]; then
    ACCESS_KEY=""
fi
MAX_VAULTS="${HOLO_SYNC_MAX_VAULTS:-$(ask "Max number of vaults allowed (0 = unlimited)" "2")}"

LOW_RAM="0"
if [ "$OS_KIND" = "openwrt" ] || [ "$OS_KIND" = "termux" ]; then
    LOW_RAM="1"
fi

# Determine install & data paths
SUDO=""
if [ "$OS_KIND" = "openwrt" ]; then
    [ "$(id -u)" -eq 0 ] || die "OpenWrt install must be run as root."
    BIN_PATH="/usr/bin/holo-sync-server"
    DB_PATH="${HOLO_SYNC_DB:-/srv/holo-sync/holo-sync.db}"
elif [ "$OS_KIND" = "termux" ]; then
    BIN_PATH="$PREFIX/bin/holo-sync-server"
    DB_PATH="${HOLO_SYNC_DB:-$HOME/holo-sync/holo-sync.db}"
elif [ "$OS_KIND" = "macos" ]; then
    if [ -w /usr/local/bin ]; then
        BIN_PATH="/usr/local/bin/holo-sync-server"
    else
        BIN_PATH="$HOME/.local/bin/holo-sync-server"
    fi
    DB_PATH="${HOLO_SYNC_DB:-$HOME/Library/Application Support/holo-sync/holo-sync.db}"
else
    if [ "$(id -u)" -eq 0 ]; then
        BIN_PATH="/usr/local/bin/holo-sync-server"
        DB_PATH="${HOLO_SYNC_DB:-/var/lib/holo-sync/holo-sync.db}"
    elif has_cmd sudo && sudo -n true 2>/dev/null; then
        SUDO="sudo"
        BIN_PATH="/usr/local/bin/holo-sync-server"
        DB_PATH="${HOLO_SYNC_DB:-/var/lib/holo-sync/holo-sync.db}"
    else
        BIN_PATH="$HOME/.local/bin/holo-sync-server"
        DB_PATH="${HOLO_SYNC_DB:-$HOME/.local/share/holo-sync/holo-sync.db}"
    fi
fi

if [ "$OS_KIND" = "openwrt" ]; then
    ASSET_NAME="holo-sync-server-${ASSET_PLAT}-${VARIANT}"
else
    ASSET_NAME="holo-sync-server-${ASSET_PLAT}"
fi
TMP_DIR=$(mktemp -d 2>/dev/null || printf '/tmp/holo-sync-install.%s' "$$")
mkdir -p "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

say ""
say "Downloading $ASSET_NAME ..."
BIN_TMP="$TMP_DIR/$ASSET_NAME"
if ! download_release_asset "$ASSET_NAME" "$BIN_TMP"; then
    # Fallback to legacy per-variant asset name if installing an older release tag.
    ASSET_NAME="holo-sync-server-${ASSET_PLAT}-${VARIANT}"
    if ! download_release_asset "$ASSET_NAME" "$BIN_TMP"; then
        die "Failed to download $ASSET_NAME from $BASE_URL"
    fi
fi

SUMS_TMP="$TMP_DIR/SHA256SUMS"
if download_release_asset "SHA256SUMS" "$SUMS_TMP" 2>/dev/null; then
    EXPECTED_SHA=$(awk -v f="$ASSET_NAME" '$2 == f || $2 == ("dist/" f) || $2 == ("./" f) {print $1; exit}' "$SUMS_TMP")
    if [ -n "$EXPECTED_SHA" ]; then
        ACTUAL_SHA=$(calc_sha256 "$BIN_TMP" || true)
        if [ -n "$ACTUAL_SHA" ] && [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
            die "SHA-256 mismatch for $ASSET_NAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
        fi
        say "Verified SHA-256 checksum."
    fi
fi

chmod +x "$BIN_TMP"
$SUDO mkdir -p "$(dirname "$BIN_PATH")" "$(dirname "$DB_PATH")"
if [ "$OS_KIND" = "openwrt" ]; then
    /etc/init.d/holo-sync stop 2>/dev/null || true
fi
$SUDO mv "$BIN_TMP" "$BIN_PATH"
$SUDO chmod 755 "$BIN_PATH"

say "Installed binary to $BIN_PATH"

write_env_file() {
    _dest="$1"
    _low="$2"
    _def_host="$3"
    _q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
    {
        printf 'SYNC_BIND=%s\n' "$(_q "$BIND_ADDR")"
        printf 'SYNC_DB=%s\n' "$(_q "$DB_PATH")"
        printf 'SYNC_LOW_RAM=%s\n' "$(_q "$_low")"
        printf 'SYNC_ALLOW_NEW_VAULTS=%s\n' "$(_q "true")"
        printf 'SYNC_MAX_VAULTS=%s\n' "$(_q "$MAX_VAULTS")"
        printf 'SYNC_ACCESS_KEY=%s\n' "$(_q "$ACCESS_KEY")"
        printf 'SYNC_TS_ENABLED=%s\n' "$(_q "$([ "$TS_ENABLED" = "1" ] && echo true || echo false)")"
        printf 'SYNC_TS_HOSTNAME=%s\n' "$(_q "${TS_HOSTNAME:-$_def_host}")"
        printf 'SYNC_TS_PORT=%s\n' "$(_q "$PORT")"
        printf 'SYNC_TS_AUTH_KEY=%s\n' "$(_q "$TS_AUTH_KEY")"
        printf 'SYNC_CF_QUICK=%s\n' "$(_q "$([ "$CF_QUICK" = "1" ] && echo true || echo false)")"
        printf 'SYNC_CF_TOKEN=%s\n' "$(_q "$CF_TOKEN")"
        printf 'SYNC_LAN_URL=%s\n' "$(_q "http://$LAN_IP:$PORT")"
        printf 'SYNC_PUBLIC_URL=%s\n' "$(_q "${REMOTE_URL:-}")"
        printf 'SYNC_CACHE_MODE=%s\n' "$(_q "$CACHE_MODE")"
        [ -n "$CACHE_DIR" ] && printf 'SYNC_CACHE_DIR=%s\n' "$(_q "$CACHE_DIR")"
        [ "$CACHE_MODE" = "disk" ] && printf 'SYNC_CACHE_MAX_GB=%s\n' "$(_q "$CACHE_MAX_GB")"
        if [ "$CACHE_MODE" = "s3" ]; then
            printf 'SYNC_CACHE_S3_ENDPOINT=%s\n' "$(_q "$S3_ENDPOINT")"
            printf 'SYNC_CACHE_S3_BUCKET=%s\n' "$(_q "$S3_BUCKET")"
            printf 'SYNC_CACHE_S3_REGION=%s\n' "$(_q "$S3_REGION")"
            printf 'SYNC_CACHE_S3_ACCESS_KEY=%s\n' "$(_q "$S3_ACCESS_KEY")"
            printf 'SYNC_CACHE_S3_SECRET_KEY=%s\n' "$(_q "$S3_SECRET_KEY")"
        fi
    } >"$_dest"
}

# Install and start service per platform
if [ "$OS_KIND" = "openwrt" ]; then
    INIT_URL="https://raw.githubusercontent.com/$REPO/main/openwrt/holo-sync.init"
    if ! fetch_to_file "$INIT_URL" /etc/init.d/holo-sync 2>/dev/null; then
        cat <<'EOF' >/etc/init.d/holo-sync
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
PROG=/usr/bin/holo-sync-server

start_service() {
	config_load holo-sync
	local enabled bind db low_ram max_body_kb max_snapshot_kb allow_new_vaults max_vaults access_key
	local ts_enabled ts_hostname ts_port ts_auth_key ts_identity ts_control_url
	local cf_token cf_quick cf_transport
	config_get_bool enabled main enabled 1
	[ "$enabled" -eq 1 ] || return 0
	config_get bind main bind "192.168.1.1:8787"
	config_get db main db "/srv/holo-sync/holo-sync.db"
	config_get_bool low_ram main low_ram 1
	config_get max_body_kb main max_body_kb "16384"
	config_get max_snapshot_kb main max_snapshot_kb "12288"
	config_get_bool allow_new_vaults main allow_new_vaults 1
	config_get max_vaults main max_vaults "2"
	config_get access_key main access_key ""
	config_get_bool ts_enabled main ts_enabled 0
	config_get ts_hostname main ts_hostname "holo-router"
	config_get ts_port main ts_port "8787"
	config_get ts_auth_key main ts_auth_key ""
	config_get ts_identity main ts_identity ""
	config_get ts_control_url main ts_control_url ""
	config_get cf_token main cf_token ""
	config_get_bool cf_quick main cf_quick 0
	config_get cf_transport main cf_transport "auto"
	mkdir -p "$(dirname "$db")"
	procd_open_instance
	procd_set_param command "$PROG"
	procd_set_param env \
		"SYNC_BIND=$bind" \
		"SYNC_DB=$db" \
		"SYNC_LOW_RAM=$low_ram" \
		"SYNC_MAX_BODY_KB=$max_body_kb" \
		"SYNC_MAX_SNAPSHOT_KB=$max_snapshot_kb" \
		"SYNC_ALLOW_NEW_VAULTS=$allow_new_vaults" \
		"SYNC_MAX_VAULTS=$max_vaults" \
		${access_key:+"SYNC_ACCESS_KEY=$access_key"} \
		$([ "$ts_enabled" -eq 1 ] && echo "SYNC_TS_ENABLED=true") \
		${ts_hostname:+"SYNC_TS_HOSTNAME=$ts_hostname"} \
		${ts_port:+"SYNC_TS_PORT=$ts_port"} \
		${ts_auth_key:+"SYNC_TS_AUTH_KEY=$ts_auth_key"} \
		${ts_identity:+"SYNC_TS_IDENTITY=$ts_identity"} \
		${ts_control_url:+"SYNC_TS_CONTROL_URL=$ts_control_url"} \
		${cf_token:+"SYNC_CF_TOKEN=$cf_token"} \
		$([ "$cf_quick" -eq 1 ] && echo "SYNC_CF_QUICK=true") \
		${cf_transport:+"SYNC_CF_TRANSPORT=$cf_transport"}
	procd_set_param respawn 3600 5 5
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

service_triggers() {
	procd_add_reload_trigger "holo-sync"
	procd_add_interface_trigger "interface.*.up" "lan" /etc/init.d/holo-sync reload
}
EOF
    fi
    chmod +x /etc/init.d/holo-sync

    touch /etc/config/holo-sync
    uci -q delete holo-sync.main 2>/dev/null || true
    uci set holo-sync.main='holo_sync'
    uci set holo-sync.main.enabled='1'
    uci set holo-sync.main.bind="$BIND_ADDR"
    uci set holo-sync.main.db="$DB_PATH"
    uci set holo-sync.main.low_ram='1'
    uci set holo-sync.main.max_body_kb='16384'
    uci set holo-sync.main.max_snapshot_kb='12288'
    uci set holo-sync.main.allow_new_vaults='1'
    uci set holo-sync.main.max_vaults="$MAX_VAULTS"
    uci set holo-sync.main.access_key="$ACCESS_KEY"
    uci set holo-sync.main.ts_enabled="$TS_ENABLED"
    uci set holo-sync.main.ts_hostname="${TS_HOSTNAME:-holo-router}"
    uci set holo-sync.main.ts_port="$PORT"
    uci set holo-sync.main.ts_auth_key="$TS_AUTH_KEY"
    uci set holo-sync.main.cf_quick="$CF_QUICK"
    uci set holo-sync.main.cf_token="$CF_TOKEN"
    uci set holo-sync.main.cf_transport="auto"
    uci commit holo-sync

    /etc/init.d/holo-sync enable
    /etc/init.d/holo-sync start
elif [ "$OS_KIND" = "termux" ]; then
    ENV_FILE="$HOME/holo-sync/holo-sync.env"
    write_env_file "$ENV_FILE" "true" "holo-termux"
    chmod 600 "$ENV_FILE"

    cat <<EOF >"$HOME/holo-sync/start.sh"
#!/data/data/com.termux/files/usr/bin/sh
set -eu
termux-wake-lock 2>/dev/null || true
if [ -f "\$HOME/holo-sync/holo-sync.pid" ] && kill -0 "\$(cat "\$HOME/holo-sync/holo-sync.pid")" 2>/dev/null; then
    exit 0
fi
set -a
. "\$HOME/holo-sync/holo-sync.env"
set +a
nohup "$BIN_PATH" >> "\$HOME/holo-sync/holo-sync.log" 2>&1 &
echo \$! > "\$HOME/holo-sync/holo-sync.pid"
EOF
    cat <<EOF >"$HOME/holo-sync/stop.sh"
#!/data/data/com.termux/files/usr/bin/sh
if [ -f "\$HOME/holo-sync/holo-sync.pid" ]; then
    kill "\$(cat "\$HOME/holo-sync/holo-sync.pid")" 2>/dev/null || true
    rm -f "\$HOME/holo-sync/holo-sync.pid"
fi
EOF
    chmod +x "$HOME/holo-sync/start.sh" "$HOME/holo-sync/stop.sh"
    mkdir -p "$HOME/.termux/boot"
    cp "$HOME/holo-sync/start.sh" "$HOME/.termux/boot/holo-sync.sh"
    chmod +x "$HOME/.termux/boot/holo-sync.sh"

    "$HOME/holo-sync/stop.sh"
    : >"$HOME/holo-sync/holo-sync.log"
    "$HOME/holo-sync/start.sh"
elif [ "$OS_KIND" = "macos" ]; then
    APP_DIR="$HOME/Library/Application Support/holo-sync"
    mkdir -p "$APP_DIR" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
    ENV_FILE="$APP_DIR/holo-sync.env"
    write_env_file "$ENV_FILE" "false" "holo-mac"
    chmod 600 "$ENV_FILE"

    RUN_WRAPPER="$APP_DIR/run.sh"
    cat <<EOF >"$RUN_WRAPPER"
#!/bin/sh
set -a
. "$ENV_FILE"
set +a
exec "$BIN_PATH"
EOF
    chmod +x "$RUN_WRAPPER"

    PLIST="$HOME/Library/LaunchAgents/dev.holomanga.holo-sync.plist"
    cat <<EOF >"$PLIST"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.holomanga.holo-sync</string>
  <key>ProgramArguments</key><array><string>$RUN_WRAPPER</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/holo-sync.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/holo-sync.log</string>
</dict>
</plist>
EOF
    : >"$HOME/Library/Logs/holo-sync.log"
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load -w "$PLIST"
else
    # Linux
    if [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; then
        $SUDO mkdir -p /etc/holo-sync
        ENV_TMP="$TMP_DIR/holo-sync.env"
        write_env_file "$ENV_TMP" "false" "holo-linux"
        $SUDO mv "$ENV_TMP" /etc/holo-sync/holo-sync.env
        $SUDO chmod 600 /etc/holo-sync/holo-sync.env
        if has_cmd systemctl && [ -d /run/systemd/system ]; then
            UNIT_TMP="$TMP_DIR/holo-sync.service"
            cat <<EOF >"$UNIT_TMP"
[Unit]
Description=Holo Sync Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/holo-sync/holo-sync.env
ExecStart=$BIN_PATH
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
            $SUDO mv "$UNIT_TMP" /etc/systemd/system/holo-sync.service
            $SUDO systemctl daemon-reload
            $SUDO systemctl enable --now holo-sync
        else
            nohup sh -c 'set -a; . /etc/holo-sync/holo-sync.env; set +a; exec '"$BIN_PATH" >/var/log/holo-sync.log 2>&1 &
        fi
    else
        CONF_DIR="$HOME/.config/holo-sync"
        DATA_DIR="$HOME/.local/share/holo-sync"
        mkdir -p "$CONF_DIR" "$DATA_DIR" "$HOME/.config/systemd/user"
        ENV_FILE="$CONF_DIR/holo-sync.env"
        write_env_file "$ENV_FILE" "false" "holo-linux"
        chmod 600 "$ENV_FILE"
        if has_cmd systemctl && systemctl --user status >/dev/null 2>&1; then
            cat <<EOF >"$HOME/.config/systemd/user/holo-sync.service"
[Unit]
Description=Holo Sync Server
After=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
ExecStart=$BIN_PATH
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
            if systemctl --user daemon-reload 2>/dev/null && systemctl --user enable --now holo-sync 2>/dev/null; then
                :
            else
                : >"$DATA_DIR/holo-sync.log"
                nohup sh -c 'set -a; . "'"$ENV_FILE"'"; set +a; exec "'"$BIN_PATH"'"' >>"$DATA_DIR/holo-sync.log" 2>&1 &
                echo $! >"$DATA_DIR/holo-sync.pid"
            fi
        else
            : >"$DATA_DIR/holo-sync.log"
            nohup sh -c 'set -a; . "'"$ENV_FILE"'"; set +a; exec "'"$BIN_PATH"'"' >>"$DATA_DIR/holo-sync.log" 2>&1 &
            echo $! >"$DATA_DIR/holo-sync.pid"
        fi
    fi
fi

# Wait briefly for health / tunnel / Tailscale onboarding URL
REMOTE_URL=""
LOGIN_URL=""
i=0
while [ "$i" -lt 25 ]; do
    LOGS=$(read_service_logs)
    if [ "$MODE" = "2" ]; then
        REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*holo-sync tailscale connected as .* (\([^)]*\)).*/\1/p' | tail -n1 | awk -F', ' '{print $1}' || true)
        LOGIN_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*open: \([^ ]*\) .*/\1/p' | tail -n1 || true)
        if [ -n "$REMOTE_URL" ]; then
            break
        fi
        if [ -n "$LOGIN_URL" ] && [ "$i" -ge 3 ]; then
            say ""
            say "Action needed: open this Tailscale link in your browser to authorize this device:"
            say "  $LOGIN_URL"
            if [ -n "$TTY_INPUT" ] && [ "${HOLO_SYNC_NONINTERACTIVE:-0}" != "1" ]; then
                say "Waiting up to 60s for you to approve (Ctrl+C to finish without waiting)..."
                w=0
                while [ "$w" -lt 30 ]; do
                    sleep 2
                    LOGS=$(read_service_logs)
                    REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*holo-sync tailscale connected as .* (\([^)]*\)).*/\1/p' | tail -n1 | awk -F', ' '{print $1}' || true)
                    if [ -n "$REMOTE_URL" ]; then
                        break 2
                    fi
                    w=$((w + 1))
                done
            fi
            break
        fi
    elif [ "$MODE" = "3" ]; then
        if [ "$CF_QUICK" = "1" ]; then
            REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*holo-sync cloudflare quick url: \([^ ]*\).*/\1/p' | tail -n1 || true)
        else
            CF_HOST=$(printf '%s\n' "$LOGS" | sed -n 's/.*holo-sync cloudflare routed: \([^ ]*\).*/\1/p' | tail -n1 || true)
            [ -n "$CF_HOST" ] && REMOTE_URL="$CF_HOST"
        fi
        [ -n "$REMOTE_URL" ] && break
    else
        if [ "$ENABLE_LAN" = "1" ]; then
            if fetch_stdout "http://127.0.0.1:$PORT/v1/health" >/dev/null 2>&1 || fetch_stdout "http://$LAN_IP:$PORT/v1/health" >/dev/null 2>&1; then
                break
            fi
        fi
    fi
    sleep 1
    i=$((i + 1))
done

HEALTH_OK="no"
if [ "$ENABLE_LAN" = "1" ]; then
    if fetch_stdout "http://$LAN_IP:$PORT/v1/health" >/dev/null 2>&1 || fetch_stdout "http://127.0.0.1:$PORT/v1/health" >/dev/null 2>&1; then
        HEALTH_OK="yes"
    fi
fi

say ""
say "============================================================"
say "  holo-sync installed & started!"
say "============================================================"
if [ "$ENABLE_LAN" = "1" ]; then
    say "  LAN Server URL : http://$LAN_IP:$PORT  (health: $HEALTH_OK)"
fi
if [ -n "$REMOTE_URL" ]; then
    say "  Remote URL     : $REMOTE_URL"
elif [ "$MODE" = "2" ] && [ -n "$LOGIN_URL" ]; then
    say "  Tailscale URL  : pending login approval -> $LOGIN_URL"
elif [ "$MODE" = "3" ]; then
    say "  Cloudflare URL : check logs for URL if still connecting"
fi
if [ -n "$ACCESS_KEY" ]; then
    say "  Access Key     : $ACCESS_KEY"
else
    say "  Access Key     : (none)"
fi
say "  Database File  : $DB_PATH"
say ""
say "First-Time Setup in Holo Manga (Desktop / Android / iPhone):"
say "  1. Open Holo Manga -> More -> Sync (DIY Sync)"
if [ -n "$REMOTE_URL" ]; then
    say "  2. Enter Server URL: $REMOTE_URL"
else
    say "  2. Enter Server URL: http://$LAN_IP:$PORT"
fi
if [ -n "$ACCESS_KEY" ]; then
    say "  3. Enter Access Key: $ACCESS_KEY"
    say "  4. Create a Sync Passphrase (>= 12 chars) on your FIRST device."
else
    say "  3. Leave Access Key empty."
    say "  4. Create a Sync Passphrase (>= 12 chars) on your FIRST device."
fi
say "     - Your passphrase identifies AND encrypts your vault end-to-end."
say "     - Enter the EXACT SAME passphrase + URL on every other device"
say "       you want to keep in sync or restore onto."
say "============================================================"
if [ -n "$REMOTE_URL" ] && [ -n "${ENV_FILE:-}" ] && [ -f "$ENV_FILE" ]; then
    sed -i "s|^SYNC_PUBLIC_URL=.*|SYNC_PUBLIC_URL='$REMOTE_URL'|" "$ENV_FILE" 2>/dev/null || printf "SYNC_PUBLIC_URL='%s'\n" "$REMOTE_URL" >>"$ENV_FILE"
fi
if [ -n "${ENV_FILE:-}" ] && [ -f "$ENV_FILE" ] && [ -x "$BIN_PATH" ]; then
    say ""
    sh -c 'set -a; . "'"$ENV_FILE"'"; set +a; exec "'"$BIN_PATH"'" --check' || true
elif [ -x "$BIN_PATH" ]; then
    say ""
    SYNC_DB="$DB_PATH" SYNC_BIND="$BIND_ADDR" SYNC_ACCESS_KEY="$ACCESS_KEY" SYNC_LAN_URL="http://$LAN_IP:$PORT" SYNC_PUBLIC_URL="${REMOTE_URL:-}" SYNC_CACHE_MODE="$CACHE_MODE" SYNC_CACHE_DIR="$CACHE_DIR" SYNC_CACHE_MAX_GB="$CACHE_MAX_GB" SYNC_CACHE_S3_ENDPOINT="$S3_ENDPOINT" SYNC_CACHE_S3_BUCKET="$S3_BUCKET" SYNC_CACHE_S3_REGION="$S3_REGION" SYNC_CACHE_S3_ACCESS_KEY="$S3_ACCESS_KEY" SYNC_CACHE_S3_SECRET_KEY="$S3_SECRET_KEY" "$BIN_PATH" --check || true
fi
