#!/usr/bin/env bash
set -euo pipefail

REPO="stsaria/P4PVpn"
ASSET="P4PVpn-linux-x86_64"
BIN_PATH="/usr/local/bin/p4pvpn"
SRC_DIR="/opt/p4pvpn"
STATE_DIR="/var/lib/p4pvpn"
UNIT_PATH="/etc/systemd/system/p4pvpn.service"
SERVICE_USER="${P4PVPN_USER:-p4pvpn}"

MODE="binary"
PURGE=0
PRERELEASE=0

usage() {
    echo "Usage: sudo ./install.sh [--source] [--binary] [--prerelease] [--user NAME] [--uninstall [--purge]]"
    echo "  (default)    Install the released binary and the systemd unit."
    echo "  --source     Install from source (branch d) into a venv under $SRC_DIR."
    echo "  --prerelease Install the latest pre-release binary."
    echo "  --user NAME  Run P4PVpn as NAME (default: p4pvpn)."
    echo "  --uninstall  Stop, disable and remove the unit and the program."
    echo "  --purge      With --uninstall, also remove $STATE_DIR (config, keys, node state)."
}

while [ $# -gt 0 ]; do
    case "$1" in
        --source) MODE="source" ;;
        --binary) MODE="binary" ;;
        --prerelease) PRERELEASE=1 ;;
        --user)
            [ $# -ge 2 ] || { echo "--user requires a name." >&2; exit 2; }
            SERVICE_USER="$2"
            shift
            ;;
        --uninstall) MODE="uninstall" ;;
        --purge) PURGE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    echo "This installer must be run as root (use sudo)." >&2
    exit 1
fi

ensure_user() {
    if [ "$SERVICE_USER" = "root" ]; then
        return
    fi
    if ! getent passwd "$SERVICE_USER" >/dev/null; then
        command -v useradd >/dev/null || {
            echo "useradd is required to create $SERVICE_USER." >&2
            exit 1
        }
        useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
    fi
}

run_as_user() {
    if [ "$SERVICE_USER" = "root" ]; then
        /bin/bash -c "$1"
    else
        su -s /bin/bash "$SERVICE_USER" -c "$1"
    fi
}

write_unit() {
    local exec_start="$1"
    cat > "$UNIT_PATH" <<EOF
[Unit]
Description=P4PVpn IPv6 overlay VPN
Documentation=https://github.com/stsaria/P4PVpn
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
ExecStart=$exec_start
WorkingDirectory=$STATE_DIR
StateDirectory=p4pvpn
Restart=on-failure
RestartSec=5s
TimeoutStopSec=20s
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
}

finish_install() {
    ensure_user
    mkdir -p "$STATE_DIR"
    if [ "$SERVICE_USER" != "root" ]; then
        chown "$SERVICE_USER":"$(id -gn "$SERVICE_USER")" "$STATE_DIR"
    fi
    run_as_user "test -w '$STATE_DIR'"
    systemctl daemon-reload
    systemctl enable p4pvpn.service
    echo
    echo "Installed. The service is enabled but not started yet."
    echo "  Config and state live in $STATE_DIR"
    echo "  (p4pvpn-config.json is generated there on first start;"
    echo "   edit it there to set bootstrapNodes / vpnPeerNodes.)"
    echo "  Start:  systemctl start p4pvpn"
    echo "  Logs:   journalctl -u p4pvpn -f"
}

uninstall() {
    systemctl disable --now p4pvpn.service 2>/dev/null || true
    rm -f "$UNIT_PATH"
    rm -f "$BIN_PATH"
    rm -rf "$SRC_DIR"
    systemctl daemon-reload
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$STATE_DIR"
        echo "Removed the unit, the program and $STATE_DIR."
    else
        echo "Removed the unit and the program. Kept $STATE_DIR (config, keys, node state)."
        echo "Run again with --purge to remove it too."
    fi
}

install_source() {
    echo "Installing from source (branch d) into $SRC_DIR ..."
    command -v git >/dev/null || { echo "git is required for --source." >&2; exit 1; }
    command -v python3 >/dev/null || { echo "python3 is required for --source." >&2; exit 1; }
    mkdir -p "$SRC_DIR/src"
    if [ -d "$SRC_DIR/src/P4PCore/.git" ]; then
        git -C "$SRC_DIR/src/P4PCore" pull --ff-only
    else
        git clone -b d "https://github.com/stsaria/P4PCore" "$SRC_DIR/src/P4PCore"
    fi
    if [ -d "$SRC_DIR/src/P4PVpn/.git" ]; then
        git -C "$SRC_DIR/src/P4PVpn" pull --ff-only
    else
        git clone -b d "https://github.com/stsaria/P4PVpn" "$SRC_DIR/src/P4PVpn"
    fi
    python3 -m venv "$SRC_DIR/.venv"
    "$SRC_DIR/.venv/bin/pip" install --quiet --upgrade pip
    "$SRC_DIR/.venv/bin/pip" install --quiet -e "$SRC_DIR/src/P4PCore"
    "$SRC_DIR/.venv/bin/pip" install --quiet -e "$SRC_DIR/src/P4PVpn"
    command -v setcap >/dev/null || { echo "setcap is required." >&2; exit 1; }
    local python_path="$SRC_DIR/.venv/bin/python3"
    if [ -L "$python_path" ]; then
        cp --remove-destination "$(readlink -f "$python_path")" "$python_path"
    fi
    setcap cap_net_admin+ep "$python_path"
    write_unit "$SRC_DIR/.venv/bin/python -m P4PVpn"
    finish_install
}

install_binary() {
    command -v curl >/dev/null || { echo "curl is required." >&2; exit 1; }
    local tmp_dir url
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' RETURN
    if [ "$PRERELEASE" -eq 1 ]; then
        command -v python3 >/dev/null || { echo "python3 is required for --prerelease." >&2; exit 1; }
        echo "Fetching the latest pre-release of $REPO ..."
        url="$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=100" \
            | python3 -c '
import json
import sys

asset = sys.argv[1]
for release in json.load(sys.stdin):
    if release.get("draft") or not release.get("prerelease"):
        continue
    for item in release.get("assets", []):
        if item.get("name") == asset:
            print(item["browser_download_url"])
            raise SystemExit
raise SystemExit(1)
' "$ASSET")" || url=""
    else
        echo "Fetching the latest release of $REPO ..."
        url="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
            | grep -o "\"browser_download_url\": *\"[^\"]*$ASSET\"" \
            | head -n 1 | cut -d '"' -f 4)"
    fi
    if [ -z "$url" ]; then
        echo "Could not find asset $ASSET in the selected release." >&2
        echo "Falling back to a source install." >&2
        install_source
        return
    fi
    curl -fsSL -o "$tmp_dir/p4pvpn" "$url"
    chmod +x "$tmp_dir/p4pvpn"
    if ! (cd "$tmp_dir" && ./p4pvpn --help >/dev/null 2>"$tmp_dir/err"); then
        if grep -qi "ISA" "$tmp_dir/err"; then
            echo "The released binary does not run on this CPU (x86-64 ISA level too low)."
            echo "Falling back to a source install."
            install_source
            return
        fi
        echo "The downloaded binary failed its smoke test:" >&2
        cat "$tmp_dir/err" >&2
        exit 1
    fi
    install -m 0755 "$tmp_dir/p4pvpn" "$BIN_PATH"
    command -v setcap >/dev/null || { echo "setcap is required." >&2; exit 1; }
    setcap cap_net_admin+ep "$BIN_PATH"
    write_unit "$BIN_PATH"
    finish_install
}

case "$MODE" in
    binary) install_binary ;;
    source) install_source ;;
    uninstall) uninstall ;;
esac
