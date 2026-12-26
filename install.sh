#!/bin/sh
# Install or remove bridgewhisper on this Proxmox VE node.
#   sudo ./install.sh
#   sudo ./install.sh --uninstall
set -eu
cd "$(dirname "$0")"

[ "$(id -u)" -eq 0 ] || { echo "Please run this as root." >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now bridgewhisper.service 2>/dev/null || true
    [ ! -x /usr/sbin/bridgewhisper ] || /usr/sbin/bridgewhisper off || true
    rm -f /usr/sbin/bridgewhisper /etc/systemd/system/bridgewhisper.service
    rm -rf /run/bridgewhisper
    systemctl daemon-reload
    echo "Removed. Your settings are still in /etc/bridgewhisper.conf."
    exit 0
fi

command -v python3 >/dev/null || { echo "Install python3 first: apt install python3" >&2; exit 1; }

command -v nft >/dev/null || apt-get install -y nftables

install -m 0755 bridgewhisper.py /usr/sbin/bridgewhisper
install -m 0644 packaging/bridgewhisper.service /etc/systemd/system/bridgewhisper.service
[ -e /etc/bridgewhisper.conf ] || install -m 0644 packaging/bridgewhisper.conf /etc/bridgewhisper.conf
systemctl daemon-reload
systemctl enable bridgewhisper.service
systemctl restart bridgewhisper.service
echo "Installed and running."
/usr/sbin/bridgewhisper status || true
