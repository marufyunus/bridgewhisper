#!/bin/sh
# Build dist/bridgewhisper_<version>_all.deb
set -eu
cd "$(dirname "$0")/.."
version=$(python3 bridgewhisper.py --version | cut -d' ' -f2)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

install -D -m 0755 bridgewhisper.py "$root/usr/sbin/bridgewhisper"
install -D -m 0644 packaging/bridgewhisper.service "$root/usr/lib/systemd/system/bridgewhisper.service"
install -D -m 0644 packaging/bridgewhisper.conf "$root/etc/bridgewhisper.conf"
install -D -m 0644 LICENSE "$root/usr/share/doc/bridgewhisper/copyright"
mkdir -p "$root/DEBIAN"
echo /etc/bridgewhisper.conf > "$root/DEBIAN/conffiles"
cat > "$root/DEBIAN/control" <<CONTROL
Package: bridgewhisper
Version: $version
Architecture: all
Maintainer: Maruf Yunus <marufyunus@users.noreply.github.com>
Depends: python3 (>= 3.11), nftables
Section: net
Priority: optional
Homepage: https://github.com/marufyunus/bridgewhisper
Description: Forward LACP and LLDP between Proxmox VE guests
 Linux bridges drop LACP and LLDP. This service lets them pass between
 guests, and sets up each new port as guests start.
CONTROL
cat > "$root/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable bridgewhisper.service
    systemctl restart bridgewhisper.service
fi
SCRIPT
cat > "$root/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now bridgewhisper.service || true
    /usr/sbin/bridgewhisper off || true
fi
SCRIPT
chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
chmod 0755 "$root"
mkdir -p dist
dpkg-deb --root-owner-group --build "$root" "dist/bridgewhisper_${version}_all.deb"
