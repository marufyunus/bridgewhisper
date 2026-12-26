#!/bin/sh
# Check the installed service on a test machine. Creates and removes a bridge.
# For CI. Do not run this on a Proxmox VE node that is in use.
set -eu
mask() { cat /sys/class/net/tap9901i0/brport/group_fwd_mask; }

ip link add vmbr4094 type bridge
trap 'ip link del vmbr4094; ip link del tap9901i0; ip link del tap9902i0; ip link del uplink9' EXIT
for id in 9901 9902; do
    ip link add "tap${id}i0" type veth peer name "guest$id"
    ip link set "tap${id}i0" master vmbr4094
done
ip link add uplink9 type veth peer name switch9
ip link set uplink9 master vmbr4094
ip link set vmbr4094 up

for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(mask)" = 0x4004 ] && break
    sleep 1
done
systemctl --no-pager status bridgewhisper.service || true
[ "$(mask)" = 0x4004 ] || { echo "the service did not set the mask: $(mask)" >&2; exit 1; }

nft list table bridge bridgewhisper | grep -q tap9901i0 || { echo "no shield" >&2; exit 1; }

systemctl stop bridgewhisper.service
bridgewhisper off
[ "$(mask)" = 0x0 ] || { echo "off did not restore the mask: $(mask)" >&2; exit 1; }
systemctl start bridgewhisper.service
echo "The service works."
