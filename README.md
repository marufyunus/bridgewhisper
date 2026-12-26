# bridgewhisper

[![CI](https://github.com/marufyunus/bridgewhisper/actions/workflows/ci.yml/badge.svg)](https://github.com/marufyunus/bridgewhisper/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**LACP and LLDP between Proxmox VE guests, without touching each VM.**

Running virtual switches, routers or firewalls on Proxmox VE? Out of the box, their LACP bundles
never form and their LLDP neighbours never appear, because Linux bridges throw those frames away.
bridgewhisper is a small service that lets them through on every bridge and every running guest,
and keeps doing so as guests start and stop. Your physical network does not see these frames.

![Every bridge at a glance](docs/status.svg)

## Install

On each node, as root. It needs Proxmox VE 8 or newer:

```console
apt install git
git clone https://github.com/marufyunus/bridgewhisper
cd bridgewhisper
./install.sh
```

That is all. Running guests are covered at once, and new ones as they start. It needs no reboot. To remove it and restore every
port, run `./install.sh --uninstall`. If you prefer a Debian package, run `packaging/build-deb.sh`.

## Use it

**Join two VMs with a two-link LACP bundle.** This picks free network cards, and creates one
dedicated bridge per link:

```console
bridgewhisper cable 101 102 --links 2         # shows the commands
bridgewhisper cable 101 102 --links 2 --yes   # runs them
```

Then set up LACP inside both guests as you would on real hardware.

**See who is talking.** This helps you tell a bridge problem from a guest problem:

![Listening to both ends of a cable](docs/listen.svg)

| Command | Purpose |
|---|---|
| `bridgewhisper status` | What each bridge forwards, and whether it is in place |
| `bridgewhisper listen vmbr1000` | LLDP neighbours and LACP partners heard on a bridge |
| `bridgewhisper cable 101 102` | Join two guests directly |
| `bridgewhisper off` | Put every port back as it was |

## What it covers

| | Default |
|---|---|
| `vmbr0` | **Off.** It usually carries management traffic, so you decide |
| Every other Linux bridge, including new ones | LACP and LLDP on |
| Every running VM and container on them | Included, with or without the Proxmox firewall |
| Physical network cards | Shielded: these frames do not leave the node or enter it |

### Include vmbr0

Open `/etc/bridgewhisper.conf` and remove the `#` from these two lines:

```ini
[vmbr0]
protocols = lldp lacp
```

It takes effect within 15 seconds, and the shield still protects your physical network. To leave out
some other bridge, or to let guests and your real switch see each other, see
[configuration](docs/configuration.md).

### One rule for LACP

LACP describes a cable with two ends. If three guests on the same bridge all run LACP, each one
hears two partners and the bundles will not work. `bridgewhisper cable` avoids this by giving each
link its own bridge. LLDP has no such limit.

## If LACP still does not come up

The usual cause is a virtio card inside a Linux guest. It reports an unknown speed, which Linux
bonding does not accept for LACP. Inside the guest, run this for each card in the bond:

```console
ethtool -s eth1 speed 10000 duplex full
```

See [troubleshooting](docs/troubleshooting.md) for more.

## How it works

Linux drops frames sent to `01:80:C2:00:00:00` to `0F`. Each bridge has a `group_fwd_mask` setting
that allows some of them, but the kernel refuses LACP there. A second mask, on each bridge *port*,
does accept LACP. The catch is that Proxmox VE creates a new port whenever a guest starts, so a
one-time script does not last.

bridgewhisper listens for new ports and sets the mask on each one. When the Proxmox firewall is
on, a guest sits behind a second small bridge, so it sets the ports there too.

A small nftables table makes sure that these frames only ever go from one guest to another, and not
out of a physical port. A physical port that you add later is covered from the first moment. The
table is separate from the Proxmox firewall's rules, and does not affect the host's own LLDP and
LACP. If it cannot be loaded, bridges with a physical port stay closed.

## Status

This is an early release. The tests send real LACP and LLDP frames through real kernel bridges
laid out the way Proxmox VE does it, with and without the firewall, and check that nothing
reaches the physical side. It has not yet been tested on
a wide range of Proxmox VE nodes, or with every virtual switch. Reports are very welcome.

It covers Linux bridges on one node. For guests on different nodes, and for Open vSwitch, see
[troubleshooting](docs/troubleshooting.md).

## License

[Apache 2.0](LICENSE). Copyright 2026 Maruf Yunus.

Not affiliated with Proxmox Server Solutions GmbH.
