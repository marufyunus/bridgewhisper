# Configuration

The settings are in `/etc/bridgewhisper.conf`. Changes are picked up within 15 seconds. If the file
has a mistake, the service logs it and keeps the current state.

```ini
[default]
protocols = lldp lacp

[vmbr0]
protocols = lldp

[vmbr5]
protocols = none
```

- `[default]` applies to every Linux bridge except `vmbr0`, including bridges you add later.
- A section named after a bridge applies to that bridge only. A setting it leaves out comes from
  `[default]`.
- `vmbr0` is off until it has its own section.

## protocols

A list of what guests may exchange, or `none`.

| Protocol | Address |
|---|---|
| `lldp` | `01:80:C2:00:00:0E` |
| `lacp` | `01:80:C2:00:00:02` |
| `dot1x` | `01:80:C2:00:00:03` |
| `stp` | `01:80:C2:00:00:00` |

`stp` is rarely needed. A bridge with STP turned off, which is the Proxmox VE default, already
forwards it, also to the physical network. The shield does not change that.

## uplinks

An uplink is any bridge port that does not belong to a guest: a network card, a bond, a VLAN
interface or a VXLAN tunnel.

| Value | Meaning |
|---|---|
| `shield` | The frames stay among the guests of this node. This is the default |
| `open` | They cross the uplink in both directions |

`open` can only be set for a named bridge. Think before you use it:

- With `lldp`, your switch lists your guests as neighbours. Some networks alert on that, or change
  port settings because of it.
- With `lacp`, a guest could negotiate with your real switch.

```ini
[vmbr0]
protocols = lldp
uplinks = open
```

If you already forward LLDP on a bridge through its own `group_fwd_mask`, the shield leaves that as
it is.

## The shield

You can look at it with `nft list table bridge bridgewhisper`. If something else removes it, for example
`nft flush ruleset`, the service puts it back within 15 seconds. Until then, these frames can reach
the uplink. `bridgewhisper status` tells you when it is missing.
