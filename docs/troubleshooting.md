# Troubleshooting

Start with these two commands:

```console
bridgewhisper status
bridgewhisper listen vmbr1000
```

`listen` hears frames before the bridge can drop them, so it shows what each guest really sends.

| What you see | What it means |
|---|---|
| `NOT SET` in `status` | The service is not running. Try `systemctl status bridgewhisper` |
| A guest sends nothing | LLDP or LACP is off inside the guest |
| Both sides send LACP but stay `negotiating` | See the next section |
| `vmbr0: off by default` | Give it a section in the [configuration](configuration.md) |
| `Bridges with an uplink stay closed` in the log | `nft` is missing or failed. Try `apt install nftables` |

## LACP stays in negotiation

- **Unknown speed.** Linux bonding needs a known speed and full duplex, and virtio cards may report
  neither. Run `ethtool -s eth1 speed 10000 duplex full` inside the guest, and make it permanent in
  the guest's network settings. An `e1000` card also works, but is slower.
- **More than two guests use LACP on the bridge.** Give every link its own bridge, as
  `bridgewhisper cable` does. `bridgewhisper listen` warns about this.
- **Both sides passive.** At least one side must be set to active.
- **Links go to different partners.** Both links of a bundle must end at the same guest, unless the
  far end uses MLAG or ESI.

## LLDP shows too many neighbours

On a shared bridge, every guest hears all the others. Use a dedicated bridge per link.

## Link failure is not noticed

Shutting an interface in one guest does not take the other side down, because each one is connected
to the bridge and not to the other guest. LACP notices by timeout: 3 seconds with the fast rate, 90
with the slow rate. Set the fast rate in labs.

## Guests on different nodes

The shield keeps these frames on the node. Keep guests that share a cable on the same node, or set
`uplinks = open` on a bridge that connects the nodes through a VXLAN. A physical switch in between will
normally not pass LACP along.

## Open vSwitch

bridgewhisper manages Linux bridges only. Open vSwitch has its own setting:

```console
ovs-vsctl set bridge vmbr1 other-config:forward-bpdu=true
```
