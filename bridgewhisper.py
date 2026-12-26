#!/usr/bin/env python3
# Copyright 2026 Maruf Yunus
# SPDX-License-Identifier: Apache-2.0
"""Let LACP and LLDP pass between guests on Proxmox VE Linux bridges.

A Linux bridge swallows frames sent to 01:80:C2:00:00:00-0F. LACP and LLDP both
use that range. The kernel can forward them instead, through a mask on each
bridge port, but Proxmox VE creates new ports every time a guest starts. This
program sets the mask on each port as it appears, on every bridge except vmbr0,
which has to be turned on in the configuration.

Bridges usually lead to a physical network as well. A small nftables table, the
shield, keeps the frames that this program lets through from leaving that way.
"""

from __future__ import annotations

import argparse
import configparser
import ctypes
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.1.0"

NET = Path("/sys/class/net")
STATE = Path("/run/bridgewhisper/state.json")
CONFIG = Path("/etc/bridgewhisper.conf")
PVE = Path("/etc/pve")
INTERFACES = Path("/etc/network/interfaces")

# The bit number is the last digit of the 01:80:C2:00:00:0X address. Bit 1 (MAC
# pause) is missing because the kernel never forwards it.
TABLE = "bridgewhisper"  # nftables table
PROTOCOLS = {"stp": 1 << 0, "lacp": 1 << 2, "dot1x": 1 << 3, "lldp": 1 << 14}

GUEST_PORT = re.compile(r"^(?:tap|veth)(\d+)i(\d+)$")
FIREWALL_PORT = re.compile(r"^fwpr(\d+)p(\d+)$")
FIREWALL_BRIDGE = re.compile(r"^fwbr\d+i\d+$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.:@-]+$")


class Problem(Exception):
    """Something the user can fix. Shown without a traceback."""


# --- What is on this host -------------------------------------------------------------


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _number(path: Path) -> int:
    text = _read(path)
    return int(text, 0) if text else 0


@dataclass
class Bridge:
    name: str
    ports: list[str]
    guests: dict[str, tuple[int, int]] = field(default_factory=dict)  # port -> (vmid, net)
    uplinks: list[str] = field(default_factory=list)
    stp: bool = False

    def paths(self) -> dict[str, list[str]]:
        """Every bridge port that a frame from or to each guest crosses.

        With the Proxmox firewall on, a guest sits behind its own bridge:
        guest - tap101i0 - [fwbr101i0] - fwln101i0 = fwpr101p0 - [vmbr0]
        A frame has to get through both bridges.
        """
        found = {}
        for port in self.guests:
            match = FIREWALL_PORT.match(port)
            behind = _ports(f"fwbr{match[1]}i{match[2]}") if match else []
            found[port] = [port, *behind]
        return found


def _ports(bridge: str) -> list[str]:
    try:
        return sorted(os.listdir(NET / bridge / "brif"))
    except OSError:
        return []


def bridges() -> list[Bridge]:
    found = []
    for path in sorted(NET.glob("*/bridge")):
        name = path.parent.name
        if FIREWALL_BRIDGE.match(name):
            continue
        bridge = Bridge(name, _ports(name), stp=_read(path / "stp_state") not in ("", "0"))
        for port in bridge.ports:
            match = GUEST_PORT.match(port) or FIREWALL_PORT.match(port)
            if match:
                bridge.guests[port] = (int(match[1]), int(match[2]))
            else:
                bridge.uplinks.append(port)
        found.append(bridge)
    return found


# --- What should be forwarded ---------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    protocols: tuple[str, ...] = ("lacp", "lldp")
    open_uplinks: bool = False


# Usually the management bridge, so it stays off until the configuration names it.
OFF_UNLESS_NAMED = "vmbr0"


class Policy:
    """What each bridge forwards. By default: LACP and LLDP, on all but vmbr0."""

    def __init__(self, default: Rule | None = None, named: dict[str, Rule] | None = None) -> None:
        self.default = default or Rule()
        self.named = named or {}

    @classmethod
    def load(cls, path: Path) -> Policy:
        parser = configparser.ConfigParser(interpolation=None, default_section="\0")
        try:
            with path.open(encoding="utf-8") as handle:
                parser.read_file(handle)
        except FileNotFoundError:
            return cls()
        except (OSError, configparser.Error, UnicodeDecodeError) as exc:
            raise Problem(f"cannot read {path}: {exc}") from exc
        default, named = Rule(), {}
        if parser.has_section("default"):
            default = cls._rule("default", dict(parser["default"]), default)
            if default.open_uplinks:
                raise Problem("'uplinks = open' must be set per bridge, not in [default]")
        for section in parser.sections():
            if section != "default":
                named[section] = cls._rule(section, dict(parser[section]), default)
        return cls(default, named)

    @staticmethod
    def _rule(where: str, raw: dict[str, str], base: Rule) -> Rule:
        unknown = set(raw) - {"protocols", "uplinks"}
        if unknown or not raw:
            raise Problem(f"[{where}] can only contain 'protocols' and 'uplinks'")
        protocols = base.protocols
        if "protocols" in raw:
            words = raw["protocols"].replace(",", " ").lower().split()
            if words != ["none"] and (not words or set(words) - set(PROTOCOLS)):
                raise Problem(f"[{where}] protocols must be none, or from: {', '.join(PROTOCOLS)}")
            protocols = () if words == ["none"] else tuple(sorted(set(words)))
        uplinks = raw.get("uplinks", "shield").strip().lower()
        if uplinks not in ("shield", "open"):
            raise Problem(f"[{where}] uplinks must be shield or open")
        return Rule(protocols, uplinks == "open")

    def rule(self, bridge: Bridge) -> Rule:
        if bridge.name in self.named:
            return self.named[bridge.name]
        return Rule(()) if bridge.name == OFF_UNLESS_NAMED else self.default


def mask_of(protocols: Iterable[str]) -> int:
    mask = 0
    for name in protocols:
        mask |= PROTOCOLS[name]
    return mask


# --- Changing the kernel settings -----------------------------------------------------


def _mask_file(port: str) -> Path:
    return NET / port / "brport" / "group_fwd_mask"


def _write_mask(port: str, mask: int) -> None:
    # Unbuffered, so that a refusal by the kernel is raised right here.
    fd = os.open(_mask_file(port), os.O_WRONLY)
    try:
        os.write(fd, f"{mask:#x}\n".encode())
    finally:
        os.close(fd)


# --- The shield -----------------------------------------------------------------------


def shield_rules(found: Iterable[Bridge], policy: Policy) -> str:
    """nftables rules that stop guest frames at the uplinks. Empty if none are needed.

    The rules sit in the bridge's forwarding path, so they never see frames that the
    host itself sends, such as its own LLDP or the LACP of a bonded uplink.
    """
    lines = []
    for bridge in found:
        rule = policy.rule(bridge)
        if not (bridge.guests and bridge.uplinks) or rule.open_uplinks:
            continue
        # Leave alone what the administrator already lets through this bridge.
        allowed = _number(NET / bridge.name / "bridge" / "group_fwd_mask")
        fresh = [p for p in rule.protocols if p != "stp" and not PROTOCOLS[p] & allowed]
        if not fresh:
            continue
        if not all(SAFE_NAME.match(name) for name in bridge.uplinks):
            raise Problem(f"{bridge.name} has an uplink with an unusual name")
        digits = [PROTOCOLS[p].bit_length() - 1 for p in fresh]
        macs = ", ".join(f"01:80:c2:00:00:{digit:02x}" for digit in digits)
        names = ", ".join(f'"{name}"' for name in bridge.uplinks)
        lines.append(
            f"iifname != {{ {names} }} oifname {{ {names} }} ether daddr {{ {macs} }} drop"
        )
    if not lines:
        return ""
    body = "\n    ".join(lines)
    return (
        f"table bridge {TABLE} {{\n  chain shield {{\n"
        f"    type filter hook forward priority -210; policy accept;\n    {body}\n  }}\n}}\n"
    )


def _nft(*args: str, script: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["nft", *args], input=script, capture_output=True, text=True, check=False, timeout=30
        )
    except FileNotFoundError as exc:
        raise Problem("nft is missing, install it with: apt install nftables") from exc
    except subprocess.TimeoutExpired as exc:
        raise Problem("nft did not answer") from exc


def _shield_is_up() -> bool:
    return _nft("list", "chain", "bridge", TABLE, "shield").returncode == 0


def _raise_shield(rules: str) -> None:
    # Adding before deleting makes the delete safe. The whole script is one transaction.
    script = f"add table bridge {TABLE}\ndelete table bridge {TABLE}\n{rules}"
    done = _nft("-f", "-", script=script)
    if done.returncode:
        raise Problem(f"nft refused the rules: {(done.stderr.strip().splitlines() or ['?'])[0]}")


# --- Putting it in place --------------------------------------------------------------


@dataclass
class State:
    ports: dict[str, dict[str, int]] = field(default_factory=dict)
    shield: str = ""

    @classmethod
    def load(cls) -> State:
        try:
            raw = json.loads(STATE.read_text(encoding="utf-8"))
            return cls(dict(raw["ports"]), str(raw["shield"]))
        except (OSError, ValueError, KeyError, TypeError):
            return cls()

    def save(self) -> None:
        try:
            STATE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            draft = STATE.with_suffix(".tmp")
            draft.write_text(json.dumps(self.__dict__), encoding="utf-8")
            draft.replace(STATE)
        except PermissionError as exc:
            raise Problem(f"cannot write {STATE}, run this as root") from exc


@dataclass
class Report:
    changes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _wanted(found: Iterable[Bridge], policy: Policy, shielded: bool) -> dict[str, int]:
    """The mask each port should have. Without a shield, bridges that need it get none."""
    wanted: dict[str, int] = {}
    for bridge in found:
        rule = policy.rule(bridge)
        if bridge.uplinks and not rule.open_uplinks and not shielded:
            continue
        ports = [p for path in bridge.paths().values() for p in path]
        if rule.open_uplinks and ports:
            ports += bridge.uplinks
        for port in ports:
            wanted[port] = mask_of(rule.protocols)
    return {port: mask for port, mask in wanted.items() if mask}


def _set(port: str, target: int, report: Report) -> None:
    now = _number(_mask_file(port))
    if now == target:
        return
    try:
        _write_mask(port, target)
        report.changes.append(f"{port}: {_names(now)} -> {_names(target)}")
    except FileNotFoundError:
        pass  # the guest stopped in the meantime
    except PermissionError as exc:
        raise Problem("changing bridge ports needs root") from exc
    except OSError as exc:
        report.problems.append(f"{port}: the kernel refused {_names(target)} ({exc.strerror})")


def apply(policy: Policy) -> Report:
    """Bring every port in line with the policy.

    The order matters, so that nothing slips out in between: close ports, change the
    shield, then open ports. The value a port had before is remembered, so that
    ``off`` can restore it. The interface index tells a port apart from a later one
    with the same name.
    """
    report, state, found = Report(), State.load(), bridges()
    shielded, rules = True, ""
    try:
        rules = shield_rules(found, policy)
        ready = not rules or (rules == state.shield and _shield_is_up())
    except Problem as exc:
        report.problems.append(f"{exc}. Bridges with an uplink stay closed")
        shielded, ready = False, True
    wanted = _wanted(found, policy, shielded)

    ports: dict[str, dict[str, int]] = {}
    targets: dict[str, int] = {}
    for port in sorted(set(wanted) | set(state.ports)):
        index = _number(NET / port / "ifindex")
        if not index or not _mask_file(port).exists():
            continue  # gone, or no longer in a bridge
        known = state.ports.get(port)
        if known and known["ifindex"] != index:
            known = None
        if port not in wanted and not known:
            continue
        now = _number(_mask_file(port))
        before = known["before"] if known else now
        targets[port] = before | wanted.get(port, 0)
        _set(port, now & targets[port], report)
        if port in wanted:
            ports[port] = {"ifindex": index, "before": before}

    if not ready:
        try:
            _raise_shield(rules)
        except Problem as exc:
            # Fall back to what is safe without it.
            report.problems.append(f"{exc}. Bridges with an uplink stay closed")
            safe = _wanted(found, policy, False)
            for port in set(ports) - set(safe):
                targets[port] = ports.pop(port)["before"]
            rules = ""
    elif not rules and state.shield:
        _nft("delete", "table", "bridge", TABLE)
    fresh = State(ports, rules)
    if fresh != state:
        fresh.save()  # before opening, so that 'off' always knows the original value
    for port, target in targets.items():
        _set(port, target, report)
    return report


def _names(mask: int) -> str:
    names = [name for name, bit in PROTOCOLS.items() if mask & bit]
    rest = mask & ~mask_of(names)
    if rest:
        names.append(f"{rest:#x}")
    return "+".join(names) or "none"


def watch(config: Path) -> None:
    """Apply the policy now, and again whenever an interface changes."""
    stop = False

    def finish(*_: object) -> None:
        nonlocal stop
        stop = True

    # Python resumes an interrupted select(), so a signal also has to make one of
    # its sockets readable. Otherwise the service would stop only at the timeout.
    bell, ring = socket.socketpair()
    ring.setblocking(False)
    signal.set_wakeup_fd(ring.fileno())
    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    news = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    news.bind((0, 1))  # group 1: link changes
    news.setblocking(False)
    last = ""
    while not stop:
        try:
            report = apply(Policy.load(config))
            for line in report.changes:
                print(line, flush=True)
            trouble = "; ".join(report.problems)
        except Problem as exc:
            # Keep the current masks and carry on, so a typo cannot cut links.
            trouble = str(exc)
        if trouble and trouble != last:
            print(f"error: {trouble}", file=sys.stderr, flush=True)
        last = trouble
        # The timeout also picks up configuration changes.
        if not stop and news in select.select([news, bell], [], [], 15)[0]:
            time.sleep(0.2)  # a starting guest causes a burst of events
            while True:
                try:
                    news.recv(65536)
                except BlockingIOError:
                    break
                except OSError:
                    continue  # events were dropped, and we re-check everything anyway


# --- Listening ------------------------------------------------------------------------


@dataclass(frozen=True)
class Heard:
    protocol: str
    detail: str


def _printable(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return "".join(c if c.isprintable() else "?" for c in text)[:80]


def _mac(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in data)


def decode(frame: bytes) -> Heard | None:
    """Recognise an LLDP or LACP frame. Input comes from guests, so trust nothing."""
    kind = frame[12:14]
    if kind == b"\x88\xcc":
        name = port = ""
        rest = frame[14:]
        while len(rest) >= 2:
            head = struct.unpack("!H", rest[:2])[0]
            tlv, size = head >> 9, head & 0x1FF
            value, rest = rest[2 : 2 + size], rest[2 + size :]
            if tlv == 0 or len(value) < size:
                break
            if tlv == 2 and size > 1:
                port = _mac(value[1:]) if value[0] == 3 else _printable(value[1:])
            elif tlv == 5:
                name = _printable(value)
        return Heard("lldp", " ".join(p for p in (name or "(no name)", port) if p))
    # Slow protocols, subtype 1 (LACP), version 1, actor information of 20 bytes.
    if kind == b"\x88\x09" and len(frame) >= 36 and frame[14] == 1 and frame[16] == 1:
        key, state = struct.unpack("!H", frame[26:28])[0], frame[32]
        ready = state & 0x38 == 0x38  # in sync, collecting and distributing
        phase = "bundled" if ready else "negotiating"
        return Heard("lacp", f"system {_mac(frame[20:26])} key {key} ({phase})")
    return None


def _open_tap(port: str) -> socket.socket:
    """A raw socket that only receives LLDP and slow-protocol frames."""
    program = [
        (0x28, 0, 0, 12),  # load the EtherType
        (0x15, 1, 0, 0x88CC),
        (0x15, 0, 1, 0x8809),
        (0x06, 0, 0, 0xFFFF),  # accept
        (0x06, 0, 0, 0),  # ignore
    ]
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *op) for op in program))
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    sock.setsockopt(
        socket.SOL_SOCKET, 26, struct.pack("HL", len(program), ctypes.addressof(code))
    )  # 26 is SO_ATTACH_FILTER
    sock.bind((port, 3))  # 3 is ETH_P_ALL: seen before the bridge drops anything
    return sock


def listen(bridge: Bridge, seconds: float) -> dict[str, set[Heard]]:
    """Collect what each guest on a bridge sends."""
    try:
        taps = {_open_tap(port): port for port in bridge.ports}
    except PermissionError as exc:
        raise Problem("listening needs root") from exc
    heard: dict[str, set[Heard]] = {port: set() for port in bridge.ports}
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        for sock in select.select(list(taps), [], [], left)[0]:
            try:
                frame, address = sock.recvfrom(2048)
            except OSError:  # the guest stopped
                sock.close()
                del taps[sock]
                continue
            found = decode(frame)
            if found and address[2] != socket.PACKET_OUTGOING:
                heard[taps[sock]].add(found)
    for sock in taps:
        sock.close()
    return heard


# --- Cabling two guests together ------------------------------------------------------


def _guest_config(vmid: int) -> tuple[str, str]:
    """Return ("qm" or "pct", configuration text) of a guest on this node."""
    for tool, folder in (("qm", "qemu-server"), ("pct", "lxc")):
        path = PVE / folder / f"{vmid}.conf"
        if path.exists():
            return tool, _read(path)
    raise Problem(f"guest {vmid} is not on this node")


def _guest_name(vmid: int) -> str:
    try:
        match = re.search(r"^(?:name|hostname): *(\S+)", _guest_config(vmid)[1], re.M)
    except Problem:
        return ""
    return match[1] if match else ""


def _free_nets(config: str, count: int) -> list[int]:
    # Snapshots repeat the settings in later [sections]. Only the first part is live.
    live = config.partition("\n[")[0]
    used = {int(n) for n in re.findall(r"^net(\d+):", live, re.M)}
    free = [n for n in range(32) if n not in used][:count]
    if len(free) < count:
        raise Problem("a guest can have at most 32 network cards")
    return free


def cable_commands(one: int, two: int, links: int, node: str) -> list[list[str]]:
    """Commands that join two guests with dedicated bridges, one per cable."""
    if one == two:
        raise Problem("pick two different guests")
    if not 1 <= links <= 16:
        raise Problem("links must be between 1 and 16")
    ends = []
    for vmid in (one, two):
        tool, config = _guest_config(vmid)
        ends.append((vmid, tool, _free_nets(config, links)))
    taken = {p.name for p in NET.iterdir()} if NET.exists() else set()
    taken |= set(re.findall(r"\bvmbr\d+\b", _read(INTERFACES)))
    names = [f"vmbr{n}" for n in range(1000, 4095) if f"vmbr{n}" not in taken][:links]
    if len(names) < links:
        raise Problem("no free bridge names between vmbr1000 and vmbr4094")

    network = f"/nodes/{node}/network"
    commands = [
        ["pvesh", "create", network, "--iface", name, "--type", "bridge", "--autostart", "1",
         "--comments", f"cable {one}-{two}"]
        for name in names
    ]  # fmt: skip
    commands.append(["pvesh", "set", network])
    for index, name in enumerate(names):
        for vmid, tool, free in ends:
            net = free[index]
            card = "virtio" if tool == "qm" else f"name=eth{net}"
            commands.append([tool, "set", str(vmid), f"--net{net}", f"{card},bridge={name}"])
    return commands


# --- Command line ---------------------------------------------------------------------


def _label(vmid: int, net: int) -> str:
    name = _guest_name(vmid)
    return f"{vmid}{f' ({name})' if name else ''} net{net}"


def _uplink_note(bridge: Bridge, rule: Rule) -> str:
    names = ", ".join(bridge.uplinks)
    return f"uplink {names}: {'open' if rule.open_uplinks else 'shielded'}"


def show_status(policy: Policy) -> int:
    late = 0
    found = [b for b in bridges() if b.guests]
    if not found:
        print("No bridge has a running guest.")
    needs_shield = bool(shield_rules(found, policy))
    if needs_shield and os.geteuid() == 0 and not _shield_is_up():
        print("The uplink shield is missing.")
        late += 1
    for bridge in found:
        rule = policy.rule(bridge)
        mask = mask_of(rule.protocols)
        head = " + ".join(p.upper() for p in rule.protocols) or "off"
        if bridge.name == OFF_UNLESS_NAMED and bridge.name not in policy.named:
            head = f"off by default, turn it on in {CONFIG}"
        print(f"{bridge.name}: {head}")
        if mask and bridge.uplinks:
            print(f"  {_uplink_note(bridge, rule)}")
        for port, path in bridge.paths().items():
            ok = all(_number(_mask_file(p)) & mask == mask for p in path)
            late += not ok
            word = "" if not mask else "ok" if ok else "NOT SET"
            print(f"  {_label(*bridge.guests[port]):<32} {port:<14} {word}".rstrip())
    if late:
        print("\nNot everything is in place. Is the service running? Try: bridgewhisper apply")
    return 1 if late else 0


def show_heard(name: str, seconds: float) -> int:
    bridge = next((b for b in bridges() if b.name == name), None)
    if bridge is None:
        raise Problem(f"{name} is not a Linux bridge on this node")
    if not bridge.ports:
        raise Problem(f"{name} has no ports. Are the guests running?")
    print(f"Listening on {name} for {seconds:g} seconds...", flush=True)
    heard = listen(bridge, seconds)
    for port in bridge.ports:
        guest = bridge.guests.get(port)
        print(f"\n{_label(*guest) if guest else port}")
        for item in sorted(heard[port], key=lambda h: (h.protocol, h.detail)):
            print(f"  {item.protocol.upper()}  {item.detail}")
        if not heard[port]:
            print("  nothing. Is LLDP or LACP turned on inside the guest?")
    speakers = [p for p in bridge.guests if any(h.protocol == "lacp" for h in heard[p])]
    if len(speakers) > 2:
        print(
            f"\nWarning: {len(speakers)} guests send LACP here. LACP needs exactly two ends per "
            "link.\nUnless VLAN tags separate them, give each link its own bridge: see "
            "'bridgewhisper cable'."
        )
    return 0


def run_cable(one: int, two: int, links: int, go: bool) -> int:
    commands = cable_commands(one, two, links, socket.gethostname().partition(".")[0])
    if not go:
        print("# Nothing has been changed. Run these, or add --yes:")
    elif Path(f"{INTERFACES}.new").exists():
        raise Problem(
            "Proxmox has network changes waiting. Apply or revert them first, "
            "because this would apply them too"
        )
    for command in commands:
        print(" ".join(f"'{w}'" if " " in w else w for w in command), flush=True)
        if go and subprocess.run(command, check=False).returncode:
            raise Problem("that command failed, so the remaining ones were not run")
    return 0


def _tell(report: Report, quiet: str) -> int:
    print("\n".join(report.changes) or quiet)
    for problem in report.problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if report.problems else 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bridgewhisper", description="Let LACP and LLDP pass between Proxmox VE guests."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", type=Path, default=CONFIG)
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=text, description=text)

    add("status", "Show each bridge, what it forwards and whether that is in place.")
    hear = add("listen", "Show the LLDP and LACP frames that guests on a bridge send.")
    hear.add_argument("bridge")
    hear.add_argument("-d", "--duration", type=float, default=35, metavar="SECONDS")
    cable = add("cable", "Join two guests directly, with one bridge per link.")
    cable.add_argument("one", type=int, metavar="VMID")
    cable.add_argument("two", type=int, metavar="VMID")
    cable.add_argument("-n", "--links", type=int, default=1, help="use 2 or more for LACP")
    cable.add_argument("--yes", action="store_true", help="run the commands, not just show them")
    add("apply", "Set all ports once.")
    add("run", "Set all ports, and keep doing so as guests start. Used by the service.")
    add("off", "Put every port back as it was.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "cable":
            return run_cable(args.one, args.two, args.links, args.yes)
        if args.command == "listen":
            return show_heard(args.bridge, args.duration)
        if args.command == "run":
            watch(args.config)
            return 0
        if args.command == "off":
            return _tell(apply(Policy(Rule(()))), "Nothing to undo.")
        policy = Policy.load(args.config)
        if args.command == "status":
            return show_status(policy)
        return _tell(apply(policy), "Everything is already in place.")
    except Problem as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
