"""Real kernel bridges in a private network namespace, driven over netlink.

Run as a script by test_kernel.py. It never touches the host's own network.
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "bridgewhisper.py"
LLDP, LACP, PAUSE = 0x0E, 0x02, 0x01
libc = ctypes.CDLL(None, use_errno=True)


def check(result: int, what: str) -> None:
    if result:
        raise OSError(ctypes.get_errno(), what)


def isolate() -> None:
    check(libc.unshare(0x40000000 | 0x00020000), "unshare")  # network and mounts
    check(libc.mount(None, b"/", None, 0x44000, None), "make mounts private")
    check(libc.mount(b"sysfs", b"/sys", b"sysfs", 0, None), "mount /sys")
    check(libc.mount(b"tmpfs", b"/run", b"tmpfs", 0, None), "mount /run")


def attr(kind: int, data: bytes) -> bytes:
    size = 4 + len(data)
    return struct.pack("HH", size, kind) + data + b"\0" * (-size % 4)


def link(message: int, flags: int, index: int, attrs: bytes) -> None:
    body = struct.pack("BxHiII", 0, 0, index, 0, 0) + attrs
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
        sock.send(struct.pack("IHHII", 16 + len(body), message, flags | 5, 1, 0) + body)
        error = struct.unpack("i", sock.recv(65536)[16:20])[0]
    if error:
        raise OSError(-error, os.strerror(-error))


def up(name: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock, 0x8914, struct.pack("16sH14x", name.encode(), 0x1003))


def create(kind: str, name: str, data: bytes = b"") -> None:
    info = attr(1, kind.encode() + b"\0") + (attr(2, data) if data else b"")
    link(16, 0x600, 0, attr(3, name.encode() + b"\0") + attr(18, info))


def bridge(name: str) -> None:
    create("bridge", name)
    up(name)


def veth(name: str, peer: str) -> None:
    inner = struct.pack("BxHiII", 0, 0, 0, 0, 0) + attr(3, peer.encode() + b"\0")
    create("veth", name, attr(1, inner))
    up(name)
    up(peer)


def plug(port: str, into: str) -> None:
    master = struct.pack("I", socket.if_nametoindex(into))
    link(16, 0, socket.if_nametoindex(port), attr(10, master))


def guest(vmid: int, net: int, into: str, firewall: bool = False) -> str:
    """Wire a pretend guest the way Proxmox VE does. Returns the guest's own card."""
    card, tap = f"g{vmid}n{net}", f"tap{vmid}i{net}"
    veth(tap, card)
    if firewall:
        bridge(f"fwbr{vmid}i{net}")
        plug(tap, f"fwbr{vmid}i{net}")
        veth(f"fwln{vmid}i{net}", f"fwpr{vmid}p{net}")
        plug(f"fwln{vmid}i{net}", f"fwbr{vmid}i{net}")
        plug(f"fwpr{vmid}p{net}", into)
    else:
        plug(tap, into)
    return card


def frame(last: int, name: bytes = b"leaf1") -> bytes:
    head = bytes([1, 0x80, 0xC2, 0, 0, last]) + bytes.fromhex("bc2411000001")
    if last == LLDP:
        tlvs = b""
        for kind, value in ((1, b"\x04\xbc\x24\x11\0\0\x01"), (2, b"\x05et-0/0/1"),
                            (3, b"\0\x78"), (5, name)):  # fmt: skip
            tlvs += struct.pack("!H", kind << 9 | len(value)) + value
        return (head + b"\x88\xcc" + tlvs + b"\0\0").ljust(60, b"\0")
    if last == LACP:
        actor = b"\x01\x14" + struct.pack("!H6sHHHB3x", 1, b"\xbc\x24\x11\0\0\x01", 9, 1, 1, 0x3D)
        return (head + b"\x88\x09\x01\x01" + actor).ljust(124, b"\0")
    return (head + b"\x88\x08").ljust(60, b"\0")


def passes(source: str, target: str, last: int) -> bool:
    """Does this frame, sent by one guest, arrive at the other?"""
    data = frame(last)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as ear:
        ear.bind((target, 3))
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as mouth:
            mouth.bind((source, 0))
            mouth.send(data)
        end = time.monotonic() + 0.3
        while select.select([ear], [], [], max(end - time.monotonic(), 0))[0]:
            got, address = ear.recvfrom(2048)
            if got == data and address[2] != socket.PACKET_OUTGOING:
                return True
    return False


def tool(*args: str, code: int = 0, config: str = "") -> str:
    path = Path("/run/test.conf")
    path.write_text(config, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(TOOL), "-c", str(path), *args], capture_output=True, text=True
    )
    assert done.returncode == code, (args, done.returncode, done.stdout, done.stderr)
    return done.stdout


def eventually(test, seconds: float = 5) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return True
        time.sleep(0.1)
    return False


# --- Scenarios ------------------------------------------------------------------------


def pair_forwards_both_ways_and_off_restores():
    bridge("vmbr9")
    a, b = guest(101, 1, "vmbr9"), guest(102, 1, "vmbr9")
    assert not passes(a, b, LLDP) and not passes(a, b, LACP), "the kernel default should drop"
    assert "NOT SET" in tool("status", code=1)
    tool("apply")
    for proto in (LLDP, LACP):
        assert passes(a, b, proto) and passes(b, a, proto)
    assert not passes(a, b, PAUSE)
    assert "already in place" in tool("apply")
    assert "NOT SET" not in tool("status")
    tool("off")
    assert not passes(a, b, LLDP) and not passes(a, b, LACP)


def firewall_bridges_are_crossed():
    bridge("vmbr9")
    a, b = guest(101, 0, "vmbr9", firewall=True), guest(102, 0, "vmbr9", firewall=True)
    tool("apply")
    for proto in (LLDP, LACP):
        assert passes(a, b, proto) and passes(b, a, proto)


def many_guests_on_one_bridge():
    bridge("vmbr9")
    a, b, c = (guest(v, 0, "vmbr9") for v in (101, 102, 103))
    tool("apply")
    for proto in (LLDP, LACP):
        assert passes(a, b, proto) and passes(a, c, proto) and passes(c, b, proto)


def every_bridge_at_once():
    pairs = []
    for number in range(1, 6):
        bridge(f"vmbr{number}")
        pairs.append([guest(v, number, f"vmbr{number}") for v in (101, 102)])
    tool("apply")
    assert all(passes(a, b, LACP) and passes(b, a, LLDP) for a, b in pairs)
    assert not passes(pairs[0][0], pairs[1][1], LLDP), "bridges must stay separate"


def with_uplink() -> tuple[str, str]:
    bridge("vmbr1")
    ends = guest(101, 0, "vmbr1"), guest(102, 0, "vmbr1", firewall=True)
    veth("eno1", "switch")
    plug("eno1", "vmbr1")
    return ends


def uplink_is_shielded():
    a, b = with_uplink()
    tool("apply")
    for proto in (LLDP, LACP):
        assert passes(a, b, proto) and passes(b, a, proto)
        assert not passes(a, "switch", proto), "leaked to the physical network"
        assert not passes(b, "switch", proto), "leaked to the physical network"
        assert not passes("switch", a, proto), "came in from the physical network"
        assert passes("eno1", "switch", proto), "the host's own frames must still leave"
    assert "shielded" in tool("status")


def uplink_added_later_is_shielded_at_once():
    bridge("vmbr1")
    a, b = guest(101, 0, "vmbr1"), guest(102, 0, "vmbr1", firewall=True)
    tool("apply")
    veth("eno1", "switch")
    plug("eno1", "vmbr1")  # and nobody runs the tool again
    for proto in (LLDP, LACP):
        assert not passes(a, "switch", proto) and not passes(b, "switch", proto)
        assert not passes("switch", a, proto)
        assert passes(a, b, proto)


def ordinary_traffic_still_crosses_the_uplink():
    a, _ = with_uplink()
    tool("apply")
    data = b"\xff" * 6 + bytes.fromhex("bc2411000001") + b"\x88\xb5" + b"hello".ljust(46, b"\0")
    global frame
    original, frame = frame, lambda _: data
    try:
        assert passes(a, "switch", 0) and passes("switch", a, 0)
    finally:
        frame = original


def uplink_can_be_opened_per_bridge():
    a, b = with_uplink()
    tool("apply")
    tool("apply", config="[vmbr1]\nprotocols = lldp\nuplinks = open\n")
    assert passes(a, b, LLDP) and passes(a, "switch", LLDP) and passes("switch", b, LLDP)
    assert not passes(a, b, LACP) and not passes(a, "switch", LACP)
    tool("apply")
    assert not passes(a, "switch", LLDP) and not passes("switch", a, LLDP)
    tool("off")
    assert not passes(a, b, LLDP)
    listing = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout
    assert "bridgewhisper" not in listing


def no_shield_means_closed():
    a, b = with_uplink()
    bridge("vmbr9")
    c, d = guest(101, 1, "vmbr9"), guest(102, 1, "vmbr9")
    path = os.environ["PATH"]
    os.environ["PATH"] = "/nonexistent"
    try:
        tool("apply", code=1)
    finally:
        os.environ["PATH"] = path
    assert not passes(a, b, LLDP) and not passes(a, "switch", LLDP)
    assert passes(c, d, LLDP) and passes(c, d, LACP), "bridges without uplink still work"


def lost_shield_is_restored():
    a, b = with_uplink()
    tool("apply")
    subprocess.run(["nft", "flush", "ruleset"], check=True)
    assert "shield is missing" in tool("status", code=1)
    tool("apply")
    assert passes(a, b, LLDP) and not passes(a, "switch", LLDP)


def vmbr0_is_off_until_named():
    bridge("vmbr0")
    a, b = guest(101, 0, "vmbr0"), guest(102, 0, "vmbr0")
    veth("eno1", "switch")
    plug("eno1", "vmbr0")
    tool("apply")
    assert not passes(a, b, LLDP) and not passes(a, b, LACP)
    assert "off by default" in tool("status")
    tool("apply", config="[vmbr0]\nprotocols = lldp lacp\n")
    assert passes(a, b, LLDP) and passes(a, b, LACP)
    assert not passes(a, "switch", LLDP) and not passes(a, "switch", LACP)
    tool("apply")
    assert not passes(a, b, LLDP)


def one_bridge_can_be_excluded():
    bridge("vmbr1")
    bridge("vmbr2")
    a, b = guest(101, 1, "vmbr1"), guest(102, 1, "vmbr1")
    c, d = guest(101, 2, "vmbr2"), guest(102, 2, "vmbr2")
    tool("apply", config="[vmbr2]\nprotocols = none\n")
    assert passes(a, b, LACP) and not passes(c, d, LACP)


def existing_masks_survive():
    bridge("vmbr9")
    a, b = guest(101, 0, "vmbr9"), guest(102, 0, "vmbr9")
    mask = Path("/sys/class/net/tap101i0/brport/group_fwd_mask")
    mask.write_text("0x8\n")
    tool("apply")
    assert passes(a, b, LACP) and int(mask.read_text(), 0) == 0x400C
    tool("off")
    assert int(mask.read_text(), 0) == 0x8


def service_handles_guests_that_start_later():
    bridge("vmbr9")
    config = Path("/run/live.conf")
    config.write_text("[default]\nprotocols = lldp lacp\n")
    service = subprocess.Popen(
        [sys.executable, str(TOOL), "-c", str(config), "run"], stdout=subprocess.DEVNULL
    )
    try:
        time.sleep(0.5)
        a, b = guest(101, 0, "vmbr9"), guest(102, 0, "vmbr9", firewall=True)
        assert eventually(lambda: passes(a, b, LACP) and passes(b, a, LLDP))
        # Restart a guest: same port name, new interface, mask gone.
        link(17, 0, socket.if_nametoindex("tap101i0"), b"")
        a = guest(101, 0, "vmbr9")
        assert eventually(lambda: passes(a, b, LACP) and passes(b, a, LACP))
        # A broken configuration must not cut working links.
        config.write_text("[default]\nprotocols = nonsense\n")
        veth("poke", "ekop")
        time.sleep(0.6)
        assert service.poll() is None and passes(a, b, LACP)
    finally:
        service.terminate()
        assert service.wait(5) == 0


def listen_identifies_the_sender():
    bridge("vmbr9")
    a, _ = guest(101, 0, "vmbr9"), guest(102, 0, "vmbr9")
    ear = subprocess.Popen(
        [sys.executable, str(TOOL), "listen", "vmbr9", "-d", "1.5"],
        stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    time.sleep(0.7)
    for proto in (LLDP, LACP):
        passes(a, "g102n0", proto)
    out = ear.communicate()[0]
    first, second = out.split("102 net0")
    assert "LLDP  leaf1 et-0/0/1" in first, out
    assert "system bc:24:11:00:00:01 key 9 (bundled)" in first, out
    assert "nothing" in second, out


SCENARIOS = {f.__name__: f for f in (
    pair_forwards_both_ways_and_off_restores, firewall_bridges_are_crossed,
    many_guests_on_one_bridge, every_bridge_at_once, uplink_is_shielded,
    uplink_added_later_is_shielded_at_once,
    ordinary_traffic_still_crosses_the_uplink, uplink_can_be_opened_per_bridge,
    no_shield_means_closed, lost_shield_is_restored, one_bridge_can_be_excluded,
    vmbr0_is_off_until_named,
    existing_masks_survive, service_handles_guests_that_start_later,
    listen_identifies_the_sender,
)}  # fmt: skip

if __name__ == "__main__":
    isolate()
    if sys.argv[1] != "probe":
        SCENARIOS[sys.argv[1]]()
