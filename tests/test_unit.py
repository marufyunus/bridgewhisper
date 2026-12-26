from __future__ import annotations

import sys
from pathlib import Path

import pytest

import bridgewhisper as bw

sys.path.insert(0, str(Path(__file__).parent))
import lab


def make(guests=2, uplinks=(), name="vmbr9"):
    seats = {f"tap{100 + i}i0": (100 + i, 0) for i in range(guests)}
    return bw.Bridge(name, [*seats, *uplinks], seats, list(uplinks))


def load(tmp_path, text):
    (tmp_path / "c").write_text(text)
    return bw.Policy.load(tmp_path / "c")


def test_other_bridges_are_on_by_default():
    for bridge in (make(1), make(9), make(2, ["eno1"], "vmbr1")):
        assert bw.Policy().rule(bridge) == bw.Rule(("lacp", "lldp"), False)


def test_vmbr0_has_to_be_named():
    vmbr0 = make(2, ["eno1"], "vmbr0")
    assert bw.Policy(bw.Rule(("lldp",))).rule(vmbr0).protocols == ()
    assert bw.Policy(named={"vmbr0": bw.Rule(("lldp",))}).rule(vmbr0).protocols == ("lldp",)


def test_named_bridge_inherits_what_it_does_not_set(tmp_path):
    policy = load(tmp_path, "[default]\nprotocols = lldp\n[vmbr0]\nuplinks = open\n")
    assert policy.rule(make(name="vmbr0")) == bw.Rule(("lldp",), True)
    assert policy.rule(make(name="vmbr5")) == bw.Rule(("lldp",), False)


def test_shield_lets_frames_go_to_guests_only():
    text = bw.shield_rules([make(2, ["eno1"])], bw.Policy())
    guests = '{ "tap100i0", "tap101i0" }'
    assert f"iifname {guests} oifname != {guests}" in text
    assert "{ 01:80:c2:00:00:02, 01:80:c2:00:00:0e } drop" in text


def test_shield_does_not_wait_for_an_uplink():
    assert bw.shield_rules([make(2)], bw.Policy()) != ""


def test_no_shield_where_nothing_is_forwarded():
    assert bw.shield_rules([make(0, ["eno1"])], bw.Policy()) == ""
    assert bw.shield_rules([make(2)], bw.Policy(bw.Rule(()))) == ""


def test_shield_keeps_what_the_administrator_allowed(tmp_path, monkeypatch):
    (tmp_path / "vmbr9/bridge").mkdir(parents=True)
    (tmp_path / "vmbr9/bridge/group_fwd_mask").write_text("0x4000\n")
    monkeypatch.setattr(bw, "NET", tmp_path)
    text = bw.shield_rules([make(2, ["eno1"])], bw.Policy())
    assert "00:02" in text and "00:0e" not in text


def test_masks():
    assert bw.mask_of(["lldp"]) == 0x4000
    assert bw.mask_of(["lacp", "lldp"]) == 0x4004
    assert not bw.mask_of(bw.PROTOCOLS) & 0x2  # the kernel refuses MAC pause
    assert bw._names(0x4006) == "lacp+lldp+0x2"


def test_shipped_config_is_valid():
    path = Path(bw.__file__).parent / "packaging/bridgewhisper.conf"
    assert bw.Policy.load(path).default == bw.Rule()
    assert bw.Policy.load(Path("/nonexistent")).default == bw.Rule()


@pytest.mark.parametrize(
    "text",
    [
        "[default]\nprotocols = lldpp\n",
        "[default]\nprotocols =\n",
        "[default]\nproto = lldp\n",
        "[default]\nuplinks = open\n",
        "[vmbr0]\nprotocols = none lldp\n",
        "[vmbr0]\nuplinks = maybe\n",
        "[vmbr0]\n",
        "protocols = lldp\n",
    ],
)
def test_bad_config(tmp_path, text):
    (tmp_path / "c").write_text(text)
    with pytest.raises(bw.Problem):
        bw.Policy.load(tmp_path / "c")


def test_decode():
    assert bw.decode(lab.frame(lab.LLDP)) == bw.Heard("lldp", "leaf1 et-0/0/1")
    assert "bundled" in bw.decode(lab.frame(lab.LACP)).detail
    assert bw.decode(lab.frame(lab.PAUSE)) is None


def test_decode_survives_hostile_frames():
    for proto in (lab.LLDP, lab.LACP):
        whole = lab.frame(proto)
        for size in range(len(whole)):
            bw.decode(whole[:size])
    assert "\x1b" not in bw.decode(lab.frame(lab.LLDP, b"\x1b[31mred")).detail


@pytest.fixture
def node(tmp_path, monkeypatch):
    (tmp_path / "qemu-server").mkdir()
    (tmp_path / "lxc").mkdir()
    (tmp_path / "net/vmbr1000").mkdir(parents=True)
    (tmp_path / "qemu-server/101.conf").write_text(
        "name: leaf1\nnet0: virtio=X,bridge=vmbr0\nnet2: virtio=X,bridge=vmbr0\n"
        "\n[snap]\nnet1: virtio=X,bridge=vmbr0\n"
    )
    (tmp_path / "lxc/102.conf").write_text("hostname: srv\nnet0: name=eth0,bridge=vmbr0\n")
    (tmp_path / "interfaces").write_text("auto vmbr1001\niface vmbr1001 inet manual\n")
    monkeypatch.setattr(bw, "PVE", tmp_path)
    monkeypatch.setattr(bw, "NET", tmp_path / "net")
    monkeypatch.setattr(bw, "INTERFACES", tmp_path / "interfaces")
    return tmp_path


def test_cable_uses_free_cards_and_bridges(node):
    commands = [" ".join(c) for c in bw.cable_commands(101, 102, 2, "pve1")]
    assert [c.split()[4] for c in commands[:2]] == ["vmbr1002", "vmbr1003"]
    assert commands[2] == "pvesh set /nodes/pve1/network"
    assert commands[3:] == [
        "qm set 101 --net1 virtio,bridge=vmbr1002",
        "pct set 102 --net1 name=eth1,bridge=vmbr1002",
        "qm set 101 --net3 virtio,bridge=vmbr1003",
        "pct set 102 --net2 name=eth2,bridge=vmbr1003",
    ]


def test_cable_only_prints_by_default(node, monkeypatch, capsys):
    monkeypatch.setattr(bw.subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    assert bw.main(["cable", "101", "102"]) == 0
    assert "Nothing has been changed" in capsys.readouterr().out


def test_cable_refuses_to_apply_someone_elses_changes(node, capsys):
    (node / "interfaces.new").write_text("")
    assert bw.main(["cable", "101", "102", "--yes"]) == 2
    assert "waiting" in capsys.readouterr().err


def test_cable_stops_at_the_first_failure(node, monkeypatch):
    ran = []

    class Failed:
        returncode = 1

    monkeypatch.setattr(bw.subprocess, "run", lambda c, **k: ran.append(c) or Failed)
    assert bw.main(["cable", "101", "102", "--yes"]) == 2
    assert len(ran) == 1


@pytest.mark.parametrize("args", [(101, 101, 1), (101, 999, 1), (101, 102, 0), (101, 102, 17)])
def test_cable_rejects_bad_input(node, args):
    with pytest.raises(bw.Problem):
        bw.cable_commands(*args, "pve1")
