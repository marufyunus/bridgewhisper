"""End-to-end tests on real kernel bridges. They need root and are skipped without it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import lab


def run(name: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, lab.__file__, name], capture_output=True, text=True)


# In CI the tests must run, so a broken setup shows up as failures and not as skips.
usable = bool(os.environ.get("REQUIRE_KERNEL_TESTS")) or run("probe").returncode == 0


@pytest.mark.skipif(not usable, reason="needs root and network namespaces")
@pytest.mark.parametrize("name", sorted(lab.SCENARIOS))
def test_scenario(name):
    done = run(name)
    assert done.returncode == 0, done.stdout + done.stderr
