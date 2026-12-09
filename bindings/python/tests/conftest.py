from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
WORK = Path(os.environ.get("IDBPARSER_WORK", Path.home() / ".local/state/idbparser-work"))
FIXTURES = REPO / "tests/IdbParser.Tests/Fixtures"
IDBDUMP = Path(os.environ.get("IDBDUMP", WORK / "idbdump/idbdump"))

SAMPLES = [
    "ctdata.o.i64",
    "m507dll.elf_20260914214343.i64",
    "np_z.exe.i64",
    "np_u.exe.i64",
    "k76-dt.idb",
    "Devil4.v910z.i64",
    "default.exe.idb",
]


def find_sample(name: str) -> Path:
    for folder in (FIXTURES, WORK / "samples"):
        path = folder / name
        if path.exists():
            return path
    pytest.skip(f"sample {name} not found")


@pytest.fixture(params=SAMPLES)
def sample(request: pytest.FixtureRequest) -> Path:
    return find_sample(request.param)


@pytest.fixture
def fixture_path() -> Path:
    return find_sample("ctdata.o.i64")


def idbdump(path: Path, *args: str) -> list[str]:
    """Lines printed by idbdump for the database; skips the test when idbdump is missing."""
    if not IDBDUMP.exists():
        pytest.skip(f"idbdump not found at {IDBDUMP}; set IDBDUMP")
    result = subprocess.run([str(IDBDUMP), str(path), *args], capture_output=True, check=True)
    return result.stdout.decode("utf-8").splitlines()
