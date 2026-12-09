from __future__ import annotations

import os
import subprocess
from pathlib import Path
from xml.etree import ElementTree

import pytest

REPO = Path(__file__).resolve().parents[3]


def _read_setting(variable: str, prop: str) -> Path | None:
    """IDBPARSER_* environment variable, else the MSBuild property in Directory.Build.props.user."""
    value = os.environ.get(variable)
    user_props = REPO / "Directory.Build.props.user"
    if not value and user_props.exists():
        value = ElementTree.parse(user_props).getroot().findtext(f"PropertyGroup/{prop}")
    return Path(value) if value else None


SAMPLES_DIR = _read_setting("IDBPARSER_SAMPLES", "IdbParserSamples")
WORK = _read_setting("IDBPARSER_WORK", "IdbParserWork") or (SAMPLES_DIR.parent if SAMPLES_DIR else None)
P5R_MAIN = _read_setting("IDBPARSER_P5R_MAIN", "IdbParserP5rMain")
IDBDUMP = Path(os.environ["IDBDUMP"]) if "IDBDUMP" in os.environ else WORK / "idbdump/idbdump" if WORK else None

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
    if SAMPLES_DIR and (SAMPLES_DIR / name).exists():
        return SAMPLES_DIR / name
    pytest.skip(f"sample {name} not found")


@pytest.fixture(params=SAMPLES)
def sample(request: pytest.FixtureRequest) -> Path:
    return find_sample(request.param)


@pytest.fixture
def fixture_path() -> Path:
    return find_sample("ctdata.o.i64")


def idbdump(path: Path, *args: str) -> list[str]:
    """Lines printed by idbdump for the database; skips the test when idbdump is missing."""
    if not IDBDUMP or not IDBDUMP.exists():
        pytest.skip(f"idbdump not found at {IDBDUMP}; set IDBDUMP")
    result = subprocess.run([str(IDBDUMP), str(path), *args], capture_output=True, check=True)
    return result.stdout.decode("utf-8").splitlines()
