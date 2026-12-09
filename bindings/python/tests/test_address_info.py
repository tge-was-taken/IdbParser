"""Address types and switch info, compared with idbdump and the IDA exports."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import P5R_MAIN, SAMPLES, WORK, find_sample, idbdump

import idbparser

NO_ADDRESS = 0xFFFFFFFFFFFFFFFF


@pytest.fixture(params=[*SAMPLES, "np_u-loc.i64"])
def typed_sample(request: pytest.FixtureRequest) -> Path:
    return find_sample(request.param)


def _address(value: int) -> str:
    return "none" if value == NO_ADDRESS else f"0x{value:X}"


def _describe(s: idbparser.SwitchInfo) -> str:
    low_case = s.indirect_low_case if s.flags & 0x10000 else s.values - (1 << 64 if s.values >> 63 else 0)
    return (f"flags 0x{s.flags:X} cases {s.case_count} jumps 0x{s.jump_table:X} values 0x{s.values:X} default {_address(s.default_jump)} "
            f"start 0x{s.start_address:X} jump cases {s.jump_case_count} low case {low_case} element base 0x{s.element_base:X} "
            f"register {s.register} element size {s.element_size} shift {s.shift}")


def test_address_types(typed_sample: Path) -> None:
    expected = idbdump(typed_sample, "--addr-types")
    with idbparser.open(typed_sample) as db:
        actual = []
        for line in expected:
            ea = int(line.split(" ", 1)[0], 16)
            declaration = db.get_address_type(ea)
            actual.append(f"{ea:X} {declaration}")
            type_string, _ = db.get_address_type_bytes(ea)
            assert type_string
        assert actual == expected


def test_switches(typed_sample: Path) -> None:
    expected = idbdump(typed_sample, "--switches")
    with idbparser.open(typed_sample) as db:
        actual = []
        for line in expected:
            ea = int(line.split(" ", 1)[0], 16)
            info = db.get_switch_info(ea)
            assert info is not None
            actual.append(f"{ea:X} {_describe(info)}")
        assert actual == expected


def test_missing_address(fixture_path: Path) -> None:
    with idbparser.open(fixture_path) as db:
        assert db.get_address_type(0xFFFFFFF0) is None
        assert db.get_address_type_bytes(0xFFFFFFF0) is None
        assert db.get_switch_info(0xFFFFFFF0) is None


def test_switch_fields() -> None:
    path = find_sample("np_u-loc.i64")
    with idbparser.open(path) as db:
        info = db.get_switch_info(0x140001380)
        assert info is not None
        assert info.case_count == 300
        assert info.element_size == 4
        assert info.jump_table == 0x140040000
        assert info.marks == (0x140001370, 0x140001378)
        declaration = db.get_address_type(0x140001380)
        assert declaration is not None and "@<eax>" in declaration
        assert db.get_switch_info(0x140001bc8) is None


def test_usercall_ground_truth() -> None:
    path = find_sample("np_u-loc.i64")
    truth = WORK / "groundtruth/np_u-loc/types.tsv" if WORK else None
    rows = truth.read_text().splitlines() if truth and truth.exists() else []
    if not rows:
        pytest.skip("no ground truth")
    with idbparser.open(path) as db:
        for row in rows:
            ea, declaration, locations = row.split("\t")
            if locations and ea != "140001bc8":
                assert db.get_address_type(int(ea, 16)) == declaration + ";"


@pytest.mark.skipif(not P5R_MAIN or not P5R_MAIN.exists(), reason="IDBPARSER_P5R_MAIN not set or missing")
def test_p5r_btl_10000() -> None:
    with idbparser.open(P5R_MAIN) as db:
        declaration = db.get_address_type(0x10000)
        assert declaration is not None and "@<X0>(_BYTE *a1@<X0>, __int64 a2@<X8>)" in declaration
        info = db.get_switch_info(0x2AF8)
        assert info is not None
        assert (info.jump_table, info.case_count, info.element_size, info.shift) == (0x1535C70, 0x59, 2, 2)
        assert info.element_base == 0x2AFC and info.register == 137
