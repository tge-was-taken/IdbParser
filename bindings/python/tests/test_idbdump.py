"""The Python API reports what idbdump prints for the same database."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

import idbparser
from conftest import find_sample, idbdump


def _info_lines(info: idbparser.DatabaseInfo) -> list[str]:
    def line(label: str, value: object) -> list[str]:
        return [] if value is None else [f"{label:<15} {value}"]

    def hex_or_none(value: int | None) -> str | None:
        return None if value is None else f"0x{value:X}"

    created = None
    if info.creation_time is not None:
        created = datetime.fromtimestamp(info.creation_time, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    lines = [
        f"root node       0x{info.root_node_id:X}",
        f"processor       {info.processor}",
        f"bitness         {info.app_bitness}",
        f"idainfo version {info.info_version}",
    ]
    lines += line("ida version", info.ida_version)
    lines += line("db version", info.database_version)
    lines += line("created", created)
    lines += line("input path", info.input_path)
    lines += line("file format", info.file_format)
    lines += line("input size", info.input_file_size)
    lines += line("input crc32", None if info.input_crc32 is None else f"0x{info.input_crc32:08X}")
    lines += line("input md5", info.input_md5)
    lines += line("input sha256", info.input_sha256)
    lines += line("image base", hex_or_none(info.image_base))
    lines += line("min ea", hex_or_none(info.min_ea))
    lines += line("max ea", hex_or_none(info.max_ea))
    lines += line("start ea", hex_or_none(info.start_ea))
    lines += line("main ea", hex_or_none(info.main_ea))
    lines += line("lflags", hex_or_none(info.lflags))
    if info.net_delta:
        lines.append(f"net delta       0x{info.net_delta:X}")
    return lines


def _escape(text: str) -> str:
    return text.replace("\n", "\\n")


def test_info(sample: Path) -> None:
    expected = [line for line in idbdump(sample, "--info") if not line.startswith("compiler")]
    with idbparser.open(sample) as db:
        assert _info_lines(db.info) == expected


def test_segments(sample: Path) -> None:
    expected = idbdump(sample, "--segments")[1:]
    with idbparser.open(sample) as db:
        actual = [
            f"{s.start:<16X} {s.end:<16X} {s.name or '':<16} {s.class_name or '':<8} {s.permissions:<4} {s.address_bits:<4} "
            f"{s.type:<4} {s.align:<5} {s.combination:<4} 0x{s.selector:X}"
            for s in db.segments
        ]
        assert actual == expected
        for s in db.segments:
            assert db.segments.find(s.start) == s


def test_functions(sample: Path) -> None:
    expected = idbdump(sample, "--functions")
    with idbparser.open(sample) as db:
        actual = []
        for f in db.functions:
            line = f"{f.start:X}-{f.end:X} flags 0x{f.flags:X} frame {f.frame_size} regs {f.saved_regs_size} args {f.args_size}"
            actual.append(line if f.name is None else f"{line} {f.name}")
            if f.tail_count:
                actual += sorted(f"  tail {t.start:X}-{t.end:X}" for t in db.functions.tails(f.start))
            for label, repeatable in (("  comment", False), ("  repeatable", True)):
                text = db.functions.comment(f.start, repeatable)
                if text is not None:
                    actual.append(f"{label} {_escape(text)}")
        assert _sort_tails(actual) == _sort_tails(expected)


def _sort_tails(lines: list[str]) -> list[str]:
    """Orders each function's tail lines; idbdump lists them in chunk order, tails() in owner order."""
    result: list[str] = []
    tails: list[str] = []
    for line in lines + [""]:
        if line.startswith("  tail "):
            tails.append(line)
            continue
        result += sorted(tails)
        tails = []
        result.append(line)
    return result[:-1]


def test_function_chunks(sample: Path) -> None:
    with idbparser.open(sample) as db:
        entries = [f for f in db.functions.chunks() if not f.is_tail]
        assert [f.start for f in entries] == [f.start for f in db.functions]
        for chunk in db.functions.chunks():
            assert db.functions.find_chunk(chunk.start).start == chunk.start


def test_names(sample: Path) -> None:
    expected = idbdump(sample, "--nam")
    with idbparser.open(sample) as db:
        actual = [f"{n.address:X} {n.name}" for n in db.names]
        actual.append(f"{len(db.names)} names")
        assert actual == expected


def test_comments(sample: Path) -> None:
    expected = idbdump(sample, "--comments")
    kinds = {idbparser.CommentKind.REGULAR: "cmt", idbparser.CommentKind.REPEATABLE: "rpt"}
    with idbparser.open(sample) as db:
        actual = []
        for c in db.comments:
            kind = kinds.get(c.kind) or (f"pre{c.line}" if c.kind == idbparser.CommentKind.ANTERIOR else f"post{c.line}")
            actual.append(f"{c.address:X} {kind} {_escape(c.text)}")
        assert actual == expected


def test_declarations(sample: Path) -> None:
    expected = idbdump(sample, "--decls")
    with idbparser.open(sample) as db:
        if expected == ["no TIL section"]:
            assert len(db.types) == 0
            return
        actual = []
        for t in db.types:
            if t.declaration is None:
                actual.append(next(line for line in expected if line.startswith(f"// {t.name}: ")))
            else:
                actual += t.declaration.splitlines()
        assert actual == expected


def test_entry_points(sample: Path) -> None:
    expected = idbdump(sample, "--entries")
    with idbparser.open(sample) as db:
        actual = [f"{e.address:X} ordinal 0x{e.ordinal:X} {e.name}" + ("" if e.forwarder is None else f" -> {e.forwarder}") for e in db.entry_points]
        assert actual == expected
        assert len(db.entry_points) == len(expected)


def test_imports(sample: Path) -> None:
    expected = [line for line in idbdump(sample, "--imports")]
    with idbparser.open(sample) as db:
        actual: list[str] = []
        previous = None
        for item in db.imports:
            if item.module_index != previous:
                previous = item.module_index
                header = next(line for line in expected[len(actual) :] if not line.startswith("  "))
                assert header.startswith(f"{item.module} (node ")
                actual.append(header)
            actual.append(f"  {item.address:X} ordinal {item.ordinal}" if item.ordinal else f"  {item.address:X} {item.name}")
        # Modules without items print only their header.
        assert [line for line in expected if line.startswith("  ")] == [line for line in actual if line.startswith("  ")]


TILS = [
    "3dpinball-ps2.elf.til",
    "unpacked/Devil4.elf.til",
]


@pytest.fixture(params=TILS)
def til_file(request: pytest.FixtureRequest) -> Path:
    return find_sample(request.param)


def test_til_types(til_file: Path) -> None:
    expected = idbdump(til_file, "--types")
    rows = [line for line in expected[expected.index("ordinal  size      name") + 1 :]]
    with idbparser.Til(til_file) as til:
        info = til.info
        assert f"// {info.symbol_count} symbols, {info.type_count} types, {info.macro_count} macros, next ordinal {info.next_ordinal}" in expected
        assert f'"{info.description}"' in expected[0]
        types = list(til)
        assert len(types) == len(til) == len(rows)
        for t, row in zip(types, rows):
            assert row.endswith(f"  {t.name}")
            assert row.startswith(f"{t.ordinal:>7}  ")
        for t in types[:20]:
            assert til.find(t.name) is not None
            assert (til.print(t.ordinal) is None) == (t.declaration is None)


def test_til_declarations(til_file: Path) -> None:
    expected = idbdump(til_file, "--decls")
    with idbparser.Til(til_file) as til:
        actual: list[str] = []
        for t in til:
            if t.declaration is None:
                actual.append(next(line for line in expected if line.startswith(f"// {t.name}: ")))
            else:
                actual += t.declaration.splitlines()
        assert actual == expected


def test_til_errors(tmp_path: Path) -> None:
    with pytest.raises(idbparser.IdbError):
        idbparser.Til(tmp_path / "missing.til")
    til = idbparser.Til(find_sample("3dpinball-ps2.elf.til"))
    til.close()
    with pytest.raises(idbparser.IdbStateError):
        til.info


def test_tails_are_fast() -> None:
    import time

    db_path = find_sample("default.exe.idb")
    with idbparser.open(db_path) as db:
        with_tails = [f for f in db.functions if f.tail_count]
        assert with_tails
        started = time.perf_counter()
        for f in with_tails[:50]:
            assert len(db.functions.tails(f.start)) == f.tail_count
        assert time.perf_counter() - started < 1.0
