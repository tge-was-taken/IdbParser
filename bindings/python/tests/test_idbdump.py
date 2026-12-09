"""The Python API reports what idbdump prints for the same database."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import idbparser
from conftest import idbdump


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
