from __future__ import annotations

from pathlib import Path

import pytest

import idbparser


def test_parse_decl() -> None:
    assert idbparser.parse_decl("typedef unsigned int py_u;") == idbparser.ParsedType("py_u", b"\x27", b"", b"")
    parsed = idbparser.parse_decl("struct py_s { int a; char b; };")
    assert parsed.name == "py_s"
    assert parsed.field_names == b"\x02a\x02b"


def test_parse_error_names_line_and_column() -> None:
    with pytest.raises(idbparser.IdbFormatError, match="1:16: expected ','"):
        idbparser.parse_decl("struct { int a } x;")


def test_add_decl_round_trip(fixture_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "decls.i64"
    with idbparser.open(fixture_path) as db:
        ordinals = db.types.add_decl("struct py_point { int x; int y; };\ntypedef struct py_point *py_ppoint;")
        parsed = db.types.parse_decl("enum py_e { PY_A = 1 };")
        assert parsed.name == "py_e"
        db.write(out)

    with idbparser.open(out) as db:
        assert [db.types.find("py_point"), db.types.find("py_ppoint")] == ordinals
        assert db.types.print(ordinals[0]) == "struct {int x;int y;} py_point;"
        assert db.types.print(ordinals[1]) == "struct py_point *py_ppoint;"
