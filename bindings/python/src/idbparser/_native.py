"""Loads libidbparser with cffi in ABI mode, using the declarations from idbparser.h."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from cffi import FFI

_PACKAGE = Path(__file__).resolve().parent


def _library_name() -> str:
    if sys.platform == "win32":
        return "idbparser.dll"
    if sys.platform == "darwin":
        return "libidbparser.dylib"
    return "libidbparser.so"


def _read_declarations(header: Path) -> str:
    text = header.read_text(encoding="utf-8")
    begin = text.index("/* cdef begin */") + len("/* cdef begin */")
    return text[begin : text.index("/* cdef end */")]


ffi = FFI()
ffi.cdef(_read_declarations(Path(os.environ.get("IDBPARSER_HEADER", _PACKAGE / "idbparser.h"))))
lib = ffi.dlopen(os.environ.get("IDBPARSER_LIBRARY", str(_PACKAGE / _library_name())))
