"""Pythonic wrappers over the IdbParser C API."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any, Union

from ._native import ffi, lib
from .errors import IdbStateError, check, check_found

PathLike = Union[str, "os.PathLike[str]"]
Tag = Union[str, int]


def _encode(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def _decode(pointer: Any) -> str | None:
    return None if pointer == ffi.NULL else ffi.string(pointer).decode("utf-8", "surrogateescape")


def _bytes(pointer: Any, length: int) -> bytes:
    return b"" if pointer == ffi.NULL else bytes(ffi.buffer(pointer, length))


def _optional(text: str | None) -> Any:
    return ffi.NULL if text is None else _encode(text)


def _tag(tag: Tag) -> int:
    value = ord(tag) if isinstance(tag, str) else tag
    if not 0 <= value <= 0xFF:
        raise ValueError(f"tag {tag!r} is not one byte")
    return value


def _take_string(status: int, output: Any) -> str | None:
    try:
        return _decode(output[0]) if check_found(status) else None
    finally:
        lib.idb_free(output[0])


def _take_bytes(status: int, output: Any, length: Any) -> bytes | None:
    try:
        return _bytes(output[0], length[0]) if check_found(status) else None
    finally:
        lib.idb_free(output[0])


def _iterate(open_cursor: Callable[[Any], int], next_item: Callable[[Any, Any], int], item: Any, convert: Callable[[Any], Any]) -> Iterator[Any]:
    cursor = ffi.new("idb_cursor **")
    check(open_cursor(cursor))
    try:
        while True:
            status = next_item(cursor[0], item)
            if status == lib.IDB_END:
                return
            check(status)
            yield convert(item)
    finally:
        lib.idb_cursor_free(cursor[0])


class Compression(IntEnum):
    KEEP = lib.IDB_COMPRESSION_KEEP
    NONE = lib.IDB_COMPRESSION_NONE
    ZLIB = lib.IDB_COMPRESSION_ZLIB
    ZSTD = lib.IDB_COMPRESSION_ZSTD


class DataType(IntEnum):
    BYTE = lib.IDB_DATA_BYTE
    WORD = lib.IDB_DATA_WORD
    DWORD = lib.IDB_DATA_DWORD
    QWORD = lib.IDB_DATA_QWORD
    TBYTE = lib.IDB_DATA_TBYTE
    OWORD = lib.IDB_DATA_OWORD
    FLOAT = lib.IDB_DATA_FLOAT
    DOUBLE = lib.IDB_DATA_DOUBLE


class CommentKind(IntEnum):
    REGULAR = lib.IDB_COMMENT_REGULAR
    REPEATABLE = lib.IDB_COMMENT_REPEATABLE
    ANTERIOR = lib.IDB_COMMENT_ANTERIOR
    POSTERIOR = lib.IDB_COMMENT_POSTERIOR


class SeekMode(IntEnum):
    EQUAL = lib.IDB_SEEK_EQUAL
    GREATER_OR_EQUAL = lib.IDB_SEEK_GREATER_OR_EQUAL
    GREATER = lib.IDB_SEEK_GREATER
    LESS_OR_EQUAL = lib.IDB_SEEK_LESS_OR_EQUAL
    LESS = lib.IDB_SEEK_LESS


FUNCTION_TAIL = lib.IDB_FUNC_TAIL
DEFAULT_FUNCTION_FLAGS = lib.IDB_FUNC_DEFAULT_FLAGS


@dataclass(frozen=True)
class DatabaseInfo:
    path: str
    processor: str
    word_size: int
    app_bitness: int
    info_version: int
    header_version: int
    root_node_id: int
    net_delta: int
    is_big_endian: bool
    ida_version: str | None
    input_path: str | None
    file_format: str | None
    input_md5: str | None
    input_sha256: str | None
    image_base: int | None
    input_file_size: int | None
    input_crc32: int | None
    database_version: int | None
    creation_time: int | None
    min_ea: int | None
    max_ea: int | None
    start_ea: int | None
    main_ea: int | None
    lflags: int | None


@dataclass(frozen=True)
class Segment:
    start: int
    end: int
    name: str | None
    class_name: str | None
    name_id: int
    class_id: int
    org_base: int
    selector: int
    flags: int
    align: int
    combination: int
    permissions: int
    bitness: int
    type: int
    color: int
    address_bits: int

    @staticmethod
    def _from(record: Any) -> Segment:
        return Segment(record.start, record.end, _decode(record.name), _decode(record.class_name), record.name_id, record.class_id,
                       record.org_base, record.selector, record.flags, record.align, record.combination, record.permissions,
                       record.bitness, record.type, record.color, record.address_bits)


@dataclass(frozen=True)
class Function:
    start: int
    end: int
    flags: int
    name: str | None
    owner: int
    frame_node: int
    frame_size: int
    saved_regs_size: int
    args_size: int
    tail_count: int
    color: int
    is_tail: bool

    @staticmethod
    def _from(record: Any) -> Function:
        return Function(record.start, record.end, record.flags, _decode(record.name), record.owner, record.frame_node, record.frame_size,
                        record.saved_regs_size, record.args_size, record.tail_count, record.color, bool(record.is_tail))


@dataclass(frozen=True)
class Name:
    address: int
    name: str


@dataclass(frozen=True)
class Comment:
    address: int
    kind: CommentKind
    line: int
    text: str


@dataclass(frozen=True)
class LocalType:
    ordinal: int
    name: str
    declaration: str | None
    size: int | None
    flags: int
    index: int
    comment: str
    type_string: bytes
    field_names: bytes
    field_comments: bytes


@dataclass(frozen=True)
class ParsedType:
    """A type from a C declaration, encoded as LocalTypes.add takes it."""

    name: str
    type_string: bytes
    field_names: bytes
    field_comments: bytes


def _parse_decl(handle: Any, text: str) -> ParsedType:
    name = ffi.new("char **")
    outputs = [ffi.new("uint8_t **") for _ in range(3)]
    lengths = [ffi.new("size_t *") for _ in range(3)]
    try:
        check(lib.idb_parse_decl(handle, _encode(text), name, outputs[0], lengths[0], outputs[1], lengths[1], outputs[2], lengths[2]))
        return ParsedType(_decode(name[0]) or "", *(_bytes(o[0], n[0]) for o, n in zip(outputs, lengths)))
    finally:
        lib.idb_free(name[0])
        for output in outputs:
            lib.idb_free(output[0])


def parse_decl(text: str) -> ParsedType:
    """Parses C declarations and returns the last type they declare, without a database's types or registers."""
    return _parse_decl(ffi.NULL, text)


@dataclass(frozen=True)
class EntryPoint:
    ordinal: int
    address: int
    name: str
    forwarder: str | None


@dataclass(frozen=True)
class Import:
    module_index: int
    module: str
    address: int
    ordinal: int
    name: str | None


@dataclass(frozen=True)
class TilInfo:
    format: int
    flags: int
    type_count: int
    symbol_count: int
    macro_count: int
    next_ordinal: int
    pointer_size: int
    description: str


@dataclass(frozen=True)
class SwitchInfo:
    """Switch at an indirect jump. Absent addresses are 0xFFFFFFFFFFFFFFFF."""

    flags: int
    case_count: int
    jump_table: int
    values: int
    default_jump: int
    start_address: int
    jump_case_count: int
    indirect_low_case: int
    element_base: int
    register: int
    register_data_type: int
    custom: int
    version: int
    expression_address: int
    marks: tuple[int, ...]
    element_size: int
    value_element_size: int
    shift: int


@dataclass(frozen=True)
class NetnodeRecord:
    tag: str
    index: int | None
    subkey: bytes
    value: bytes


class Segments:
    """The segments of a database, in address order."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[Segment]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_segments(handle, c), lib.idb_segments_next, ffi.new("idb_segment *"), Segment._from)

    def __len__(self) -> int:
        return sum(1 for _ in self)

    def find(self, ea: int) -> Segment | None:
        record = ffi.new("idb_segment *")
        return Segment._from(record) if check_found(lib.idb_find_segment(self._db._require_open(), ea, record)) else None

    def add(self, start: int, end: int, name: str, class_name: str, permissions: int, bitness: int | None = None) -> None:
        check(lib.idb_add_segment(self._db._require_open(), start, end, _encode(name), _encode(class_name), permissions, -1 if bitness is None else bitness))

    def delete(self, start: int) -> None:
        check(lib.idb_delete_segment(self._db._require_open(), start))

    def set_name(self, start: int, name: str) -> None:
        check(lib.idb_set_segment_name(self._db._require_open(), start, _encode(name)))

    def set_class(self, start: int, class_name: str) -> None:
        check(lib.idb_set_segment_class(self._db._require_open(), start, _encode(class_name)))

    def set_permissions(self, start: int, permissions: int) -> None:
        check(lib.idb_set_segment_permissions(self._db._require_open(), start, permissions))

    def set_alignment(self, start: int, align: int) -> None:
        check(lib.idb_set_segment_alignment(self._db._require_open(), start, align))

    def set_combination(self, start: int, combination: int) -> None:
        check(lib.idb_set_segment_combination(self._db._require_open(), start, combination))

    def set_color(self, start: int, color: int) -> None:
        check(lib.idb_set_segment_color(self._db._require_open(), start, color))

    def set_bitness(self, start: int, bitness: int) -> None:
        check(lib.idb_set_segment_bitness(self._db._require_open(), start, bitness))

    def set_start(self, start: int, new_start: int) -> None:
        check(lib.idb_set_segment_start(self._db._require_open(), start, new_start))

    def set_end(self, start: int, end: int) -> None:
        check(lib.idb_set_segment_end(self._db._require_open(), start, end))

    def set_register(self, start: int, register: int, value: int) -> None:
        check(lib.idb_set_segment_register(self._db._require_open(), start, register, value))


class Functions:
    """Function entry chunks in address order; chunks() also yields tails."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def _walk(self, include_tails: bool) -> Iterator[Function]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_functions(handle, int(include_tails), c), lib.idb_functions_next, ffi.new("idb_function *"), Function._from)

    def __iter__(self) -> Iterator[Function]:
        return self._walk(False)

    def __len__(self) -> int:
        return sum(1 for _ in self)

    def chunks(self) -> Iterator[Function]:
        return self._walk(True)

    def find(self, ea: int) -> Function | None:
        record = ffi.new("idb_function *")
        return Function._from(record) if check_found(lib.idb_find_function(self._db._require_open(), ea, record)) else None

    def find_chunk(self, ea: int) -> Function | None:
        record = ffi.new("idb_function *")
        return Function._from(record) if check_found(lib.idb_find_function_chunk(self._db._require_open(), ea, record)) else None

    def tails(self, start: int) -> list[Function]:
        count = ffi.new("size_t *")
        if not check_found(lib.idb_get_function_tails(self._db._require_open(), start, ffi.NULL, 0, count)):
            return []
        while True:
            capacity = count[0]
            records = ffi.new("idb_function[]", max(capacity, 1))
            check(lib.idb_get_function_tails(self._db._require_open(), start, records, capacity, count))
            if count[0] <= capacity:
                return [Function._from(records[i]) for i in range(count[0])]

    def comment(self, start: int, repeatable: bool = False) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_get_function_comment(self._db._require_open(), start, int(repeatable), output), output)

    def set_comment(self, start: int, text: str | None, repeatable: bool = False) -> None:
        check(lib.idb_set_function_comment(self._db._require_open(), start, _optional(text), int(repeatable)))

    def create(self, start: int, end: int, flags: int = DEFAULT_FUNCTION_FLAGS) -> None:
        check(lib.idb_create_function(self._db._require_open(), start, end, flags))

    def delete(self, start: int) -> None:
        check(lib.idb_delete_function(self._db._require_open(), start))

    def set_end(self, start: int, end: int) -> None:
        check(lib.idb_set_function_end(self._db._require_open(), start, end))

    def set_flags(self, start: int, flags: int) -> None:
        check(lib.idb_set_function_flags(self._db._require_open(), start, flags))

    def append_tail(self, start: int, tail_start: int, tail_end: int) -> None:
        check(lib.idb_append_function_tail(self._db._require_open(), start, tail_start, tail_end))

    def remove_tail(self, start: int, tail_start: int) -> None:
        check(lib.idb_remove_function_tail(self._db._require_open(), start, tail_start))

    def set_tail_owner(self, tail_start: int, owner: int) -> None:
        check(lib.idb_set_tail_owner(self._db._require_open(), tail_start, owner))


class Names:
    """Names of the NAM list (IDA's names window) and name lookups by address."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[Name]:
        return self.starting_at(0)

    def starting_at(self, first: int) -> Iterator[Name]:
        cursor = ffi.new("idb_cursor **")
        check(lib.idb_names(self._db._require_open(), first, cursor))
        ea = ffi.new("uint64_t *")
        name = ffi.new("char **")
        try:
            while True:
                status = lib.idb_names_next(cursor[0], ea, name)
                if status == lib.IDB_END:
                    return
                check(status)
                yield Name(ea[0], _decode(name[0]) or "")
        finally:
            lib.idb_cursor_free(cursor[0])

    def __len__(self) -> int:
        count = ffi.new("uint64_t *")
        check(lib.idb_name_count(self._db._require_open(), count))
        return int(count[0])

    def get(self, ea: int) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_get_name(self._db._require_open(), ea, output), output)

    def __getitem__(self, ea: int) -> str:
        name = self.get(ea)
        if name is None:
            raise KeyError(ea)
        return name

    def address(self, name: str) -> int | None:
        ea = ffi.new("uint64_t *")
        return int(ea[0]) if check_found(lib.idb_get_address(self._db._require_open(), _encode(name), ea)) else None

    def set(self, ea: int, name: str) -> None:
        check(lib.idb_set_name(self._db._require_open(), ea, _encode(name)))

    def __setitem__(self, ea: int, name: str) -> None:
        self.set(ea, name)

    def delete(self, ea: int) -> bool:
        return check_found(lib.idb_delete_name(self._db._require_open(), ea))


class Comments:
    """Address comments and extra lines."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[Comment]:
        return self.starting_at(0)

    def starting_at(self, first: int) -> Iterator[Comment]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_comments(handle, first, c), lib.idb_comments_next, ffi.new("idb_comment *"),
                        lambda r: Comment(r.address, CommentKind(r.kind), r.line, _decode(r.text) or ""))

    def get(self, ea: int, repeatable: bool = False) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_get_comment(self._db._require_open(), ea, int(repeatable), output), output)

    def set(self, ea: int, text: str | None, repeatable: bool = False) -> None:
        check(lib.idb_set_comment(self._db._require_open(), ea, _optional(text), int(repeatable)))

    def extra_lines(self, ea: int, posterior: bool = False) -> list[str]:
        output = ffi.new("char **")
        text = _take_string(lib.idb_get_extra_lines(self._db._require_open(), ea, int(posterior), output), output)
        return [] if text is None else text.split("\n")

    def set_extra_lines(self, ea: int, lines: list[str], posterior: bool = False) -> None:
        encoded = [ffi.new("char[]", _encode(line)) for line in lines]
        array = ffi.new("const char *[]", encoded) if encoded else ffi.NULL
        check(lib.idb_set_extra_lines(self._db._require_open(), ea, int(posterior), array, len(encoded)))


class Items:
    """Flags (ID1) and item edits."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def flags(self, ea: int) -> int | None:
        output = ffi.new("uint32_t *")
        return int(output[0]) if check_found(lib.idb_get_flags(self._db._require_open(), ea, output)) else None

    def item(self, ea: int) -> tuple[int, int]:
        head = ffi.new("uint64_t *")
        end = ffi.new("uint64_t *")
        check(lib.idb_get_item(self._db._require_open(), ea, head, end))
        return int(head[0]), int(end[0])

    def undefine(self, ea: int, count: int = 1) -> None:
        check(lib.idb_undefine(self._db._require_open(), ea, count))

    def create_data(self, ea: int, size: int, data_type: DataType) -> None:
        check(lib.idb_create_data(self._db._require_open(), ea, size, int(data_type)))

    def set_operand_type(self, ea: int, operand: int, operand_type: int) -> None:
        check(lib.idb_set_operand_type(self._db._require_open(), ea, operand, operand_type))


class LocalTypes:
    """Local types of the database TIL, in bucket order."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[LocalType]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_types(handle, c), lib.idb_types_next, ffi.new("idb_type *"), self._convert)

    @staticmethod
    def _convert(r: Any) -> LocalType:
        return LocalType(r.ordinal, _decode(r.name) or "", _decode(r.declaration), None if r.size < 0 else r.size, r.flags, r.index,
                         _decode(r.comment) or "", _bytes(r.type_string, r.type_string_length), _bytes(r.field_names, r.field_names_length),
                         _bytes(r.field_comments, r.field_comments_length))

    def __len__(self) -> int:
        count = ffi.new("uint32_t *")
        check(lib.idb_type_count(self._db._require_open(), count))
        return int(count[0])

    def find(self, name: str) -> int | None:
        ordinal = ffi.new("uint64_t *")
        return int(ordinal[0]) if check_found(lib.idb_find_type(self._db._require_open(), _encode(name), ordinal)) else None

    def print(self, ordinal: int) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_print_type(self._db._require_open(), ordinal, output), output)

    def add(self, name: str, type_string: bytes, field_names: bytes = b"", field_comments: bytes = b"", comment: str | None = None) -> int:
        ordinal = ffi.new("uint64_t *")
        check(lib.idb_add_type(self._db._require_open(), _encode(name), type_string, len(type_string), field_names, len(field_names),
                               field_comments, len(field_comments), _optional(comment), ordinal))
        return int(ordinal[0])

    def add_decl(self, text: str) -> list[int]:
        """Adds every type the C declarations in text declare; returns their ordinals in order."""
        ordinals = ffi.new("uint64_t **")
        count = ffi.new("size_t *")
        check(lib.idb_types_add_decl(self._db._require_open(), _encode(text), ordinals, count))
        try:
            return [int(ordinals[0][i]) for i in range(count[0])]
        finally:
            lib.idb_free(ordinals[0])

    def parse_decl(self, text: str) -> ParsedType:
        """Parses C declarations with this database's types and registers; returns the last type they declare."""
        return _parse_decl(self._db._require_open(), text)

    def replace(self, ordinal: int, name: str, type_string: bytes, field_names: bytes = b"", field_comments: bytes = b"",
                comment: str | None = None) -> None:
        check(lib.idb_replace_type(self._db._require_open(), ordinal, _encode(name), type_string, len(type_string), field_names, len(field_names),
                                   field_comments, len(field_comments), _optional(comment)))

    def rename(self, ordinal: int, name: str) -> None:
        check(lib.idb_rename_type(self._db._require_open(), ordinal, _encode(name)))

    def delete(self, ordinal: int) -> None:
        check(lib.idb_delete_type(self._db._require_open(), ordinal))

    def set_alias(self, source: int, target: int) -> None:
        check(lib.idb_set_type_alias(self._db._require_open(), source, target))


class EntryPoints:
    """Entry points in key order (export ordinal, or address when there is none)."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[EntryPoint]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_entry_points(handle, c), lib.idb_entry_points_next, ffi.new("idb_entry_point *"),
                        lambda r: EntryPoint(r.ordinal, r.address, _decode(r.name) or "", _decode(r.forwarder)))

    def __len__(self) -> int:
        return sum(1 for _ in self)


class Imports:
    """Imported items, module by module."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def __iter__(self) -> Iterator[Import]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_imports(handle, c), lib.idb_imports_next, ffi.new("idb_import *"),
                        lambda r: Import(r.module_index, _decode(r.module) or "", r.address, r.ordinal, _decode(r.name)))

    def __len__(self) -> int:
        return sum(1 for _ in self)


class Til:
    """A standalone .til file. Use it in a with block or call close()."""

    def __init__(self, path: PathLike, *, til_directory: PathLike | None = None) -> None:
        self._path = os.fspath(path)
        output = ffi.new("idb_til **")
        directory = ffi.NULL if til_directory is None else _encode(os.fspath(til_directory))
        check(lib.idb_til_open(_encode(self._path), directory, output))
        self._handle: Any = output[0]

    def __enter__(self) -> Til:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Til({self._path!r}{'' if self.is_open else ', closed'})"

    @property
    def is_open(self) -> bool:
        return getattr(self, "_handle", None) is not None

    def close(self) -> None:
        if self.is_open:
            lib.idb_til_close(self._handle)
            self._handle = None

    def _require_open(self) -> Any:
        if not self.is_open:
            raise IdbStateError(lib.IDB_ERR_STATE, "the TIL is closed")
        return self._handle

    @property
    def info(self) -> TilInfo:
        handle = self._require_open()
        r = ffi.new("idb_til_info *")
        check(lib.idb_til_get_info(handle, r))
        output = ffi.new("char **")
        description = _take_string(lib.idb_til_get_description(handle, output), output) or ""
        return TilInfo(r.format, r.flags, r.type_count, r.symbol_count, r.macro_count, r.next_ordinal, r.pointer_size, description)

    def __iter__(self) -> Iterator[LocalType]:
        handle = self._require_open()
        return _iterate(lambda c: lib.idb_til_types(handle, c), lib.idb_types_next, ffi.new("idb_type *"), LocalTypes._convert)

    def __len__(self) -> int:
        return self.info.type_count

    def find(self, name: str) -> int | None:
        ordinal = ffi.new("uint64_t *")
        return int(ordinal[0]) if check_found(lib.idb_til_find_type(self._require_open(), _encode(name), ordinal)) else None

    def print(self, ordinal: int) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_til_print_type(self._require_open(), ordinal, output), output)


def open_til(path: PathLike, **options: Any) -> Til:
    """Opens a .til file; options are those of Til."""
    return Til(path, **options)


class Netnode:
    """One netnode by id. Tags: 'A' alt, 'S' sup, 'H' hash, 'V' value, 'N' name, or any kernel tag byte."""

    def __init__(self, db: Database, node_id: int) -> None:
        self._db = db
        self.id = node_id

    def __repr__(self) -> str:
        return f"Netnode(0x{self.id:X})"

    @property
    def name(self) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_netnode_get_name(self._db._require_open(), self.id, output), output)

    @name.setter
    def name(self, name: str | None) -> None:
        check(lib.idb_netnode_set_name(self._db._require_open(), self.id, _optional(name)))

    @property
    def value(self) -> bytes | None:
        output = ffi.new("uint8_t **")
        length = ffi.new("size_t *")
        return _take_bytes(lib.idb_netnode_get_value(self._db._require_open(), self.id, output, length), output, length)

    @value.setter
    def value(self, data: bytes | None) -> None:
        if data is None:
            check(lib.idb_netnode_delete_value(self._db._require_open(), self.id))
        else:
            check(lib.idb_netnode_set_value(self._db._require_open(), self.id, data, len(data)))

    def altval(self, index: int, tag: Tag = "A") -> int | None:
        output = ffi.new("uint64_t *")
        return int(output[0]) if check_found(lib.idb_netnode_get_altval(self._db._require_open(), self.id, _tag(tag), index, output)) else None

    def set_altval(self, index: int, value: int, tag: Tag = "A") -> None:
        check(lib.idb_netnode_set_altval(self._db._require_open(), self.id, _tag(tag), index, value))

    def supval(self, index: int, tag: Tag = "S") -> bytes | None:
        output = ffi.new("uint8_t **")
        length = ffi.new("size_t *")
        return _take_bytes(lib.idb_netnode_get_supval(self._db._require_open(), self.id, _tag(tag), index, output, length), output, length)

    def set_supval(self, index: int, value: bytes, tag: Tag = "S") -> None:
        check(lib.idb_netnode_set_supval(self._db._require_open(), self.id, _tag(tag), index, value, len(value)))

    def delete_supval(self, index: int, tag: Tag = "S") -> None:
        check(lib.idb_netnode_delete_supval(self._db._require_open(), self.id, _tag(tag), index))

    def hashval(self, key: bytes | str, tag: Tag = "H") -> bytes | None:
        key = _encode(key) if isinstance(key, str) else key
        output = ffi.new("uint8_t **")
        length = ffi.new("size_t *")
        return _take_bytes(lib.idb_netnode_get_hashval(self._db._require_open(), self.id, _tag(tag), key, len(key), output, length), output, length)

    def set_hashval(self, key: bytes | str, value: bytes, tag: Tag = "H") -> None:
        key = _encode(key) if isinstance(key, str) else key
        check(lib.idb_netnode_set_hashval(self._db._require_open(), self.id, _tag(tag), key, len(key), value, len(value)))

    def delete_hashval(self, key: bytes | str, tag: Tag = "H") -> None:
        key = _encode(key) if isinstance(key, str) else key
        check(lib.idb_netnode_delete_hashval(self._db._require_open(), self.id, _tag(tag), key, len(key)))

    def blob(self, start: int, tag: Tag) -> bytes | None:
        output = ffi.new("uint8_t **")
        length = ffi.new("size_t *")
        return _take_bytes(lib.idb_netnode_get_blob(self._db._require_open(), self.id, _tag(tag), start, output, length), output, length)

    def set_blob(self, start: int, tag: Tag, data: bytes) -> None:
        check(lib.idb_netnode_set_blob(self._db._require_open(), self.id, _tag(tag), start, data, len(data)))

    def delete_blob(self, start: int, tag: Tag) -> None:
        check(lib.idb_netnode_delete_blob(self._db._require_open(), self.id, _tag(tag), start))

    def records(self, tag: Tag | None = None) -> Iterator[NetnodeRecord]:
        handle = self._db._require_open()
        return _iterate(lambda c: lib.idb_netnode_records(handle, self.id, 0 if tag is None else _tag(tag), c), lib.idb_netnode_records_next,
                        ffi.new("idb_netnode_record *"),
                        lambda r: NetnodeRecord(chr(r.tag), r.index if r.has_index else None, _bytes(r.subkey, r.subkey_length),
                                                _bytes(r.value, r.value_length)))

    def delete(self) -> None:
        check(lib.idb_netnode_delete(self._db._require_open(), self.id))


class Netnodes:
    def __init__(self, db: Database) -> None:
        self._db = db

    def __getitem__(self, node_id: int) -> Netnode:
        return Netnode(self._db, node_id)

    def find(self, name: str) -> Netnode | None:
        node = ffi.new("uint64_t *")
        return Netnode(self._db, int(node[0])) if check_found(lib.idb_netnode_find(self._db._require_open(), _encode(name), node)) else None

    def create(self, name: str | None = None) -> Netnode:
        node = ffi.new("uint64_t *")
        check(lib.idb_netnode_create(self._db._require_open(), _optional(name), node))
        return Netnode(self._db, int(node[0]))


class BTreeCursor:
    """Cursor over the ID0 B-tree. Free it with close() or a with block."""

    def __init__(self, db: Database) -> None:
        output = ffi.new("idb_btree_cursor **")
        check(lib.idb_btree_cursor_open(db._require_open(), output))
        self._handle = output[0]

    def __enter__(self) -> BTreeCursor:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def close(self) -> None:
        if getattr(self, "_handle", None) is not None:
            lib.idb_btree_cursor_free(self._handle)
            self._handle = None

    def _move(self, status: int) -> bool:
        if status == lib.IDB_END:
            return False
        check(status)
        return True

    def first(self) -> bool:
        return self._move(lib.idb_btree_first(self._handle))

    def last(self) -> bool:
        return self._move(lib.idb_btree_last(self._handle))

    def next(self) -> bool:
        return self._move(lib.idb_btree_next(self._handle))

    def prev(self) -> bool:
        return self._move(lib.idb_btree_prev(self._handle))

    def seek(self, key: bytes, mode: SeekMode = SeekMode.GREATER_OR_EQUAL) -> bool:
        return check_found(lib.idb_btree_seek(self._handle, key, len(key), int(mode)))

    @property
    def record(self) -> tuple[bytes, bytes]:
        key = ffi.new("uint8_t **")
        key_length = ffi.new("size_t *")
        value = ffi.new("uint8_t **")
        value_length = ffi.new("size_t *")
        check(lib.idb_btree_record(self._handle, key, key_length, value, value_length))
        return _bytes(key[0], key_length[0]), _bytes(value[0], value_length[0])


class BTree:
    def __init__(self, db: Database) -> None:
        self._db = db

    def __len__(self) -> int:
        count = ffi.new("uint64_t *")
        check(lib.idb_btree_record_count(self._db._require_open(), count))
        return int(count[0])

    def get(self, key: bytes) -> bytes | None:
        output = ffi.new("uint8_t **")
        length = ffi.new("size_t *")
        return _take_bytes(lib.idb_btree_get(self._db._require_open(), key, len(key), output, length), output, length)

    def cursor(self) -> BTreeCursor:
        return BTreeCursor(self._db)

    def items(self, start: bytes = b"", prefix: bytes = b"") -> Iterator[tuple[bytes, bytes]]:
        """(key, value) pairs from the first key >= max(start, prefix) while keys start with prefix."""
        with self.cursor() as cursor:
            first = max(start, prefix)
            found = cursor.seek(first) if first else cursor.first()
            while found:
                key, value = cursor.record
                if not key.startswith(prefix):
                    return
                yield key, value
                found = cursor.next()


class Database:
    """An open .idb or .i64 file. Use it in a with block or call close()."""

    def __init__(self, path: PathLike, *, til_directory: PathLike | None = None, in_memory_limit: int | None = None,
                 page_release_interval: int | None = None, temp_directory: PathLike | None = None) -> None:
        self._path = os.fspath(path)
        self._options = dict(til_directory=til_directory, in_memory_limit=in_memory_limit, page_release_interval=page_release_interval,
                             temp_directory=temp_directory)
        self._handle: Any = None
        self._open()
        self.segments = Segments(self)
        self.functions = Functions(self)
        self.names = Names(self)
        self.comments = Comments(self)
        self.items = Items(self)
        self.entry_points = EntryPoints(self)
        self.imports = Imports(self)
        self.types = LocalTypes(self)
        self.netnodes = Netnodes(self)
        self.btree = BTree(self)

    def _open(self) -> None:
        o = self._options
        options = ffi.new("idb_open_options *")
        options.in_memory_limit = -1 if o["in_memory_limit"] is None else o["in_memory_limit"]
        options.page_release_interval = -1 if o["page_release_interval"] is None else o["page_release_interval"]
        keep = [ffi.new("char[]", _encode(os.fspath(o[key]))) if o[key] is not None else ffi.NULL for key in ("temp_directory", "til_directory")]
        options.temp_directory, options.til_directory = keep
        output = ffi.new("idb_db **")
        check(lib.idb_open(_encode(self._path), options, output))
        self._handle = output[0]

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Database({self._path!r}{'' if self.is_open else ', closed'})"

    @property
    def is_open(self) -> bool:
        return getattr(self, "_handle", None) is not None

    @property
    def path(self) -> str:
        return self._path

    def close(self) -> None:
        if self.is_open:
            lib.idb_close(self._handle)
            self._handle = None

    def _require_open(self) -> Any:
        if not self.is_open:
            raise IdbStateError(lib.IDB_ERR_STATE, "the database is closed")
        return self._handle

    def _info_string(self, which: int) -> str | None:
        output = ffi.new("char **")
        return _take_string(lib.idb_get_info_string(self._require_open(), which, output), output)

    @property
    def info(self) -> DatabaseInfo:
        record = ffi.new("idb_info *")
        check(lib.idb_get_info(self._require_open(), record))
        present = record.present

        def field(flag: int, value: int) -> int | None:
            return value if present & flag else None

        return DatabaseInfo(
            path=self._info_string(lib.IDB_STR_PATH) or self._path,
            processor=self._info_string(lib.IDB_STR_PROCESSOR) or "",
            word_size=record.word_size,
            app_bitness=record.app_bitness,
            info_version=record.info_version,
            header_version=record.header_version,
            root_node_id=record.root_node_id,
            net_delta=record.net_delta,
            is_big_endian=bool(record.is_big_endian),
            ida_version=self._info_string(lib.IDB_STR_IDA_VERSION),
            input_path=self._info_string(lib.IDB_STR_INPUT_PATH),
            file_format=self._info_string(lib.IDB_STR_FILE_FORMAT),
            input_md5=self._info_string(lib.IDB_STR_INPUT_MD5),
            input_sha256=self._info_string(lib.IDB_STR_INPUT_SHA256),
            image_base=field(lib.IDB_HAS_IMAGE_BASE, record.image_base),
            input_file_size=field(lib.IDB_HAS_INPUT_SIZE, record.input_file_size),
            input_crc32=field(lib.IDB_HAS_INPUT_CRC32, record.input_crc32),
            database_version=field(lib.IDB_HAS_DB_VERSION, record.database_version),
            creation_time=field(lib.IDB_HAS_CREATION_TIME, record.creation_time),
            min_ea=field(lib.IDB_HAS_MIN_EA, record.min_ea),
            max_ea=field(lib.IDB_HAS_MAX_EA, record.max_ea),
            start_ea=field(lib.IDB_HAS_START_EA, record.start_ea),
            main_ea=field(lib.IDB_HAS_MAIN_EA, record.main_ea),
            lflags=field(lib.IDB_HAS_LFLAGS, record.lflags),
        )

    def get_address_type(self, ea: int) -> str | None:
        """The function or data item type at ea as a one-line declaration with usercall argument locations, or None."""
        output = ffi.new("char **")
        return _take_string(lib.idb_print_address_type(self._require_open(), ea, output), output)

    def get_address_type_bytes(self, ea: int) -> tuple[bytes, bytes] | None:
        """Stored type string and field names at ea, or None."""
        type_string, field_names = ffi.new("uint8_t **"), ffi.new("uint8_t **")
        type_length, names_length = ffi.new("size_t *"), ffi.new("size_t *")
        status = lib.idb_get_address_type_bytes(self._require_open(), ea, type_string, type_length, field_names, names_length)
        try:
            if not check_found(status):
                return None
            return _bytes(type_string[0], type_length[0]), _bytes(field_names[0], names_length[0])
        finally:
            lib.idb_free(type_string[0])
            lib.idb_free(field_names[0])

    def get_switch_info(self, ea: int) -> SwitchInfo | None:
        """The switch at the indirect jump ea, or None."""
        handle = self._require_open()
        info = ffi.new("idb_switch_info *")
        if not check_found(lib.idb_get_switch_info(handle, ea, info)):
            return None
        marks = ffi.new("uint64_t[]", max(info.mark_count, 1))
        count = ffi.new("size_t *")
        check(lib.idb_get_switch_marks(handle, ea, marks, info.mark_count, count))
        return SwitchInfo(
            flags=info.flags, case_count=info.case_count, jump_table=info.jump_table, values=info.values,
            default_jump=info.default_jump, start_address=info.start_address, jump_case_count=info.jump_case_count,
            indirect_low_case=info.indirect_low_case, element_base=info.element_base, register=info.reg,
            register_data_type=info.register_data_type, custom=info.custom, version=info.version,
            expression_address=info.expression_address, marks=tuple(marks[i] for i in range(count[0])),
            element_size=info.element_size, value_element_size=info.value_element_size, shift=info.shift,
        )

    def write(self, path: PathLike, *, compression: Compression = Compression.KEEP, reencode: bool = False, rebuild_id0: bool = False,
              zlib_level: int | None = None, zstd_level: int | None = None) -> None:
        """Writes the database with its edits to a new file; path must not be the open file."""
        options = ffi.new("idb_write_options *")
        options.compression = int(compression)
        options.zlib_level = -1 if zlib_level is None else zlib_level
        options.zstd_level = -1 if zstd_level is None else zstd_level
        options.reencode = int(reencode)
        options.rebuild_id0 = int(rebuild_id0)
        check(lib.idb_write(self._require_open(), _encode(os.fspath(path)), options))

    def save(self, **write_options: Any) -> None:
        """Writes the edits over the open file and reopens it."""
        target = Path(self._path)
        handle, temp = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=target.parent)
        os.close(handle)
        os.unlink(temp)
        try:
            self.write(temp, **write_options)
        except BaseException:
            if os.path.exists(temp):
                os.unlink(temp)
            raise
        self.close()
        os.replace(temp, target)
        self._open()


def open(path: PathLike, **options: Any) -> Database:  # noqa: A001
    """Opens a database; options are those of Database."""
    return Database(path, **options)
