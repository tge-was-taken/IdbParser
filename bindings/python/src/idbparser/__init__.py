"""Read, edit and write IDA Pro databases (.idb, .i64) through the IdbParser native library."""

from ._native import ffi, lib
from .database import (
    DEFAULT_FUNCTION_FLAGS,
    FUNCTION_TAIL,
    BTree,
    BTreeCursor,
    Comment,
    CommentKind,
    Compression,
    Database,
    DatabaseInfo,
    DataType,
    Function,
    LocalType,
    Name,
    Netnode,
    NetnodeRecord,
    SeekMode,
    Segment,
    open,
)
from .errors import IdbArgumentError, IdbError, IdbFormatError, IdbIOError, IdbStateError, IdbUnsupportedError

__version__ = ffi.string(lib.idb_version()).decode()

__all__ = [
    "DEFAULT_FUNCTION_FLAGS",
    "FUNCTION_TAIL",
    "BTree",
    "BTreeCursor",
    "Comment",
    "CommentKind",
    "Compression",
    "DataType",
    "Database",
    "DatabaseInfo",
    "Function",
    "IdbArgumentError",
    "IdbError",
    "IdbFormatError",
    "IdbIOError",
    "IdbStateError",
    "IdbUnsupportedError",
    "LocalType",
    "Name",
    "Netnode",
    "NetnodeRecord",
    "SeekMode",
    "Segment",
    "open",
]
