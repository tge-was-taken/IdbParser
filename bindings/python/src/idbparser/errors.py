"""Exceptions raised for failed library calls."""

from __future__ import annotations

from ._native import ffi, lib


class IdbError(Exception):
    """A library call failed; status is the IDB_* code."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class IdbArgumentError(IdbError, ValueError):
    pass


class IdbIOError(IdbError, OSError):
    pass


class IdbFormatError(IdbError):
    pass


class IdbUnsupportedError(IdbError):
    pass


class IdbStateError(IdbError, RuntimeError):
    """The database or cursor is closed, or the call does not fit its current state."""


_ERRORS: dict[int, type[IdbError]] = {
    lib.IDB_ERR_ARGUMENT: IdbArgumentError,
    lib.IDB_ERR_HANDLE: IdbStateError,
    lib.IDB_ERR_IO: IdbIOError,
    lib.IDB_ERR_FORMAT: IdbFormatError,
    lib.IDB_ERR_UNSUPPORTED: IdbUnsupportedError,
    lib.IDB_ERR_STATE: IdbStateError,
}


def raise_error(status: int) -> None:
    message = ffi.string(lib.idb_last_error()).decode("utf-8", "replace")
    raise _ERRORS.get(status, IdbError)(status, message)


def check(status: int) -> None:
    if status != lib.IDB_OK:
        raise_error(status)


def check_found(status: int) -> bool:
    """True for IDB_OK, False for IDB_NOT_FOUND; raises for errors."""
    if status == lib.IDB_OK:
        return True
    if status == lib.IDB_NOT_FOUND:
        return False
    raise_error(status)
    return False
