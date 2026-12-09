from __future__ import annotations

import gc
import shutil
import sys
from pathlib import Path

import pytest

import idbparser


def test_open_missing_file_raises_io_error(tmp_path: Path) -> None:
    with pytest.raises(idbparser.IdbIOError) as error:
        idbparser.open(tmp_path / "missing.i64")
    assert isinstance(error.value, OSError)
    assert str(error.value)


def test_closed_database_raises_state_error(fixture_path: Path) -> None:
    db = idbparser.open(fixture_path)
    segments = iter(db.segments)
    next(segments)
    db.close()
    assert not db.is_open
    with pytest.raises(idbparser.IdbStateError):
        next(segments)
    with pytest.raises(idbparser.IdbStateError):
        db.info
    with pytest.raises(idbparser.IdbStateError):
        db.names.get(0)
    db.close()


def test_lookups(fixture_path: Path) -> None:
    with idbparser.open(fixture_path) as db:
        first = next(iter(db.functions))
        assert db.names[first.start] == first.name
        assert db.names.address(first.name) == first.start
        assert db.names.get(0xDEAD0000) is None
        assert db.names.address("no such name") is None
        assert db.functions.find(first.start + 4) == first
        assert db.functions.find(0xDEAD0000) is None
        assert db.items.flags(first.start) is not None
        head, end = db.items.item(first.start)
        assert head == first.start and end > head
        assert db.segments.find(first.start).start <= first.start
        assert db.types.find("va_list") is not None
        assert db.types.print(db.types.find("va_list")) == "void **va_list;"
        assert len(list(db.comments.starting_at(first.start))) <= len(list(db.comments))


def test_netnodes_and_btree(fixture_path: Path) -> None:
    with idbparser.open(fixture_path) as db:
        root = db.netnodes.find("Root Node")
        assert root is not None and root.id == db.info.root_node_id
        assert root.name == "Root Node"
        records = list(root.records())
        assert {r.tag for r in records} >= {"A", "S"}
        assert root.supval(1) == next(r.value for r in records if r.tag == "S" and r.index == 1)
        assert root.altval(0x7FFF_FFFF) is None
        assert len(db.btree) > 0
        keys = [key for key, _ in db.btree.items(prefix=b"N")]
        assert keys == sorted(keys) and all(key.startswith(b"N") for key in keys)
        assert db.btree.get(keys[0]) is not None
        with db.btree.cursor() as cursor:
            assert cursor.last()
            last, _ = cursor.record
            assert cursor.prev()
            assert cursor.record[0] < last
            assert cursor.seek(keys[0], idbparser.SeekMode.EQUAL)
            assert cursor.record[0] == keys[0]


def test_edits_round_trip(fixture_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "edited.i64"
    with idbparser.open(fixture_path) as db:
        first = next(iter(db.functions))
        db.names[first.start] = "renamed_from_python"
        db.comments.set(first.start, "regular", repeatable=False)
        db.comments.set_extra_lines(first.start + 4, ["one", "two"], posterior=True)
        db.functions.set_comment(first.start, "function comment", repeatable=True)
        node = db.netnodes.create("$ python test")
        node.set_altval(3, 42)
        node.set_supval(5, b"bytes")
        node.set_hashval("key", b"value")
        node.value = b"node value"
        segment = next(iter(db.segments))
        db.segments.set_class(segment.start, "PYCODE")
        va_list = db.types.find("va_list")
        source = next(t for t in db.types if t.ordinal == va_list)
        copy = db.types.add("va_list_copy", source.type_string, source.field_names, source.field_comments)
        db.write(out)

    with idbparser.open(out) as db:
        assert db.names[first.start] == "renamed_from_python"
        assert db.comments.get(first.start) == "regular"
        assert db.comments.extra_lines(first.start + 4, posterior=True) == ["one", "two"]
        assert db.functions.comment(first.start, repeatable=True) == "function comment"
        node = db.netnodes.find("$ python test")
        assert node is not None
        assert node.altval(3) == 42
        assert node.supval(5) == b"bytes"
        assert node.hashval("key") == b"value"
        assert node.value == b"node value"
        assert db.segments.find(segment.start).class_name == "PYCODE"
        assert db.types.find("va_list_copy") == copy
        assert db.types.print(copy) == "void **va_list_copy;"


def test_function_edits(fixture_path: Path, tmp_path: Path) -> None:
    with idbparser.open(fixture_path) as db:
        functions = list(db.functions)
        last = functions[-1]
        db.functions.delete(last.start)
        assert db.functions.find(last.start) is None
        db.functions.create(last.start, last.end)
        assert db.functions.find(last.start).end == last.end


def test_save_replaces_file(fixture_path: Path, tmp_path: Path) -> None:
    path = tmp_path / fixture_path.name
    shutil.copy(fixture_path, path)
    with idbparser.open(path) as db:
        db.comments.set(0, "saved")
        db.save()
        assert db.is_open
        assert db.comments.get(0) == "saved"
    with idbparser.open(path) as db:
        assert db.comments.get(0) == "saved"


def test_write_to_open_file_is_refused(fixture_path: Path) -> None:
    with idbparser.open(fixture_path) as db, pytest.raises(idbparser.IdbIOError):
        db.write(fixture_path)


def _rss_kib() -> int:
    if sys.platform == "win32":
        return _working_set_kib()
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * 4


def _working_set_kib() -> int:
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                         "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    counters = Counters(cb=ctypes.sizeof(Counters))
    if not kernel32.K32GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError()
    return counters.WorkingSetSize // 1024


@pytest.mark.skipif(sys.platform != "win32" and not Path("/proc/self/statm").exists(), reason="needs /proc or Windows")
def test_open_close_cycles_do_not_leak(fixture_path: Path) -> None:
    def cycle() -> None:
        with idbparser.open(fixture_path) as db:
            db.info
            list(db.segments)
            list(db.functions)
            list(db.names)
            list(db.comments)
            list(db.types)
            db.netnodes.find("Root Node").name
            with db.btree.cursor() as cursor:
                cursor.first()
                cursor.record

    for _ in range(100):
        cycle()
    gc.collect()
    before = _rss_kib()
    for _ in range(1000):
        cycle()
    gc.collect()
    assert _rss_kib() - before < 8 * 1024
