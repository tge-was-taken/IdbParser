# Bindings

`src/IdbParser.Native` builds `libidbparser` (Native AOT, `NativeLib=Shared`), a C library with the
API in [include/idbparser.h](../include/idbparser.h). `python/` wraps it with cffi;
`rust/` has a `-sys` crate and a safe wrapper ([rust/README.md](rust/README.md)).

## C API rules

- Every function returns an `idb_status`. `IDB_OK` is success, `IDB_END` ends a cursor,
  `IDB_NOT_FOUND` is a missing value. Other codes are errors; `idb_last_error()` gives the message
  of the last failed call on the calling thread, valid until the next failure on that thread.
- Handles (`idb_db`, `idb_cursor`, `idb_btree_cursor`) are opaque ids, never reused. A stale or
  freed handle gives `IDB_ERR_HANDLE`; a cursor whose database was closed gives `IDB_ERR_STATE`.
  Free cursors with `idb_cursor_free` or `idb_btree_cursor_free`, also after closing the database.
- Strings are UTF-8 and NUL terminated, in and out.
- Strings and bytes returned through `char **` or `uint8_t **` belong to the caller: release them
  with `idb_free`.
- Pointers inside a struct filled by a cursor belong to the cursor and stay valid until its next
  call or until it is freed. Pointers filled by `idb_find_segment`, `idb_find_function` and
  `idb_find_function_chunk` stay valid until the next call of the same kind on that database.
- Exceptions never cross the boundary.
- A database and its cursors must be used from one thread at a time. Different databases may be
  used from different threads.
- `idb_parse_decl` and `idb_types_add_decl` parse C declarations. Syntax errors are `IDB_ERR_FORMAT`
  with `line:column: message` in `idb_last_error()`. `idb_parse_decl` accepts a NULL database, then
  names are not looked up and argument locations are refused. `idb_types_add_decl` returns the new
  ordinals, release them with `idb_free`.
- Edits stay in memory until `idb_write` writes a new file. It refuses the open file as output.

`include/idbparser.h` is hand-written. `NativeHeaderTests` checks it against the `EntryPoint` names,
parameter counts and struct layouts in `src/IdbParser.Native`, and `tests/native/run.sh` (`run.ps1`
on Windows) compares it with the exported symbols, then builds and runs `tests/native/smoke.c`
(including an RSS check over 1000 open and read cycles).

## Build

```sh
dotnet publish src/IdbParser.Native -c Release -r linux-x64 -o artifacts/native/linux-x64
tests/native/run.sh            # publish, check exports, run the C smoke test
bindings/python/build.sh       # publish, copy into the package, build the wheel
bindings/rust/build.sh         # publish, cargo test
```

On Windows (x64, needs Visual Studio or the Build Tools with the C++ workload):

```powershell
tests\native\run.ps1             # publish, check exports with dumpbin, build smoke.c with cl, run it
bindings\python\build.ps1        # publish, copy idbparser.dll into the package, build the wheel
```

The library is `libidbparser.so` on Linux, `idbparser.dll` (with the import library `idbparser.lib`)
on Windows and `libidbparser.dylib` on macOS. The name is set at link time, so the import library
and the macOS install name (`@rpath/libidbparser.dylib`) match it.

## Other platforms

Native AOT does not cross-compile between operating systems: `idbparser.dll` is published on
Windows (MSVC linker) and `libidbparser.dylib` on macOS (Xcode command line tools). Each platform
needs its own wheel, built on that platform; `.github/workflows/build.yml` does this on Linux, Windows
and macOS runners. Within one OS, architectures can be cross-compiled given the target sysroot or
toolchain. macOS builds are untested.
