# idbparser for Python

Reads, edits and writes IDA Pro databases (`.idb`, `.i64`) without IDA, through the IdbParser
native library (bundled in the wheel). cffi ABI mode, Python 3.9+.

```python
import idbparser

with idbparser.open("notepad.exe.i64") as db:
    print(db.info.processor, len(db.names))
    for function in db.functions:
        print(hex(function.start), function.name)
    db.names[0x140001000] = "renamed"
    db.comments.set(0x140001000, "edited from Python")
    db.write("copy.i64")
```

Collections: `db.segments`, `db.functions`, `db.names`, `db.comments`, `db.items`, `db.types`
(local types), `db.entry_points`, `db.imports`, `db.netnodes`, `db.btree` (raw ID0).
`idbparser.open_til(path)` opens a standalone `.til` file (iterate types, `find`, `print`, `info`). Iteration uses native cursors; records are
frozen dataclasses. Errors raise `IdbError` subclasses. `db.save()` writes the edits over the open
file and reopens it.

Build and test (Linux x64):

```sh
pip install auditwheel pytest   # auditwheel also needs patchelf
./build.sh                      # manylinux wheel in dist/
pip install dist/idbparser-*.whl
pytest                          # compares against idbdump; set IDBDUMP, samples are skipped when missing
```

## Wheels per platform

Native AOT compiles for the OS it runs on, so each wheel is built on its target OS. The wheel is
`py3-none-<platform>` (no CPython extension), so one wheel per OS and CPU covers every Python 3.9+.
`include/idbparser.h` is the only interface; `_native.py` loads `libidbparser.so`, `libidbparser.dylib`
or `idbparser.dll` from the package folder.

- Linux: `build.sh` publishes `linux-x64` and runs `auditwheel repair`. The tag follows the newest
  glibc symbol in the library. A build on Debian 13 (glibc 2.41) needs glibc 2.34 (`dlopen` and
  `pthread_*` moved into libc there), so the wheel is `manylinux_2_34_x86_64` (AlmaLinux 9 and
  newer). For an older tag such as `manylinux_2_28`, run the same script inside that image
  (`quay.io/pypa/manylinux_2_28_x86_64` with the .NET SDK installed); the tag drops to what that
  glibc provides. `linux-arm64` is the same on an arm64 host.
- Windows: on Windows with the .NET SDK and the MSVC build tools, run
  `dotnet publish src/IdbParser.Native -c Release -r win-x64 -o artifacts/native/win-x64`, rename
  copy `idbparser.dll` (the publish step names it) and `include/idbparser.h` into `src/idbparser/`, then
  `python -m pip wheel --no-deps --no-build-isolation -w dist .`. The tag is `py3-none-win_amd64`;
  no repair step is needed.
- macOS: the same on a Mac with Xcode command line tools, `-r osx-arm64` (or `osx-x64`), copying
  `libidbparser.dylib`. The tag is `py3-none-macosx_<major>_<minor>_arm64`; set
  `MACOSX_DEPLOYMENT_TARGET` to choose the minimum macOS, and use `delocate-wheel` only if the
  library links other dylibs (it links only system libraries today).

`build.sh` and `tests/native/run.sh` are Linux only; the Windows and macOS steps above are not
scripted or tested here.
