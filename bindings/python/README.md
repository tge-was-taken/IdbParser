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
file and reopens it. `db.get_address_type(ea)` prints the type at an address (usercall argument
locations included), `db.get_address_type_bytes(ea)` returns the stored type string and field names,
and `db.get_switch_info(ea)` returns a `SwitchInfo` or `None`.
`db.types.add_decl(text)` adds the types a C declaration text declares and returns their ordinals;
`db.types.parse_decl(text)` (or `idbparser.parse_decl(text)` without a database) returns a `ParsedType`
with the encoded type string and field names. Syntax errors raise `IdbFormatError` with `line:column: message`.

Build and test (Linux and macOS; `build.ps1` on Windows):

```sh
pip install auditwheel pytest   # auditwheel also needs patchelf
./build.sh                      # wheel in dist/ (manylinux on Linux)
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
- Windows (x64): `build.ps1` publishes `win-x64` and builds a `py3-none-win_amd64` wheel; no
  repair step is needed. It needs Visual Studio or the Build Tools with the C++ workload (the Native
  AOT linker). Set `PYTHON` to pick the interpreter, then install the wheel and run pytest as above.
- macOS (untested): `build.sh` publishes `osx-arm64` or `osx-x64` (by host) on a Mac with the
  Xcode command line tools and builds the wheel without a repair step. The tag is
  `py3-none-macosx_<major>_<minor>_<arch>`; `MACOSX_DEPLOYMENT_TARGET` picks the minimum macOS. The
  library links only system libraries, so `delocate-wheel` is not needed.
