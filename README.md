# IdbParser

Reads, edits and writes IDA Pro databases (`.idb`, `.i64`) and type libraries (`.til`) from .NET.
No IDA installation is needed. The library is Native AOT and trim compatible, memory maps the
file, and its read paths allocate nothing.

## Clean-room

The format knowledge comes from public, permissively licensed sources and from observing sample
databases and IDA's documented output. No Hex-Rays source or confidential documentation was used,
IDA binaries were not disassembled, and no code was copied from other parsers. Every format fact
in [spec/README.md](spec/README.md) cites its source.

## Supported files

- 32-bit (`IDA0`/`IDA1`, `.idb`) and 64-bit (`IDA2`, `.i64`) databases.
- Container header versions 1, 3, 4, 5, 6 and 9.10, from IDA 5.0 to 9.3.
- Sections stored raw, zlib compressed or zstd compressed.
- Standalone `.til` files and the type library embedded in a database.

## Platforms

- Linux x64: tested (.NET suite, C smoke test, Python wheel `manylinux_2_34`).
- Windows x64: tested (.NET suite, Native AOT `idbdump.exe` and `idbparser.dll`, C smoke test with
  MSVC, Python wheel `win_amd64`, IDA 9.3 loading files the Windows build wrote).
- macOS (arm64, x64): untested. The code paths are written for it and `.github/workflows/ci.yml`
  builds and tests on macOS runners, but no run has been checked.

Mapped pages are released with `madvise` on Linux and macOS and `VirtualUnlock` on Windows. On
Windows an open database can be deleted or replaced by a write, as on Unix.

## Usage

Read:

```csharp
using var idb = IdbFile.Open("notepad.exe.i64");
Console.WriteLine($"{idb.Info.Processor}, {idb.Names.Count} names");

foreach (var named in idb.Names)
    Console.WriteLine($"0x{named.Address:x} {named.GetName()}");
```

Edit and write:

```csharp
using var idb = IdbFile.Open(path);
idb.Names.SetName(ea, "renamed");
idb.Comments.SetComment(ea, "edited with IdbParser", repeatable: false);
IdbWriter.Write(idb, "copy.i64");
```

Async, with progress:

```csharp
var progress = new Progress<IdbProgress>(p => Console.WriteLine(p));
using var idb = await IdbFile.OpenAsync(path, progress: progress);
await idb.LoadSectionsAsync(progress);
await IdbWriter.WriteAsync(idb, "copy.i64", progress: progress);
```

The examples compile in [samples/Examples](samples/Examples). Open options (in memory limit,
page release interval, temp directory) are in `IdbOpenOptions`. Set `PageReleaseInterval = 0` for
speed when resident memory does not matter.

## Performance

Native AOT, minimum wall time of 9 runs, shared machine. `default.exe.idb` is a 32-bit database
with 6.0M records.

| default.exe, command | wall | peak RSS |
|---|---|---|
| summary (page walk) | 20 ms | 70 MiB |
| walk all records | 171 ms | 73 MiB |
| walk backwards | 259 ms | 74 MiB |
| all netnode ids | 135 ms | 73 MiB |
| functions | 114 ms | 80 MiB |
| names | 136 ms | 78 MiB |
| local types | 92 ms | 39 MiB |
| write copy | 217 ms | 73 MiB |
| write with rebuilt ID0 | 842-1068 ms | 78 MiB |

A 3.1 GB `.i64` with 58.4M records: summary 0.27 s, full walk 2.2 s, all netnode ids 1.3 s, each
in about 75 MiB. Small databases (notepad, 78k records) take 2-18 ms per command.

The table is Linux. On Windows (same machine, peak working set) default.exe takes 35 ms / 41 MiB
for the summary, 234 ms / 54 MiB for the walk and 132 ms / 46 MiB for functions; the 3.1 GB file
walks in 2.8 s in 63 MiB.

## Layout

- `src/IdbParser`: the library.
- `spec/`: format description and ImHex patterns.
- `samples/Examples`: the usage examples.
- `tools/idbdump`: command line dump tool.
- `src/IdbParser.Native`, `include/idbparser.h`: C API (Native AOT shared library).
- `bindings/python`: Python package over the C API. See [bindings/README.md](bindings/README.md).
- `tests/`, `benchmarks/`.

## License

MIT, copyright TGE.
