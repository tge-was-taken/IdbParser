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
- macOS (arm64, x64): untested. The code paths are written for it and `.github/workflows/build.yml`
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

Types and switches at an address:

```csharp
Console.WriteLine(idb.PrintAddressType(0x10000));   // __int64 __usercall f@<X0>(_BYTE *a1@<X0>, ...);
if (idb.TryGetSwitchInfo(0x2AF8, out var sw))
    Console.WriteLine($"{sw.CaseCount} cases, table 0x{sw.JumpTable:x}");
```

`idbdump <db> --addr-type EA`, `--addr-types`, `--switch EA` and `--switches` print the same.
C: `idb_print_address_type`, `idb_get_address_type_bytes`, `idb_get_switch_info`, `idb_get_switch_marks`.
Python: `Database.get_address_type`, `get_address_type_bytes`, `get_switch_info`.

Edit and write:

```csharp
using var idb = IdbFile.Open(path);
idb.Names.SetName(ea, "renamed");
idb.Comments.SetComment(ea, "edited with IdbParser", repeatable: false);
IdbWriter.Write(idb, "copy.i64");
```

C declarations as local types:

```csharp
using var idb = IdbFile.Open(path);
uint[] ordinals = idb.Types.AddDeclarations("struct point { int x; int y; };\ntypedef struct point *ppoint;");
var parsed = new DeclarationParser().Parse("enum e { A = 1 };");   // no database needed
```

`DeclarationParser` reads the text `TypePrinter` writes and ordinary header style declarations
(structs, unions, enums, typedefs, function types with IDA calling conventions and `@<reg>` argument
locations). A syntax error throws `DeclarationParseException` with `Line` and `Column`.
`AddDeclarations` parses all the text first, then adds the types in order. A type the table refuses
leaves the ones before it added. `idbdump <db> --add-decls FILE --write OUT` adds the declarations in FILE and
writes OUT. C: `idb_parse_decl`, `idb_types_add_decl`. Python: `parse_decl`, `db.types.add_decl`.
Rust: `Database::parse_decl`, `add_decls`.

Differences from IDA's own parser:

- `typedef struct {...} name;` stores the struct as `name`. IDA makes a struct with a generated name
  plus a typedef.
- `__cdecl` is kept on x64. IDA stores `__fastcall` there.

Not handled: function bodies, C++ classes and template syntax, `__spoils`, `__shifted`, explicit
pointer sizes. A forward declaration adds nothing.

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

## JSON dump

`idbdump <db> --json` writes every section and record as JSON: typed where the library
decodes a structure, lowercase hex of the stored bytes where it does not. It streams, so a
multi-gigabyte database dumps in constant memory, and the output is deterministic. The format
is in [spec/json.md](spec/json.md).

```
idbdump notepad.exe.i64 --json --json-sections header,sections --json-raw none
```

```json
{
  "file": {"header":{"magic":"Ida2","version":910,"wordSize":8,...},"info":{"processor":"...",...}},
  "sections": [{"region":"Header","offset":"0x0000000000000000","length":"0x00000000000000ed"},
               {"region":"SectionData","section":"Id0","dataOffset":"0x...","compression":"None",...}]
}
```

Options: `--json-pretty` indents, `--json-sections <list>` picks sections
(`header,sections,id0,netnodes,id1,id2,nam,til,seg,database`), `--json-raw hex|base64|none`
picks the raw byte format, and `-o FILE` writes to a file.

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
- `spec/`: format description and ImHex patterns. The JSON fallback format is in
  [spec/json.md](spec/json.md).
- `samples/Examples`: the usage examples.
- `tools/idbdump`: command line dump tool.
- `src/IdbParser.Native`, `include/idbparser.h`: C API (Native AOT shared library).
- `bindings/python`: Python package over the C API. See [bindings/README.md](bindings/README.md).
- `bindings/rust`: Rust crates over the C API (`idbparser-sys` and the safe `idbparser`).
- `tests/`, `benchmarks/`.

## Tests

`dotnet test --project tests/IdbParser.Tests` runs without sample databases; tests that need one
skip. No samples are in the repository. To run them, point these at local folders, either as
environment variables or in an untracked `Directory.Build.props.user` next to `IdbParser.slnx`:

| Variable | MSBuild property | Contents |
| --- | --- | --- |
| `IDBPARSER_SAMPLES` | `IdbParserSamples` | sample `.idb`, `.i64` and `.til` files |
| `IDBPARSER_WORK` | `IdbParserWork` | `groundtruth/` and `refs/` (default: parent of the samples folder) |
| `IDBPARSER_IDA_TIL` | `IdbParserIdaTil` | the `til` folder of an IDA 9.3 install |
| `IDBPARSER_P5R_MAIN` | `IdbParserP5rMain` | the live p5r-main database, only read by `scripts/groundtruth/export_p5r.sh` |

```xml
<Project>
  <PropertyGroup>
    <IdbParserSamples>/path/to/samples</IdbParserSamples>
  </PropertyGroup>
</Project>
```

The Python tests and `tests/native/run.sh` read the same settings.

The p5r-main tests open the snapshot `groundtruth/p5r-main/db.i64`; refresh it and its TSVs with `IDBPARSER_IDAT=... IDBPARSER_WINTEMP=... scripts/groundtruth/export_p5r.sh`.

## Part files

IDA keeps an open database as one file per section next to it (`name.id0`, `.id1`, `.nam`,
`.til`, `.id2`), and leaves them there when closed without packing. `UnpackTo` writes those
files from a database; `Pack` builds a database from them. The bytes match IDA's: a part file
is the decoded section, and a v910 pack equals IDA's `idat -P` output for the same parts
([spec](spec/README.md#part-files-unpacked-database)).

```csharp
using (var idb = IdbFile.Open("notepad.exe.i64"))
    idb.UnpackTo("parts");                              // parts/notepad.exe.id0 ...
IdbFile.Pack("parts", "notepad.exe.i64", new IdbPackOptions { Compression = SectionCompression.Zstd });
```

```
idbdump notepad.exe.i64 --unpack parts
idbdump --pack parts -o notepad.exe.i64 [--header-version 6|910] [--compress none|zlib|zstd]
```

Pack writes v910 (default) or v6; an output ending in `.idb` gets the 32-bit `IDA1` marker.
The parts do not hold the header's description, snapshot list or opaque value, so a packed
file has none, like IDA's. Unpack refuses a database with unsaved edits; write it first.

## Damaged databases

`IdbSalvage` reads a database that `IdbFile.Open` refuses: it reads the container leniently,
reads every ID0 page on its own (ignoring the tree links), rebuilds the B-tree from the records
found, and checks ID1, NAM, ID2 and TIL against what ID0 says. `Open` gives the recovered records
as an `IdbFile` plus a `SalvageReport` (faults, section outcomes, table counts); `Repair` writes
the recovered database in the input's format ([spec](spec/README.md#damaged-databases-itiny-fixtures)).

```csharp
using (var salvage = IdbSalvage.Open("broken.i64"))
    Console.Write(salvage.Report.Format());
var report = IdbSalvage.Repair("broken.i64", "fixed.i64");
```

```
idbdump --salvage broken.i64 [--repair fixed.i64] [--salvage-report report.txt]
```

The command exits 1 when it finds faults. IDA 9.3 opens the repaired output of 85 of the 92
damaged test fixtures (`tests/IdbParser.Tests/CorruptFixtures.cs`); the other 7 lost the Root
Node record with the ID0 header or pages, and nothing rebuilds it. B-tree 1.5 databases and inputs
over 2 GB are not salvaged.

## Releases

Pushing a `v*` tag runs the `publish` job in `.github/workflows/build.yml`: it packs with the
version from the tag and pushes the package and symbols to nuget.org with trusted publishing.

## Changelog

### Unreleased

- Added Rust bindings in `bindings/rust`: `idbparser-sys` (raw FFI, checked against the header) and
  `idbparser` (safe API with `Result` errors and cursor iterators).
- Breaking: `ArgLocation` is redesigned. `Kind`, `Value1`, `Value2` and `Code` are gone. Use
  `ArgLocationKind Kind` with `Register`, `Register2`, `RegisterOffset`, `Offset`, `IsLongForm`, and
  `Parts` (`ArgLocationPart(ArgLocation Location, int Offset, int Size)`) for scattered locations.
  Build one with `ArgLocation.FromRegister`, `FromRegisterPair` or `FromStack`.
  `FunctionArg.Location` and `FunctionType.ReturnLocation` are `ArgLocation?`.
- Added `IdbFile.TryGetAddressType`, `GetAddressType`, `TryGetAddressTypeBytes`, `PrintAddressType`,
  `Registers`, `TryGetSwitchInfo` and `SwitchInfo`, with matching idbdump options, C functions and Python methods.
- Added a C declaration parser: `DeclarationParser`, `LocalTypeTable.AddDeclarations`, `idbdump --add-decls`,
  `idb_parse_decl`, `idb_types_add_decl`, Python `parse_decl` and `db.types.add_decl`, Rust `parse_decl` and `add_decls`.
- Added a JSON fallback dump: `IdbJsonDump.Write`/`WriteAsync` and `idbdump --json`, streaming
  every section and record to JSON in constant memory ([spec/json.md](spec/json.md)).
- Added `IdbFile.UnpackTo`, `IdbFile.Pack` (and async variants, `IdbPackOptions`) and
  `idbdump --unpack DIR`, `idbdump --pack DIR -o OUT` for IDA's unpacked part files.
- Added `IdbSalvage.Open` and `IdbSalvage.Repair` for damaged databases, and
  `idbdump --salvage FILE [--repair OUT]`.

## License

MIT, copyright TGE.
