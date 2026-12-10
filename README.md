# IdbParser

Read, edit, write, export and repair IDA Pro databases (`.idb`, `.i64`) and type libraries
(`.til`) without IDA. A .NET library with a command line tool, a C API and Python and Rust
bindings.

## Features

- **Read** names, comments, functions, segments, flags, entry points, imports, local types,
  address types and switch tables, or walk the raw B-tree and netnodes.
- **Edit and write**: rename, comment, change functions, segments and types, then write a copy
  that IDA opens. Optionally recompress or rebuild the B-tree.
- **C declarations**: parse C into local types, and print any type back as C.
- **JSON export**: dump every section and record as JSON, streaming, in constant memory.
- **Unpack and pack** IDA's part files (`.id0`, `.id1`, `.nam`, `.til`, `.id2`), byte-identical
  to IDA's.
- **Repair** damaged databases that IDA refuses to open.
- **Fast and small**: Native AOT, memory mapped, allocation-free read paths. A 3.1 GB database
  is walked in about 2 seconds in 75 MiB.

Supported files:

- 32-bit (`.idb`) and 64-bit (`.i64`) databases from IDA 5.0 to 9.3 (container versions 1, 3,
  4, 5, 6 and 9.10).
- Sections stored raw, zlib or zstd compressed.
- Standalone `.til` files and the type library inside a database.

Platforms: Linux x64 and Windows x64 are tested. macOS (arm64, x64) builds and runs the test
suite in CI.

## Reading

```csharp
using var idb = IdbFile.Open("notepad.exe.i64");
Console.WriteLine($"{idb.Info.Processor}, {idb.Names.Count} names");

foreach (var named in idb.Names)
    Console.WriteLine($"0x{named.Address:x} {named.GetName()}");

Console.WriteLine(idb.PrintAddressType(0x10000));   // __int64 __usercall f@<X0>(_BYTE *a1@<X0>, ...);
if (idb.TryGetSwitchInfo(0x2AF8, out var sw))
    Console.WriteLine($"{sw.CaseCount} cases, table 0x{sw.JumpTable:x}");
```

Async, with progress:

```csharp
var progress = new Progress<IdbProgress>(p => Console.WriteLine(p));
using var idb = await IdbFile.OpenAsync(path, progress: progress);
```

Open options (in-memory limit, page release interval, temp directory) are in `IdbOpenOptions`.
The examples compile in [samples/Examples](samples/Examples).

## Editing and writing

```csharp
using var idb = IdbFile.Open(path);
idb.Names.SetName(ea, "renamed");
idb.Comments.SetComment(ea, "edited with IdbParser", repeatable: false);
IdbWriter.Write(idb, "copy.i64");
```

The input file is never modified. `IdbWriteOptions` can re-encode every section, rebuild the ID0
B-tree, and choose the compression.

## C declarations

```csharp
uint[] ordinals = idb.Types.AddDeclarations("struct point { int x; int y; };\ntypedef struct point *ppoint;");
var parsed = new DeclarationParser().Parse("enum e { A = 1 };");   // no database needed
```

The parser reads ordinary header declarations and everything `TypePrinter` prints: structs,
unions, enums, bitfields, typedefs, function types with IDA calling conventions and `@<reg>`
argument locations. Printing a type and parsing it back gives the same type for every type in
IDA's own type libraries. A syntax error throws `DeclarationParseException` with `Line` and
`Column`.

Differences from IDA's parser: `typedef struct {...} name;` stores the struct as `name` (IDA adds
a struct with a generated name plus a typedef), and `__cdecl` is kept on x64 (IDA stores
`__fastcall`). Not handled: function bodies, C++ classes and templates, `__spoils`, `__shifted`.

## JSON export

```
idbdump notepad.exe.i64 --json -o notepad.json
```

Every section and record, typed where the library decodes it and as hex of the stored bytes where
it does not, so nothing is lost. The output streams in constant memory and is deterministic. From
code: `IdbJsonDump.Write(idb, stream)`. Options: `--json-pretty`, `--json-sections` (`header,
sections,id0,netnodes,id1,id2,nam,til,seg,database`), `--json-raw hex|base64|none`. The format is
in [spec/json.md](spec/json.md).

## Unpacking and packing

IDA keeps an open database as one file per section and leaves them behind when it is closed
without packing. IdbParser writes and reads those files, byte-identical to IDA's.

```csharp
using (var idb = IdbFile.Open("notepad.exe.i64"))
    idb.UnpackTo("parts");
IdbFile.Pack("parts", "notepad.exe.i64", new IdbPackOptions { Compression = SectionCompression.Zstd });
```

```
idbdump notepad.exe.i64 --unpack parts
idbdump --pack parts -o notepad.exe.i64 [--header-version 6|910] [--compress none|zlib|zstd]
```

## Repairing damaged databases

`IdbSalvage` opens a database that IDA and `IdbFile.Open` refuse. It reads every B-tree page on
its own, rebuilds the tree from the records it finds, checks the other sections against it, and
reports what was damaged and what was recovered. `Repair` writes the result as a database IDA
opens.

```csharp
using (var salvage = IdbSalvage.Open("broken.i64"))
    Console.Write(salvage.Report.Format());
IdbSalvage.Repair("broken.i64", "fixed.i64");
```

```
idbdump --salvage broken.i64 [--repair fixed.i64] [--salvage-report report.txt]
```

Across 92 kinds of damage in the test fixtures (truncation, flipped bytes, zeroed pages, bad
checksums, broken links), IDA opens the repaired file in 85. The other 7 lost the database's root
node, which cannot be rebuilt. Inputs over 2 GB and B-tree 1.5 databases are not salvaged.

## Command line

`idbdump <file>` prints the header and section summary. Other commands include `--functions`,
`--segments`, `--names`, `--comments`, `--types`, `--decls`, `--addr-types`, `--switches`,
`--checksums`, `--write OUT`, `--add-decls FILE`, plus the JSON, unpack, pack and repair commands
above. Run it without arguments for the full list.

## C, Python and Rust

`src/IdbParser.Native` builds a Native AOT shared library with the C API in
[include/idbparser.h](include/idbparser.h). The Python package (`bindings/python`) and the Rust
crates (`bindings/rust`: `idbparser-sys` and the safe `idbparser`) wrap it. See
[bindings/README.md](bindings/README.md).

## Performance

Native AOT on Linux, minimum of 9 runs. `default.exe.idb` is a 32-bit database with 6.0M
records.

| command | wall | peak RSS |
|---|---|---|
| summary | 20 ms | 70 MiB |
| walk all records | 171 ms | 73 MiB |
| functions | 114 ms | 80 MiB |
| names | 136 ms | 78 MiB |
| local types | 92 ms | 39 MiB |
| write copy | 217 ms | 73 MiB |

A 3.1 GB `.i64` with 58.4M records: summary 0.27 s, full walk 2.2 s, about 75 MiB each. Windows
is within the same range.

## Format specification

[spec/README.md](spec/README.md) describes the file format with ImHex patterns in `spec/`. The
format knowledge comes from public, permissively licensed sources and from observing sample
databases and IDA's documented output. No Hex-Rays source or confidential documentation was used,
IDA was not disassembled, and no code was copied from other parsers. Every fact in the spec cites
its source.

## Building and testing

```
dotnet test --project tests/IdbParser.Tests
```

Tests that need sample databases skip without them; none are in the repository. Point
`IDBPARSER_SAMPLES` (or the `IdbParserSamples` property in an untracked
`Directory.Build.props.user`) at a folder of `.idb`, `.i64` and `.til` files to run them.
`IDBPARSER_IDA_TIL` points at the `til` folder of an IDA install for the type library tests.

Layout: `src/IdbParser` (library), `tools/idbdump`, `src/IdbParser.Native` and `include/`
(C API), `bindings/`, `spec/`, `samples/Examples`, `tests/`, `benchmarks/`.

Pushing a `v*` tag publishes the package to nuget.org from `.github/workflows/build.yml`.

## Changelog

### Unreleased

- Added repair of damaged databases: `IdbSalvage.Open`, `IdbSalvage.Repair`, `idbdump --salvage`.
- Added JSON export: `IdbJsonDump.Write`/`WriteAsync`, `idbdump --json`.
- Added unpack and pack of IDA part files: `IdbFile.UnpackTo`, `IdbFile.Pack`, `idbdump --unpack`
  and `--pack`.
- Added a C declaration parser: `DeclarationParser`, `LocalTypeTable.AddDeclarations`,
  `idbdump --add-decls`, and the matching C, Python and Rust calls.
- Added Rust bindings in `bindings/rust`.
- Added address types and switch tables: `IdbFile.GetAddressType`, `PrintAddressType`,
  `TryGetSwitchInfo` and related calls, with idbdump options and C and Python equivalents.
- Breaking: `ArgLocation` is redesigned. `Kind`, `Value1`, `Value2` and `Code` are gone; use
  `ArgLocationKind Kind` with `Register`, `Register2`, `RegisterOffset`, `Offset`, `IsLongForm`
  and `Parts`. Build one with `ArgLocation.FromRegister`, `FromRegisterPair` or `FromStack`.

## License

MIT, copyright TGE.
