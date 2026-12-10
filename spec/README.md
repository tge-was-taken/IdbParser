# IDA database and TIL format

Byte layout of IDA Pro databases (`.idb` 32-bit, `.i64` 64-bit) and type
libraries (`.til`), as read by `idb.hexpat` and `til.hexpat` in this folder.
All integers are little-endian unless stated. "Word" is 4 bytes in `IDA0`/`IDA1`
files and 8 bytes in `IDA2` files.

The JSON fallback dump format produced by `IdbJsonDump` and `idbdump --json` is
described in [json.md](json.md).

## Sources

Every fact carries a source tag.

| Tag | Source |
|---|---|
| V:name | Verified by hand or with the patterns on sample file `name` (see Samples) |
| [py] | nlitsme/pyidbutil `idblib.py`, `idb910.py` (MIT, 628ccf0) https://github.com/nlitsme/pyidbutil |
| [idbutil] | nlitsme/idbutil `IDB-FORMAT.md`, `include/idblib/idb3.h` (MIT, 6389deb) https://github.com/nlitsme/idbutil |
| [rs] | Vector35/idb-rs `src/` (Apache-2.0, 1ef0859) https://github.com/Vector35/idb-rs; file named per row |
| [pidb] | williballenthin/python-idb (Apache-2.0, 5a313f2) https://github.com/williballenthin/python-idb |
| [sdk] | HexRaysSA/ida-sdk `src/include/*.hpp` (MIT, 04c0a98) https://github.com/HexRaysSA/ida-sdk; header named per row |
| [IL] | Interrupt Labs, "Converting IDA DB to VxWorks .sym" (IDA 7.7) https://www.interruptlabs.co.uk/articles/converting-ida-db-to-vxworks-sym |
| [HR] | Hex-Rays IDA 9.1 release notes https://docs.hex-rays.com/release-notes/9_1 |
| [zstd] | RFC 8878, Zstandard compression https://www.rfc-editor.org/rfc/rfc8878 |
| I:name | Observed with IDA 9.3 (idat batch load of a copy) on sample `name` |

Facts marked only with a source tag have no sample that confirms them.
"Unknown" means no source explains the field.

### Samples

| Name | IDA | Magic | Header | Notes |
|---|---|---|---|---|
| np_u | 9.3 | IDA2 | v910, uncompressed | notepad.exe, x64 PE, 78,717 ID0 records |
| np_z | 9.3 | IDA2 | v910, zstd | same database, compressed |
| ctdata | 9.x | IDA2 | v910 | small MIPS object, 1,051 records |
| m507dll | 9.x | IDA2 | v910 | automatic snapshot (one snapshot record) |
| gta3 | 9.x | IDA2 | v910 | 32-bit MIPS target in an `.i64`, 556,294 records |
| Devil4 | 7.7 | IDA2 | v6 | PPC64 ELF, 3.3M records; also its snapshot and unpacked section files |
| default.exe | 7.5 | IDA1 | v6 | 32-bit, 6.0M records, 15 MB TIL section |
| kernel32-vX | 5.0 to 7.6 | IDA1/IDA2 | v1, v4, v5, v6 | `resources/idbs/kernel32/` in [rs]; zlib sections |
| 3dpinball | 9.x | | | exported `.til`, not zipped |
| mssdk64 | 9.3 | | | stock `.til`, zipped buckets |
| Devil4.v910z | 9.3 | IDA2 | v910, zstd | a Devil4 copy loaded and saved by idat 9.3 `-P+` |
| ctdata-types | 9.3 | IDA2 | v910 | a ctdata copy with 20 structs added by idat 9.3 (names with non-ASCII bytes) |
| np_u-dt | 9.3 | IDA2 | v910 | an np_u copy with names folders `/A`, `/A/B`, `/C` made by idat 9.3 (`edits.py` mkdir and move) |
| np_u-seg | 9.3 | IDA2 | v910 | an np_u copy with segment NEWSEG 0x140040000-0x140042000 and three data items made by idat 9.3 (`edits.py` segadd, data) |
| FlawedGrace, ComRAT-Orchestrator | 7.5 | IDA1 / IDA2 | v6 | `resources/idbs/` in [rs]; version 0 folder records with user folders in `funcs` and `tinfos` |
| np_u-loc | 9.3 | IDA2 | v910 | an np_u copy with 31 usercall prototypes (every argument location kind, registers above 0x7F) and 4 switches with chosen fields, made by idat 9.3 (`scripts/groundtruth/export_addr.sh`, `apply_cdecl`, `set_switch_info`) |
| main-db | 9.3 | IDA2 | v910 | a 493 MB AArch64 ELF database (not in the samples folder), 89 usercall prototypes and 2,496 switches; observed read-only, with IDA output from a copy |
| k75-dt, k76-dt | 7.5 / 7.6 | IDA2 / IDA1 | v6 | kernel32-v7.5.i64 and kernel32-v7.6.idb with names folder `/A` and functions folder `/F` added by the library (`scratch/craftdt`), in the stored record form; loaded by IDA 9.3 with the folders shown |

IDA 9.3 load tests run idat in batch mode on copies written by idbparser or
changed in one field (`scripts/groundtruth/validate.sh`, `mutate.cs`); "I:name"
means observed with IDA 9.3 on sample `name`. A field IDA "ignores" loaded with
no log message and the same export as the unchanged copy.

## Container

### File header, common fields

| Off | Size | Field | Src |
|---|---|---|---|
| 0x00 | 4 | magic `IDA0`, `IDA1` (32-bit) or `IDA2` (64-bit) | [py] [rs], V:all |
| 0x04 | 2 | 0 | [py], V:all |
| 0x1A | 4 | signature 0xAABBCCDD (absent in `IDA0` files, which are version 0) | [py] [rs], V:all |
| 0x1E | 2 | header version | [py] [rs], V:all |

| Version | Written by | Src |
|---|---|---|
| 0 (`IDA0`) | IDA before 5.0 | [py] [rs], no sample, not in the pattern |
| 1 | IDA 5.0 to 6.2 | [rs], V:kernel32-v5.0 |
| 3 | unknown, no sample | [py] [rs] |
| 4 | IDA 6.3 | V:kernel32-v6.3 |
| 5 | IDA 6.4 | V:kernel32-v6.4 |
| 6 | IDA 6.5 to 9.0 | V:kernel32-v6.5, Devil4, default.exe |
| 910 | IDA 9.1 and later | [HR], V:np_u, ctdata |

### Header v1, v3, v4 (`FileHeaderV1`)

| Off | Size | Field | Src |
|---|---|---|---|
| 0x06 | 5 x u32 | offsets of id0, id1, nam, seg, til | [py] [rs], V:kernel32-v5.0, kernel32-v6.3 |
| 0x20 | u32 | unknown, nonzero in some v3 files; 0 in all v1 and v4 samples | [rs], V:kernel32-v5.0, kernel32-v6.3 |
| 0x24 | 5 x u32 | checksums of id0, id1, nam, seg, til | [py] [rs] |
| 0x38 | u32 | id2 offset | [py] |
| 0x3C | u16 (v1), u32 (v3, v4) | id2 checksum | [py]; v1 header size 0x3E V:kernel32-v5.0 (id0 at 0x3E) |
| 0x40 | u32 (v4) | description offset, 0x5C | V:kernel32-v6.3 |
| 0x44 | 2 x u32 (v4) | unknown, 0 in both v4 samples | V:kernel32-v6.3 |
| 0x4C | 16 (v4) | opaque value | V:kernel32-v6.3 |
| 0x5C | 128 (v4) | description text; id0 follows at 0xDC | V:kernel32-v6.3 |

v4 checksums are CRC32 (zlib polynomial) of the stored section bytes
(V:kernel32-v6.3 til). The v1 checksum is not CRC32 and its algorithm is
unknown (V:kernel32-v5.0). [rs] says v1 has no id2; kernel32-v5.0 has id2
offset 0, so this is undecided.

### Header v5, v6 (`FileHeaderV6`)

| Off | Size | Field | Src |
|---|---|---|---|
| 0x06 | u64 | id0 offset | [py] [rs] [IL], V:Devil4 |
| 0x0E | u64 | id1 offset | same |
| 0x16 | u32 | unknown; 0 in 38 of 44 v5/v6 samples, 2 in madame, FlawedGrace, ComRAT-Orchestrator, gcc, injected64, 4 in the Devil4 snapshot. IDA ignores it (0x12345678, 0) | V:all v5/v6, I:Devil4, Devil4 snapshot |
| 0x20 | u64 | nam offset | [py] [rs], V:Devil4 |
| 0x28 | u64 | seg offset, 0 in every sample | V:all v6 |
| 0x30 | u64 | til offset | [py] [rs], V:Devil4 |
| 0x38 | 5 x u32 | CRC32 of id0, id1, nam, seg, til | [py], V:Devil4 (nam) |
| 0x4C | u64 | id2 offset | [py], V:Devil4 |
| 0x54 | u32 | CRC32 of id2 ([IL] puts it at 0x50, wrong) | [py], V:Devil4 |
| 0x58 | u32 | description offset, 0x7C | V:Devil4 |
| 0x5C | u32 | 0 | V:all v5/v6 |
| 0x60 | u64 | snapshot record list offset (0xFC) or 0 | V:Devil4 snapshot |
| 0x68 | u32 | snapshot record count | V:Devil4 snapshot |
| 0x6C | 16 | opaque value; not the input MD5. IDA ignores it (one byte changed) | V:np_u (Root Node S 1302 differs), I:Devil4 |
| 0x7C | 128 | description, NUL-terminated ("Automatic database snapshot - ..."); may hold stale text with byte 0 zeroed | V:Devil4 snapshot |
| 0xFC | count x 8 | snapshot records; id0 follows. IDA ignores the first u32 (0, 0xDEADBEEF) | V:Devil4 snapshot, I:Devil4 snapshot |

CRC32 covers the stored bytes after the section header, compressed bytes when
the section is compressed (V:Devil4 nam and id2, kernel32-v6.5 til; V:default.exe
all five section checksums match).

### Section header (v1 to v6)

Each offset points at a section header followed by the data. Sections appear
in any order; follow the offsets ([rs]). Offset 0 means absent.

| Field | v1 to v4 | v5, v6 | Src |
|---|---|---|---|
| compression | u8 | u8 | [py] [rs] |
| stored length | u32 | u64 | [py] [rs], V:kernel32-v6.3 (u32 also in `IDA2`), Devil4 |

| Compression | Meaning | Src |
|---|---|---|
| 0 | none | V:Devil4 |
| 2 | zlib stream (RFC 1950); raw deflate in `IDA0` files | [py] [rs], V:kernel32-v6.5 |
| 3 | zstd (v910 data stream only) | [rs] [HR], V:np_z |

[rs] tolerates up to 16 trailing bytes after a compressed stream.

Layout: in every v1 to v6 sample the present sections follow the header back
to back in the order id0, id1, nam, til, id2 (seg never present), with no gap
and no bytes after the last section (V:all 47 v1 to v6 samples).

### Compressed bytes

IDA's compressed output cannot be reproduced with common libraries, so
byte-exact comparisons use the decompressed bytes.

| Fact | Src |
|---|---|
| zlib sections start `78 9C` (default compression level class) | V:all zlib samples |
| zlib-ng (.NET `ZLibEncoder`) levels 1 to 9 never give IDA's bytes; kernel32-v6.3 id0: IDA 2,934,339 bytes, level 6 2,918,039 | V:kernel32-v6.3 |
| zstd stream of np_z: one frame, frame header descriptor 0x00 (window descriptor, no content size, no checksum, no dictionary), 31 blocks, no bytes after the frame | V:np_z |
| zstd CLI 1.5.7 `-3 --no-content-size --no-check --single-thread` gives 877,740 bytes for np_z's stream (IDA 877,865), first difference at byte 7; .NET `ZstandardEncoder` levels 1 to 19 differ right after the magic | V:np_z |

### Header v910 (`FileHeaderV910`)

| Off | Size | Field | Src |
|---|---|---|---|
| 0x06 | u64 | header size, 0x6D | V:np_u, ctdata, m507dll |
| 0x0E | u64 | data stream offset: 0xED + 8 x snapshot records (0xF5 with one); the header ends there | V:all v910 |
| 0x16 | u32 | unknown; 0 in 6 of 7 v910 samples, 6 in m507dll (a snapshot). IDA ignores it (0x12345678, 0xFFFFFFFF, 0) | V:all v910, I:np_u, m507dll |
| 0x20 | u8 | compression of the whole stream: 0 none, 3 zstd | [py] [rs], V:np_u, np_z |
| 0x21 | 6 x u64 | uncompressed sizes in stream order: id0, id1, nam, seg, til, id2 | [py], V:all v910 |
| 0x51 | u64 | snapshot record list offset (0xED) or 0 | V:m507dll |
| 0x59 | u32 | snapshot record count | V:m507dll |
| 0x5D | 16 | opaque value ([rs] calls it md5; it is not the input MD5). IDA ignores it (one byte changed) | V:np_u, I:np_u, m507dll |
| 0x6D | 128 | description, NUL-terminated | V:m507dll |
| 0xED | count x 8 | snapshot records: u32 unknown, u32 Unix time matching the description. IDA ignores the first u32 (0, 0xDEADBEEF) | V:m507dll, I:m507dll |

[rs] names size slots 4 to 6 `id2, til, seg`. That is wrong: slot 4 is always
0, slot 5 starts with `IDATIL`, slot 6 with the id2 magic (V:all v910).

Data stream: the sections back to back in slot order, no per-section header,
then a u32 CRC32 of all preceding uncompressed stream bytes ([py], V:np_z
computed 0x30adead2 = stored, V:np_u uncompressed stream computed 0x62598F04
= stored). An uncompressed file ends right after the CRC (V:all uncompressed
v910 samples). IDA checks the CRC: a changed trailer gives "The input database
is corrupted: CRC32 mismatch" and the load is refused (I:np_u).
With zstd the stream is zstd frames; [py] says a new frame starts every 32 MiB
of input, but IDA 9.3 writes one frame for the whole stream (I:Devil4.v910z,
168,150,995 bytes in one frame; V:np_z, kernel32-v6.6-migr-v9.1,
y0da-new-v8.3-migr-v9.1 one frame each) and does not read a stream of several
frames correctly: 1 MiB frames give "VARRAY CORRUPTED" (I:np_u), 64 KiB and
1,000,003-byte frames a CRC32 mismatch (I:np_u), 32 MiB frames "db.til: file is
corrupted" (I:Devil4.v910z). A single frame from .NET `ZstandardEncoder` (level 3)
loads (I:np_u, ctdata, m507dll, Devil4.v910z). The end of the
compressed stream follows from the frame and block headers alone (frame
header descriptor, then 3-byte block headers with size and last-block bit)
([zstd]); in every zstd sample the frames end exactly at the end of the file
(V:np_z, kernel32-v6.6-migr-v9.1, y0da-new-v8.3-migr-v9.1). A compressed
file has no random access: reaching TIL or ID2 means decompressing everything
before it ([rs]).
Absent sections hold no stream bytes, so the CRC follows the last present
section even when later slots are empty (V:kernel32-v6.6-migr-v9.1, no id2).

### Section magics

| Section | Magic | Src |
|---|---|---|
| id0 | none at 0; `B-tree v2` at +0x13, `B-tree v 1.6 (C) Pol 1990` at +0x13, `B-tree v 1.5 (C) Pol 1990` at +0x0D | [py], V:np_u (2), kernel32-v5.0 (1.6) |
| id1, nam | `VA*\0` (IDA 6.5+), `Va0\0` to `Va4\0` (older) | [rs], V:np_u, kernel32-v6.3 |
| til | `IDATIL` | [rs], V:all |
| id2 | `IDAS\x1D\xA5\x55\x55\x00` | [py] [rs], V:all |
| seg | unknown, absent in every sample | V:all |

### Part files (unpacked database)

While a database is open, and after IDA closes it without packing (`idat -P-`),
the sections live in separate files next to it. "I:" facts here come from
`idat -A -P-` and `idat -A -P`/`-P+` runs on copies of the samples.

| Fact | Src |
|---|---|
| One file per present section, named after the database: `.id0`, `.id1`, `.nam`, `.seg`, `.til`, `.id2`; absent sections get no file | I:default.exe, np_u, np_z, Devil4 |
| A part file holds the decoded section bytes and nothing else: the same bytes as the section in a v6 file or the slot of the v910 stream, uncompressed whatever the container used. The `VA*` header of id1 and nam is part of the section | I:np_u, np_z (all 5 parts at open), Devil4 (all 5, ID0 copied before IDA upgrades it), default.exe (id1, id2, nam, til); V:Devil4 unpacked files from IDA 7.7 equal its sections |
| ID0 file byte 0x12 (before the `B-tree v2` magic) is 1 while IDA has the database open and 0 in a packed section or after close | I:np_u |
| On close with `-P-`, IDA 9.3 deletes the v910 `.i64` and leaves only the part files | I:np_u |
| IDA packs part files with no `.i64` present: header 0x16 = 2, opaque value zero, empty description, no snapshots; the stream is the parts back to back plus the CRC32. Packing np_u's parts gives np_u back except those two fields. Header fields of the original (description, snapshots, opaque value, 0x16) are not kept in the parts | I:np_u (`-P` and `-P+`) |
| 2 at 0x16 also appears in 5 v6 samples, so those were probably packed from part files too (an inference) | V:madame, gcc and others in the v6 table |

## ID0: B-tree

### Header (page 0)

| Field | 2.0, 1.6 | 1.5 | Src |
|---|---|---|---|
| first free page | u32 at 0x00 | u16 at 0x00 | [py] [IL] |
| page size | u16 at 0x04 (0x2000 in all samples) | u16 at 0x02 | [py], V:all |
| root page | u32 at 0x06 | u16 at 0x04 | [py], V:np_u |
| record count | u32 at 0x0A | u32 at 0x06 | [py], V:np_u (78,717 walked) |
| page count | u32 at 0x0E | u16 at 0x0A | [py], V:ctdata (7 tree pages, value 7) |
| unknown | u8 at 0x12, 0 in all samples | u8 at 0x0C | V:all |
| magic | at 0x13 | at 0x0D | [py], V:np_u, kernel32-v5.0 |
| rest of page 0 | 2.0: `B-tree v2\0` ends at 0x1C, byte 0x1D is 0x01, all later bytes 0; 1.6: all bytes after the magic's NUL are 0 | | V:all 49 2.0 and 5 1.6 samples |

Page `n` starts at `n * page_size` within the section ([py]). The page count
excludes page 0, and the section can hold more pages than the count (np_u:
367 counted, 373 present); the extra pages are free (V:np_u, ctdata).

B-tree 1.6 is used from IDA 5.0 to 6.4 (header v1 to v5), 2.0 from IDA 6.5
(header v6) (V:kernel32 series). 1.5 has no sample.

### Page

| Off | 2.0 and 1.6 | 1.5 | Src |
|---|---|---|---|
| 0 | u32 preceding page (0 = leaf) | u16 | [py], V:np_u |
| 4 / 2 | u16 entry count | u16 | [py], V:np_u |
| 6 / 4 | `count` entries | | |
| after entries | tail entry: u32 (u16 in 1.5) unknown, u16 free-space offset | | [py] |

Tail entry: the u16 free-space offset equals the lowest record offset of the
page on every page of every sample, so it can be computed (V:all). IDA ignores
the u32: 0 or 0xDEADBEEF on every page loads (I:np_u, Devil4). The u32 is
0 on most pages; other pages hold small values (4, 8, 9, 16, 17), values like
0x20008 or 0x10011, and one ASCII-looking value (V:np_u 300 of 367 pages 0,
FlawedGrace, ctdata); meaning unknown.

IDA loads a rebuilt tree (I:np_u, np_z, ctdata, m507dll, Devil4, Devil4.v910z,
kernel32-v6.5): pages filled to about 85%, the root as the last page,
tail u32 0, zero bytes between the tail entry and the records, no free pages.

Records are contiguous and the last one ends exactly at the page end on every
page (V:all). Fresh pages store them in descending entry order (entry 0 is
nearest the page end); pages edited later mix the order (V:FlawedGrace 522 of
523 descending, np_u 35 descending, 332 mixed). The bytes between the tail
entry and the lowest record are not cleared: they hold stale data on many
pages (V:FlawedGrace and kernel32-v6.3 every page, np_u 147 of 367).

| Entry | 2.0 | 1.6 | 1.5 | Src |
|---|---|---|---|---|
| index page | u32 child page, u16 record offset | same as 2.0 | u16 child, u16 offset | [py], V:np_u, kernel32-v5.0 |
| leaf page | u16 indent, u16 run, u16 record offset | u8 indent, u8 run, u16 0, u16 offset | u8 indent, u8 unknown, u16 offset | [py], V:np_u, kernel32-v5.0 |

Leaf run field: number of directly following entries in the same page with
the same indent, not counting the page's last entry. Pages written in one pass
follow this rule on every entry (V:FlawedGrace 171,562 entries; kernel32-v6.3.idb
and v6.4.i64 all but one entry each). Counting the last entry too gives mismatches only
where the run reaches the page end. Edited databases hold stale values: np_u
1,011 of 78,356 entries differ, default.exe 171,245 of 5,981,173. The 1.6 u16
after the run byte is 0 on every entry (V:all 1.6 samples).

IDA checks the run field against the indents, as an upper bound: 0 on every
entry, the rule above, the rule counting the last entry, and half the rule all
load; the rule + 1, 1 on every entry, 0x7FFF, or the number of entries left in
the page give "bTree error: index file is bad" and the load is refused (I:np_u;
0 and the rule counting the last entry also I:Devil4). So a run larger than
the number of following same-indent entries is an error and 0 is always safe.

Record at `page_start + record offset`:

| Field | Src |
|---|---|
| u8 0 (1.5 and 1.6 only) | [py], V:kernel32-v5.0 |
| u16 key length, key bytes | [py], V:all |
| u16 value length, value bytes | [py], V:all |

Leaf keys are prefix compressed: full key = first `indent` bytes of the
previous full key in the same page, then the stored bytes. The first leaf entry
has indent 0. Index page keys are stored in full ([idbutil] [py], V:np_u: full
walk gives strictly ascending keys).

Child page of an index entry holds keys greater than that entry and less than
the next one. In-order walk (preceding subtree, then each entry followed by
its child subtree) yields every record in ascending unsigned byte order, and
the number equals the header record count (V:np_u 78,717, Devil4 3,307,881,
default.exe 6,005,172, ctdata 1,051).

### Free pages

In B-tree 2.0 and 1.6 (1.5 has no sample), page `first free page` of the header
is a free-page directory: u32 count, u32 0, then `count` u32 page numbers in no particular order. Every page it lists
holds u32 0, u32 directory page number, then zero bytes. Directory entries past
`count` may hold stale page numbers (np_u page 175: count 4, pages 90, 97, 30,
353, then a stale 10). The directory page and the listed pages are exactly the
pages not reachable from the root, and `page count` + 1 + those pages = the
pages in the section (V:all 54 samples; 30 have a directory, kernel32-v5.0
lists 387 pages). With `first free page` 0 there are no free pages (V:rop-chain,
FlawedGrace and 22 others). The u32 after the count is 0 in all samples; a link
to a further directory page is possible but unseen (a page holds 2046 entries).

Limits: key at most 512 bytes, value at most 1024 bytes (MAXSPECSIZE) ([sdk
netnode.hpp] [idbutil]).

## ID0: netnode keys

| Key | Value | Src |
|---|---|---|
| `$ MAX LINK`, `$ MAX NODE`, `$ NET DESC` | bookkeeping; `$ MAX NODE` = last internal node id handed out (LE word; the node exists, no internal node id is higher; ids above it are address nodes like 0xFFFF8000). `$ NET DESC` = 8-byte header (`01`, word size, 6 zero bytes), then LE words: root node, long name node, max node (equal to `$ MAX NODE`), max link (0 in all samples, as is `$ MAX LINK`); IDA 6.8+ (V:kernel32 v6.8 to v7.6, all v910 samples) | [idbutil], V:np_u (0xFF..0F7F is `$ idaclang`), all 54 samples |
| `N` + name | node id for that name (LE word). Internal nodes (`NRoot Node`, `N$ funcs`) and address labels (`NwWinMain` -> 0x1400101D8) | [idbutil], V:np_u |
| `.` + node id (BE word) + tag (u8) | netnode value or name | [sdk netnode.hpp], V:np_u |
| `.` + node id + tag + index (BE word) | altval, supval, other array tags | [sdk netnode.hpp], V:np_u |
| `.` + node id + `H` + key string | hashval | [sdk netnode.hpp] |

Node ids: an address node id is `address + netdelta`, where netdelta is an
`idainfo` field ([rs] `id0/root_info.rs`; V:np_u, where addresses are their
own node ids). An address is otherwise its own node id. Internal nodes have the top byte 0xFF
(Root Node is 0xFF000002 in 32-bit, 0xFF00000000000002 in 64-bit) ([idbutil],
V:np_u, default.exe). Index and node id are big-endian in the key so keys
sort by number; negative indexes (two's complement) sort last (V:np_u).

| Tag | Meaning | Src |
|---|---|---|
| `A` | altval: LE integer, one word (4 bytes in IDA1, 8 in IDA2) | [sdk], V:np_u, default.exe |
| `S` | supval: raw bytes, up to 1024 | [sdk], V:np_u |
| `H` | hashval: raw bytes | [sdk] |
| `V` | netnode value (raw bytes) | [sdk], V:np_u |
| `N` | netnode name | [sdk], V:np_u |
| `X` / `x` | code xref from / to; index = other address, value = xref type byte | [idbutil], V:np_u |
| `D` / `d` | data xref from / to | [idbutil], V:np_u |
| other | kernel tags (`T`, `M`, `E`, `F`, `f`, `s`, `a`, `e`, `p`, space, non-printable bytes); meaning per tag unknown here | V:np_u |

Blobs are stored as consecutive supvals of one tag, at most 1024 bytes each,
index = start index + chunk number ([sdk netnode.hpp] blob API; layout not
checked on samples). Pre-5.0 databases also used `n` and `-` keys
([idbutil], unverified).

Long names: a name over 511 bytes cannot be a key. Its `N` value on the node,
and the key `N\0` + BE name id that maps back to the node, hold a 0 byte + the
name id as a BE word. The text is a blob on the long name node, tag `S`,
starting at index `id * 256` (V:np_u: node 0x140025470 has name value `00` + 8
zero bytes, and its 667-byte name is at `S 0x0` of node 0xFF00000000000000; the
second long name is at `S 0x100`). The long name node is the second word of
`$ NET DESC` (0xFF..00 in every sample made by IDA 6.8 or later). Databases
from IDA 6.7 and older have no `$ NET DESC`; IDA 9 adds one when it opens them,
with a newly allocated node (`$ MAX NODE` + 1) as the long name node, and does
not look for long names on 0xFF..00 there (I:kernel32-v6.5: a long name blob
written on 0xFF..00 showed as an empty name; IDA's own set_name on a copy put
it on 0xFF..5267 with `$ NET DESC` = root 0xFF..01, 0xFF..5267; V:
kernel32-v6.6-migr-v9.1 has 0xFF..52D1). Lookup by a long name needs a scan of the
`N\0` keys. The blob has no trailing NUL; ids need not be contiguous (V:ComRAT
uses 0, 3, 4). Short node names (`N` tag) have no NUL either, and the `N` + name
value is always one word (V:all samples).

### Packed integers

Used in function, segment and ID2 records. Payload is big-endian.

| First byte | Size | Value | Src |
|---|---|---|---|
| 0x00 to 0x7F | 1 | b0 | [py] [rs] [idbutil] |
| 0x80 to 0xBF | 2 | `(b0 & 0x3F) << 8 \| b1` | same |
| 0xC0 to 0xDF | 4 | `(b0 & 0x1F) << 24 \| next 3 bytes` | same |
| 0xE0 to 0xFF | 5 | next 4 bytes as BE u32 ([py] accepts only 0xFF, [rs] any) | same |

| Name | Encoding | Src |
|---|---|---|
| `dd` | as above, 32-bit | [rs] `ida_reader.rs` |
| `dw` | 16-bit: same prefixes, 0xC0+ reads 2 more bytes | [rs] `ida_reader.rs`, V:np_u (`FF 54 00` = 0x5400) |
| `dq` / ea in IDA2 | two `dd`: low 32 bits, then high 32 bits | [py] [rs], V:np_u (`FF 40 00 10 08 01` = 0x140001008) |
| ea in IDA1 | one `dd` | [rs] |

## ID0: main netnodes

### Root Node (`NRoot Node`, id 0xFF..02)

The id is 0xFF000002 in kernel32-v7.5 but 0xFF000001 in IDA 5.0
(V:kernel32-v5.0), so find the node by its name.

| Key | Content | Src |
|---|---|---|
| V | input file path | V:np_u |
| A -1 | database version at creation (0x398 = 920) | [sdk nalt.hpp], V:np_u |
| A -2 | creation time (Unix) | [sdk nalt.hpp], V:np_u |
| A -5 | input file CRC32 | [sdk nalt.hpp] |
| A -6 | image base (0x140000000) | [sdk nalt.hpp], V:np_u |
| A -8 | input file size | [sdk nalt.hpp], V:np_u |
| S 1 | file format name ("Portable executable for AMD64 (PE)") | [sdk nalt.hpp], V:np_u |
| S 65, S 66 | C header include path, C predefined macros | [sdk nalt.hpp], V:np_u |
| S 1302 | input MD5 (16 bytes) | [sdk nalt.hpp], V:np_u |
| S 1303 | IDA version string ("9.3") | [sdk nalt.hpp], V:np_u |
| S 1305 | string encodings, length-prefixed | [sdk nalt.hpp], V:np_u |
| S 1349 | input SHA256 | [sdk nalt.hpp], V:np_u |
| S 0x41B994 | `idainfo`: starts with "IDA", processor name ("metapc"); layout changes per version, see [rs] `src/id0/root_info*` | V:np_u |

Packed `idainfo` (used when bit 0x40 of `$ upgrade 700` A 0 is set; [rs]
`id0/root_info.rs`, V:all 7.x and later samples): "IDA", u16 version, dd
processor name length + name, then dw genflags, dd lflags (0x2 32-bit flat, 0x4
64-bit, 0x20 big-endian), dd change count, dw file type, dw OS type, dw app
type, dw assembler, u8 special segment entry size, dd af, dd af2, then 17 ea
values (base, start ss, cs, ip, start ea, sp, main, min ea, max ea, original
min and max, low and high offset, max xref depth, private range start and
size, netdelta). After netdelta: 4 bytes (xref limits, xref flags), dw max
autogenerated name length, [unless `$ upgrade 700` bit 0x10000: dd length +
bytes + u8], u8 dummy names, dd, dd (demangler forms), 4 bytes, dw, dw, dd
output flags, 2 bytes, dw, 4 bytes, dd string type, dd string prefix length
(<= 16) + bytes, ea, ea, then the compiler record `cc`: u8 id (0x80 =
guessed), u8 cm, u8 sizeof int, bool, enum, u8 default alignment, u8 sizeof
short, long, long long, long double. IDA 9.3 `inf_get_cc_id` and
`inf_get_cc_cm` match these bytes (V:np_u VC, cm 0x51; ctdata 0x86 GNU
guessed, cm 0x73). See TIL "Sizes and compiler" for their effect. After `cc`:
dd new calling convention (only when version >= 920), dd abibits, dd appcall
options ([rs] `id0/root_info.rs`; SDK `ida.hpp` idainfo field order). These end
the record in all 36 packed samples (versions 700 to 920, V:all, RecordTests).
The length-prefixed field is absent in all of them (bit 0x10000 set).

### Range node value (V)

The range nodes `$ segs`, `$ funcs`, `$ fileregions`, `$ sourcefiles` and
`$ hidden_ranges` carry a V value: the node's own id (word, LE), dd entry size,
then zeros to 28 bytes (64-bit) or 20 bytes (32-bit). The entry size does not
depend on the content (V:kernel32-v7.5, V:kernel32-v7.6, I:tiny-u):

| Node | 64-bit | 32-bit |
|---|---|---|
| `$ segs` | 0xC0 | 0x68 |
| `$ funcs` | 0x90 | 0x78 |
| `$ fileregions` | 0x18 | 0x10 |
| `$ sourcefiles` | 0x18 | 0x10 |
| `$ hidden_ranges` | 0x30 | 0x28 |

Without the `$ segs` V record IDA 9.3 refuses the database with "can't find
range" (I:uc-id0-root-zeroed, where it lived on the zeroed root page).

### Functions (`N$ funcs`)

Supval per function, index = start address, value = packed record ([rs]
`id0/function.rs`, V:np_u first fields):

| Field | Encoding |
|---|---|
| start | ea |
| size (end - start) | ea |
| flags (low 16 bits) | dw |
| non-tail: frame node, frame size, saved regs size (dw), args size, then dw counts (points, regvars, labels, regargs), color + 1 (dd), tail count (dw), fpd (ea) | [rs] |
| tail chunk: owner as `start - value` (ea), dw, then dd if that dw is 0; the subtraction wraps at the word size for tails below their owner | [rs], V:kernel32-v5.0 to v7.5 (tail 0x6890159F of 0x689021A1) |
| optional full flags (dq); its low 16 bits equal the dw flags | [rs] |

Frame node: a stored frame equal to `start | 1 << (word bits - 8)` means the
function's own address ([rs] `id0/function.rs`); 8,337 of 90,223 non-tail
records in 52 samples (all but Devil4 x2, default.exe) store it, all with full
flags. Tail dw / dd pairs seen: dw 0 + dd 1 (23,625), dw 1 (33,947), dw 2 (73),
dw 3 (25), dw > 3 (16); the dw is the referer count in [rs] naming (refqty),
meaning of the dd unknown. Every `$ funcs` record of the 54 samples decodes to
exactly its length (V:all, RecordTests).

Function comments are on the `$ funcs` node itself: tag `C` (comment) and `R`
(repeatable), index = function start, value = NUL-terminated text ([pidb]
`idapython.py` get_func_cmt, V:func_comment "function comment" and "repeatable
function comment"). A value that starts with the u32 0x01020304 is not text: it
is that marker as a word, then a word with the id of a node whose `S` supvals
from index 0 are the comment lines, joined with `\n` ([rs] `id0/db.rs`
func_cmt; no sample has this form). [rs] reads the node id from the `$ funcs`
value at index `address + netdelta`, the code from the first value; they agree
when netdelta is 0.

Per-function data lives on the start address netnode: S 0x3000 function type
string (TIL encoding), S 0x3001 argument names (V:np_u `wWinMain`).

### Function edits

The calls below are [sdk] `funcs.hpp` and `frame.hpp`. Their stored changes were
observed by running the IDAPython equivalents on copies of np_u (V:np_u) and of
kernel32-v6.5 resaved by IDA 9.3 (V:k32up), then diffing the saved databases.
Except where noted, the library writes the same records and the IDA export of
its database equals the export of IDA's edited copy (V:np_u).

| Call | Stored changes |
|---|---|
| `add_func(start, end)` | `$ funcs` supval with frame node = own address, flags 0x4200 (NoReturnPending, PurgedOk), no points; ID1 FunctionStart; a `$ funcords` entry and a `$ dirtree/funcs` entry |
| `del_func(start)` | `$ funcs` supvals (comment and record), ID1 FunctionStart, S 0x1000 points and the stack variable operand types that refer to them, S 0x4000 to 0x7FFF (regvars, local labels, regargs), the S 0x10A000 frame with its member nodes and NAM entries, the per-function `$ vmm functions` and `$ toc` records, ignore_micro entries; the repeatable function comment moves to S 0x1 of the address node; tails with no other referer are deleted, a shared tail loses this referer |
| `set_func_end(start, end)` | `$ funcs` size and point count; a grow only changes the size, a shrink also drops S 0x1000 points past the new end and clears FF_SP_READY and FF_PROLOG_OK; the frame node and frame sizes stay |
| `set_func_flags(start, flags)` | `$ funcs` flags (the dw, and the dq when present); ID1 FunctionStart follows FF_FUNC |
| `append_func_tail`, `remove_func_tail`, `set_tail_owner` | tail records of `$ funcs` (referer list and owner); a tail used by one function is deleted with the last referer |

A shrink whose removed range contains a stack variable is more than a record
change. IDA drops the frame members the removed code referenced, rewrites
S 0x10A000 to the remaining `__saved_registers` and `__return_address` entries
(np_u 331 to 60 bytes), may reset the frame sizes (k32up 32 to 4 and saved regs
4 to 0; np_u keeps 208), clears FF_FRAME and sets FF_REANALYZE, and drops tails
that no longer fit and all stack points. That needs the stack analysis, so
`SetEnd` and `RemoveTail` refuse a shrink or tail removal that contains a stack
variable operand (ID1 nibble 0xB or S 0x25) instead of losing the frame data.

Databases saved before IDA 9.0 store the frame as a `$ F<ea>` node, and IDA 9.3
rewrites every `$ funcs` record into the new form when it loads and saves them:
a comment-only edit on kernel32-v6.5 changed all 4,218 records. Those edits are
refused on such databases, detected as a frame node value that is neither 0, the
no-frame value, nor `start | 1 << (bits - 8)`.

Two edits are not reproduced because they need the processor module.
`set_func_start` re-analyzes at the new start: the operand type nibbles change
(np_u 0x1400016D0 to 0x1400016D9) and the `$ vmm functions` records are
recomputed. The `set_frame_size` family rebuilds S 0x10A000 from the frame
layout.

### Segments (`N$ segs`, `N$ segstrings`)

`$ segs` supval per segment, index = start address ([rs] `id0/segment.rs`,
V:np_u first fields):

| Field | Encoding |
|---|---|
| start, size | ea, ea |
| name, class | ea each, string ids into `$ segstrings` |
| orgbase | ea |
| flags, align, combination, permissions, bitness, type | dd each |
| selector | ea |
| 16 default segment register values | ea each |
| color | dd |

All 16 register values and the color are present in every `$ segs` record of
the 54 samples, and each record decodes to exactly its length (V:all, RecordTests).

Name and class are string ids into `$ segstrings` (0 = none). Each `S` supval
of `$ segstrings` is a record: `dd` first id, `dd` end id (exclusive), then for
each id in order `dd` length + that many bytes ([rs] `id0/segment.rs`, V:np_u:
`S 0` = `01 0C 05 ".text" 04 "CODE" 05 "fothk" ...`, ids 1 to 11). Databases
without `$ segstrings` (V:kernel32-v5.0) use a node `0xFF..00 | id` whose name
is the string.

### Segment edits

Observed with the IDAPython calls on copies of np_u (IDA 9.3, runs
ida-validate/t15/seg1, seg2, seg3), diffing the saved databases. The library
writes the same records for the attribute edits.

| Call | Stored changes |
|---|---|
| `set_segm_name` | the name string is rewritten in place at its id in `$ segstrings` S 0 (`05 "fothk"` to `06 "fothk2"`); the `$ segs` record keeps the id |
| `set_segm_class` | a new string is appended (end id 0x0C to 0x0D), the record gets its id; an existing string's id is reused (seen for `segadd`) |
| `update_segm` with perm, align, comb or color | only the `$ segs` record; color is stored as value + 1 |
| `set_defsr(seg, reg, value)` | only the `$ segs` record; register values are stored as value + 1 (0x2B as 0x2C), 0 meaning none |

Renaming a segment whose name string another segment also uses (np_u has two
`.rdata` and two `.idata` segments on one id each) was not observed and is
refused. A class string is appended only when `$ segstrings` has no freed
(empty) slot; IDA reuses freed slots in an order kept in its session (I:np_u-seg
e12: after freeing ids 0x0D and 0x0E, the next class got 0x0D and the name 0x0E),
so the library refuses to add a string then.

#### Segment register ranges (`N$ srareas`)

Node `$ srareas` keeps the segment register ranges (sdk `segregs.hpp`
sreg_range_t). One supval per range, tag `'a'` + register number, index = range
start; the value is `ea start, ea size, ea value, dd tag`, tag 3 = SR_auto
(V:np_u: `a 0x140037000` = `FF40037000 01 A000 00 00 00 03`, start 0x140037000,
size 0x2000, value 0, tag 3). np_u (metapc) has tags a to f, one range per
segment and register except `d` (ds) of `.text`, split at 0x1400019C0. The value
is the segment record's stored default register value for that register
(HEADER `d` = 8, its record register 3 = 8) (V:np_u, I:np_u-seg).

#### Structure edits

Observed with the IDAPython calls on copies of np_u and np_u-seg (np_u plus a
segment NEWSEG 0x140040000-0x140042000 with data items, made by IDA; runs
ida-validate/t15/s2 e1 to e13), diffing the saved databases. The library writes
the same ID0 records and ID1 words; all runs give export=same in validate.sh.

| Call | Stored changes |
|---|---|
| `set_segm_end`, shrink | record size, `$ srareas` sizes; every item overlapping the removed range is undefined whole, as `del_items` does (I:np_u e7: the align item 0x140000340 crossing the new end becomes 0x100 words and loses its A 0x11 record); the ID1 range is kept, flag words outside the segment stay |
| `set_segm_end`, grow into free space | record size, `$ srareas` sizes, the ID1 range grows with zero words (I:np_u-seg e5: 0x140040000-0x140043000), idainfo max_ea grows |
| `set_segm_start` | record and `$ srareas` re-keyed to the new start (old keys deleted); a shrink undefines the items over the vacated range (I:e2); a grow extends the ID1 range at the front, the words keep their addresses (I:e6) |
| `set_segm_addressing` | record bitness; every item of the segment is undefined (I:e4) |
| `del_segm(ea, 0)` | record and the segment's `$ srareas` records deleted; items undefined; the ID1 range is kept; name and class strings no other segment uses become empty, and empty strings at the end of `$ segstrings` are dropped (I:e3, e11: end id back to 0x0C; e10: freed id 0x0C in the middle stays as length 0) |
| `add_segm(0, start, end, name, class, 0)` on metapc | record: name and class reused when the string exists (`.rdata`, CODE), else appended name first; orgbase 0, flags 0, align 1 (saRelByte), combination 2 (scPub), selector 0, bitness 1 by default (32-bit on np_u), 16 registers with only register 3 (ds) = 1 (selector + 1), color default; type from the class: CODE 2, DATA and CONST 3, BSS 9, XTRN 1, others 0 (I:e10). `$ srareas` a to f with that register value and tag 3. ID1: a range ending at start grows (e8), else a new range; ranges are laid out again in address order from 0x2000 (e13: a range below the others moves them up by its size). idainfo min_ea and max_ea widen; they never shrink on delete or shrink (I:e3, e7) |

IDA also records the changed range in two unnamed nodes (0xFF..43 and 0xFF..4A
on np_u, A records keyed by the range end holding start + 1), the auto-analysis
queues; their ids are not found from any name or record, so the library does not
write them (the edited database then has no analysis pending for the range).

Refused, because IDA changes data the library does not maintain the same way:
- ranges that leave a segment (shrink, delete, start moved up) or change
  bitness and hold names, comments, xrefs or any other address node record but
  A 0x11 of an align item: IDA deletes them and the xrefs on the other side
  (I:seg1, seg2 .pdata, seg3 .rdata delete); also function chunks and entry
  points in the range;
- segments with ID2 flags (IDA rewrites the ID2 range lists, I:seg1);
- more than one register range of a tag in the segment (not observed);
- growth into a range that is partly in ID1, or that joins two ID1 ranges;
- STACK segments (IDA drops the name and sets combination 5, I:e10), other
  processors than metapc (the ds value comes from the processor), freed string
  slots, and the `Va*` ID1 form for new ranges.

### Names and comments

| Data | Where | Src |
|---|---|---|
| Name list | NAM section (sorted addresses) | [rs] `nam.rs`, V:Devil4 |
| Name of an address | `N` tag on the address node; `N<name>` maps back to the address | [sdk], V:np_u |
| Comment | S 0 on the address node | [idbutil] [sdk nalt.hpp] |
| Repeatable comment | S 1 | same |
| Anterior / posterior lines | S 1000+n / S 2000+n | same |
| Additional flags (aflags) | A 8 | [sdk nalt.hpp], V:np_u |
| Type of an address | S 0x3000 type string, S 0x3001 field names | [sdk nalt.hpp], V:np_u |

Comments, repeatable comments, extra lines and function comments are stored
with a trailing NUL; function comments keep `\n` inside one value (I:np_u, IDA
`set_cmt`, `update_extra_cmt`, `set_func_cmt` then save).

Name and comment state across sections (V:all 54 for the invariants, I:np_u for
what IDA 9.3 writes on `set_name`, `set_cmt`, `update_extra_cmt`; the edited ID1,
NAM, ID2 and every name/comment record equal idbparser's typed edits byte for byte):

| Fact | Src |
|---|---|
| FF_COMM (0x800) is set exactly when S 0 or S 1 exists; FF_LINE (0x2000) exactly when an S 1000+n or 2000+n line exists | V:all 9 samples/, I:np_u |
| NAM lists the names shown in IDA's names list. Names set with SN_NOLIST have the `N` records but no NAM entry (np_u `ADVAPI32.dll_dint`, Devil4 import stubs); renaming one with `set_name` adds it to NAM | V:np_u, Devil4, I:np_u |
| FF_NAME (0x4000) is set on every address with a name; a few addresses have it without one (local names, aflags 0x4000) | V:all, [sdk nalt.hpp] AFL_LNAME |
| Set name: FF_NAME set, FF_LABL (0x8000) cleared. Delete name: FF_NAME cleared, FF_LABL set when the address has xrefs (0x1000) or starts a function, else cleared | I:np_u (dummy, plain data, plain code, function without xrefs, data without xrefs) |
| FF_REF implies FF_LABL on heads without a name (exceptions only in kernel32 v5-v7.6, default.exe, SLUS: 1 to 85 each) | V:all 54 |
| Long names get id = highest + 1 (np_u: 2), `N` value `00` + BE id, blob at `S id*256` of node 0xFF..00 | I:np_u |
| No aflags change on rename/delete | I:np_u |
| `$ dirtree/names` (names folder tree, see Folder trees) is not synced with NAM by IDA on load (stale entries show as empty paths, new names are missing), but rebuilt from the names, without user folders, when the node is missing. `set_name` links the address into the root folder, also when another folder already holds it (then it is in both); deleting a name unlinks it from its folder when IDA saves (see Folder trees), and the folder stays even when empty | I:np_u, I:np_u-dt, I:k75-dt |

Text encoding: comment strings are UTF-8 in databases with idainfo version 700
and later. Older databases store them in the OEM code page of the machine that
wrote them; IDA 9.3 shows byte 0xCD of kernel32-v5.0 (idainfo 480) comment
0x68941790 as U+2550, the CP437 mapping (V:kernel32-v5.0).

### Entry points (`N$ entry points`)

| Key | Content | Src |
|---|---|---|
| A key | address + 1 (LE word); key = export ordinal, or the address when the entry has no ordinal | [pidb] `analysis.py`, [rs] `id0/db.rs`, V:np_u (`A 0x1400019C0` = 0x1400019C1) |
| S key | entry name, NUL-terminated | same, V:np_u (`wWinMainCRTStartup`) |
| F key | forwarded symbol name, no NUL | [rs] `id0/db.rs`, V:kernel32-v6.95 to v7.6 |
| A -1 | entry count | V:np_u (1) |
| I n | key (ordinal, or address when the entry has no ordinal) of the n-th entry, n from 1 to A -1, LE word | [rs] `id0/function.rs` (`I` tag), V:np_u (`I 1` = 0x1400019C0, the address key), V:kernel32-v5.0 (`I` values are the ordinal keys) |

### Imports (`N$ imports`)

| Key | Content | Src |
|---|---|---|
| A i | id of the module node of module i, i from 0 | [pidb] `analysis.py`, V:np_u (`A 0` = 0xFF0000000000004B, the GDI32 node) |
| S i | module name | [py] `idbtool.py`, V:np_u (GDI32) |
| A -1 | module count | V:np_u (56), V:kernel32-v5.0 (48); absent when there are no modules |

Module node: `S address` = name for an import by name, `A ordinal` = address for
an import by ordinal ([py] `idbtool.py`, V:np_u imports by name). [py] says the
list value is the node id + 1; on np_u it is the node id itself, and the code
uses it as is.

Other netnodes seen in [rs]: `$ fileregions`, `$ segregs`, `$ patches`,
`$ dirtree/*` (9.x folder trees).

### Folder trees (`N$ dirtree/*`)

IDA 7.5+ keeps the folders of its list views (`names`, `funcs`, `imports`,
`tinfos`, `structs`, `enums`, `bpts`, `bookmarks_*`) in one node per view
([sdk dirtree.hpp] names the views; the layout below is observed). Folder i is
a blob on `S i * 0x10000`; folder 0 is the root (V:np_u-dt, made by IDA 9.3
`dirtree_t.mkdir` and `rename` on an np_u copy: `/A` at `S 0x10000`, `/A/B`
at `S 0x20000`, `/C` at `S 0x30000`). A record longer than 1024 bytes
continues on the next supval indexes (`S i * 0x10000 + 1`, ...), as any blob.

An "ea" below is a `dd` in 32-bit (`IDA1`) databases and a `dq` (two `dd`) in
`IDA2` ones, also for 32-bit processors (V:kernel32-v7.6.idb, FlawedGrace.idb;
V:ctdata). Entry values add up modulo 2^32 or 2^64. The record has two forms,
told apart by the first byte ([rs] `id0/dirtree.rs` reads both).

Version 1 (IDA 7.6 on; V:kernel32-v7.6.idb, Devil4, np_u-dt):

| Field | Encoding |
|---|---|
| version | u8, 1 |
| name | bytes + NUL; empty for the root |
| parent | ea, folder index (0 for the root and its children) |
| flags | dd, 0 or 4 (see below) |
| count | dd, number of entries |
| entries | count ea deltas: entry value = previous value + delta, starting from 0. A value is a folder index for a subfolder, an inode otherwise (the address for `names` and `funcs`, the ordinal for `tinfos`) |
| runs | dd run lengths alternating subfolders and inodes, subfolders first, until they add up to count; a single `00` when count is 0 |

Version 0 (IDA 7.5 and older, database version 700; V:kernel32-v7.5.i64,
kernel32-v7.5.idb, default.exe, FlawedGrace, ComRAT-Orchestrator):

| Field | Encoding |
|---|---|
| version | u8, 0 |
| name | bytes + NUL |
| parent | ea |
| flags | u8, 0 in every sample |
| groups | to the end of the record: dd count, then count ea values, the first absolute and the rest deltas from the previous one; groups alternate subfolders and inodes, subfolders first. Every sample has exactly two groups, also when both are empty (`00 00 00 00 00 00` in a 32-bit database) |

Flags bit 2 (4) marks a folder kept in ascending inode order: every folder
with it has ascending inodes, and IDA inserts a new inode before the first
larger one (V:all samples; I:np_u, np_u-dt). Folders without it (all version 0
records, IDA 7.6 to 8.x trees: kernel32-v7.6, Devil4, gcc, madame) are in
insertion order, and IDA 9.3 appends a new inode at the end (I:kernel32-v7.5,
kernel32-v7.6 t1 e3, k75-dt e5; also the types it converts from `$ structs`
on load). IDA 9.3 starts new trees with flag 4 (np_u, ctdata).

IDA 9.3 rewrites only the folders whose entries changed, in version 1 form
with the flags kept; unchanged folders keep their stored bytes, version 0
included (I:kernel32-v7.5.i64 t1 save and e1: root of `funcs` and `names` 0 ->
1, flags 0; `/pdb` in `tinfos` stays version 0). A deleted name or function
leaves its folder only when IDA saves: one deleted and created again in the
same session keeps its folder and position, and since `set_name`/`add_func`
link the inode into the root when the root does not hold it, it is then in
both its folder and the root (I:k75-dt e5; kernel32-v7.5 e2 leaves the
records unchanged). The library does the same within one `IdbFile` (record
bytes equal to IDA's for kernel32-v7.5 e1 to e3 and k75-dt e4, e5).

All records of the samples re-encode to the same bytes with shortest-form
packed integers (V:all samples).

### Address nodes

Indexes on an address node (node id = address + netdelta), named in [sdk
nalt.hpp] (`NALT_*` altvals, `NSUP_*` supvals). "Seen" marks indexes present
in the 54 samples (V:all, netnode sweep).

| Tag, index | SDK name | Content | Seen |
|---|---|---|---|
| A 1 | NALT_SWITCH | switch idiom address | yes |
| A 2 | (NALT_OBASE1, commented out in the SDK) | | yes |
| A 3 | NALT_STRUCT | struct id | yes |
| A 8 | NALT_AFLAGS | additional flags | yes |
| A 9 | NALT_LINNUM | source line number | yes |
| A 10 | NALT_ABSBASE | absolute segment location | |
| A 11, 12 | NALT_ENUM0, NALT_ENUM1 | enum id of operand 1, 2 | yes |
| A 15 | NALT_PURGE | bytes purged by an indirect call | yes |
| A 16 | NALT_STRTYPE | string type | yes |
| A 17 | NALT_ALIGN | alignment of an align item | yes |
| A 20 | NALT_COLOR | background color | yes |
| A -1, -2 | NALT_WIDE, NALT_ENUM | 16-bit byte value; reserved | |
| S 0, 1 | NSUP_CMT, NSUP_REPCMT | comment, repeatable comment | yes |
| S 2, 3, 7, 18 to 20, 31, 32 | NSUP_FOP1 to NSUP_FOP8 | forced operands | |
| S 4 | NSUP_JINFO | jump table info | yes |
| S 5 | NSUP_ARRAY | array parameters | yes |
| S 8 | NSUP_SWITCH | switch information | yes |
| S 9 to 11, 21 to 23, 33, 34 | NSUP_REF0 to NSUP_REF7 | complex reference of operand n | 9 to 11 |
| S 12 to 14, 24 to 26, 35, 36 | NSUP_OREF0 to NSUP_OREF7 | outer complex reference | |
| S 15, 16 | NSUP_STROFF0, NSUP_STROFF1 | struct offset path | yes |
| S 17 | NSUP_SEGTRANS | segment translations | |
| S 27 | NSUP_XREFPOS | saved xref window position | yes |
| S 28 | NSUP_CUSTDT | custom data type id | yes |
| S 29 | NSUP_GROUPS | selector list of a group segment | |
| S 30 | NSUP_ARGEAS | call argument instructions | yes |
| S 37 | NSUP_EX_FLAGS | extended flags | yes |
| S 1000+n, 2000+n | (lines.hpp E_PREV, E_NEXT) | anterior / posterior lines | yes |
| S 0x1000+ | NSUP_POINTS | stack pointer change points | yes |
| S 0x2000+ | NSUP_MANUAL | manual instruction | |
| S 0x3000+ | NSUP_TYPEINFO | type string, field names | yes |
| S 0x4000+ | NSUP_REGVAR | register variables | yes |
| S 0x5000+ | NSUP_LLABEL | local labels | yes |
| S 0x6000+ | NSUP_REGARG | register argument descriptions | yes |
| S 0x7000+ | NSUP_FTAILS | function tails or tail referers | yes |
| S 0x8000+ | NSUP_GROUP | graph group information | |
| S 0x9000+ | NSUP_OPTYPES | operand types (0x100000 indexes) | yes |
| S 0x109000+ | NSUP_ORIGFMD | function metadata before Lumina | yes |
| S 0x10A000+ | NSUP_FRAME | function frame type (0x10000 indexes) | yes |
| X, x, D, d | NALT_CREF_TO, NALT_CREF_FROM, NALT_DREF_TO, NALT_DREF_FROM | xrefs, see netnode keys | yes |
| g, p, l | NSUP_GR_INFO, NALT_GR_LAYX, NSUP_GR_LAYT | graph group info and layouts | g, p |
| N | | name | yes |

#### Address types

The type of a function or data item is on its address node: supval 0x3000 + 2n holds the type
string and 0x3001 + 2n the field names (n = 0, 1, ... while the index exists); the chunks of each
stream are joined in order ([rs] `addr_info.rs`). Both streams end with a NUL byte, which is not part
of the type string (V:main-db, np_u). Field names are p_strings as in a TIL entry; there are no
field comments. Ordinal references (`#` + de) name local types of the database TIL. All 40,649
typed addresses of main-db and the typed addresses of every sample have one chunk per stream
(V:all).

#### Switch information

Supval 8 (NSUP_SWITCH) on the indirect jump holds `switch_info_t` ([sdk nalt.hpp] for the field
names and meanings) as packed integers (see Packed integers; "ea" is dq in IDA2, dd in IDA1)
(V:main-db 2,496 switches and V:np_u-loc 4 switches against IDA's `get_switch_info`; I:np_u-loc
for which fields `set_switch_info` stores):

| Field | Encoding | Notes |
|---|---|---|
| flags | dd | SWI_* bits; 0x800000 (SWI_VERSION) means the version 2 fields follow |
| ncases | dw | `FF 7F FF` = 0x7FFF |
| jumps | ea | jump table address |
| values / lowcase | ea | value table if SWI_SPARSE, else the lowest case |
| defjump | ea | BADADDR (all ones) when there is no default |
| startea | ea | first instruction of the idiom; BADADDR possible |
| jcases | dd | jump table entries of an indirect switch |
| ind_lowcase | ea | signed |
| elbase | ea | IDA stores 0 when SWI_ELBASE is clear, whatever the field held |
| regnum | dd | -1 is `FF FF FF FF FF` |
| regdtype | byte | values seen 0, 2, 3, 7; a dd reads the same for them |
| custom | ea | |
| version | dd | only with SWI_VERSION; 2 in every sample |
| expr_ea | ea | stored + 1, so BADADDR is `00 00` |
| marks | dd n, then n ea | each mark as the difference from the previous one, the first from startea (wrapping) |

A switch without SWI_VERSION ends after custom; IDA reports it as version 2 with SWI_VERSION set
and expr_ea BADADDR (I:np_u-loc). Element sizes come from the flags as in [sdk nalt.hpp]
`get_jtable_element_size` (J32/JSIZE: none 2, J32 4, JSIZE 1, both 8) and the shift from bits
7-8. main-db jump 0x2AF8: flags 0x841300, 0x59 cases, table 0x1535C70, 2-byte elements, shift 2,
lowcase 2, default 0x336C, elbase 0x2AFC, register 137 (X8).

### Netnode kinds

The 54 samples hold 166 named netnode kinds (`$ ` names) besides Root Node,
address nodes and unnamed internal nodes (V:all, netnode sweep). Kinds in
every sample: `$ funcs`, `$ segs`, `$ entry points`, `$ imports`,
`$ fileregions`, `$ fixups`, `$ patches`, `$ funcords`, `$ libfuncs`,
`$ loader name`, `$ nmSerEA`, `$ nmSerN`, `$ nullsubs`, `$ signature names`,
`$ sourcefiles`, `$ Auto`, `$ Auto ready`, `$ auto type callees`,
`$ ignore micro`. Common but not universal: `$ structs`, `$ enums`,
`$ Structures`, `$ Enums` and `$ F<ea>` frames (IDA 8 and older), `$ dirtree/*`,
`$ segstrings`, `$ PE header`, `$ idpflags`, `$ tryblks`,
`$ eh info`, `$ hidden_ranges`, `$ srareas`, `$ upgrade 700`, `$ hexrays`,
debugger nodes, and UI state (`$ IDA View-*`, `$ Hex View-*`,
`$ Pseudocode-*`, `$ chooser\*`, `$ desktops`, `$ curlocs`). Unnamed internal
nodes use tags A D E F H K M N R S V X a c d f g i l m n s u v. Non-node keys:
`$ MAX LINK`, `$ MAX NODE` (all samples), `$ NET DESC` (43 samples), and the
`N` name keys.

### Types

IDA 5.x to 8.x stored structs and enums in `$ structs` / `$ enums` netnodes
([idbutil] [pidb]). IDA 9 keeps them only as local types in the TIL section
([rs]). The TIL section uses the format below. IDA 9 names a tid node `$$ name`
for each local type and member (see Local type edits).

## ID1: flags per address

### `VA*` form (IDA 6.5+)

| Off | Size | Field | Src |
|---|---|---|---|
| 0x00 | 4 | `VA*\0` | [rs] `id1.rs`, V:np_u |
| 0x04 | u32 | 3 | V:np_u |
| 0x08 | u32 | range count | [rs], V:np_u (2), gta3 (1) |
| 0x0C | u32 | 0x800 | V:np_u |
| 0x10 | u32 | page count including the header page | V:Devil4 |
| 0x14 | count x (word start, word end) | address ranges | [rs], V:np_u |

The rest of page 0 (0x2000 bytes) is zero. From 0x2000, each range in order
stores `end - start` u32 flag words, back to back ([rs], V:np_u, Devil4).
The section is exactly `page count` x 0x2000 bytes, u32 0x04 is 3 and u32 0x0C
is 0x800, and the bytes after the last flag word are zero, in every `VA*`
sample (V:all 49, SectionLayoutTests).
Words are 8 bytes in `IDA2` files even for 32-bit targets (V:gta3).
The page count is the data end (last flag word, at least 0x2000) rounded up to
a page, and ranges are stored in offset order, in both forms (V:all 54,
SectionEncoderTests).

### `Va0` to `Va4` form (older)

| Field | Src |
|---|---|
| magic (4) | V:kernel32-v6.3 |
| u16 range count, u16 page count | [rs], V:kernel32-v6.3 |
| range count x (word start, word end, word section offset of the flags) | [rs], V:kernel32-v5.0 |

`Va4` appears in header v1, v4 and v5 files (V:kernel32 series). The section
is `page count` x 0x2000 bytes and the header page is zero after the range table
(V:kernel32-v5.0, v6.3, v6.4). The page that holds the end of the last range
is filled to its end with flag words for the following addresses (non-zero:
kernel32-v5.0 range 0x689DD000-0x689DE230 ends at section offset 0x3748C0,
2,757 of the 5,952 bytes up to 0x376000 are non-zero, words like 0x1ED with
the has-value bit); the gap after an earlier range up to the next range's page
is zero (V:kernel32-v5.0 0x36EB80-0x370000). A writer copies those bytes.

### Flag word

IDA 9.3 `get_flags` returns the word without the byte value and has-value bit;
`get_full_flags` returns the stored word, so the ground truth uses it
(observed with the IDAPython API on np_u).

| Bits | Meaning | Src |
|---|---|---|
| 0x000000FF | byte value | [sdk bytes.hpp] |
| 0x00000100 | byte has a value (FF_IVL) | same |
| 0x00000600 | class: 0 unknown, 0x200 tail, 0x400 data, 0x600 code | same |
| 0x00000800 | has comment | same |
| 0x00001000 | has xrefs | same |
| 0x00002000 | has extra lines | same |
| 0x00004000 | has name | same |
| 0x00008000 | has dummy name | same |
| 0x00010000 | flow from previous instruction | same |
| 0x00020000 | inverted operand sign | same |
| 0x00040000 | bitwise negated operand | same |
| 0x00F00000 | operand 0 type | same |
| 0x0F000000 | operand 1 type | same |
| 0xF0000000 | data: data type; code: 0x10000000 function start, 0x40000000 immediate, 0x80000000 jump table | same |

Operand types: 0 void, 1 hex, 2 decimal, 3 char, 4 segment, 5 offset, 6
binary, 7 octal, 8 enum, 9 forced, 0xA struct offset, 0xB stack var, 0xC
float, 0xD custom ([sdk bytes.hpp]).

Data types (top nibble): 0 byte, 1 word, 2 dword, 3 qword, 4 tbyte, 5 string,
6 struct, 7 oword, 8 float, 9 double, 0xA packed real, 0xB align, 0xD custom,
0xE yword, 0xF zword ([sdk bytes.hpp]).

IDA 9 `flags64_t` operand types 2 and up are not in ID1 ([rs]).

In a tail word (class 0x200) bits 20-31 are a hop toward the head instead of
operand and data types (V:np_u, IDA 9.3 runs ida-validate/t15/tails1 and items3,
items created on copies of np_u). At an odd address the hop is the distance back
to the head. At an even address it is the distance forward to the start of the
next element whose bytes differ from the element holding the address, stopping
at the last element; inside the last element it is the distance to the item
end. An instruction is one element. Examples (IDA 9.3 `create_data`): 16 zero
bytes at 0x140039100 store 1 D 3 B 5 9 7 7 9 5 B 3 D 1 F; the bytes
`00 00 00 00 00 00 40 00 00 42 00 00 50 61 67 65` at 0x14002E849 store
5 2 3 4 1 6 2 8 1 A 1 C 1 E 1; a 7-byte instruction at 0x14000100B stores
6 2 4 4 2 6. Items in np_u that IDA built in several steps keep older hops
(qword arrays hop to each element end), so a reader follows hops in either
direction and a writer only reproduces new items.

### Item edits

Observed with the IDAPython calls on copies of np_u (IDA 9.3, runs
ida-validate/t15/flags1, tails1, items2, items3), diffing the saved databases.
The library writes the same ID1 words; IDA also updates the root node's save
counters and the S 0x41B994 blob on every save.

| Call | Stored changes |
|---|---|
| `del_items(ea, DELIT_SIMPLE, n)` | every item overlapping [ea, ea+n), whole: class and bits 20-31 cleared, value, comment, xref, name and flow bits kept (0x41010748 to 0x00010148, 0x30004500 to 0x00004100); the instruction after an undefined instruction loses its flow bit (0x00010748 to 0x00000748) |
| `create_data(ea, type, size)` on unexplored bytes | head: class data, top nibble the type, bits 20-27 and flow cleared (0x00000100 to 0x10000500 for words); tails: class tail and the hop above |
| `op_hex`, `op_dec`, `op_oct`, `op_bin`, `op_chr`, `op_flt` on operand 0 or 1 | the operand nibble only (0x0000B5CC to 0x0210B5CC); operands 2 and up are written to the S 37 nibbles as read, not observed in an IDA run |

Other edits change records the library does not maintain, so they are refused:
- `create_data` over existing items keeps some of their hops; IDA's result
  depends on the old words, so the range must be unexplored (undefine first;
  IDA's undefine then create gives the words above).
- Undefining code in a function also changes its stack points, deletes the
  function when it is the start, and drops comments and S 30 records
  (tails1: 0x14000107D lost S 0 and A 8).
- Items with outgoing xrefs (`x`, `d`), reference info (S 9 to 11), struct,
  string, align or custom types, offset, enum, struct offset or stack variable
  operands: IDA deletes the xrefs and clears the has-xref bit on targets
  (flags1: 0x14000108E 0x000095CC to 0x000005CC), and `op_plain_offset` adds an
  S 9 refinfo record, xrefs both ways and a has-xref bit.
- `create_insn` needs the processor module (length, flow, operands, xrefs) and
  queues analysis records (unnamed nodes, A records keyed by address).
- Addresses outside the ID1 ranges (ID2 items).

## NAM: named addresses

| Field | `VA*` form | `Va*` form | Src |
|---|---|---|---|
| magic | `VA*\0` | `Va4\0` etc. | [rs] `nam.rs`, V:Devil4, kernel32-v5.0 |
| | u32 3 | u16 1 | [rs] |
| | u32 non-empty (0 or 1) | | [rs] |
| | u32 0x800 | | V:Devil4 |
| page count | word | word | [rs] |
| | u32 0 | u16 0 | [rs] |
| count | word | word | [rs] |
| page size | 0x2000 (implied) | u32 | [rs] |

From page 1 (offset = page size): a sorted array of words, the addresses that
have names. The section is exactly `page count` x page size bytes; the header
page after `count` (after the page size in `Va*`) and the bytes after the last
word are zero; `non-empty` is 1 exactly when there are names (V:all 54,
SectionLayoutTests). In `IDA2` files `count` is twice the number of names ([rs], V:Devil4
42,459 names fit 43 pages). In `IDA1` files `count` is the number of names
(V:kernel32-v5.0, kernel32-v6.3 .idb). The names themselves are in ID0.
The page count is 1 + the pages the address array needs, also with no names
(V:all 54, SectionEncoderTests).

## ID2: sparse flags

Holds flags for addresses outside the ID1 ranges ([rs] `id2.rs`).

| Field | Src |
|---|---|
| magic `IDAS\x1D\xA5\x55\x55\x00` (9 bytes) | [rs], V:all |
| range list 1, range list 2: `dd count`, then count x (ea start delta, ea length); start = running address + delta, end = start + length; the running address starts at 0 for each list and moves to each range's end | [rs] `id2.rs` read_ranges, V:np_u, Devil4 |
| entries until the address is all ones: ea delta (running address += delta), then `dd flags` (ID1 flag word) and ea length | [rs], V:np_u, Devil4, default.exe |

An entry of length n > 0 is an item head covering n addresses. Addresses inside
it have their own entries (tail flags, length 0) only where a byte value exists;
IDA reports the others as tail without a value, flag word 0x200 (V:np_u
0x140034DC0 len 0x4D0, entries stop at 0x140035000; IDA 9.3 `get_full_flags`
0x200 at 0x140035034. Same on m507dll, gta3).

An entry of length 0 with the tail class is not an item: it only says the
address has its own flag word, so it is not covered by the item before it. Every
other entry is an item that runs to the next entry, or, for the last one, to the
end of the section: an item of length n ends at start + n, and so does an entry
whose length reaches past the next address (V:np_u, the last entry, a 4-byte head
at 0x1400366E0, ends at 0x140037000, the address of the entry after it). IDA
built np_u with the same rule: the IDA 9.3 run that created a 16-byte item at
0x1400390F8 (ida-validate/t15/flags1) ends it at 0x140039108, so it reports the
next item there; the 0x920-byte head at 0x1400366E0 ends at 0x140037000, the
address of the entry after it.

Every sample section parses to exactly its stored size, terminator included
(V:all 54, SectionLayoutTests). Range list 1 is the segment space outside the
ID1 ranges: on I:tiny-u it holds 0x4041-0x4049 and 0x4050-0x4078, the parts of
`.bss`, `.prgend` and `extern` that ID1 does not cover, and list 2 is empty. With
list 1 dropped, IDA 9.3 logs "DATABASE IS CORRUPTED: missed ranges 4041..4049,
4050..4078, fixing them" (I:uc-id2-range-garbage). Purpose of list 2 is unknown.

## TIL

Same format for standalone `.til` files and the IDB TIL section ([rs]
`til/section.rs`).

### Header

| Field | Src |
|---|---|
| `IDATIL` (6) | [rs], V:all |
| u32 format: 0x10 (IDA 5.0), 0x11 (6.3, 6.4), 0x12 (6.5 to 9.3). Values up to 0xF are the flags themselves and no flags field follows | [rs], V:kernel32 series, np_u |
| u32 flags (format >= 0x10) | [rs] |
| u8 length + description ("Local type definitions"); the length may count a trailing NUL | [rs], V:np_u, ntapi64_win10 |
| u8 length + dependencies (comma separated base TILs) | [rs], V:np_u |
| u8 compiler: low 4 bits id (1 VC, 2 Borland, 3 Watcom, 6 GNU, 7 VisualAge, 8 Delphi), 0x80 = guessed | [sdk typeinf.hpp] |
| u8 cm: bits 0-1 pointer size (1: 8 bytes if sizeof int > 2, else 1; 2: 2 bytes; 3: 4 bytes), 2-3 memory model, 4-7 calling convention | [sdk typeinf.hpp] |
| u8 sizeof int, u8 sizeof bool, u8 sizeof enum | [rs] |
| u8 default alignment: 0 default, else `1 << (n - 1)` | [rs] |
| if flag 0x4: u8 sizeof short, long, long long | [rs] |
| if flag 0x100: u8 sizeof long double | [rs] |

| Flag | Name | Meaning |
|---|---|---|
| 0x001 | TIL_ZIP | buckets are zlib compressed |
| 0x002 | TIL_MAC | macro bucket present |
| 0x004 | TIL_ESI | extended sizeof fields |
| 0x008 | TIL_UNI | universal |
| 0x010 | TIL_ORD | next-ordinal field present |
| 0x020 | TIL_ALI | ordinal alias table present |
| 0x040 | TIL_MOD | modified |
| 0x080 | TIL_STM | extra streams follow (layout unknown) |
| 0x100 | TIL_SLD | sizeof long double present |

Flags from [sdk typeinf.hpp] [rs]. IDB local types use 0x12 (MAC, ORD); stock
`gnuunx.til` uses 0x3 (ZIP, MAC) (V:np_u, stock til).

### Body

| Part | Src |
|---|---|
| symbol bucket | [rs] |
| if ORD: u32 next ordinal | [rs], V:np_u |
| if ALI and next ordinal != 0: (u32 source, u32 target) pairs, ended by u32 0xFFFFFFFF | [rs] |
| type bucket | [rs] |
| if MAC: macro bucket | [rs] |
| if STM: extra streams (not parsed) | [rs] |

Bucket: u32 entry count, u32 data length (uncompressed). With TIL_ZIP and a
non-empty bucket, a u32 compressed length and a zlib stream follow; otherwise
`data length` bytes of entries ([rs], V:mssdk64 zipped, 3dpinball plain).
IDB TIL sections are never zipped (V:all samples).

Type or symbol entry ([rs] `til.rs`, V:np_u, default.exe, 3dpinball):

| Field | Notes |
|---|---|
| u32 flags | 0x7FFFFFFF or 0xFFFFFFFF; bit 31 means a u64 ordinal (format >= 0x12). 0x7FFFFFFE: u32 length and that many bytes follow instead of the fields below ([rs] `ida_reader.rs`; no sample, none in the 54 database TILs and 129 IDA 9.3 stock TILs) |
| C string | name |
| u32 or u64 | ordinal |
| C string | type string (`type_t[]`) |
| C string | comment |
| C string | field names: sequence of dt-length strings |
| C string | field comments, same form |
| u8 | storage class (0 unknown, 1 typedef, 2 extern, 3 static, 4 register, 5 auto, 6 friend, 7 virtual) |

The type bucket of a database TIL is not sorted by name: entries follow
ordinal order, except that a type is stored after the types it refers to
(V:np_u stores `_GUID` (2) before `GUID` (1), `DWORD` (5) before
`_tagpropertykey` (4); every sample with more than 8 types breaks both name
and ordinal order). New types
are appended in ordinal order, whatever their names (I:ctdata-types: `zz`, `Zy`,
`_x`, `Äx`, `中x`, ... stored as created). Stock TILs are sorted by name as
unsigned bytes, case-sensitive, which here equals ordinal order (V:mssdk64_win10
91,951 types, gnulnx_x64). IDA does not need any order: the np_u and ctdata-types
buckets stored in reverse load with the same types and name lookups
(`get_type_ordinal`) (I:np_u, ctdata-types). A byte-wise name lookup needs its
own sorted index.

Macro entry ([rs]): C string name, u16 flags (bit 8 has parameters, low byte
parameter count), C string value. Value bytes >= 0x80 are parameter references
(index = byte & 0x7F).

### Type string

First byte (`type_t`) ([sdk typeinf.hpp] [rs] `til/flag.rs`):

| Bits | Meaning |
|---|---|
| 0-3 | base type: 0 unknown, 1 void, 2 int8, 3 int16, 4 int32, 5 int64, 6 int128, 7 int, 8 bool, 9 float, 0xA pointer, 0xB array, 0xC function, 0xD complex, 0xE bitfield, 0xF reserved |
| 4-5 | flags, meaning per base type (below) |
| 6 | const |
| 7 | volatile |

| Base | Flags 0, 1, 2, 3 |
|---|---|
| int types | unknown sign, signed, unsigned, char |
| bool | default, 1 byte, 2 or 8 bytes, 4 bytes |
| float | float, double, long double, special |
| pointer | default, near, far, closure |
| array | bit 0: non-based |
| function | default, near, far, interrupt |
| complex | struct, union, enum, typedef |
| bitfield | int8, int16, int32, int64 storage |

Variable-length numbers ([rs] `ida_reader.rs`, [sdk typeinf.hpp]):

| Name | Encoding |
|---|---|
| dt | 1 or 2 bytes, stored as value + 1 so no byte is 0. b0 < 0x80: value = b0 - 1; else `((b0 & 0x7F) \| b1 << 7) - 1` |
| de | 1 to 5 bytes, 7 bits per byte while bit 7 is set; the last byte gives 6 bits |
| da | array (element count, base) pair, up to 9 bytes |
| p_string | dt length, then bytes |

After the first byte ([sdk typeinf.hpp] [rs] `til/*.rs`):

| Base | Rest |
|---|---|
| pointer | [closure data if flags 3] [TAH attributes] pointee type |
| array | non-based: dt element count; based: da; [TAH] element type |
| function | [spoiled register list if CM_CC_SPOILED] cm byte; [TAH] return type; [argloc if special cc, see Argument locations]; unless VoidArg: dt N, then N x ([0xFF + de flags] type [argloc]). The flags come before the argument they belong to (V:ntapi64_win10 `NtWaitForMultipleObjects`: `0xFF 0x48` precedes arg 2) |
| complex | dt N. N = 0: p_string name (forward reference). N = 0x7FFE: de N follows, and a de N of 0 is an empty struct or enum, not a reference ([sdk typeinf.hpp] BT_COMPLEX comment; V:default.exe 537 types such as `cR310::FLAG` = `2D FF FF 40 83`, an enum with no members and bte 0x83, and `0D FF FF 40 F1 80 01`, an empty struct with SDACL 0x80). struct/union: pack = N & 7, members = N >> 3, [SDACL attributes], members x (type [value repr if udt bit 0x200] [SDACL] [ext offset if udt bit 0x400]) [ext total size if 0x400]. enum: N members, [TAH], bte byte, deltas. typedef: p_string name, or `#` + de ordinal |
| bitfield | dt (width << 1 \| unsigned), [TAH] |

TAH attribute blocks start with 0xFE. Function argument attributes start with
0xFF. The pattern decodes only the first byte; the full decoder is in [rs]
`src/til/*.rs`.

#### Argument locations

Functions with a special calling convention (cm 0x90 usercall with ellipsis, 0xE0 userpurge,
0xF0 usercall) store an argument location (`argloc_t`, [sdk typeinf.hpp]) after the return type
(unless void) and after each argument type. Register numbers index the processor's register names
(`ph.reg_names`, below). Forms (V:np_u-loc against IDA's `func_type_data_t`, V:main-db):

| Bytes | Location |
|---|---|
| 0x01 to 0x7F | register b - 1 |
| 0x80 | stack. The offset is not stored: IDA reads 0 when the function has FTI_EXPLOCS (0x200) and otherwise computes it from the preceding stack arguments (32 for the first one in an x64 usercall) |
| 0x81 to 0xFE, c | register pair: low (b & 0x7F) - 1, high c - 1 |
| 0xFF 0x21, de, de | stack offset, low then high 32 bits (signed) |
| 0xFF 0x23, dt reg, dt offset | register, value at byte offset in it |
| 0xFF 0x24, dt low, dt high | register pair |
| 0xFF 0x25, dt reg, de, de | register relative: [reg + offset], offset low then high 32 bits |
| 0xFF 0x26, de, de | static address, low then high 32 bits |
| 0xFF, dt 0x80 + n, n parts | scattered: each part is a location (any form), dt byte offset in the value, de size |

The byte after 0xFF is 0x20 + the ALOC_* kind ([sdk typeinf.hpp] ALOC_STACK 1, ALOC_REG1 3,
ALOC_REG2 4, ALOC_RREL 5, ALOC_STATIC 6); bit 5 is set in every sample and its meaning is unknown.
[rs] `til/function.rs` reads a dt there with the kind in the low 4 bits and the part count in
bits 5-7; the samples contradict that. IDA uses the long form for registers above 0x7E, register
offsets, pairs with a register above 0x7E (pair 3, 200 is long though 201 fits a byte) and every
stack offset but an implicit one. No sample has ALOC_NONE or a custom kind in this position. Examples:
main-db `btl_10000` `0C F0 05 FF 23 82 01 01 03 0A 11 FF 23 82 01 01 05 FF 23 8A 01 01` is
`__int64 __usercall btl_10000@<X0>(_BYTE *a1@<X0>, __int64 a2@<X8>)`; np_u-loc `FF 83 01 01 01 48
80 09 48` is `@<0:rax, 8:^0.8>`.

A struct, union or enum reference followed by a location takes no SDACL block: the location `C1 42`
(pair xmm0, xmm1) after `0D 01 03 23 42` is not read as SDACL 0xC1 (V:np_u-loc
`__scrt_acquire_startup_lock`).

IDA prints locations after the name as `@<...>` (I:np_u-loc, main-db): a register by its name for
the value size; a register with an offset as the full register name, `^offset.size` (`rax^2.4`,
`X3^2.8`); a pair as `high:low` with half the size each (`rdx:rax`, `X1:X0`, `W2:W1`); stack as
`^offset.size` in decimal (`^1024.4`), only with FTI_EXPLOCS; register relative as `[rsp+8]` with a
hex offset (`[rbp+AB]`, `[R200-12345678]`); static as `@` and hex (`@ABCDEF`); scattered as
`offset:location` parts joined by `, ` (`0:ecx, 4:^8.4`). Register numbers without a name print as
`R` + decimal.

Register names (IDAPython `ph_get_regnames`, I:np_u-loc, main-db) and the size rules IDA applies
when printing:

| Processor | Names | Sized names |
|---|---|---|
| metapc | 0-15 ax cx dx bx sp bp si di r8-r15; 16-27 al cl dl bl ah ch dh bh spl bpl sil dil; 28 ip; 29-34 es cs ss ds fs gs; 35-44 flags; 45-52 st0-st7; 56-63 mm0-mm7; 64-79 xmm0-xmm15; 80 mxcsr; 81-96 ymm0-ymm15; 97-100 bnd0-3; 101-116 xmm16-31; 117-132 ymm16-31; 133-164 zmm0-31; 165-172 k0-k7 | regs 0-15 by size: 1 al/spl/r8b, 2 ax/r8w, 4 eax/r8d, 8 rax/r8; others unchanged |
| ARM | 0-15 R0-R12 SP LR PC; ...; 47-62 Q0-Q15; 63-94 D0-D31; 95-126 S0-S31; 129-159 X0-X30; 160 XZR; 161 SP; 162 PC; 163-194 V0-V31 | X regs: W for sizes up to 4 (WZR); V regs: 1 B, 2 H, 4 S, 8 D, 16 Q; with an offset X or Q |

#### Attribute blocks

| Form | Encoding | Src |
|---|---|---|
| TAH | 0xFE, then the attribute bits, 7 bits per byte while bit 7 is set (low group first) | [rs] `til.rs`, V:ntapi64_win10 |
| SDACL | first byte `11xx000x`. Code = (b0 & 1 \| (b0 >> 3) & 6) + 1. Codes 1 to 7 are the attribute bits; code 8 means the bits follow in full, as for TAH, and replace the code | [sdk typeinf.hpp], V:Devil4 `cSystem:288` (`F1 43` = 0x43), `cSpuJob` (`F1 08` = 0x8, align 128) |
| bits 0-3 | declared alignment: 0 none, else `1 << (n - 1)` (MAX_DECL_ALIGN = 0xF) | [sdk typeinf.hpp], V:Devil4 |
| bit 4 | extended attributes follow: dt count, then count x (p_string key, p_string value) | [sdk typeinf.hpp], V:ntapi64_win10 |

Struct (TAUDT) bits: 0x20 gcc ms_struct, 0x40 unaligned (members packed to 1
byte, IDA prints `__attribute__((packed))`; total size still rounds up to the
declared alignment: Devil4 `cSystem:264` 33 bytes, `cSystem:288` 36 with
align 4), 0x80 C++ object, 0x100 vftable, 0x200 members carry a value
representation, 0x400 fixed layout. Member (TAFLD) bits: 0x20 base class, 0x40
unaligned, 0x80 virtual base, 0x100 vftable pointer, 0x400 gap ([sdk
typeinf.hpp], V:np_u, Devil4).

Extended values ("ext" above, also used inside value representations): dt
mask, then one byte for each set bit 0-7 (little-endian value bytes); mask bit
0x100 inverts the value, mask 0x200 is 0xFFFFFFFF, 0x400 is all ones ([rs]
`til/udt.rs`, V:np_u). With udt bit 0x400 each member is followed by its bit
offset and the struct by its total size in bytes, both in this form ([rs]).

Member value representation (udt bit 0x200, [rs] `til/udt.rs`, V:np_u
`RUNTIME_FUNCTION`, `HandlerType`): ext FRB bits ([sdk typeinf.hpp]), low
nibble the kind (1 binary, 2 octal, 3 hex, 4 decimal, 5 float, 6 char, 7
segment, 8 enum, 9 offset, 0xA string literal, 0xB struct offset, 0xC custom);
0x1000 (FRB_TABFORM) adds three de values. Kind 9: de refinfo flags, ext base
unless flags has 0x10 (RVA offset) or 0x1000 (self-relative), ext target, ext
delta. Kinds 0xA and 0xC: one de. Kinds 8 and 0xB have no sample.

Known extended attribute keys on pointers of function arguments that had an
array type (argument flag 8, FAI_ARRAY; [sdk typeinf.hpp]): `__org_typedef`
(value: the typedef name) and `__org_arrdim` (value: the element count). The
count is stored as 0xAC followed by a dd with each zero byte written as 0xAC:
`AC 04` = 4, `AC AC` = 0, printed `[]` (V:ntapi64_win10 `__cpuid`,
`NtWaitForMultipleObjects`; in stock TILs also `AC 80 80` and `AC 81 AC`, read
as 128 and 256). The 0xAC rule is inferred from these values only.

#### Enums

After N: [TAH] (TAENUM bits: 0x20 64-bit values, 0x40 unsigned, 0x80 signed),
then the bte byte: bits 0-2 storage size (0 default, else `1 << (n - 1)`
bytes), 0x10 bitmask, bits 5-6 output style (0 hex, 1 char, 2 signed decimal, 3
unsigned decimal) ([sdk typeinf.hpp]). Plain enums: N de deltas, each value is
the previous plus the delta. 64-bit enums store two de per delta (low half,
then high half), and the halves accumulate separately: a carry out of the low
half is dropped (V:ntapi64_win10 `MACRO_ACCESS_REASON`: 0xFFFF0000 then
0xFFFF). Bitmask enums: N groups, each dt group size, the mask as a delta, then
size - 1 value deltas ([rs] `til/enum.rs`).

#### Sizes and compiler

IDA sizes and prints the types of a TIL with the compiler settings of the
database that loads it (idainfo cc, see Root Node), not with the TIL header:
pointer size from the cc cm byte (same rule as the header), struct layout and
alignment syntax from the cc compiler id. The same `3dpinball-ps2.elf.til`
(header cm 0x13) gives `void *` size 4 in a MIPS host (cc GNU, cm 0x73) and 8 in
np_u (cc VC, cm 0x51); `ntapi64_win10.til` (cm 0x51) gives size 4 pointers in
the MIPS host. The host's compiler also picks `__attribute__((aligned(n)))`
(GNU) or `__declspec(align(n))` (V:3dpinball in both hosts). Local types use
their own database's cc (V:np_u, Devil4).

When the TIL header has no long double size (0), `long double` takes the size
from the database's cc: 16 in main-db (cc long double 16), where IDA sizes the
argument of 0x2208138 `__int64 (*)(__int64, __int64, long double)` as 16
(I:main-db copy, IDAPython export of its address types).

`__n128` (ARM NEON) is aligned by name, not by its bytes: in main-db (ARM64)
`__n64` and `__n128` both store SDACL `D1` (declared alignment 8), IDA 9.3 gives
`__n64` effalign 8 and `__n128` effalign 16, and the same type string and field
names saved under another name get effalign 8 (I:main-db copy, IDAPython
`udt_type_data_t.effalign`). The alignment follows the name, not the ordinal: renaming
ordinal 55 from `__n128` drops it and its typedefs (`int8x16_t` and the other 13 q-register
NEON typedefs) to 8, while any new 16-byte struct or union named `__n128` gets 16, even
`struct { char a[16]; }`. A `__n128` of another size keeps its natural alignment (8, 12, 24
and 32 bytes tried) (I:main-db copy, IDAPython `parse_decls` and `tinfo_t.rename_type`).
TypeLayout aligns a 16-byte UDT decoded from the entry named `__n128` to 16, whether reached
by reference or laid out directly.

#### Coverage

Every symbol and type entry of the 54 database TILs and the 129 IDA 9.3 stock
TILs (11.7M entries) decodes with the type string, field names and field
comments consumed to their last byte; the entries fill each bucket exactly and
no TIL has bytes after the last bucket (V:all, TilLosslessTests).

Encoding rules that reproduce every one of those entries byte for byte
(V:all, TilEncoderTests):

| Item | Form IDA writes | Src |
|---|---|---|
| dt | shortest form | V:all |
| de | shortest form; the last byte always has bit 6 set (`40` = 0, `48` = 8), so no byte is 0 | V:all |
| da (based array) | count below 2^14 with base 0: one or two 7-bit groups with bit 7 set. Otherwise four groups of base >> 4, then `0x80 \| (count >> 28 & 7) << 4 \| base & 0xF`, then four count groups (`80 80 80 80 80 80 82 80 80` = 32768, base 0) | V:gnuunx64 `crypt_data`, mssdk, Devil4 `sDevil4Main` |
| struct or union with no members | dt 0x7FFE escape and de N, even when N holds a pack value (`0D FF FF 41`) | V:mssdk_win10 `_USBPM_CLIENT_CONFIG_EXTRA_INFO` |
| SDACL | short byte for bits 1 to 7, else `F1` and the full bits | V:all |
| ext value | 0x400 for all ones, 0x200 for 0xFFFFFFFF, else the mask of non-zero bytes, inverted (0x100) only when that stores fewer bytes | V:all |
| enum deltas | 32-bit differences of the unmasked running value: a delta may carry bits above the storage size (w16os2 `MACRO_DMERR_PANEL`, 2-byte enum, delta 0xFFFF....) | V:w16os2, 334 stock types |
| spoiled prefix | `A0 + n` with n registers when the spoiled bit is set, then `AF` with bfa: the attribute bits >> 1 when they fit in bits 1 to 5, else bfa 0x80 and a de | V:all |
| field names, comments | one p_string per member or argument in decode order; trailing empty strings are sometimes stored (88 stock entries) and sometimes not | V:all |
| field names of a function | per argument its name, then the names inside the argument's type; the names inside the return type come last, after all arguments | V:main-db 0x1002270 `[result][][a2][][a3]` for `s64 (**f(s64 (**result)(T *), s64 (*a2)(T *), float a3))(T *)` (return type names not stored); V:gnuunx.til `_XETrapSetEventHandler` `[tc][id][pfunc][event][tc][event][tc]` |
| field comments starting with a byte below 0x20 | tagged values, not text (`05 33 2E`) | V:madame `aes_key_st`, FlawedGrace |

#### IDA output observed

For comparison with IDA's one-line type print (`PRTYPE_1LINE|PRTYPE_DEF|
PRTYPE_SEMI`, IDA 9.3): a struct whose first member is a base class prints
`__cppobj` without TAUDT_CPPOBJ (V:Devil4); values of 8-byte enums get an `LL`
suffix (V:ntapi64_win10); functions with FTI_STATIC (bfa byte 0x08) print
`static` (V:ntapi64_win10 `HandleToLong`); a const typedef of a pointer prints
the pointer const (`PVOID (__stdcall *const X)(...)`, V:ntapi64_win10);
member alignment prints before the member; some std names are shortened by
the rules in IDA's `cfg/goodname.cfg` (`std::string`, V:Devil4).

Databases from IDA 8 and older: on upgrade IDA 9 turns `$ structs` / `$ enums`
netnodes into local types and rewrites some stored ones (enums gain TAENUM
signed bits or swap with their typedef, packed copies of base classes named
`name:NNN` appear). The stored TIL section of such a file holds only the
types that existed before the upgrade (V:kernel32-v5.0 has 0 stored, IDA 9.3
shows 110; Devil4, kernel32-v6.3, v7.5).

### Local type edits

Observed with `set_named_type`/`set_numbered_type` (NTF_REPLACE), `rename_type`,
`del_numbered_type` and `set_type_alias` on copies of np_u (IDA 9.3, runs
ida-validate/t16 e1 to e8, e2b), diffing the saved databases. The library writes
the same TIL section and ID0 records for these edits (I:np_u t16; root save
counters and analysis queue entries aside, as for other edits).

| Edit | TIL | ID0 |
|---|---|---|
| add | entry appended with flags 0x7FFFFFFF, storage class 0; next ordinal + 1; an enum's members are appended to the symbol bucket (name, value as the ordinal field, type `3D` + p_string enum name) | tid node `$$ name` (`$ MAX NODE` + 1), then one per named member: `$$ type.member` for structs and unions, `$$ member` for enums; the ordinal is added to the root of `$ dirtree/tinfos` |
| replace | entry rewritten in place; enum symbols: kept members stay in place with the new value, removed ones go, new ones are appended | member nodes kept by name, else a struct member at the same bit offset keeps (and renames) the old node (I:e2b); other old member nodes are released first, then new ones created |
| rename | entry moved to the end of the bucket with the new name, type string unchanged; enum symbols get the new name in place | tid nodes renamed in place (same ids) |
| delete | entry removed, enum symbols removed; ordinals are not reused (next ordinal unchanged) | type and member nodes released with both sides of their xrefs; ordinal removed from every folder |
| alias src -> dst | src entry removed; (src, dst) appended to the alias table, header flag TIL_ALI (0x20) set | src nodes released with their xrefs (no new xrefs to dst); src added to the root folder, also when another folder lists it (I:e5) |

A struct or union member whose type, arrays stripped, is a reference to a
local type (typedef, struct, union or enum, by name or ordinal) has an xref to
that type's tid: `d` [target] = 03 at the member node and `D` [member] = 03 at
the target node; pointers have none (V:np_u all 573 such members, I:e1, e7; Devil4, upgraded from IDA 8, has 809 such members without one).
A local type that is itself a reference (a typedef) has the same xref from its
own tid (I:e9b). A struct, union or enum reference whose payload is `=` + p_string
gets none (I:e10b).
Applied data also has `D` [address] at the tid. When a released node is the
last id handed out, `$ MAX NODE` steps back by one, so the next node reuses the
id (I:e7, e8).

When IDA stores an added or replaced type, every reference by name to an
existing local type becomes a reference by ordinal (`#` + de ordinal): typedefs
(`3D`), struct, union and enum references (`0D 01`, `1D 01`, `2D 01`), also
behind pointers, in arrays and in function arguments. The name of the type
being added is not a local type yet and stays by name; on replace it is and
becomes the type's own ordinal. A `=` payload keeps its name. Types already in
the database keep their references by name, also when another edit saves the TIL
(I:t16 e9b, e10b, e11 on ctdata; same on m507dll, Devil4 from IDA 7.7 and
kernel32-v6.5 resaved by IDA 9.3, all TIL format 0x12 or later). A name that is
no local type stays by name when no base TIL has it (I:e9, `nosuch`), but a
base TIL type may be copied into the local types (I:e10, `MSG`). The library
needs the base TILs for that (it refuses such names without them).

Copies from a base TIL (I:np_u t2, base `mssdk64_win7`; runs b1 to b3, c1 to
c7, d1 to d4 in ida-validate/t2, each `ltset` of a type naming base types that
are no local types):

| Fact | Observed |
|---|---|
| what the edited type copies | the names that get a tid xref: a typedef's target and udt member types, arrays stripped (`typedef MEMORYSTATUSEX`, `COORD c[2]`, member `LPOVERLAPPED o`). Names behind a pointer (`SYSTEM_INFO *`, member `CONSOLE_CURSOR_INFO *p`) and function argument types (`BOOL f(SMALL_RECT)`) are not copied (b1, b3) |
| what a copy copies | every name in its own type, also behind pointers, in function return and argument types and nested anonymous types, recursively: `LPOVERLAPPED` brings `_OVERLAPPED` and its unions `_OVERLAPPED::$...` (c1); `PEXCEPTION_ROUTINE` brings the function `EXCEPTION_ROUTINE` and its return enum (d3). Names already local are not copied again |
| type strings | the edited type keeps every base name by name, also the ones copied in the same edit (`3D` + `MEMORYSTATUSEX`); references to existing local types become ordinals as for other edits. A copy is the base entry's type string and field names with every name that is now a local type (existing or copied, also the copy itself behind a pointer) replaced by `#` + de ordinal; other names stay by name. Flags 0x7FFFFFFF, storage class 0, no comment (the base TIL has no type comments) |
| ordinals | the edited type first (its own ordinal on replace, d4), then the copies in depth-first preorder: for each name the edited type copies, in member order, the copy, then the names of its type in type string order (return type before arguments) |
| TIL bucket order | each copy is appended after the copies of the names in its type (postorder), except an early copy, which is appended before them: one with a dependency reached by value, or through a pointer to a function, that is a struct, union or function being copied and that itself names another type being copied (`MEMORYSTATUSEX` before `DWORDLONG`, `_MEMORYSTATUSEX`; `_OVERLAPPED` before its unions; `_SINGLE_LIST_ENTRY`, whose only copied name is itself, is not early). When the first copy of the edit is early, the copies after it stay at the end of the bucket until the next edit that copies types, which first fixes them in place (b1: `t2b` was stored before them, d1: `t3a` after them) |
| enum copies | the members are appended to the symbol bucket as for an added enum (b3, d3) |
| ID0 | tid nodes in the ordinal order, but the member nodes of a copy follow the nodes of everything it copies (`$$ _OVERLAPPED`, its unions' nodes and member nodes, then `$$ _OVERLAPPED.Internal`); a member node of the edited type comes before the copies its type makes. An unnamed udt member gets the node `$$ type.anonymous_<index>` (member index from 0); the tid of a nested anonymous type (name part after `::` starting with `$`) has altval 0 = 1. Typedef and member xrefs (`d`/`D` = 03) as for added types |
| folders | every copied ordinal is added to the root of `$ dirtree/tinfos` like an added type (the root record changes; it is not deleted) |

Databases from before IDA 9.0 list structs and enums in `$ structs` and
`$ enums` (altval i = struct or enum node id + 1, altval -1 = count). IDA 9.3 converts
those without a local type of the node's name into local types when it loads
the database, at the next ordinals (I:kernel32-v6.5: 7 TIL types become 273;
Devil4 has all 699 as local types). After a library edit IDA would number them
after the added types, unlike its own edit, so the library refuses type edits on
such a database.

IDA does not refuse: deleting a type used by other types leaves dangling
references, deleting an applied struct undefines its items, renaming leaves
references by name (p_string name) dangling, and a replace with a new size
keeps items and only queues them for analysis (I:e2, e3). The library refuses
these: delete while another type, symbol, alias or address type (supvals
0x3000 to 0x3FFF and 0x9000 on, [sdk nalt.hpp]) refers to the type by name or
ordinal, or any tid of it has an xref; rename while it is referenced by name;
replace with a new size while its tid has xrefs; alias when items use the
source. Enum aliases were not observed and are refused.

## Damaged databases (I:tiny fixtures)

The fixtures are `tests/fixtures/corrupt/tiny-{u,z,v6,v6z}.i64` (v910 uncompressed and zstd,
v6 uncompressed and zlib, all from one small ELF) with one damage each, built by
`tests/IdbParser.Tests/CorruptFixtures.cs`; the name gives base and damage
(`uc-` is v910 uncompressed with the checksum fixed). IDA 9.3 `idat -A` on a copy:

| Damage | IDA | Src |
|---|---|---|
| any byte of the v910 stream changed, checksum not fixed | "CRC32 mismatch. Continue?", `-A` answers no: refused | I:u-bad-crc, z-flip-mid |
| v6 section CRC | checked for ID0, ID1 and NAM (refused); not for TIL and ID2 | I:v6-bad-crc-id0, v6-bad-crc-til, v6-trunc-id2 |
| file magic, signature, truncated header | error 4, refused | I:u-bad-magic, u-bad-signature, u-trunc-header |
| v910 stream offset + 1 | loads | I:u-stream-offset |
| ID0 tree links, entry counts, records | "bTree error: index file is bad" or "bad B-tree header", refused | I:uc-id0-child-outside, uc-id0-entry-count |
| B-tree magic or page 0 zeroed | IDA offers to repair a database that was not closed; `-A` declines | I:uc-bad-id0-magic, uc-id0-header-zeroed |
| ID1 or NAM magic | "File is not a virtual array file?!", refused | I:uc-bad-id1-magic, uc-nam-magic |
| NAM count too large | "VARRAY CORRUPTED", refused | I:uc-nam-count |
| NAM page count, unsorted addresses, address with no name | loads, no message | I:uc-nam-page-count, uc-nam-unsorted, uc-x-nam-orphan |
| ID2 ranges or entries | "CORRUPTED DATABASE (sparse_flags)" or "bad sparse range ... ignored", refused | I:uc-id2-range-garbage, uc-id2-entry-garbage |
| ID2 range list 1 missing, segments outside ID1 | "DATABASE IS CORRUPTED: missed ranges ..., fixing them", loads | I:u-trunc-til (salvaged without ID2) |
| ID1 last range past the last segment | "overlapping sparse ranges ... ignored", loads with 374 of 381 heads | I:uc-x-id1-past-max |
| TIL header or buckets | loads with "file is corrupted" or "not a til file", every local type lost | I:uc-bad-til-magic, uc-til-type-count |
| damaged type string, macro bucket length | loads, no message | I:uc-til-type-string, uc-til-macro-bucket |
| function record deleted, ID1 start flag kept | "missing function object at 1000", 17 of 18 functions | I:uc-x-func-no-chunk |
| `$ segs` V value lost | "can't find range", refused | I:uc-id0-root-zeroed (salvaged) |
| zlib or zstd stream damaged | error 4 or CRC mismatch | I:z-flip-end, v6z-flip-id0 |

A database IDA can open needs the Root Node record; with it lost (ID0 header or the pages holding it)
IDA reports "The btree database is empty" or "index file is bad" (I:u-trunc-id0, z-trunc-half).

## How to use the patterns

`idb.hexpat` picks the layout from the first bytes: `IDA1`/`IDA2` database,
`IDATIL`, `IDAS` (ID2 file), `VA`/`Va` (ID1, or NAM with `IDB_UNPACKED_NAM`),
anything else is read as an ID0 file. It includes `til.hexpat`, so both files
must be in the same include folder. `til.hexpat` also works alone on `.til`
files.

Command line (PatternLanguage `plcli`, built from
https://github.com/WerWolv/PatternLanguage; std library from ImHex-Patterns
`includes/`):

```
plcli run -v -i <file> -p spec/idb.hexpat \
  -I <ImHex-Patterns>/includes -I spec -D IDB_SUMMARY
plcli format -i <file> -p spec/idb.hexpat -I <ImHex-Patterns>/includes -I spec
```

| Define | Effect |
|---|---|
| `IDB_ALL_PAGES` | walk the whole ID0 B-tree; default stops after 64 pages (np_u full walk: 367 pages, 25 s) |
| `IDB_WORD32` | 4-byte words for unpacked section files (default 8) |
| `IDB_UNPACKED_NAM` | read an unpacked `VA*` file as NAM instead of ID1 |
| `IDB_SUMMARY` | print record counts, key order check, parsed vs stored sizes |

Limits: both files set `#pragma pattern_limit 50000000`, plus array and loop
limits of 100M. The 15 MB TIL of default.exe needs this pattern limit (61 s
run); bigger TILs need a higher value. The ImHex GUI reads the same pragmas;
add this folder to its include paths so `idb.hexpat` finds `til.hexpat` (not
tested in the GUI).

Not parsed: compressed sections (zlib in v1 to v6, zstd stream in v910) and
TIL_ZIP buckets show as opaque bytes. ImHex has `hex::dec::zlib_decompress`
and `zstd_decompress`, but `plcli` does not, so the patterns do not use them.
Decompress first into section files and open those. An unclosed database
also leaves `.id0`, `.id1`, `.nam`, `.til`, `.id2`
files next to the input; the pattern opens each of them.

## Unknown

- Header u32 at 0x16 (v5, v6, v910) and the 16-byte opaque value (IDA 9.3 ignores both).
- ID0 page tail u32 (IDA 9.3 ignores it); exact leaf run rule on edited pages.
- The u32 after the free-page directory count.
- First u32 of a snapshot record (IDA 9.3 ignores it).
- v1 checksum algorithm; v3 layout has no sample.
- Purpose of the two ID2 range lists, and ID0 tags beyond those listed.
- TIL_STM stream layout.
