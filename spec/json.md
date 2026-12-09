# JSON dump

A fallback representation of a database: every section and every record as
JSON, typed where the library decodes the structure and raw bytes where it does
not, so a consumer can work from a database even when no typed API for that
structure exists.

Produced by `IdbJsonDump.Write` / `WriteAsync` in `IdbParser.Json` and by
`idbdump <db> --json`. The writer streams to the caller's stream through one
`Utf8JsonWriter`; it never builds the document, so a multi-gigabyte database
dumps in constant memory.

## Top level

A single object. Keys appear in this order and only the included sections are
present:

```
{ "file": {...}, "sections": [...], "id0": {...}, "netnodes": {...},
  "id1": {...}, "id2": {...}, "nam": {...}, "til": {...}, "seg": {...},
  "database": {...} }
```

## Addressing rule

64-bit values (addresses, offsets, ordinals, node ids) are lowercase hex strings
of exactly 16 digits, e.g. `"0x0000000140001000"`. 32-bit and smaller values
(version, counts, flags, page indices) are JSON numbers. Apply this rule to every
`ulong` and `long` address-like field; a reader parses the string with base 16.

## Raw bytes rule

Stored bytes that have a typed form are written as typed fields. Bytes with no
typed form are lowercase hex (default). A byte string that may not be valid UTF-8
(a name, comment, type or macro value; IDA stores CP437 or raw bytes depending on
version) is written as an object so nothing is lost:

```
{ "text": "<decoded UTF-8>", "raw": "<lowercase hex of the stored bytes>" }
```

`text` is a best-effort UTF-8 decode; `raw` is authoritative. The raw format is
selectable: `hex` (default), `base64`, or `none` (omit `raw` and byte strings'
`raw`, keep `text` only). Records that carry a `raw` field hold the exact stored
bytes of that record.

## Sections

- `file`: `header` (magic, version, word size, endianness, description, snapshot
  count and list, stream offset and compression) and `info` (input path, format
  name, image base, input size and hashes, IDA and database version, processor,
  bitness, min/max/start/main address, netdelta, text encoding).
- `sections`: one object per file layout region with its offset and length; data
  regions also carry the section name, data offset, stored and uncompressed
  size, compression, checksum and presence.
- `id0`: B-tree `header`, `pages` (index, kind, file offset, raw page bytes) and
  `records` (each key and value as raw bytes).
- `netnodes`: `nodes`, each with its id, optional name, and `records` (tag, index
  or subkey, value bytes).
- `id1`: flag `header` and `ranges` (start, end, offset).
- `id2`: presence, decoded length and sparse `entries` (start, flags, length).
- `nam`: `header` and `addresses` (address plus name when present).
- `til`: presence and `header`, then `types`, `symbols` and `macros` arrays. Each
  typed item has index, ordinal, flags, opacity and its name; opaque items carry
  `raw`, decoded items carry storage class, type, comment and field strings.
- `seg`: presence and `segments` (start, end, name, class, org base, flags,
  align, combination, permissions, bitness, address bits, type, selector, color,
  decoded length and raw bytes).
- `database`: typed tables `functions`, `names`, `comments`, `flags`, `entries`
  and `imports`. Field names mirror the library record types.

## Ordering and determinism

Records are emitted in file offset, address or ordinal order. Two dumps of the
same database with the same options are byte-identical.

## Failure policy

A section that cannot be decoded is recorded in `JsonDumpReport.Failures` and
skipped; the rest of the document stays valid JSON. A single unreadable record is
skipped the same way. Dumping never throws for a database that opens.

## Options

`JsonDumpOptions` selects what is written; `JsonDumpSection` is a `[Flags]` mask.

| Option | Values |
| --- | --- |
| `Sections` | `header`, `sections`, `id0`, `netnodes`, `id1`, `id2`, `nam`, `til`, `seg`, `database`; default is `All` |
| `RawFormat` | `hex` (default), `base64`, `none` |
| `Indented` | false (default) or true |

On the command line: `--json`, `--json-pretty`, `--json-sections <list>`
(comma-separated names, case-insensitive), `--json-raw hex|base64|none`, and
`-o FILE` to write to a file instead of stdout.
