#pragma description IDA Pro database (.idb/.i64, header versions 1-6 and 910) and unpacked sections
#pragma endian little

// IDA database container and uncompressed sections. Also opens unpacked
// section files (.id0, .id1, .nam, .id2, .til) of an unclosed database.
// Compressed sections (zlib in v1-v6, zstd stream in v910) are shown as opaque
// bytes: the pattern language cannot decompress them outside ImHex.
// Defines:
//   IDB_ALL_PAGES     walk the whole ID0 B-tree (slow on large databases)
//   IDB_WORD32        word size 4 for unpacked section files (default 8)
//   IDB_UNPACKED_NAM  treat an unpacked "VA*" file as NAM instead of ID1
//   IDB_SUMMARY       print record counts and checks to the console
// til.hexpat must be on the include path (same folder as this file).
// See spec/README.md for the field-by-field description and sources.

#define IDB_TIL_NO_MAIN
#include "til.hexpat"

import std.mem;
import std.io;
import std.string;
import std.core;

#pragma pattern_limit 50000000
#pragma array_limit 100000000
#pragma loop_limit 100000000

// Pages of the ID0 B-tree to parse when IDB_ALL_PAGES is not defined.
#ifdef IDB_ALL_PAGES
u64 g_max_pages = 0xFFFFFFFF;
#endif
#ifndef IDB_ALL_PAGES
u64 g_max_pages = 64;
#endif
// ID1 ranges up to this many addresses get a decoded bitfield per address.
u64 g_max_decoded_flags = 0x10000;

u8 g_word = 8;          // 4 for IDA0/IDA1, 8 for IDA2
u16 g_version = 0;
u128 g_section_base = 0;

// --- File header ------------------------------------------------------------

enum IdbVersion : u16 {
    V1 = 1,      // IDA 5.0 to 6.2
    V3 = 3,      // no sample
    V4 = 4,      // IDA 6.3
    V5 = 5,      // IDA 6.4
    V6 = 6,      // IDA 6.5 to 9.0
    V910 = 910   // IDA 9.1 and later
};

enum SectionCompression : u8 {
    None = 0,
    Zlib = 2,    // RFC 1950 zlib stream (raw deflate in pre-5.0 IDA0 files)
    Zstd = 3     // only seen as the v910 whole-stream compression
};

enum SectionKind : u8 {
    Id0 = 0,     // B-tree of netnodes
    Id1 = 1,     // flags per address
    Nam = 2,     // list of named addresses
    Seg = 3,     // unused, always absent
    Til = 4,     // local types
    Id2 = 5      // sparse flags
};

struct SnapshotRecord {
    u32 unknown;
    u32 time;    // Unix time matching the snapshot description
};

// v1, v3, v4: 32-bit section offsets and section headers.
struct FileHeaderV1 {
    char magic[4];
    u16 zero;
    u32 offset_id0;
    u32 offset_id1;
    u32 offset_nam;
    u32 offset_seg;
    u32 offset_til;
    u32 signature;       // 0xAABBCCDD
    IdbVersion version;
    u32 unknown_20;      // nonzero in some v3 files
    u32 checksum_id0;
    u32 checksum_id1;
    u32 checksum_nam;
    u32 checksum_seg;
    u32 checksum_til;
    u32 offset_id2;
    if (version == IdbVersion::V1) {
        u16 checksum_id2;            // v1 header ends at 0x3E
    } else {
        u32 checksum_id2;
        if (version >= IdbVersion::V4) {
            u32 description_offset;  // 0x5C
            u32 unknown_44;
            u32 unknown_48;
            u8 opaque_value[16];
            if (description_offset != 0)
                char description[128] @ description_offset;
        }
    }
};

// v5, v6: 64-bit section offsets; CRC32 checksums of the stored section bytes.
struct FileHeaderV6 {
    char magic[4];
    u16 zero;
    u64 offset_id0;
    u64 offset_id1;
    u32 flags;           // 0, 2; 4 on automatic snapshots (meaning unverified)
    u32 signature;       // 0xAABBCCDD
    IdbVersion version;
    u64 offset_nam;
    u64 offset_seg;
    u64 offset_til;
    u32 checksum_id0;
    u32 checksum_id1;
    u32 checksum_nam;
    u32 checksum_seg;
    u32 checksum_til;
    u64 offset_id2;
    u32 checksum_id2;
    u32 description_offset;  // 0x7C
    u32 zero_5c;
    u64 snapshot_list_offset;
    u32 snapshot_count;
    u8 opaque_value[16];
    if (description_offset != 0)
        char description[128] @ description_offset;  // may hold stale text with byte 0 zeroed
    if (snapshot_list_offset != 0)
        SnapshotRecord snapshots[snapshot_count] @ snapshot_list_offset;
};

// v910: one data stream holding all sections back to back plus a CRC32.
struct FileHeaderV910 {
    char magic[4];
    u16 zero;
    u64 header_size;     // 0x6D
    u64 data_offset;     // 0xED, 0xF5 with one snapshot record
    u32 flags;           // 0, 2; 6 on snapshots (meaning unverified)
    u32 signature;       // 0xAABBCCDD
    IdbVersion version;
    SectionCompression compression;  // of the whole data stream
    u64 size_id0;        // uncompressed sizes, in stream order
    u64 size_id1;
    u64 size_nam;
    u64 size_seg;
    u64 size_til;
    u64 size_id2;
    u64 snapshot_list_offset;
    u32 snapshot_count;
    u8 opaque_value[16];
    char description[128];
    if (snapshot_list_offset != 0)
        SnapshotRecord snapshots[snapshot_count] @ snapshot_list_offset;
};

// --- Packed integers (pack_dd family), big-endian payload -------------------

struct PackedDd {
    u8 b0;
    if (b0 >= 0xE0)
        u8 rest[4];
    else if (b0 >= 0xC0)
        u8 rest[3];
    else if (b0 >= 0x80)
        u8 rest[1];
} [[format("format_packed_dd")]];

fn get_packed_dd(ref PackedDd p) {
    if (p.b0 >= 0xE0)
        return (u32(p.rest[0]) << 24) | (u32(p.rest[1]) << 16) | (u32(p.rest[2]) << 8) | p.rest[3];
    if (p.b0 >= 0xC0)
        return (u32(p.b0 & 0x1F) << 24) | (u32(p.rest[0]) << 16) | (u32(p.rest[1]) << 8) | p.rest[2];
    if (p.b0 >= 0x80)
        return (u32(p.b0 & 0x3F) << 8) | p.rest[0];
    return p.b0;
};

fn format_packed_dd(ref PackedDd p) {
    return std::format("0x{:X}", get_packed_dd(p));
};

// Address-sized packed value: one pack_dd (32-bit) or two (low, high) in IDA2.
struct PackedEa {
    PackedDd low;
    if (g_word == 8)
        PackedDd high;
} [[format("format_packed_ea")]];

fn get_packed_ea(ref PackedEa p) {
    u64 v = get_packed_dd(p.low);
    if (g_word == 8)
        v = v | (u64(get_packed_dd(p.high)) << 32);
    return v;
};

fn format_packed_ea(ref PackedEa p) {
    return std::format("0x{:X}", get_packed_ea(p));
};

// --- ID0: B-tree ------------------------------------------------------------

enum BTreeVersion : u8 { V15 = 15, V16 = 16, V20 = 20 };

BTreeVersion g_btree = BTreeVersion::V20;
u32 g_page_size = 0x2000;
u128 g_id0_base = 0;
u128 g_page_base = 0;
u64 g_pages_parsed = 0;
u64 g_records_parsed = 0;
u32 g_record_skip = 0;   // 1 for B-tree 1.5/1.6: a zero byte precedes each record
str g_key;
str g_prev_full_key;
bool g_key_order_ok = true;

fn format_hex_be(str s, u32 pos, u32 len) {
    u64 v = 0;
    for (u32 i = 0, i < len, i += 1)
        v = (v << 8) | u8(std::string::at(s, pos + i));
    return std::format("{:X}", v);
};

fn format_key_text(str s, u32 pos) {
    str text = "";
    for (u32 i = pos, i < std::string::length(s), i += 1) {
        u8 c = u8(std::string::at(s, i));
        if (c >= 0x20 && c < 0x7F)
            text = text + std::string::at(s, i);
        else
            text = text + std::format("\\x{:02X}", c);
    }
    return text;
};

// "." + node id (BE word) + tag + [index (BE word) | hash key]
fn format_key(str s) {
    u32 n = std::string::length(s);
    if (n == 0)
        return "";
    char first = std::string::at(s, 0);
    if (first == '.' && n >= 2 + g_word) {
        str node = format_hex_be(s, 1, g_word);
        u8 tag = u8(std::string::at(s, 1 + g_word));
        str tag_text = std::format("{:02X}", tag);
        if (tag >= 0x21 && tag < 0x7F)
            tag_text = std::format("'{}'", std::string::at(s, 1 + g_word));
        u32 rest = n - 2 - g_word;
        if (rest == 0)
            return std::format(". {} {}", node, tag_text);
        if (rest == g_word)
            return std::format(". {} {} {}", node, tag_text, format_hex_be(s, 2 + g_word, g_word));
        return std::format(". {} {} \"{}\"", node, tag_text, format_key_text(s, 2 + g_word));
    }
    return format_key_text(s, 0);
};

// Lexicographic unsigned byte comparison.
fn key_less(str a, str b) {
    u32 na = std::string::length(a);
    u32 nb = std::string::length(b);
    u32 n = na;
    if (nb < n)
        n = nb;
    for (u32 i = 0, i < n, i += 1) {
        u8 x = u8(std::string::at(a, i));
        u8 y = u8(std::string::at(b, i));
        if (x != y)
            return x < y;
    }
    return na < nb;
};

fn record_key_seen(str k) {
    if (g_records_parsed > 0 && !key_less(g_prev_full_key, k))
        g_key_order_ok = false;
    g_prev_full_key = k;
    g_records_parsed += 1;
};

// Index record: full key. The child page holds keys greater than this key.
struct IndexRecord {
    if (g_record_skip != 0)
        u8 zero;
    u16 key_len;
    char key[key_len];
    u16 value_len;
    u8 value[value_len];
    str full_key = key;
} [[format("format_index_record")]];

fn format_index_record(ref IndexRecord r) {
    return format_key(r.full_key);
};

// Leaf record: the stored key is the suffix after `Indent` bytes of the
// previous key in the same page.
struct LeafRecord<auto Indent> {
    if (g_record_skip != 0)
        u8 zero;
    u16 key_len;
    char key_suffix[key_len];
    u16 value_len;
    u8 value[value_len];
    str full_key = std::string::substr(g_key, 0, Indent) + key_suffix;
    g_key = full_key;
} [[format("format_leaf_record")]];

fn format_leaf_record(ref auto r) {
    return format_key(r.full_key);
};

using BTreePage;

// Index entries: child page + record offset. Recursing into the child changes
// g_page_base, so each entry keeps its own copy.
struct IndexEntry20 {
    u32 child_page;
    u16 record_offset;
    u128 page_base = g_page_base;
    IndexRecord record @ page_base + record_offset;
    record_key_seen(record.full_key);
    if (child_page != 0 && g_pages_parsed < g_max_pages)
        BTreePage child @ g_id0_base + u128(child_page) * g_page_size;
    g_page_base = page_base;
};

struct IndexEntry15 {
    u16 child_page;
    u16 record_offset;
    u128 page_base = g_page_base;
    IndexRecord record @ page_base + record_offset;
    record_key_seen(record.full_key);
    if (child_page != 0 && g_pages_parsed < g_max_pages)
        BTreePage child @ g_id0_base + u128(child_page) * g_page_size;
    g_page_base = page_base;
};

// run: following entries in this page with the same indent, not counting the
// page's last entry; stale on pages edited after they were written.
struct LeafEntry20 {
    u16 indent;
    u16 run;
    u16 record_offset;
    LeafRecord<indent> record @ g_page_base + record_offset;
    record_key_seen(record.full_key);
};

struct LeafEntry16 {
    u8 indent;
    u8 run;
    u16 zero;
    u16 record_offset;
    LeafRecord<indent> record @ g_page_base + record_offset;
    record_key_seen(record.full_key);
};

struct LeafEntry15 {
    u8 indent;
    u8 unknown;
    u16 record_offset;
    LeafRecord<indent> record @ g_page_base + record_offset;
    record_key_seen(record.full_key);
};

// Page: header entry (preceding page, count), `count` entries, then a tail
// entry whose last u16 is the free-space offset. preceding == 0 means leaf.
struct BTreePage {
    u128 page_start = $;
    g_pages_parsed += 1;
    if (g_btree == BTreeVersion::V15) {
        u16 preceding_page;
        u16 count;
    } else {
        u32 preceding_page;
        u16 count;
    }
    // In-order walk: preceding subtree, then each entry followed by its subtree.
    if (preceding_page != 0 && g_pages_parsed < g_max_pages)
        BTreePage preceding @ g_id0_base + u128(preceding_page) * g_page_size;
    g_page_base = page_start;
    g_key = "";
    if (preceding_page != 0) {
        if (g_btree == BTreeVersion::V15)
            IndexEntry15 entries[count];
        else
            IndexEntry20 entries[count];
    } else {
        if (g_btree == BTreeVersion::V15)
            LeafEntry15 entries[count];
        else if (g_btree == BTreeVersion::V16)
            LeafEntry16 entries[count];
        else
            LeafEntry20 entries[count];
    }
    if (g_btree == BTreeVersion::V15)
        u16 tail_unknown;
    else
        u32 tail_unknown;
    u16 free_offset;      // lowest record offset; records end at the page end
};

struct BTreeHeader {
    if (g_btree == BTreeVersion::V15) {
        u16 first_free_page;
        u16 page_size;
        u16 root_page;
        u32 record_count;
        u16 page_count;
        u8 unknown;
    } else {
        u32 first_free_page;
        u16 page_size;
        u32 root_page;
        u32 record_count;
        u32 page_count;   // pages in use; the section may hold more
        u8 unknown;
    }
    char magic[];         // "B-tree v2" or "B-tree v 1.6 (C) Pol 1990"
    if (g_btree == BTreeVersion::V20)
        u8 unknown_after_magic;   // 0x01 at 0x1D; rest of page 0 is zero
};

// Free-page directory at `first_free_page`. Each listed page holds u32 0,
// u32 directory page number, then zero bytes.
struct FreeDirectory {
    u32 count;
    u32 unknown;          // 0 in all samples
    u32 pages[count];
};

u64 g_header_records = 0;

struct Id0Section {
    g_id0_base = $;
    if (std::mem::read_string($ + 0x0D, 12) == "B-tree v 1.5") {
        g_btree = BTreeVersion::V15;
        g_record_skip = 1;
    } else if (std::mem::read_string($ + 0x13, 12) == "B-tree v 1.6") {
        g_btree = BTreeVersion::V16;
        g_record_skip = 1;
    } else {
        g_btree = BTreeVersion::V20;
        g_record_skip = 0;
    }
    BTreeHeader header;
    g_page_size = header.page_size;
    g_header_records = header.record_count;
    g_pages_parsed = 0;
    g_records_parsed = 0;
    if (header.first_free_page != 0 && g_btree != BTreeVersion::V15)
        FreeDirectory free_pages @ g_id0_base + u128(header.first_free_page) * g_page_size;
    if (header.root_page != 0)
        BTreePage root @ g_id0_base + u128(header.root_page) * g_page_size;
};

// --- ID1: flags per address -------------------------------------------------

enum ItemClass : u8 { Unknown = 0, Tail = 1, Data = 2, Code = 3 };

enum OperandType : u8 {
    Void = 0x0, Hex = 0x1, Decimal = 0x2, Char = 0x3, Segment = 0x4,
    Offset = 0x5, Binary = 0x6, Octal = 0x7, Enum = 0x8, ForcedOp = 0x9,
    StructOffset = 0xA, StackVar = 0xB, Float = 0xC, Custom = 0xD
};

// 32-bit flags of one address (low half of flags64_t, bytes.hpp). The top
// nibble is the data type (FF_BYTE..FF_ZWORD) for data, or FUNC/IMMD/JUMP for code.
bitfield ByteFlags {
    value : 8;
    has_value : 1;
    ItemClass item_class : 2;
    has_comment : 1;
    has_xrefs : 1;
    has_extra_lines : 1;
    has_name : 1;
    has_dummy_name : 1;
    flow_from_prev : 1;
    inverted_sign : 1;
    bitwise_not : 1;
    unused : 1;
    OperandType op0 : 4;
    OperandType op1 : 4;
    type_or_code : 4;
};

struct AddressRange {
    if (g_word == 8) {
        u64 start;
        u64 end;
    } else {
        u32 start;
        u32 end;
    }
};

struct AddressRangeVa {
    if (g_word == 8) {
        u64 start;
        u64 end;
        u64 offset;      // offset of the flags inside the section
    } else {
        u32 start;
        u32 end;
        u32 offset;
    }
};

// Flags of one range: 4 bytes per address from start to end.
struct Id1RangeFlags {
    u64 i = std::core::array_index();
    u64 count = parent.ranges[i].end - parent.ranges[i].start;
    if (count <= g_max_decoded_flags)
        ByteFlags flags[count];
    else
        u32 flags[count];
};

struct Id1RangeFlagsAt {
    u64 i = std::core::array_index();
    u64 count = parent.ranges[i].end - parent.ranges[i].start;
    if (count <= g_max_decoded_flags)
        ByteFlags flags[count] @ g_section_base + parent.ranges[i].offset;
    else
        u32 flags[count] @ g_section_base + parent.ranges[i].offset;
};

// "VA*\0" (IDA 6.5+): header page, then the flags of all ranges back to back.
// Section size = page_count * 0x2000; zero after the range table and after the last flag word.
struct Id1SectionVaX {
    char magic[4];
    u32 version;        // 3
    u32 range_count;
    u32 unknown_0c;     // 0x800
    u32 page_count;     // including the header page
    AddressRange ranges[range_count];
    Id1RangeFlags range_flags[range_count] @ g_section_base + 0x2000;
};

// "Va0".."Va4": each range carries the section offset of its flags. Section size =
// page_count * 0x2000. The page holding the end of the last range is filled with flag
// words for the addresses after it (not zero).
struct Id1SectionVaN {
    char magic[4];
    u16 range_count;
    u16 page_count;
    AddressRangeVa ranges[range_count];
    Id1RangeFlagsAt range_flags[range_count];
};

fn summarize_id1(ref auto va) {
    u64 total = 0;
    for (u32 i = 0, i < va.range_count, i += 1)
        total += va.ranges[i].end - va.ranges[i].start;
    std::print("ID1 {}: {} ranges, {} addresses, {} pages", va.magic, va.range_count, total, va.page_count);
};

struct Id1Section {
    if (std::mem::read_string($, 3) == "VA*")
        Id1SectionVaX va;
    else
        Id1SectionVaN va;
#ifdef IDB_SUMMARY
    summarize_id1(va);
#endif
};

// --- NAM: sorted list of named addresses ------------------------------------

fn summarize_nam(ref auto names, u64 n, u64 page_count, u32 page_size) {
    bool sorted = true;
    for (u64 i = 1, i < n, i += 1)
        if (names[i] <= names[i - 1])
            sorted = false;
    std::print("NAM: {} names, {} pages, fits {}, sorted {}", n, page_count,
        n * g_word <= (page_count - 1) * page_size, sorted);
};

struct NamSection {
    char magic[4];
    if (std::mem::read_string(addressof(magic), 3) == "VA*") {
        u32 version;          // 3
        u32 non_empty;        // 0 or 1
        u32 unknown_0c;       // 0x800
        if (g_word == 8) { u64 page_count; } else { u32 page_count; }
        u32 zero;
        if (g_word == 8) { u64 count; } else { u32 count; }
        u32 page_size = 0x2000;
    } else {
        u16 one;
        if (g_word == 8) { u64 page_count; } else { u32 page_count; }
        u16 zero;
        if (g_word == 8) { u64 count; } else { u32 count; }
        u32 page_size;
    }
    // In IDA2 files `count` is in 4-byte units, twice the number of names. Section size =
    // page_count * page_size; zero after the header fields and after the last name.
    if (g_word == 8)
        u64 names[count / 2] @ g_section_base + page_size;
    else
        u32 names[count] @ g_section_base + page_size;
#ifdef IDB_SUMMARY
    summarize_nam(names, g_word == 8 ? count / 2 : count, page_count, page_size);
#endif
};

// --- ID2: sparse flags (packed) ---------------------------------------------

// The running address starts at 0 for each list and ends at each range's end.
struct Id2Range {
    PackedEa start_delta;  // added to the running address
    PackedEa length;       // added to the running address
};

struct Id2RangeList {
    PackedDd count;
    Id2Range ranges[get_packed_dd(count)];
};

u64 g_id2_address = 0;
bool g_id2_done = false;

// address += delta; an address of all ones ends the list.
struct Id2Entry {
    PackedEa address_delta;
    g_id2_address = (g_id2_address + get_packed_ea(address_delta)) & ((u128(1) << (g_word * 8)) - 1);
    u64 address = g_id2_address;
    if (g_id2_address == (u128(1) << (g_word * 8)) - 1) {
        g_id2_done = true;
    } else {
        PackedDd flags;    // same bits as ByteFlags
        PackedEa length;
    }
} [[format("format_id2_entry")]];

fn format_id2_entry(ref Id2Entry e) {
    return std::format("0x{:X}", e.address);
};

struct Id2Section {
    char magic[9];   // "IDAS\x1D\xA5\x55\x55\x00"
    Id2RangeList ranges_1;
    Id2RangeList ranges_2;
    g_id2_address = 0;
    g_id2_done = false;
    Id2Entry entries[while(!g_id2_done)];
#ifdef IDB_SUMMARY
    std::print("ID2: {} + {} ranges, {} entries, {} bytes", get_packed_dd(ranges_1.count), get_packed_dd(ranges_2.count), std::core::member_count(entries), $ - addressof(this));
#endif
};

// --- Sections in v1-v6 files ------------------------------------------------

struct SectionBody<auto Kind, auto Size> {
    g_section_base = $;
    match (Kind) {
        (SectionKind::Id0): Id0Section id0;
        (SectionKind::Id1): Id1Section id1;
        (SectionKind::Nam): NamSection nam;
        (SectionKind::Til): TilFile til;
        (SectionKind::Id2): Id2Section id2;
        (_): u8 data[Size];
    }
#ifdef IDB_SUMMARY
    if (Kind == SectionKind::Til || Kind == SectionKind::Id2)
        std::print("{}: parsed {} of {} bytes", Kind, $ - g_section_base, Size);
#endif
};

// Header u8 compression + u32 (v1-v4) or u64 (v5, v6) stored length, then data.
struct Section<auto Kind> {
    SectionCompression compression;
    if (g_version >= 5)
        u64 length;
    else
        u32 length;
    if (compression != SectionCompression::None)
        u8 compressed_data[length] [[comment("zlib stream, opaque here")]];
    else if (length != 0)
        SectionBody<Kind, length> body @ $;
};

struct IdbFileV1 {
    FileHeaderV1 header;
    if (header.offset_id0 != 0) Section<SectionKind::Id0> id0 @ header.offset_id0;
    if (header.offset_id1 != 0) Section<SectionKind::Id1> id1 @ header.offset_id1;
    if (header.offset_nam != 0) Section<SectionKind::Nam> nam @ header.offset_nam;
    if (header.offset_seg != 0) Section<SectionKind::Seg> seg @ header.offset_seg;
    if (header.offset_til != 0) Section<SectionKind::Til> til @ header.offset_til;
    if (header.offset_id2 != 0) Section<SectionKind::Id2> id2 @ header.offset_id2;
};

struct IdbFileV6 {
    FileHeaderV6 header;
    if (header.offset_id0 != 0) Section<SectionKind::Id0> id0 @ header.offset_id0;
    if (header.offset_id1 != 0) Section<SectionKind::Id1> id1 @ header.offset_id1;
    if (header.offset_nam != 0) Section<SectionKind::Nam> nam @ header.offset_nam;
    if (header.offset_seg != 0) Section<SectionKind::Seg> seg @ header.offset_seg;
    if (header.offset_til != 0) Section<SectionKind::Til> til @ header.offset_til;
    if (header.offset_id2 != 0) Section<SectionKind::Id2> id2 @ header.offset_id2;
};

// --- v910 data stream -------------------------------------------------------

struct StreamSection<auto Kind, auto Size> {
    if (Size != 0)
        SectionBody<Kind, Size> body @ $;
};

struct IdbFileV910 {
    FileHeaderV910 header;
    if (header.compression == SectionCompression::None) {
        u128 at = header.data_offset;
        StreamSection<SectionKind::Id0, header.size_id0> id0 @ at;
        at += header.size_id0;
        StreamSection<SectionKind::Id1, header.size_id1> id1 @ at;
        at += header.size_id1;
        StreamSection<SectionKind::Nam, header.size_nam> nam @ at;
        at += header.size_nam;
        StreamSection<SectionKind::Seg, header.size_seg> seg @ at;
        at += header.size_seg;
        StreamSection<SectionKind::Til, header.size_til> til @ at;
        at += header.size_til;
        StreamSection<SectionKind::Id2, header.size_id2> id2 @ at;
        at += header.size_id2;
        u32 crc32 @ at;    // CRC32 of all preceding stream bytes
    } else {
        // One or more zstd frames; the decompressed stream is the sections in
        // header order followed by the CRC32. No random access.
        u8 compressed_stream[std::mem::size() - header.data_offset] @ header.data_offset;
    }
};

// --- Entry point ------------------------------------------------------------

fn print_summary() {
    std::print("ID0 B-tree: {} pages walked, {} of {} records, key order {}",
        g_pages_parsed, g_records_parsed, g_header_records, g_key_order_ok ? "ok" : "BROKEN");
};

// Picks the layout from the magic at offset 0: a database file, or one
// unpacked section file.
struct IdbFile {
    str magic = std::mem::read_string(0, 4);
    if (magic == "IDA1" || magic == "IDA2") {
        if (magic == "IDA1")
            g_word = 4;
        else
            g_word = 8;
        g_version = std::mem::read_unsigned(0x1E, 2);
        if (g_version == 910)
            IdbFileV910 idb;
        else if (g_version >= 5)
            IdbFileV6 idb;
        else
            IdbFileV1 idb;
    } else if (std::mem::read_string(0, 6) == "IDATIL") {
        TilFile til;
    } else if (magic == "IDAS") {
        Id2Section id2;
    } else if (std::mem::read_string(0, 2) == "VA" || std::mem::read_string(0, 2) == "Va") {
#ifdef IDB_UNPACKED_NAM
        NamSection nam;
#endif
#ifndef IDB_UNPACKED_NAM
        Id1Section id1;
#endif
    } else {
        Id0Section id0;
    }
};

#ifdef IDB_WORD32
g_word = 4;
#endif

IdbFile file @ 0x00;

#ifdef IDB_SUMMARY
print_summary();
#endif
