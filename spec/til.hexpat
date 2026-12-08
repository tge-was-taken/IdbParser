#pragma description IDA type library (.til file or IDB TIL section)
#pragma endian little
#pragma once

// Layout of the IDATIL format, as written by IDA 5.0 to 9.3 (format 0x10 to 0x12).
// Works on standalone .til files and on the TIL section of an .idb/.i64, which
// idb.hexpat parses by including this file with IDB_TIL_NO_MAIN defined.
// Buckets of files with TIL_ZIP (stock .til files) are zlib streams and are
// shown as opaque bytes; IDB TIL sections are never zipped.
// Sources: idb-rs src/til/section.rs, src/til.rs; ida-sdk typeinf.hpp.

import std.mem;
import std.io;
import std.string;

#pragma pattern_limit 50000000
#pragma array_limit 100000000
#pragma loop_limit 100000000

u32 g_til_format;
u32 g_til_flags;

// Header flags (TIL_*). Format values <= 0xF are themselves the flags.
bitfield TilFlags {
    zip : 1;                // buckets are zlib compressed
    macros : 1;             // macro table present
    extended_sizeof : 1;    // sizes of short, long, long long present
    universal : 1;
    ordinals : 1;           // next-ordinal field present
    aliases : 1;            // ordinal alias table present
    modified : 1;
    streams : 1;            // extra streams follow the macros (layout unknown)
    long_double_size : 1;   // sizeof(long double) present
    reserved : 23;
};

enum TilCompilerId : u8 {
    Unknown = 0,
    VisualCpp = 1,
    BorlandCpp = 2,
    Watcom = 3,
    Gnu = 6,
    VisualAge = 7,
    Delphi = 8
};

bitfield TilCompiler {
    TilCompilerId id : 4;
    reserved : 3;
    unsure : 1;
};

enum TilPointerSize : u8 {
    Unknown = 0,
    Near8Far16OrNear64 = 1,  // N8_F16 when sizeof(int) <= 2, else 64-bit pointers
    Near16Far32 = 2,
    Near32Far48 = 3
};

enum TilMemoryModel : u8 {
    NearNear = 0,
    FarFar = 1,
    NearFar = 2,
    FarNear = 3
};

// High nibble of cm_t; the SDK value is this << 4 (CM_CC_CDECL = 0x30).
enum TilCallConv : u8 {
    Invalid = 0x0,
    Unknown = 0x1,
    VoidArg = 0x2,
    Cdecl = 0x3,
    Ellipsis = 0x4,
    Stdcall = 0x5,
    Pascal = 0x6,
    Fastcall = 0x7,
    Thiscall = 0x8,
    Swift = 0x9,
    Spoiled = 0xA,
    Golang = 0xB,
    Reserved3 = 0xC,
    SpecialEllipsis = 0xD,
    SpecialPurged = 0xE,
    Special = 0xF
};

bitfield TilCm {
    TilPointerSize pointer_size : 2;
    TilMemoryModel model : 2;
    TilCallConv cc : 4;
};

struct TilHeader {
    char magic[6];  // "IDATIL"
    u32 format;     // 0x10..0x12 seen; <= 0xF means "no separate flags field"
    g_til_format = format;
    if (format >= 0x10) {
        TilFlags flags;
        g_til_flags = std::mem::read_unsigned(addressof(flags), 4);
    } else {
        TilFlags flags @ addressof(format);
        g_til_flags = format;
    }
    u8 description_len;
    char description[description_len];  // the length may count a trailing NUL (ntapi64_win10)
    u8 dependencies_len;
    char dependencies[dependencies_len];  // comma-separated base tils
    TilCompiler compiler;
    TilCm cm;
    u8 size_int;
    u8 size_bool;
    u8 size_enum;
    u8 default_align;  // 0 = default, else alignment = 1 << (value - 1)
    if (g_til_flags & 0x4) {
        u8 size_short;
        u8 size_long;
        u8 size_long_long;
    }
    if (g_til_flags & 0x100)
        u8 size_long_double;
};

// dt: 1 or 2 bytes, stored value + 1 so it never contains a zero byte.
struct TilDt {
    u8 b0;
    if (b0 & 0x80)
        u8 b1;
} [[format("format_til_dt")]];

fn get_til_dt_value(ref TilDt d) {
    if (d.b0 & 0x80)
        return ((d.b0 & 0x7F) | (u16(d.b1) << 7)) - 1;
    return d.b0 - 1;
};

fn format_til_dt(ref TilDt d) {
    return std::format("{}", get_til_dt_value(d));
};

struct TilPString {
    TilDt len;
    char text[get_til_dt_value(len)];
} [[format("format_til_pstring")]];

fn format_til_pstring(ref TilPString s) {
    return std::format("\"{}\"", s.text);
};

// NUL-terminated byte string holding a sequence of dt-prefixed strings.
struct TilPStringList {
    TilPString items[while(std::mem::read_unsigned($, 1) != 0)];
    u8 terminator;
};

enum TilBaseType : u8 {
    Unknown = 0x0,
    Void = 0x1,
    Int8 = 0x2,
    Int16 = 0x3,
    Int32 = 0x4,
    Int64 = 0x5,
    Int128 = 0x6,
    Int = 0x7,
    Bool = 0x8,
    Float = 0x9,
    Pointer = 0xA,
    Array = 0xB,
    Function = 0xC,
    Complex = 0xD,      // struct, union, enum or typedef (flags 0, 1, 2, 3)
    Bitfield = 0xE,
    Reserved = 0xF
};

// First type_t byte of a type string. The meaning of `flags` depends on base:
//   Unknown/Void: size class; Int*: 0 unknown sign, 1 signed, 2 unsigned, 3 char;
//   Bool: 0 default, 1 one byte, 2 two/eight bytes, 3 four bytes;
//   Float: 0 float, 1 double, 2 long double, 3 special;
//   Pointer: 0 default, 1 near, 2 far, 3 closure; Array: bit 0 non-based;
//   Function: 0 default, 1 near, 2 far, 3 interrupt;
//   Complex: 0 struct, 1 union, 2 enum, 3 typedef; Bitfield: 0..3 = int8..int64.
bitfield TilTypeByte {
    TilBaseType base : 4;
    flags : 2;
    is_const : 1;
    is_volatile : 1;
};

// Type string (type_t[]), NUL-terminated. Only the first byte is decoded here.
// Encoding after the first byte (typeinf.hpp, idb-rs src/til/*.rs):
//   dt  = 1-2 bytes, see TilDt.
//   de  = 1-5 bytes, 7 bits per byte while bit 7 is set, the last byte gives 6 bits.
//   da  = array (num_elem, base) pair, up to 9 bytes.
//   p_string = dt length + chars.
//   Pointer:  [closure data if flags 3] [TAH attrs] pointee type.
//   Array:    non-based: dt num_elem; else da num_elem, base; [TAH] element type.
//   Function: [CM_CC_SPOILED spoil list] cm_t; [TAH] return type; [argloc if
//             CC special]; unless VoidArg: dt N then N x ([0xFF de flags] type [argloc]);
//             the flags precede their argument (ntapi64_win10).
//   Complex:  dt N; N == 0 -> p_string name (forward ref); N == 0x7FFE -> de N.
//             A de N of 0 is an empty struct or enum, not a forward ref (default.exe).
//             struct/union: pack = N & 7, members = N >> 3; [SDACL attrs];
//             members x (type [value repr if attrs 0x200] [SDACL attrs]
//             [ext bit offset if attrs 0x400]) [ext total size if 0x400].
//             enum: N members, [TAH] attrs (0x20 = 64-bit), bte byte, then de
//             deltas (64-bit: low and high de, accumulated separately). Typedef:
//             p_string name, or "#" + de ordinal for references by ordinal.
//   Bitfield: dt (width << 1 | unsigned); [TAH].
//   TAH attributes start with 0xFE, then the bits 7 per byte (low group first).
//   SDACL: first byte 11xx000x; code (b0 & 1 | b0 >> 3 & 6) + 1, and code 8 means
//   the full bits follow as in TAH. Bits 0-3 alignment, bit 4 extended attributes
//   (dt count, then p_string key + p_string value pairs). Function arg attributes
//   start with 0xFF.
struct TilTypeString {
    if (std::mem::read_unsigned($, 1) != 0) {
        TilTypeByte head;
        u8 rest[while(std::mem::read_unsigned($, 1) != 0)];
    }
    u8 terminator;
};

enum TilStorageClass : u8 {
    Unknown = 0,
    Typedef = 1,
    Extern = 2,
    Static = 3,
    Register = 4,
    Auto = 5,
    Friend = 6,
    Virtual = 7
};

// One symbol or type record (til_bucket_t entry). Type buckets are sorted by
// name ignoring case (np_u).
struct TilTypeEntry {
    u32 flags;  // 0x7FFFFFFF or 0xFFFFFFFF; bit 31 = 64-bit ordinal (format >= 0x12)
    if (flags == 0x7FFFFFFE) {
        // Length-prefixed record (idb-rs ida_reader.rs); no sample has one.
        u32 size;
        u8 data[size];
    } else {
        char name[];
        if (g_til_format >= 0x12 && (flags & 0x80000000) != 0)
            u64 ordinal;
        else
            u32 ordinal;
        TilTypeString type;
        char comment[];
        TilPStringList field_names;
        TilPStringList field_comments;
        TilStorageClass storage_class;
    }
} [[format("format_til_type_entry")]];

fn format_til_type_entry(ref TilTypeEntry e) {
    if (e.flags == 0x7FFFFFFE)
        return std::format("length-prefixed, {} bytes", e.size);
    return std::format("#{} {}", e.ordinal, e.name);
};

// Macro value bytes >= 0x80 are parameter references (index = byte & 0x7F).
struct TilMacro {
    char name[];
    u16 flags;  // bit 8: has parameters, low byte: parameter count
    char value[];
} [[format("format_til_macro")]];

fn format_til_macro(ref TilMacro m) {
    return m.name;
};

struct TilBucket<T> {
    u32 entry_count;
    u32 data_len;  // uncompressed size of the entries
    if (g_til_flags & 0x1) {
        if (entry_count != 0 || data_len != 0) {
            u32 compressed_len;
            u8 zlib_data[compressed_len] [[comment("zlib stream; decompress to data_len bytes of entries")]];
        }
    } else {
        u128 start = $;
        T entries[entry_count];
        if ($ < start + data_len)
            u8 unparsed[start + data_len - $];
    }
};

struct TilAlias {
    u32 source_ordinal;
    u32 target_ordinal;
};

struct TilFile {
    TilHeader header;
    TilBucket<TilTypeEntry> symbols;
    if (g_til_flags & 0x10) {
        u32 next_ordinal;
        if ((g_til_flags & 0x20) && next_ordinal != 0) {
            TilAlias aliases[while(std::mem::read_unsigned($, 4) != 0xFFFFFFFF)];
            u32 aliases_end;  // 0xFFFFFFFF
        }
    }
    TilBucket<TilTypeEntry> types;
    if (g_til_flags & 0x2)
        TilBucket<TilMacro> macros;
    // TIL_STM extra streams would follow here; their layout is unknown.
};

#ifndef IDB_TIL_NO_MAIN
TilFile til @ 0x00;
#endif
