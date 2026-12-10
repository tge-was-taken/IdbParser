//! Raw bindings to the C API in `include/idbparser.h`. Ownership and threading rules are in
//! `bindings/README.md`; the `idbparser` crate wraps them in a safe API.
#![allow(non_camel_case_types)]
#![no_std]

use core::ffi::c_char;
use core::ffi::c_void;

pub type idb_status = i32;
pub const IDB_OK: idb_status = 0;
pub const IDB_END: idb_status = 1;
pub const IDB_NOT_FOUND: idb_status = 2;
pub const IDB_ERR_ARGUMENT: idb_status = 3;
pub const IDB_ERR_HANDLE: idb_status = 4;
pub const IDB_ERR_IO: idb_status = 5;
pub const IDB_ERR_FORMAT: idb_status = 6;
pub const IDB_ERR_UNSUPPORTED: idb_status = 7;
pub const IDB_ERR_STATE: idb_status = 8;
pub const IDB_ERR_INTERNAL: idb_status = 9;

#[repr(C)]
pub struct idb_db {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct idb_cursor {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct idb_btree_cursor {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct idb_til {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_open_options {
    pub in_memory_limit: i64,
    pub page_release_interval: i64,
    pub temp_directory: *const c_char,
    pub til_directory: *const c_char,
}

pub const IDB_COMPRESSION_KEEP: i32 = -1;
pub const IDB_COMPRESSION_NONE: i32 = 0;
pub const IDB_COMPRESSION_ZLIB: i32 = 2;
pub const IDB_COMPRESSION_ZSTD: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_write_options {
    pub compression: i32,
    pub zlib_level: i32,
    pub zstd_level: i32,
    pub reencode: u8,
    pub rebuild_id0: u8,
}

pub const IDB_HAS_IMAGE_BASE: u32 = 0x1;
pub const IDB_HAS_INPUT_SIZE: u32 = 0x2;
pub const IDB_HAS_INPUT_CRC32: u32 = 0x4;
pub const IDB_HAS_DB_VERSION: u32 = 0x8;
pub const IDB_HAS_CREATION_TIME: u32 = 0x10;
pub const IDB_HAS_MIN_EA: u32 = 0x20;
pub const IDB_HAS_MAX_EA: u32 = 0x40;
pub const IDB_HAS_START_EA: u32 = 0x80;
pub const IDB_HAS_MAIN_EA: u32 = 0x100;
pub const IDB_HAS_LFLAGS: u32 = 0x200;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_info {
    pub root_node_id: u64,
    pub image_base: u64,
    pub input_file_size: u64,
    pub database_version: u64,
    pub creation_time: u64,
    pub min_ea: u64,
    pub max_ea: u64,
    pub start_ea: u64,
    pub main_ea: u64,
    pub net_delta: u64,
    pub input_crc32: u32,
    pub lflags: u32,
    pub present: u32,
    pub app_bitness: i32,
    pub word_size: i32,
    pub info_version: u16,
    pub header_version: u16,
    pub is_big_endian: u8,
}

pub const IDB_STR_PATH: i32 = 0;
pub const IDB_STR_PROCESSOR: i32 = 1;
pub const IDB_STR_IDA_VERSION: i32 = 2;
pub const IDB_STR_INPUT_PATH: i32 = 3;
pub const IDB_STR_FILE_FORMAT: i32 = 4;
pub const IDB_STR_INPUT_MD5: i32 = 5;
pub const IDB_STR_INPUT_SHA256: i32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_segment {
    pub start: u64,
    pub end: u64,
    pub name_id: u64,
    pub class_id: u64,
    pub org_base: u64,
    pub selector: u64,
    pub flags: u32,
    pub align: u32,
    pub combination: u32,
    pub permissions: u32,
    pub bitness: u32,
    pub type_: u32,
    pub color: u32,
    pub address_bits: i32,
    pub name: *const c_char,
    pub class_name: *const c_char,
}

pub const IDB_FUNC_TAIL: u64 = 0x8000;
pub const IDB_FUNC_DEFAULT_FLAGS: u64 = 0x4200;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_function {
    pub start: u64,
    pub end: u64,
    pub flags: u64,
    pub owner: u64,
    pub frame_node: u64,
    pub frame_size: u64,
    pub args_size: u64,
    pub color: u32,
    pub saved_regs_size: u16,
    pub tail_count: u16,
    pub is_tail: u8,
    pub name: *const c_char,
}

pub const IDB_COMMENT_REGULAR: i32 = 0;
pub const IDB_COMMENT_REPEATABLE: i32 = 1;
pub const IDB_COMMENT_ANTERIOR: i32 = 2;
pub const IDB_COMMENT_POSTERIOR: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_comment {
    pub address: u64,
    pub kind: i32,
    pub line: i32,
    pub text: *const c_char,
}

pub const IDB_DATA_BYTE: u32 = 0;
pub const IDB_DATA_WORD: u32 = 1;
pub const IDB_DATA_DWORD: u32 = 2;
pub const IDB_DATA_QWORD: u32 = 3;
pub const IDB_DATA_TBYTE: u32 = 4;
pub const IDB_DATA_OWORD: u32 = 7;
pub const IDB_DATA_FLOAT: u32 = 8;
pub const IDB_DATA_DOUBLE: u32 = 9;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_type {
    pub ordinal: u64,
    pub size: i64,
    pub flags: u32,
    pub index: i32,
    pub name: *const c_char,
    pub declaration: *const c_char,
    pub comment: *const c_char,
    pub type_string: *const u8,
    pub type_string_length: usize,
    pub field_names: *const u8,
    pub field_names_length: usize,
    pub field_comments: *const u8,
    pub field_comments_length: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_entry_point {
    pub ordinal: u64,
    pub address: u64,
    pub name: *const c_char,
    pub forwarder: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_import {
    pub address: u64,
    pub ordinal: u64,
    pub module_index: i32,
    pub module: *const c_char,
    pub name: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_til_info {
    pub format: u32,
    pub flags: u32,
    pub type_count: u32,
    pub symbol_count: u32,
    pub macro_count: u32,
    pub next_ordinal: u32,
    pub pointer_size: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_netnode_record {
    pub tag: u8,
    pub has_index: u8,
    pub index: u64,
    pub subkey: *const u8,
    pub subkey_length: usize,
    pub value: *const u8,
    pub value_length: usize,
}

pub const IDB_SEEK_EQUAL: i32 = 0;
pub const IDB_SEEK_GREATER_OR_EQUAL: i32 = 1;
pub const IDB_SEEK_GREATER: i32 = 2;
pub const IDB_SEEK_LESS_OR_EQUAL: i32 = 3;
pub const IDB_SEEK_LESS: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct idb_switch_info {
    pub jump_table: u64,
    pub values: u64,
    pub default_jump: u64,
    pub start_address: u64,
    pub indirect_low_case: i64,
    pub element_base: u64,
    pub custom: u64,
    pub expression_address: u64,
    pub flags: u32,
    pub case_count: i32,
    pub jump_case_count: i32,
    pub reg: i32,
    pub version: i32,
    pub mark_count: u32,
    pub element_size: i32,
    pub value_element_size: i32,
    pub shift: i32,
    pub register_data_type: u8,
}

extern "C" {
    pub fn idb_version() -> *const c_char;
    pub fn idb_last_error() -> *const c_char;
    pub fn idb_free(memory: *mut c_void);

    pub fn idb_open(path: *const c_char, options: *const idb_open_options, db: *mut *mut idb_db) -> idb_status;
    pub fn idb_close(db: *mut idb_db) -> idb_status;
    pub fn idb_write(db: *mut idb_db, path: *const c_char, options: *const idb_write_options) -> idb_status;

    pub fn idb_cursor_free(cursor: *mut idb_cursor) -> idb_status;

    pub fn idb_get_info(db: *mut idb_db, info: *mut idb_info) -> idb_status;
    pub fn idb_get_info_string(db: *mut idb_db, which: i32, text: *mut *mut c_char) -> idb_status;

    pub fn idb_segments(db: *mut idb_db, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_segments_next(cursor: *mut idb_cursor, segment: *mut idb_segment) -> idb_status;
    pub fn idb_find_segment(db: *mut idb_db, ea: u64, segment: *mut idb_segment) -> idb_status;
    pub fn idb_add_segment(db: *mut idb_db, start: u64, end: u64, name: *const c_char, class_name: *const c_char, permissions: u32, bitness: i32) -> idb_status;
    pub fn idb_delete_segment(db: *mut idb_db, start: u64) -> idb_status;
    pub fn idb_set_segment_name(db: *mut idb_db, start: u64, name: *const c_char) -> idb_status;
    pub fn idb_set_segment_class(db: *mut idb_db, start: u64, class_name: *const c_char) -> idb_status;
    pub fn idb_set_segment_permissions(db: *mut idb_db, start: u64, permissions: u32) -> idb_status;
    pub fn idb_set_segment_alignment(db: *mut idb_db, start: u64, align: u32) -> idb_status;
    pub fn idb_set_segment_combination(db: *mut idb_db, start: u64, combination: u32) -> idb_status;
    pub fn idb_set_segment_color(db: *mut idb_db, start: u64, color: u32) -> idb_status;
    pub fn idb_set_segment_bitness(db: *mut idb_db, start: u64, bitness: u32) -> idb_status;
    pub fn idb_set_segment_start(db: *mut idb_db, start: u64, new_start: u64) -> idb_status;
    pub fn idb_set_segment_end(db: *mut idb_db, start: u64, end: u64) -> idb_status;
    pub fn idb_set_segment_register(db: *mut idb_db, start: u64, reg: i32, value: u64) -> idb_status;

    pub fn idb_functions(db: *mut idb_db, include_tails: i32, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_functions_next(cursor: *mut idb_cursor, function: *mut idb_function) -> idb_status;
    pub fn idb_find_function(db: *mut idb_db, ea: u64, function: *mut idb_function) -> idb_status;
    pub fn idb_find_function_chunk(db: *mut idb_db, ea: u64, function: *mut idb_function) -> idb_status;
    pub fn idb_get_function_tails(db: *mut idb_db, start: u64, tails: *mut idb_function, capacity: usize, count: *mut usize) -> idb_status;
    pub fn idb_get_function_comment(db: *mut idb_db, start: u64, repeatable: i32, text: *mut *mut c_char) -> idb_status;
    pub fn idb_set_function_comment(db: *mut idb_db, start: u64, text: *const c_char, repeatable: i32) -> idb_status;
    pub fn idb_create_function(db: *mut idb_db, start: u64, end: u64, flags: u64) -> idb_status;
    pub fn idb_delete_function(db: *mut idb_db, start: u64) -> idb_status;
    pub fn idb_set_function_end(db: *mut idb_db, start: u64, end: u64) -> idb_status;
    pub fn idb_set_function_flags(db: *mut idb_db, start: u64, flags: u64) -> idb_status;
    pub fn idb_append_function_tail(db: *mut idb_db, start: u64, tail_start: u64, tail_end: u64) -> idb_status;
    pub fn idb_remove_function_tail(db: *mut idb_db, start: u64, tail_start: u64) -> idb_status;
    pub fn idb_set_tail_owner(db: *mut idb_db, tail_start: u64, owner: u64) -> idb_status;

    pub fn idb_names(db: *mut idb_db, first: u64, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_names_next(cursor: *mut idb_cursor, ea: *mut u64, name: *mut *const c_char) -> idb_status;
    pub fn idb_name_count(db: *mut idb_db, count: *mut u64) -> idb_status;
    pub fn idb_get_name(db: *mut idb_db, ea: u64, name: *mut *mut c_char) -> idb_status;
    pub fn idb_get_address(db: *mut idb_db, name: *const c_char, ea: *mut u64) -> idb_status;
    pub fn idb_set_name(db: *mut idb_db, ea: u64, name: *const c_char) -> idb_status;
    pub fn idb_delete_name(db: *mut idb_db, ea: u64) -> idb_status;

    pub fn idb_comments(db: *mut idb_db, first: u64, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_comments_next(cursor: *mut idb_cursor, comment: *mut idb_comment) -> idb_status;
    pub fn idb_get_comment(db: *mut idb_db, ea: u64, repeatable: i32, text: *mut *mut c_char) -> idb_status;
    pub fn idb_set_comment(db: *mut idb_db, ea: u64, text: *const c_char, repeatable: i32) -> idb_status;
    pub fn idb_get_extra_lines(db: *mut idb_db, ea: u64, posterior: i32, text: *mut *mut c_char) -> idb_status;
    pub fn idb_set_extra_lines(db: *mut idb_db, ea: u64, posterior: i32, lines: *const *const c_char, count: usize) -> idb_status;

    pub fn idb_get_flags(db: *mut idb_db, ea: u64, flags: *mut u32) -> idb_status;
    pub fn idb_get_item(db: *mut idb_db, ea: u64, head: *mut u64, end: *mut u64) -> idb_status;
    pub fn idb_undefine(db: *mut idb_db, ea: u64, count: u64) -> idb_status;
    pub fn idb_create_data(db: *mut idb_db, ea: u64, size: u64, data_type: u32) -> idb_status;
    pub fn idb_set_operand_type(db: *mut idb_db, ea: u64, operand: i32, operand_type: u32) -> idb_status;

    pub fn idb_types(db: *mut idb_db, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_types_next(cursor: *mut idb_cursor, type_: *mut idb_type) -> idb_status;
    pub fn idb_type_count(db: *mut idb_db, count: *mut u32) -> idb_status;
    pub fn idb_find_type(db: *mut idb_db, name: *const c_char, ordinal: *mut u64) -> idb_status;
    pub fn idb_print_type(db: *mut idb_db, ordinal: u64, declaration: *mut *mut c_char) -> idb_status;
    pub fn idb_parse_decl(db: *mut idb_db, text: *const c_char, name: *mut *mut c_char, type_string: *mut *mut u8, type_string_length: *mut usize, field_names: *mut *mut u8, field_names_length: *mut usize, field_comments: *mut *mut u8, field_comments_length: *mut usize) -> idb_status;
    pub fn idb_types_add_decl(db: *mut idb_db, text: *const c_char, ordinals: *mut *mut u64, count: *mut usize) -> idb_status;
    pub fn idb_add_type(db: *mut idb_db, name: *const c_char, type_string: *const u8, type_string_length: usize, field_names: *const u8, field_names_length: usize, field_comments: *const u8, field_comments_length: usize, comment: *const c_char, ordinal: *mut u64) -> idb_status;
    pub fn idb_replace_type(db: *mut idb_db, ordinal: u64, name: *const c_char, type_string: *const u8, type_string_length: usize, field_names: *const u8, field_names_length: usize, field_comments: *const u8, field_comments_length: usize, comment: *const c_char) -> idb_status;
    pub fn idb_rename_type(db: *mut idb_db, ordinal: u64, name: *const c_char) -> idb_status;
    pub fn idb_delete_type(db: *mut idb_db, ordinal: u64) -> idb_status;
    pub fn idb_set_type_alias(db: *mut idb_db, source: u64, target: u64) -> idb_status;

    pub fn idb_entry_points(db: *mut idb_db, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_entry_points_next(cursor: *mut idb_cursor, entry: *mut idb_entry_point) -> idb_status;
    pub fn idb_imports(db: *mut idb_db, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_imports_next(cursor: *mut idb_cursor, item: *mut idb_import) -> idb_status;

    pub fn idb_til_open(path: *const c_char, til_directory: *const c_char, til: *mut *mut idb_til) -> idb_status;
    pub fn idb_til_close(til: *mut idb_til) -> idb_status;
    pub fn idb_til_get_info(til: *mut idb_til, info: *mut idb_til_info) -> idb_status;
    pub fn idb_til_get_description(til: *mut idb_til, text: *mut *mut c_char) -> idb_status;
    pub fn idb_til_types(til: *mut idb_til, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_til_find_type(til: *mut idb_til, name: *const c_char, ordinal: *mut u64) -> idb_status;
    pub fn idb_til_print_type(til: *mut idb_til, ordinal: u64, declaration: *mut *mut c_char) -> idb_status;

    pub fn idb_netnode_find(db: *mut idb_db, name: *const c_char, node: *mut u64) -> idb_status;
    pub fn idb_netnode_create(db: *mut idb_db, name: *const c_char, node: *mut u64) -> idb_status;
    pub fn idb_netnode_delete(db: *mut idb_db, node: u64) -> idb_status;
    pub fn idb_netnode_get_name(db: *mut idb_db, node: u64, name: *mut *mut c_char) -> idb_status;
    pub fn idb_netnode_set_name(db: *mut idb_db, node: u64, name: *const c_char) -> idb_status;
    pub fn idb_netnode_get_value(db: *mut idb_db, node: u64, value: *mut *mut u8, length: *mut usize) -> idb_status;
    pub fn idb_netnode_set_value(db: *mut idb_db, node: u64, value: *const u8, length: usize) -> idb_status;
    pub fn idb_netnode_delete_value(db: *mut idb_db, node: u64) -> idb_status;
    pub fn idb_netnode_get_altval(db: *mut idb_db, node: u64, tag: u8, index: u64, value: *mut u64) -> idb_status;
    pub fn idb_netnode_set_altval(db: *mut idb_db, node: u64, tag: u8, index: u64, value: u64) -> idb_status;
    pub fn idb_netnode_get_supval(db: *mut idb_db, node: u64, tag: u8, index: u64, value: *mut *mut u8, length: *mut usize) -> idb_status;
    pub fn idb_netnode_set_supval(db: *mut idb_db, node: u64, tag: u8, index: u64, value: *const u8, length: usize) -> idb_status;
    pub fn idb_netnode_delete_supval(db: *mut idb_db, node: u64, tag: u8, index: u64) -> idb_status;
    pub fn idb_netnode_get_hashval(db: *mut idb_db, node: u64, tag: u8, key: *const u8, key_length: usize, value: *mut *mut u8, length: *mut usize) -> idb_status;
    pub fn idb_netnode_set_hashval(db: *mut idb_db, node: u64, tag: u8, key: *const u8, key_length: usize, value: *const u8, length: usize) -> idb_status;
    pub fn idb_netnode_delete_hashval(db: *mut idb_db, node: u64, tag: u8, key: *const u8, key_length: usize) -> idb_status;
    pub fn idb_netnode_get_blob(db: *mut idb_db, node: u64, tag: u8, start: u64, value: *mut *mut u8, length: *mut usize) -> idb_status;
    pub fn idb_netnode_set_blob(db: *mut idb_db, node: u64, tag: u8, start: u64, value: *const u8, length: usize) -> idb_status;
    pub fn idb_netnode_delete_blob(db: *mut idb_db, node: u64, tag: u8, start: u64) -> idb_status;
    pub fn idb_netnode_records(db: *mut idb_db, node: u64, tag: u8, cursor: *mut *mut idb_cursor) -> idb_status;
    pub fn idb_netnode_records_next(cursor: *mut idb_cursor, record: *mut idb_netnode_record) -> idb_status;

    pub fn idb_btree_record_count(db: *mut idb_db, count: *mut u64) -> idb_status;
    pub fn idb_btree_get(db: *mut idb_db, key: *const u8, key_length: usize, value: *mut *mut u8, length: *mut usize) -> idb_status;
    pub fn idb_btree_cursor_open(db: *mut idb_db, cursor: *mut *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_cursor_free(cursor: *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_first(cursor: *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_last(cursor: *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_next(cursor: *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_prev(cursor: *mut idb_btree_cursor) -> idb_status;
    pub fn idb_btree_seek(cursor: *mut idb_btree_cursor, key: *const u8, key_length: usize, mode: i32) -> idb_status;
    pub fn idb_btree_record(cursor: *mut idb_btree_cursor, key: *mut *const u8, key_length: *mut usize, value: *mut *const u8, value_length: *mut usize) -> idb_status;

    pub fn idb_print_address_type(db: *mut idb_db, ea: u64, declaration: *mut *mut c_char) -> idb_status;
    pub fn idb_get_address_type_bytes(db: *mut idb_db, ea: u64, type_string: *mut *mut u8, type_string_length: *mut usize, field_names: *mut *mut u8, field_names_length: *mut usize) -> idb_status;
    pub fn idb_get_switch_info(db: *mut idb_db, ea: u64, info: *mut idb_switch_info) -> idb_status;
    pub fn idb_get_switch_marks(db: *mut idb_db, ea: u64, marks: *mut u64, capacity: usize, count: *mut usize) -> idb_status;
}
