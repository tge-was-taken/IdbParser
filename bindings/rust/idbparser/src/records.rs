use std::ffi::c_char;

use idbparser_sys as sys;

use crate::convert::{read_bytes, read_string};
use crate::cursor::read_record;
use crate::error::{Error, Result};

/// Key byte after the node id: b'A' alt, b'S' sup, b'H' hash, b'V' value, b'N' name.
pub type NetnodeTag = u8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentKind {
    Regular,
    Repeatable,
    /// Extra line before the item.
    Anterior,
    /// Extra line after the item.
    Posterior,
}

impl CommentKind {
    fn from_raw(kind: i32) -> Result<CommentKind> {
        match kind {
            sys::IDB_COMMENT_REGULAR => Ok(CommentKind::Regular),
            sys::IDB_COMMENT_REPEATABLE => Ok(CommentKind::Repeatable),
            sys::IDB_COMMENT_ANTERIOR => Ok(CommentKind::Anterior),
            sys::IDB_COMMENT_POSTERIOR => Ok(CommentKind::Posterior),
            _ => Err(Error::new(crate::ErrorKind::Internal, sys::IDB_ERR_INTERNAL, format!("unknown comment kind {kind}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataType {
    Byte,
    Word,
    Dword,
    Qword,
    Tbyte,
    Oword,
    Float,
    Double,
}

impl DataType {
    pub(crate) fn to_raw(self) -> u32 {
        match self {
            DataType::Byte => sys::IDB_DATA_BYTE,
            DataType::Word => sys::IDB_DATA_WORD,
            DataType::Dword => sys::IDB_DATA_DWORD,
            DataType::Qword => sys::IDB_DATA_QWORD,
            DataType::Tbyte => sys::IDB_DATA_TBYTE,
            DataType::Oword => sys::IDB_DATA_OWORD,
            DataType::Float => sys::IDB_DATA_FLOAT,
            DataType::Double => sys::IDB_DATA_DOUBLE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekMode {
    Equal,
    GreaterOrEqual,
    Greater,
    LessOrEqual,
    Less,
}

impl SeekMode {
    pub(crate) fn to_raw(self) -> i32 {
        match self {
            SeekMode::Equal => sys::IDB_SEEK_EQUAL,
            SeekMode::GreaterOrEqual => sys::IDB_SEEK_GREATER_OR_EQUAL,
            SeekMode::Greater => sys::IDB_SEEK_GREATER,
            SeekMode::LessOrEqual => sys::IDB_SEEK_LESS_OR_EQUAL,
            SeekMode::Less => sys::IDB_SEEK_LESS,
        }
    }
}

/// Database header and settings. Fields the database does not store are None.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseInfo {
    pub path: String,
    pub processor: String,
    pub word_size: i32,
    pub app_bitness: i32,
    pub info_version: u16,
    pub header_version: u16,
    pub root_node_id: u64,
    pub net_delta: u64,
    pub is_big_endian: bool,
    pub ida_version: Option<String>,
    pub input_path: Option<String>,
    pub file_format: Option<String>,
    pub input_md5: Option<String>,
    pub input_sha256: Option<String>,
    pub image_base: Option<u64>,
    pub input_file_size: Option<u64>,
    pub input_crc32: Option<u32>,
    pub database_version: Option<u64>,
    /// Seconds since the Unix epoch.
    pub creation_time: Option<u64>,
    pub min_ea: Option<u64>,
    pub max_ea: Option<u64>,
    pub start_ea: Option<u64>,
    pub main_ea: Option<u64>,
    pub lflags: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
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
    pub segment_type: u32,
    pub color: u32,
    pub address_bits: i32,
    pub name: Option<String>,
    pub class_name: Option<String>,
}

impl Segment {
    pub(crate) fn from_raw(raw: &sys::idb_segment) -> Segment {
        // SAFETY: the name pointers are NULL or strings owned by the library until its next call.
        let (name, class_name) = unsafe { (read_string(raw.name), read_string(raw.class_name)) };
        Segment {
            start: raw.start,
            end: raw.end,
            name_id: raw.name_id,
            class_id: raw.class_id,
            org_base: raw.org_base,
            selector: raw.selector,
            flags: raw.flags,
            align: raw.align,
            combination: raw.combination,
            permissions: raw.permissions,
            bitness: raw.bitness,
            segment_type: raw.type_,
            color: raw.color,
            address_bits: raw.address_bits,
            name,
            class_name,
        }
    }

    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<Segment>> {
        Ok(read_record(cursor, sys::idb_segments_next)?.map(|raw| Segment::from_raw(&raw)))
    }
}

/// A function entry chunk or, when `is_tail`, a tail chunk owned by `owner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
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
    pub is_tail: bool,
    pub name: Option<String>,
}

impl Function {
    pub(crate) fn from_raw(raw: &sys::idb_function) -> Function {
        Function {
            start: raw.start,
            end: raw.end,
            flags: raw.flags,
            owner: raw.owner,
            frame_node: raw.frame_node,
            frame_size: raw.frame_size,
            args_size: raw.args_size,
            color: raw.color,
            saved_regs_size: raw.saved_regs_size,
            tail_count: raw.tail_count,
            is_tail: raw.is_tail != 0,
            // SAFETY: NULL or a string owned by the library until its next call.
            name: unsafe { read_string(raw.name) },
        }
    }

    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<Function>> {
        Ok(read_record(cursor, sys::idb_functions_next)?.map(|raw| Function::from_raw(&raw)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub address: u64,
    pub name: String,
}

impl Name {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<Name>> {
        let mut address = 0;
        let mut name: *const c_char = std::ptr::null();
        // SAFETY: the cursor is live; the name stays valid until the cursor's next call.
        match unsafe { sys::idb_names_next(cursor, &mut address, &mut name) } {
            sys::IDB_OK => Ok(Some(Name { address, name: unsafe { read_string(name) }.unwrap_or_default() })),
            sys::IDB_END => Ok(None),
            status => Err(Error::from_status(status)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    pub address: u64,
    pub kind: CommentKind,
    /// Line number of an extra line, else 0.
    pub line: i32,
    pub text: String,
}

impl Comment {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<Comment>> {
        let Some(raw) = read_record(cursor, sys::idb_comments_next)? else { return Ok(None) };
        Ok(Some(Comment {
            address: raw.address,
            kind: CommentKind::from_raw(raw.kind)?,
            line: raw.line,
            // SAFETY: NULL or a string owned by the cursor until its next call.
            text: unsafe { read_string(raw.text) }.unwrap_or_default(),
        }))
    }
}

/// A local type of a database, or a type of a .til file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalType {
    pub ordinal: u64,
    /// None when the size is unknown.
    pub size: Option<u64>,
    pub flags: u32,
    pub index: i32,
    pub name: String,
    /// None when the type cannot be decoded.
    pub declaration: Option<String>,
    pub comment: Option<String>,
    pub type_string: Vec<u8>,
    pub field_names: Vec<u8>,
    pub field_comments: Vec<u8>,
}

/// A type parsed from C declarations, encoded as `Database::add_type` takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedType {
    pub name: String,
    pub type_string: Vec<u8>,
    pub field_names: Vec<u8>,
    pub field_comments: Vec<u8>,
}

impl LocalType {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<LocalType>> {
        let Some(raw) = read_record(cursor, sys::idb_types_next)? else { return Ok(None) };
        // SAFETY: the pointers are NULL or owned by the cursor until its next call, with the given lengths.
        unsafe {
            Ok(Some(LocalType {
                ordinal: raw.ordinal,
                size: u64::try_from(raw.size).ok(),
                flags: raw.flags,
                index: raw.index,
                name: read_string(raw.name).unwrap_or_default(),
                declaration: read_string(raw.declaration),
                comment: read_string(raw.comment).filter(|c| !c.is_empty()),
                type_string: read_bytes(raw.type_string, raw.type_string_length),
                field_names: read_bytes(raw.field_names, raw.field_names_length),
                field_comments: read_bytes(raw.field_comments, raw.field_comments_length),
            }))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPoint {
    /// Export ordinal, or the address when the entry has none.
    pub ordinal: u64,
    pub address: u64,
    pub name: String,
    pub forwarder: Option<String>,
}

impl EntryPoint {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<EntryPoint>> {
        let Some(raw) = read_record(cursor, sys::idb_entry_points_next)? else { return Ok(None) };
        // SAFETY: NULL or strings owned by the cursor until its next call.
        unsafe {
            Ok(Some(EntryPoint {
                ordinal: raw.ordinal,
                address: raw.address,
                name: read_string(raw.name).unwrap_or_default(),
                forwarder: read_string(raw.forwarder),
            }))
        }
    }
}

/// One imported item; the cursor lists them module by module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub address: u64,
    /// Ordinal of an import by ordinal, else 0.
    pub ordinal: u64,
    pub module_index: i32,
    pub module: String,
    /// None for imports by ordinal.
    pub name: Option<String>,
}

impl Import {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<Import>> {
        let Some(raw) = read_record(cursor, sys::idb_imports_next)? else { return Ok(None) };
        // SAFETY: NULL or strings owned by the cursor until its next call.
        unsafe {
            Ok(Some(Import {
                address: raw.address,
                ordinal: raw.ordinal,
                module_index: raw.module_index,
                module: read_string(raw.module).unwrap_or_default(),
                name: read_string(raw.name),
            }))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetnodeRecord {
    pub tag: NetnodeTag,
    pub index: Option<u64>,
    pub subkey: Vec<u8>,
    pub value: Vec<u8>,
}

impl NetnodeRecord {
    pub(crate) fn read_next(cursor: *mut sys::idb_cursor) -> Result<Option<NetnodeRecord>> {
        let Some(raw) = read_record(cursor, sys::idb_netnode_records_next)? else { return Ok(None) };
        // SAFETY: NULL or bytes owned by the cursor until its next call, with the given lengths.
        unsafe {
            Ok(Some(NetnodeRecord {
                tag: raw.tag,
                index: (raw.has_index != 0).then_some(raw.index),
                subkey: read_bytes(raw.subkey, raw.subkey_length),
                value: read_bytes(raw.value, raw.value_length),
            }))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TilInfo {
    pub format: u32,
    pub flags: u32,
    pub type_count: u32,
    pub symbol_count: u32,
    pub macro_count: u32,
    pub next_ordinal: u32,
    pub pointer_size: i32,
}

/// A switch at an indirect jump. Absent addresses are None.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchInfo {
    pub flags: u32,
    pub case_count: i32,
    pub jump_table: u64,
    /// Low case, or the values table when the switch is sparse.
    pub values: u64,
    pub default_jump: Option<u64>,
    pub start_address: Option<u64>,
    pub jump_case_count: i32,
    pub indirect_low_case: i64,
    pub element_base: u64,
    pub register: i32,
    pub register_data_type: u8,
    pub custom: u64,
    pub version: i32,
    pub expression_address: Option<u64>,
    pub element_size: i32,
    pub value_element_size: i32,
    pub shift: i32,
    pub marks: Vec<u64>,
}

impl SwitchInfo {
    pub(crate) fn from_raw(raw: &sys::idb_switch_info, marks: Vec<u64>) -> SwitchInfo {
        let address = |value: u64| (value != u64::MAX).then_some(value);
        SwitchInfo {
            flags: raw.flags,
            case_count: raw.case_count,
            jump_table: raw.jump_table,
            values: raw.values,
            default_jump: address(raw.default_jump),
            start_address: address(raw.start_address),
            jump_case_count: raw.jump_case_count,
            indirect_low_case: raw.indirect_low_case,
            element_base: raw.element_base,
            register: raw.reg,
            register_data_type: raw.register_data_type,
            custom: raw.custom,
            version: raw.version,
            expression_address: address(raw.expression_address),
            element_size: raw.element_size,
            value_element_size: raw.value_element_size,
            shift: raw.shift,
            marks,
        }
    }
}
