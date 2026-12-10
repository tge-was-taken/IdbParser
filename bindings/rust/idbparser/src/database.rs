use std::ffi::{c_char, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use idbparser_sys as sys;

use crate::convert::{get_pointer, path_to_cstring, take_bytes, take_string, to_cstring, to_optional_cstring};
use crate::cursor::Cursor;
use crate::error::{check, check_found, Error, Result};
use crate::records::*;

/// Options for [`Database::open_with`]. None selects the library default.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    pub in_memory_limit: Option<i64>,
    /// Some(0) never releases pages.
    pub page_release_interval: Option<i64>,
    pub temp_directory: Option<PathBuf>,
    /// Folder with the base TILs the database names.
    pub til_directory: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Compression {
    /// The compression of the open file.
    #[default]
    Keep,
    None,
    Zlib,
    Zstd,
}

/// Options for [`Database::write`] and [`Database::save`]. None selects the library default.
#[derive(Clone, Debug, Default)]
pub struct WriteOptions {
    pub compression: Compression,
    pub zlib_level: Option<i32>,
    pub zstd_level: Option<i32>,
    pub reencode: bool,
    pub rebuild_id0: bool,
}

/// An open .idb or .i64 file, closed on drop. Methods that edit take `&mut self`, so no cursor
/// can be alive during an edit. Edits stay in memory until [`write`](Self::write) or
/// [`save`](Self::save). A database may move between threads but not be shared by them.
pub struct Database {
    handle: *mut sys::idb_db,
    path: PathBuf,
    options: OpenOptions,
}

// SAFETY: the library allows a database on any thread as long as one thread uses it at a time;
// Database is not Sync and its cursors borrow it.
unsafe impl Send for Database {}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Database> {
        Database::open_with(path, &OpenOptions::default())
    }

    pub fn open_with(path: impl AsRef<Path>, options: &OpenOptions) -> Result<Database> {
        let mut db = Database { handle: ptr::null_mut(), path: path.as_ref().to_path_buf(), options: options.clone() };
        db.open_handle()?;
        Ok(db)
    }

    fn open_handle(&mut self) -> Result<()> {
        let path = path_to_cstring(&self.path)?;
        let temp_directory = self.options.temp_directory.as_deref().map(path_to_cstring).transpose()?;
        let til_directory = self.options.til_directory.as_deref().map(path_to_cstring).transpose()?;
        let options = sys::idb_open_options {
            in_memory_limit: self.options.in_memory_limit.unwrap_or(-1),
            page_release_interval: self.options.page_release_interval.unwrap_or(-1),
            temp_directory: get_pointer(&temp_directory),
            til_directory: get_pointer(&til_directory),
        };
        // SAFETY: the strings outlive the call; the library writes the handle on success.
        check(unsafe { sys::idb_open(path.as_ptr(), &options, &mut self.handle) })
    }

    /// Closes the database and reports a failure that drop would ignore.
    pub fn close(mut self) -> Result<()> {
        self.close_handle()
    }

    fn close_handle(&mut self) -> Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
        // SAFETY: the handle came from idb_open and is closed once.
        check(unsafe { sys::idb_close(handle) })
    }

    pub fn is_open(&self) -> bool {
        !self.handle.is_null()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn get_handle(&self) -> Result<*mut sys::idb_db> {
        if self.handle.is_null() {
            Err(Error::closed())
        } else {
            Ok(self.handle)
        }
    }

    /// Calls a function that returns a caller-owned string.
    fn call_string(&self, call: impl FnOnce(*mut sys::idb_db, *mut *mut c_char) -> sys::idb_status) -> Result<Option<String>> {
        let handle = self.get_handle()?;
        let mut text = ptr::null_mut();
        let status = call(handle, &mut text);
        take_string(status, text)
    }

    /// Calls a function that returns caller-owned bytes.
    fn call_bytes(&self, call: impl FnOnce(*mut sys::idb_db, *mut *mut u8, *mut usize) -> sys::idb_status) -> Result<Option<Vec<u8>>> {
        let handle = self.get_handle()?;
        let mut data = ptr::null_mut();
        let mut length = 0;
        let status = call(handle, &mut data, &mut length);
        take_bytes(status, data, length)
    }

    fn call(&mut self, call: impl FnOnce(*mut sys::idb_db) -> sys::idb_status) -> Result<()> {
        check(call(self.get_handle()?))
    }

    fn open_cursor<T>(
        &self,
        open: impl FnOnce(*mut sys::idb_db, *mut *mut sys::idb_cursor) -> sys::idb_status,
        read_next: crate::cursor::ReadNext<T>,
    ) -> Result<Cursor<'_, T>> {
        let handle = self.get_handle()?;
        Cursor::open(|cursor| open(handle, cursor), read_next)
    }

    fn get_info_string(&self, which: i32) -> Result<Option<String>> {
        // SAFETY (all calls through call_string and friends): the handle is live, arguments are valid
        // for the call, and outputs point to locals.
        self.call_string(|db, text| unsafe { sys::idb_get_info_string(db, which, text) })
    }

    pub fn get_info(&self) -> Result<DatabaseInfo> {
        let handle = self.get_handle()?;
        // SAFETY: idb_info holds only integers.
        let mut raw: sys::idb_info = unsafe { std::mem::zeroed() };
        check(unsafe { sys::idb_get_info(handle, &mut raw) })?;
        let field = |flag: u32, value: u64| (raw.present & flag != 0).then_some(value);
        Ok(DatabaseInfo {
            path: self.get_info_string(sys::IDB_STR_PATH)?.unwrap_or_else(|| self.path.display().to_string()),
            processor: self.get_info_string(sys::IDB_STR_PROCESSOR)?.unwrap_or_default(),
            word_size: raw.word_size,
            app_bitness: raw.app_bitness,
            info_version: raw.info_version,
            header_version: raw.header_version,
            root_node_id: raw.root_node_id,
            net_delta: raw.net_delta,
            is_big_endian: raw.is_big_endian != 0,
            ida_version: self.get_info_string(sys::IDB_STR_IDA_VERSION)?,
            input_path: self.get_info_string(sys::IDB_STR_INPUT_PATH)?,
            file_format: self.get_info_string(sys::IDB_STR_FILE_FORMAT)?,
            input_md5: self.get_info_string(sys::IDB_STR_INPUT_MD5)?,
            input_sha256: self.get_info_string(sys::IDB_STR_INPUT_SHA256)?,
            image_base: field(sys::IDB_HAS_IMAGE_BASE, raw.image_base),
            input_file_size: field(sys::IDB_HAS_INPUT_SIZE, raw.input_file_size),
            input_crc32: (raw.present & sys::IDB_HAS_INPUT_CRC32 != 0).then_some(raw.input_crc32),
            database_version: field(sys::IDB_HAS_DB_VERSION, raw.database_version),
            creation_time: field(sys::IDB_HAS_CREATION_TIME, raw.creation_time),
            min_ea: field(sys::IDB_HAS_MIN_EA, raw.min_ea),
            max_ea: field(sys::IDB_HAS_MAX_EA, raw.max_ea),
            start_ea: field(sys::IDB_HAS_START_EA, raw.start_ea),
            main_ea: field(sys::IDB_HAS_MAIN_EA, raw.main_ea),
            lflags: (raw.present & sys::IDB_HAS_LFLAGS != 0).then_some(raw.lflags),
        })
    }

    /// Writes the database with its edits to a new file; `path` must not be the open file.
    pub fn write(&self, path: impl AsRef<Path>, options: &WriteOptions) -> Result<()> {
        let handle = self.get_handle()?;
        let path = path_to_cstring(path.as_ref())?;
        let raw = sys::idb_write_options {
            compression: match options.compression {
                Compression::Keep => sys::IDB_COMPRESSION_KEEP,
                Compression::None => sys::IDB_COMPRESSION_NONE,
                Compression::Zlib => sys::IDB_COMPRESSION_ZLIB,
                Compression::Zstd => sys::IDB_COMPRESSION_ZSTD,
            },
            zlib_level: options.zlib_level.unwrap_or(-1),
            zstd_level: options.zstd_level.unwrap_or(-1),
            reencode: options.reencode.into(),
            rebuild_id0: options.rebuild_id0.into(),
        };
        // SAFETY: the handle is live and the path and options outlive the call.
        check(unsafe { sys::idb_write(handle, path.as_ptr(), &raw) })
    }

    /// Writes the edits over the open file and reopens it. If reopening fails the database is closed.
    pub fn save(&mut self, options: &WriteOptions) -> Result<()> {
        let file_name = self.path.file_name().ok_or_else(|| Error::argument("the path has no file name"))?;
        let mut temp_name = file_name.to_os_string();
        temp_name.push(format!(".{}.tmp", std::process::id()));
        let temp = self.path.with_file_name(temp_name);
        if let Err(error) = self.write(&temp, options) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        self.close_handle()?;
        let io_error = |error: std::io::Error| Error::new(crate::ErrorKind::Io, sys::IDB_ERR_IO, error.to_string());
        fs::rename(&temp, &self.path).map_err(io_error)?;
        self.open_handle()
    }

    // Segments

    pub fn iter_segments(&self) -> Result<Cursor<'_, Segment>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_segments(db, cursor) }, Segment::read_next)
    }

    /// The segment that contains `ea`.
    pub fn find_segment(&self, ea: u64) -> Result<Option<Segment>> {
        let handle = self.get_handle()?;
        // SAFETY: idb_segment holds integers and pointers; the strings are copied before the next call.
        let mut raw: sys::idb_segment = unsafe { std::mem::zeroed() };
        Ok(check_found(unsafe { sys::idb_find_segment(handle, ea, &mut raw) })?.then(|| Segment::from_raw(&raw)))
    }

    /// `bitness` None takes the database's bitness.
    pub fn add_segment(&mut self, start: u64, end: u64, name: &str, class_name: &str, permissions: u32, bitness: Option<i32>) -> Result<()> {
        let (name, class_name) = (to_cstring(name)?, to_cstring(class_name)?);
        let bitness = bitness.unwrap_or(-1);
        self.call(|db| unsafe { sys::idb_add_segment(db, start, end, name.as_ptr(), class_name.as_ptr(), permissions, bitness) })
    }

    pub fn delete_segment(&mut self, start: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_delete_segment(db, start) })
    }

    pub fn set_segment_name(&mut self, start: u64, name: &str) -> Result<()> {
        let name = to_cstring(name)?;
        self.call(|db| unsafe { sys::idb_set_segment_name(db, start, name.as_ptr()) })
    }

    pub fn set_segment_class(&mut self, start: u64, class_name: &str) -> Result<()> {
        let class_name = to_cstring(class_name)?;
        self.call(|db| unsafe { sys::idb_set_segment_class(db, start, class_name.as_ptr()) })
    }

    pub fn set_segment_permissions(&mut self, start: u64, permissions: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_permissions(db, start, permissions) })
    }

    pub fn set_segment_alignment(&mut self, start: u64, align: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_alignment(db, start, align) })
    }

    pub fn set_segment_combination(&mut self, start: u64, combination: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_combination(db, start, combination) })
    }

    pub fn set_segment_color(&mut self, start: u64, color: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_color(db, start, color) })
    }

    pub fn set_segment_bitness(&mut self, start: u64, bitness: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_bitness(db, start, bitness) })
    }

    pub fn set_segment_start(&mut self, start: u64, new_start: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_start(db, start, new_start) })
    }

    pub fn set_segment_end(&mut self, start: u64, end: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_end(db, start, end) })
    }

    pub fn set_segment_register(&mut self, start: u64, register: i32, value: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_segment_register(db, start, register, value) })
    }

    // Functions

    /// Functions by entry chunk, without tails.
    pub fn iter_functions(&self) -> Result<Cursor<'_, Function>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_functions(db, 0, cursor) }, Function::read_next)
    }

    /// Every chunk in address order: entry chunks and tails.
    pub fn iter_function_chunks(&self) -> Result<Cursor<'_, Function>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_functions(db, 1, cursor) }, Function::read_next)
    }

    fn find_function_with(
        &self,
        ea: u64,
        find: unsafe extern "C" fn(*mut sys::idb_db, u64, *mut sys::idb_function) -> sys::idb_status,
    ) -> Result<Option<Function>> {
        let handle = self.get_handle()?;
        // SAFETY: idb_function holds integers and a pointer; the name is copied before the next call.
        let mut raw: sys::idb_function = unsafe { std::mem::zeroed() };
        Ok(check_found(unsafe { find(handle, ea, &mut raw) })?.then(|| Function::from_raw(&raw)))
    }

    /// The function whose entry chunk or tail contains `ea`, as its entry chunk.
    pub fn find_function(&self, ea: u64) -> Result<Option<Function>> {
        self.find_function_with(ea, sys::idb_find_function)
    }

    /// The chunk (entry chunk or tail) that contains `ea`.
    pub fn find_function_chunk(&self, ea: u64) -> Result<Option<Function>> {
        self.find_function_with(ea, sys::idb_find_function_chunk)
    }

    pub fn get_function_tails(&self, start: u64) -> Result<Vec<Function>> {
        let handle = self.get_handle()?;
        let mut count = 0;
        // SAFETY: capacity 0 with NULL only reports the count; later calls get a buffer of `capacity` records.
        if !check_found(unsafe { sys::idb_get_function_tails(handle, start, ptr::null_mut(), 0, &mut count) })? {
            return Ok(Vec::new());
        }
        loop {
            let capacity = count;
            let mut raw: Vec<sys::idb_function> = vec![unsafe { std::mem::zeroed() }; capacity.max(1)];
            check(unsafe { sys::idb_get_function_tails(handle, start, raw.as_mut_ptr(), capacity, &mut count) })?;
            if count <= capacity {
                return Ok(raw[..count].iter().map(Function::from_raw).collect());
            }
        }
    }

    pub fn get_function_comment(&self, start: u64, repeatable: bool) -> Result<Option<String>> {
        self.call_string(|db, text| unsafe { sys::idb_get_function_comment(db, start, repeatable.into(), text) })
    }

    /// `text` None deletes the comment.
    pub fn set_function_comment(&mut self, start: u64, text: Option<&str>, repeatable: bool) -> Result<()> {
        let text = to_optional_cstring(text)?;
        self.call(|db| unsafe { sys::idb_set_function_comment(db, start, get_pointer(&text), repeatable.into()) })
    }

    /// `flags` None uses IDB_FUNC_DEFAULT_FLAGS.
    pub fn create_function(&mut self, start: u64, end: u64, flags: Option<u64>) -> Result<()> {
        let flags = flags.unwrap_or(sys::IDB_FUNC_DEFAULT_FLAGS);
        self.call(|db| unsafe { sys::idb_create_function(db, start, end, flags) })
    }

    pub fn delete_function(&mut self, start: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_delete_function(db, start) })
    }

    pub fn set_function_end(&mut self, start: u64, end: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_function_end(db, start, end) })
    }

    pub fn set_function_flags(&mut self, start: u64, flags: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_function_flags(db, start, flags) })
    }

    pub fn append_function_tail(&mut self, start: u64, tail_start: u64, tail_end: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_append_function_tail(db, start, tail_start, tail_end) })
    }

    pub fn remove_function_tail(&mut self, start: u64, tail_start: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_remove_function_tail(db, start, tail_start) })
    }

    pub fn set_tail_owner(&mut self, tail_start: u64, owner: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_tail_owner(db, tail_start, owner) })
    }

    // Names

    pub fn iter_names(&self) -> Result<Cursor<'_, Name>> {
        self.iter_names_from(0)
    }

    /// Names at addresses from `first` on.
    pub fn iter_names_from(&self, first: u64) -> Result<Cursor<'_, Name>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_names(db, first, cursor) }, Name::read_next)
    }

    pub fn get_name_count(&self) -> Result<u64> {
        let handle = self.get_handle()?;
        let mut count = 0;
        check(unsafe { sys::idb_name_count(handle, &mut count) })?;
        Ok(count)
    }

    pub fn get_name(&self, ea: u64) -> Result<Option<String>> {
        self.call_string(|db, name| unsafe { sys::idb_get_name(db, ea, name) })
    }

    pub fn get_address(&self, name: &str) -> Result<Option<u64>> {
        let handle = self.get_handle()?;
        let name = to_cstring(name)?;
        let mut ea = 0;
        Ok(check_found(unsafe { sys::idb_get_address(handle, name.as_ptr(), &mut ea) })?.then_some(ea))
    }

    pub fn set_name(&mut self, ea: u64, name: &str) -> Result<()> {
        let name = to_cstring(name)?;
        self.call(|db| unsafe { sys::idb_set_name(db, ea, name.as_ptr()) })
    }

    /// Returns false when `ea` had no name.
    pub fn delete_name(&mut self, ea: u64) -> Result<bool> {
        check_found(unsafe { sys::idb_delete_name(self.get_handle()?, ea) })
    }

    // Comments

    pub fn iter_comments(&self) -> Result<Cursor<'_, Comment>> {
        self.iter_comments_from(0)
    }

    pub fn iter_comments_from(&self, first: u64) -> Result<Cursor<'_, Comment>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_comments(db, first, cursor) }, Comment::read_next)
    }

    pub fn get_comment(&self, ea: u64, repeatable: bool) -> Result<Option<String>> {
        self.call_string(|db, text| unsafe { sys::idb_get_comment(db, ea, repeatable.into(), text) })
    }

    /// `text` None deletes the comment.
    pub fn set_comment(&mut self, ea: u64, text: Option<&str>, repeatable: bool) -> Result<()> {
        let text = to_optional_cstring(text)?;
        self.call(|db| unsafe { sys::idb_set_comment(db, ea, get_pointer(&text), repeatable.into()) })
    }

    /// Anterior lines, or posterior lines when `posterior`.
    pub fn get_extra_lines(&self, ea: u64, posterior: bool) -> Result<Vec<String>> {
        let text = self.call_string(|db, text| unsafe { sys::idb_get_extra_lines(db, ea, posterior.into(), text) })?;
        Ok(text.map_or_else(Vec::new, |t| t.split('\n').map(String::from).collect()))
    }

    pub fn set_extra_lines(&mut self, ea: u64, lines: &[&str], posterior: bool) -> Result<()> {
        let lines = lines.iter().map(|line| to_cstring(line)).collect::<Result<Vec<CString>>>()?;
        let pointers: Vec<*const c_char> = lines.iter().map(|line| line.as_ptr()).collect();
        let array = if pointers.is_empty() { ptr::null() } else { pointers.as_ptr() };
        self.call(|db| unsafe { sys::idb_set_extra_lines(db, ea, posterior.into(), array, pointers.len()) })
    }

    // Items and flags

    /// The IDA flags of the byte at `ea`.
    pub fn get_flags(&self, ea: u64) -> Result<Option<u32>> {
        let handle = self.get_handle()?;
        let mut flags = 0;
        Ok(check_found(unsafe { sys::idb_get_flags(handle, ea, &mut flags) })?.then_some(flags))
    }

    /// Start and end of the item that contains `ea`.
    pub fn get_item(&self, ea: u64) -> Result<(u64, u64)> {
        let handle = self.get_handle()?;
        let (mut head, mut end) = (0, 0);
        check(unsafe { sys::idb_get_item(handle, ea, &mut head, &mut end) })?;
        Ok((head, end))
    }

    pub fn undefine(&mut self, ea: u64, count: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_undefine(db, ea, count) })
    }

    pub fn create_data(&mut self, ea: u64, size: u64, data_type: DataType) -> Result<()> {
        self.call(|db| unsafe { sys::idb_create_data(db, ea, size, data_type.to_raw()) })
    }

    pub fn set_operand_type(&mut self, ea: u64, operand: i32, operand_type: u32) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_operand_type(db, ea, operand, operand_type) })
    }

    // Local types

    pub fn iter_types(&self) -> Result<Cursor<'_, LocalType>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_types(db, cursor) }, LocalType::read_next)
    }

    pub fn get_type_count(&self) -> Result<u32> {
        let handle = self.get_handle()?;
        let mut count = 0;
        check(unsafe { sys::idb_type_count(handle, &mut count) })?;
        Ok(count)
    }

    /// The ordinal of the named local type.
    pub fn find_type(&self, name: &str) -> Result<Option<u64>> {
        let handle = self.get_handle()?;
        let name = to_cstring(name)?;
        let mut ordinal = 0;
        Ok(check_found(unsafe { sys::idb_find_type(handle, name.as_ptr(), &mut ordinal) })?.then_some(ordinal))
    }

    pub fn print_type(&self, ordinal: u64) -> Result<Option<String>> {
        self.call_string(|db, text| unsafe { sys::idb_print_type(db, ordinal, text) })
    }

    /// Adds a type from its raw type string and returns its ordinal.
    pub fn add_type(&mut self, name: &str, type_string: &[u8], field_names: &[u8], field_comments: &[u8], comment: Option<&str>) -> Result<u64> {
        let name = to_cstring(name)?;
        let comment = to_optional_cstring(comment)?;
        let mut ordinal = 0;
        self.call(|db| unsafe {
            sys::idb_add_type(
                db,
                name.as_ptr(),
                type_string.as_ptr(),
                type_string.len(),
                field_names.as_ptr(),
                field_names.len(),
                field_comments.as_ptr(),
                field_comments.len(),
                get_pointer(&comment),
                &mut ordinal,
            )
        })?;
        Ok(ordinal)
    }

    /// Parses C declarations and returns the last type they declare, encoded for `add_type`.
    pub fn parse_decl(&self, text: &str) -> Result<ParsedType> {
        let handle = self.get_handle()?;
        let text = to_cstring(text)?;
        let mut name = ptr::null_mut();
        let mut type_string = ptr::null_mut();
        let mut field_names = ptr::null_mut();
        let mut field_comments = ptr::null_mut();
        let (mut type_length, mut names_length, mut comments_length) = (0, 0, 0);
        let status = unsafe {
            sys::idb_parse_decl(
                handle,
                text.as_ptr(),
                &mut name,
                &mut type_string,
                &mut type_length,
                &mut field_names,
                &mut names_length,
                &mut field_comments,
                &mut comments_length,
            )
        };
        let name = take_string(status, name);
        let type_string = take_bytes(status, type_string, type_length);
        let field_names = take_bytes(status, field_names, names_length);
        let field_comments = take_bytes(status, field_comments, comments_length);
        Ok(ParsedType {
            name: name?.unwrap_or_default(),
            type_string: type_string?.unwrap_or_default(),
            field_names: field_names?.unwrap_or_default(),
            field_comments: field_comments?.unwrap_or_default(),
        })
    }

    /// Adds every type the C declarations declare as a local type and returns their ordinals in order.
    pub fn add_decls(&mut self, text: &str) -> Result<Vec<u64>> {
        let text = to_cstring(text)?;
        let mut ordinals = ptr::null_mut();
        let mut count = 0;
        self.call(|db| unsafe { sys::idb_types_add_decl(db, text.as_ptr(), &mut ordinals, &mut count) })?;
        let result = if ordinals.is_null() { Vec::new() } else { unsafe { std::slice::from_raw_parts(ordinals, count) }.to_vec() };
        unsafe { sys::idb_free(ordinals.cast()) };
        Ok(result)
    }

    pub fn replace_type(
        &mut self,
        ordinal: u64,
        name: &str,
        type_string: &[u8],
        field_names: &[u8],
        field_comments: &[u8],
        comment: Option<&str>,
    ) -> Result<()> {
        let name = to_cstring(name)?;
        let comment = to_optional_cstring(comment)?;
        self.call(|db| unsafe {
            sys::idb_replace_type(
                db,
                ordinal,
                name.as_ptr(),
                type_string.as_ptr(),
                type_string.len(),
                field_names.as_ptr(),
                field_names.len(),
                field_comments.as_ptr(),
                field_comments.len(),
                get_pointer(&comment),
            )
        })
    }

    pub fn rename_type(&mut self, ordinal: u64, name: &str) -> Result<()> {
        let name = to_cstring(name)?;
        self.call(|db| unsafe { sys::idb_rename_type(db, ordinal, name.as_ptr()) })
    }

    pub fn delete_type(&mut self, ordinal: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_delete_type(db, ordinal) })
    }

    pub fn set_type_alias(&mut self, source: u64, target: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_set_type_alias(db, source, target) })
    }

    // Entry points and imports

    pub fn iter_entry_points(&self) -> Result<Cursor<'_, EntryPoint>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_entry_points(db, cursor) }, EntryPoint::read_next)
    }

    pub fn iter_imports(&self) -> Result<Cursor<'_, Import>> {
        self.open_cursor(|db, cursor| unsafe { sys::idb_imports(db, cursor) }, Import::read_next)
    }

    // Types and switches at addresses

    /// One-line declaration of the type at `ea`, with usercall argument locations.
    pub fn print_address_type(&self, ea: u64) -> Result<Option<String>> {
        self.call_string(|db, text| unsafe { sys::idb_print_address_type(db, ea, text) })
    }

    /// Stored type string and field names at `ea`.
    pub fn get_address_type_bytes(&self, ea: u64) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let handle = self.get_handle()?;
        let (mut type_string, mut type_length) = (ptr::null_mut(), 0);
        let (mut field_names, mut names_length) = (ptr::null_mut(), 0);
        let status = unsafe { sys::idb_get_address_type_bytes(handle, ea, &mut type_string, &mut type_length, &mut field_names, &mut names_length) };
        let field_names = take_bytes(status, field_names, names_length);
        let type_string = take_bytes(status, type_string, type_length)?;
        Ok(type_string.zip(field_names?))
    }

    /// The switch at the indirect jump `ea`.
    pub fn get_switch_info(&self, ea: u64) -> Result<Option<SwitchInfo>> {
        let handle = self.get_handle()?;
        // SAFETY: idb_switch_info holds only integers.
        let mut raw: sys::idb_switch_info = unsafe { std::mem::zeroed() };
        if !check_found(unsafe { sys::idb_get_switch_info(handle, ea, &mut raw) })? {
            return Ok(None);
        }
        let mut marks = vec![0u64; raw.mark_count as usize];
        let mut count = 0;
        check(unsafe { sys::idb_get_switch_marks(handle, ea, marks.as_mut_ptr(), marks.len(), &mut count) })?;
        marks.truncate(count);
        Ok(Some(SwitchInfo::from_raw(&raw, marks)))
    }

    // Netnodes

    pub fn find_netnode(&self, name: &str) -> Result<Option<u64>> {
        let handle = self.get_handle()?;
        let name = to_cstring(name)?;
        let mut node = 0;
        Ok(check_found(unsafe { sys::idb_netnode_find(handle, name.as_ptr(), &mut node) })?.then_some(node))
    }

    /// Creates a netnode, unnamed when `name` is None, and returns its id.
    pub fn create_netnode(&mut self, name: Option<&str>) -> Result<u64> {
        let name = to_optional_cstring(name)?;
        let mut node = 0;
        self.call(|db| unsafe { sys::idb_netnode_create(db, get_pointer(&name), &mut node) })?;
        Ok(node)
    }

    pub fn delete_netnode(&mut self, node: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_delete(db, node) })
    }

    pub fn get_netnode_name(&self, node: u64) -> Result<Option<String>> {
        self.call_string(|db, name| unsafe { sys::idb_netnode_get_name(db, node, name) })
    }

    /// `name` None deletes the name.
    pub fn set_netnode_name(&mut self, node: u64, name: Option<&str>) -> Result<()> {
        let name = to_optional_cstring(name)?;
        self.call(|db| unsafe { sys::idb_netnode_set_name(db, node, get_pointer(&name)) })
    }

    pub fn get_netnode_value(&self, node: u64) -> Result<Option<Vec<u8>>> {
        self.call_bytes(|db, value, length| unsafe { sys::idb_netnode_get_value(db, node, value, length) })
    }

    pub fn set_netnode_value(&mut self, node: u64, value: &[u8]) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_set_value(db, node, value.as_ptr(), value.len()) })
    }

    pub fn delete_netnode_value(&mut self, node: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_delete_value(db, node) })
    }

    pub fn get_altval(&self, node: u64, tag: NetnodeTag, index: u64) -> Result<Option<u64>> {
        let handle = self.get_handle()?;
        let mut value = 0;
        Ok(check_found(unsafe { sys::idb_netnode_get_altval(handle, node, tag, index, &mut value) })?.then_some(value))
    }

    pub fn set_altval(&mut self, node: u64, tag: NetnodeTag, index: u64, value: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_set_altval(db, node, tag, index, value) })
    }

    pub fn get_supval(&self, node: u64, tag: NetnodeTag, index: u64) -> Result<Option<Vec<u8>>> {
        self.call_bytes(|db, value, length| unsafe { sys::idb_netnode_get_supval(db, node, tag, index, value, length) })
    }

    pub fn set_supval(&mut self, node: u64, tag: NetnodeTag, index: u64, value: &[u8]) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_set_supval(db, node, tag, index, value.as_ptr(), value.len()) })
    }

    /// Deletes a sup or alt value.
    pub fn delete_supval(&mut self, node: u64, tag: NetnodeTag, index: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_delete_supval(db, node, tag, index) })
    }

    pub fn get_hashval(&self, node: u64, tag: NetnodeTag, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.call_bytes(|db, value, length| unsafe { sys::idb_netnode_get_hashval(db, node, tag, key.as_ptr(), key.len(), value, length) })
    }

    pub fn set_hashval(&mut self, node: u64, tag: NetnodeTag, key: &[u8], value: &[u8]) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_set_hashval(db, node, tag, key.as_ptr(), key.len(), value.as_ptr(), value.len()) })
    }

    pub fn delete_hashval(&mut self, node: u64, tag: NetnodeTag, key: &[u8]) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_delete_hashval(db, node, tag, key.as_ptr(), key.len()) })
    }

    pub fn get_blob(&self, node: u64, tag: NetnodeTag, start: u64) -> Result<Option<Vec<u8>>> {
        self.call_bytes(|db, value, length| unsafe { sys::idb_netnode_get_blob(db, node, tag, start, value, length) })
    }

    pub fn set_blob(&mut self, node: u64, tag: NetnodeTag, start: u64, data: &[u8]) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_set_blob(db, node, tag, start, data.as_ptr(), data.len()) })
    }

    pub fn delete_blob(&mut self, node: u64, tag: NetnodeTag, start: u64) -> Result<()> {
        self.call(|db| unsafe { sys::idb_netnode_delete_blob(db, node, tag, start) })
    }

    /// Records of one node in key order; `tag` None walks every tag.
    pub fn iter_netnode_records(&self, node: u64, tag: Option<NetnodeTag>) -> Result<Cursor<'_, NetnodeRecord>> {
        let tag = tag.unwrap_or(0);
        self.open_cursor(|db, cursor| unsafe { sys::idb_netnode_records(db, node, tag, cursor) }, NetnodeRecord::read_next)
    }

    // ID0 B-tree

    pub fn get_btree_record_count(&self) -> Result<u64> {
        let handle = self.get_handle()?;
        let mut count = 0;
        check(unsafe { sys::idb_btree_record_count(handle, &mut count) })?;
        Ok(count)
    }

    pub fn get_btree_value(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.call_bytes(|db, value, length| unsafe { sys::idb_btree_get(db, key.as_ptr(), key.len(), value, length) })
    }

    pub fn open_btree_cursor(&self) -> Result<BTreeCursor<'_>> {
        let handle = self.get_handle()?;
        let mut cursor = ptr::null_mut();
        check(unsafe { sys::idb_btree_cursor_open(handle, &mut cursor) })?;
        Ok(BTreeCursor { handle: cursor, _db: self })
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = self.close_handle();
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database").field("path", &self.path).field("is_open", &self.is_open()).finish()
    }
}

/// A position in the ID0 B-tree. Moves return false when there is no record to move to.
pub struct BTreeCursor<'a> {
    handle: *mut sys::idb_btree_cursor,
    _db: &'a Database,
}

impl BTreeCursor<'_> {
    fn move_to(&mut self, status: sys::idb_status) -> Result<bool> {
        match status {
            sys::IDB_OK => Ok(true),
            sys::IDB_END | sys::IDB_NOT_FOUND => Ok(false),
            _ => Err(Error::from_status(status)),
        }
    }

    pub fn first(&mut self) -> Result<bool> {
        let status = unsafe { sys::idb_btree_first(self.handle) };
        self.move_to(status)
    }

    pub fn last(&mut self) -> Result<bool> {
        let status = unsafe { sys::idb_btree_last(self.handle) };
        self.move_to(status)
    }

    pub fn next(&mut self) -> Result<bool> {
        let status = unsafe { sys::idb_btree_next(self.handle) };
        self.move_to(status)
    }

    pub fn prev(&mut self) -> Result<bool> {
        let status = unsafe { sys::idb_btree_prev(self.handle) };
        self.move_to(status)
    }

    pub fn seek(&mut self, key: &[u8], mode: SeekMode) -> Result<bool> {
        let status = unsafe { sys::idb_btree_seek(self.handle, key.as_ptr(), key.len(), mode.to_raw()) };
        self.move_to(status)
    }

    /// Key and value at the cursor.
    pub fn get_record(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (mut key, mut key_length, mut value, mut value_length) = (ptr::null(), 0, ptr::null(), 0);
        // SAFETY: the pointers stay valid until the cursor's next call and are copied at once.
        unsafe {
            check(sys::idb_btree_record(self.handle, &mut key, &mut key_length, &mut value, &mut value_length))?;
            Ok((crate::convert::read_bytes(key, key_length), crate::convert::read_bytes(value, value_length)))
        }
    }
}

impl Drop for BTreeCursor<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle came from idb_btree_cursor_open and is freed once.
        unsafe {
            sys::idb_btree_cursor_free(self.handle);
        }
    }
}
