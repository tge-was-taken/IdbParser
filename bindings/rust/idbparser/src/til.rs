use std::path::Path;
use std::ptr;

use idbparser_sys as sys;

use crate::convert::{path_to_cstring, take_string, to_cstring};
use crate::cursor::Cursor;
use crate::error::{check, check_found, Error, Result};
use crate::records::{LocalType, TilInfo};

/// An open standalone .til file, closed on drop.
pub struct Til {
    handle: *mut sys::idb_til,
}

// SAFETY: the same rule as Database: one thread at a time, so Send but not Sync.
unsafe impl Send for Til {}

impl Til {
    pub fn open(path: impl AsRef<Path>) -> Result<Til> {
        Til::open_with(path, None)
    }

    /// `til_directory`: folder with the base TILs the file names; missing ones are skipped.
    pub fn open_with(path: impl AsRef<Path>, til_directory: Option<&Path>) -> Result<Til> {
        let path = path_to_cstring(path.as_ref())?;
        let til_directory = til_directory.map(path_to_cstring).transpose()?;
        let mut handle = ptr::null_mut();
        // SAFETY: the strings outlive the call; the library writes the handle on success.
        check(unsafe { sys::idb_til_open(path.as_ptr(), til_directory.as_ref().map_or(ptr::null(), |d| d.as_ptr()), &mut handle) })?;
        Ok(Til { handle })
    }

    pub fn close(mut self) -> Result<()> {
        self.close_handle()
    }

    fn close_handle(&mut self) -> Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
        // SAFETY: the handle came from idb_til_open and is closed once.
        check(unsafe { sys::idb_til_close(handle) })
    }

    fn get_handle(&self) -> Result<*mut sys::idb_til> {
        if self.handle.is_null() {
            Err(Error::closed())
        } else {
            Ok(self.handle)
        }
    }

    pub fn get_info(&self) -> Result<TilInfo> {
        let handle = self.get_handle()?;
        // SAFETY: idb_til_info holds only integers.
        let mut raw: sys::idb_til_info = unsafe { std::mem::zeroed() };
        check(unsafe { sys::idb_til_get_info(handle, &mut raw) })?;
        Ok(TilInfo {
            format: raw.format,
            flags: raw.flags,
            type_count: raw.type_count,
            symbol_count: raw.symbol_count,
            macro_count: raw.macro_count,
            next_ordinal: raw.next_ordinal,
            pointer_size: raw.pointer_size,
        })
    }

    pub fn get_description(&self) -> Result<String> {
        let handle = self.get_handle()?;
        let mut text = ptr::null_mut();
        // SAFETY: the handle is live and the output points to a local.
        let status = unsafe { sys::idb_til_get_description(handle, &mut text) };
        Ok(take_string(status, text)?.unwrap_or_default())
    }

    pub fn iter_types(&self) -> Result<Cursor<'_, LocalType>> {
        let handle = self.get_handle()?;
        // SAFETY: the handle is live; the cursor borrows self.
        Cursor::open(|cursor| unsafe { sys::idb_til_types(handle, cursor) }, LocalType::read_next)
    }

    pub fn find_type(&self, name: &str) -> Result<Option<u64>> {
        let handle = self.get_handle()?;
        let name = to_cstring(name)?;
        let mut ordinal = 0;
        // SAFETY: the handle is live and the name outlives the call.
        Ok(check_found(unsafe { sys::idb_til_find_type(handle, name.as_ptr(), &mut ordinal) })?.then_some(ordinal))
    }

    pub fn print_type(&self, ordinal: u64) -> Result<Option<String>> {
        let handle = self.get_handle()?;
        let mut text = ptr::null_mut();
        // SAFETY: the handle is live and the output points to a local.
        let status = unsafe { sys::idb_til_print_type(handle, ordinal, &mut text) };
        take_string(status, text)
    }
}

impl Drop for Til {
    fn drop(&mut self) {
        let _ = self.close_handle();
    }
}
