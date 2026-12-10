use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;
use std::ptr;

use idbparser_sys as sys;

use crate::error::{check_found, Error, Result};

pub(crate) fn to_cstring(text: &str) -> Result<CString> {
    CString::new(text).map_err(|_| Error::argument(format!("string contains NUL: {text:?}")))
}

pub(crate) fn to_optional_cstring(text: Option<&str>) -> Result<Option<CString>> {
    text.map(to_cstring).transpose()
}

pub(crate) fn get_pointer(text: &Option<CString>) -> *const c_char {
    text.as_ref().map_or(ptr::null(), |t| t.as_ptr())
}

#[cfg(unix)]
pub(crate) fn path_to_cstring(path: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::argument(format!("path contains NUL: {path:?}")))
}

#[cfg(not(unix))]
pub(crate) fn path_to_cstring(path: &Path) -> Result<CString> {
    let text = path.to_str().ok_or_else(|| Error::argument(format!("path is not UTF-8: {path:?}")))?;
    to_cstring(text)
}

/// Copies a library string; NULL gives None.
///
/// # Safety
/// `text` is NULL or points to a NUL terminated string.
pub(crate) unsafe fn read_string(text: *const c_char) -> Option<String> {
    if text.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned())
    }
}

/// # Safety
/// `data` is NULL or points to `length` readable bytes.
pub(crate) unsafe fn read_bytes(data: *const u8, length: usize) -> Vec<u8> {
    if data.is_null() || length == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data, length) }.to_vec()
    }
}

/// Copies and frees a string returned through `char **`; IDB_NOT_FOUND gives None.
pub(crate) fn take_string(status: sys::idb_status, text: *mut c_char) -> Result<Option<String>> {
    // SAFETY: on success the library returned a caller-owned string or NULL; idb_free accepts both.
    unsafe {
        let result = check_found(status).map(|found| if found { read_string(text) } else { None });
        sys::idb_free(text.cast::<c_void>());
        result
    }
}

/// Copies and frees bytes returned through `uint8_t **`; IDB_NOT_FOUND gives None.
pub(crate) fn take_bytes(status: sys::idb_status, data: *mut u8, length: usize) -> Result<Option<Vec<u8>>> {
    // SAFETY: on success the library returned `length` caller-owned bytes or NULL.
    unsafe {
        let result = check_found(status).map(|found| if found { Some(read_bytes(data, length)) } else { None });
        sys::idb_free(data.cast::<c_void>());
        result
    }
}
