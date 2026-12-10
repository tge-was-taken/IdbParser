use std::iter::FusedIterator;
use std::marker::PhantomData;

use idbparser_sys as sys;

use crate::error::{check, Error, Result};

pub(crate) type ReadNext<T> = fn(*mut sys::idb_cursor) -> Result<Option<T>>;

/// Iterator over a library cursor. It borrows the database or .til file it reads and frees the
/// cursor when dropped. After an error it yields nothing more.
pub struct Cursor<'a, T> {
    handle: *mut sys::idb_cursor,
    read_next: ReadNext<T>,
    done: bool,
    _owner: PhantomData<&'a ()>,
}

impl<'a, T> Cursor<'a, T> {
    /// Takes ownership of the cursor that `open` creates.
    pub(crate) fn open(open: impl FnOnce(*mut *mut sys::idb_cursor) -> sys::idb_status, read_next: ReadNext<T>) -> Result<Cursor<'a, T>> {
        let mut handle = std::ptr::null_mut();
        check(open(&mut handle))?;
        Ok(Cursor { handle, read_next, done: false, _owner: PhantomData })
    }
}

/// Calls a `*_next` function and maps IDB_END to None.
pub(crate) fn read_record<R>(
    cursor: *mut sys::idb_cursor,
    next: unsafe extern "C" fn(*mut sys::idb_cursor, *mut R) -> sys::idb_status,
) -> Result<Option<R>> {
    // SAFETY: the raw records hold only integers and pointers, so all zeros is a valid value.
    let mut record: R = unsafe { std::mem::zeroed() };
    // SAFETY: the cursor handle is live for the call; the library fills the record.
    match unsafe { next(cursor, &mut record) } {
        sys::IDB_OK => Ok(Some(record)),
        sys::IDB_END => Ok(None),
        status => Err(Error::from_status(status)),
    }
}

impl<T> Iterator for Cursor<'_, T> {
    type Item = Result<T>;

    fn next(&mut self) -> Option<Result<T>> {
        if self.done {
            return None;
        }
        match (self.read_next)(self.handle) {
            Ok(Some(item)) => Some(Ok(item)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}

impl<T> FusedIterator for Cursor<'_, T> {}

impl<T> Drop for Cursor<'_, T> {
    fn drop(&mut self) {
        // SAFETY: the handle came from the library and is freed once.
        unsafe {
            sys::idb_cursor_free(self.handle);
        }
    }
}
