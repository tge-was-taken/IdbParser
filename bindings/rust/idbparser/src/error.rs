use std::ffi::CStr;
use std::fmt;

use idbparser_sys as sys;

/// The kind of a failed call, from the C status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    NotFound,
    Argument,
    Handle,
    Io,
    Format,
    Unsupported,
    /// The database or cursor is closed, or the call does not fit its current state.
    State,
    Internal,
    Other,
}

#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    status: sys::idb_status,
    message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn new(kind: ErrorKind, status: sys::idb_status, message: impl Into<String>) -> Error {
        Error { kind, status, message: message.into() }
    }

    pub(crate) fn argument(message: impl Into<String>) -> Error {
        Error::new(ErrorKind::Argument, sys::IDB_ERR_ARGUMENT, message)
    }

    pub(crate) fn closed() -> Error {
        Error::new(ErrorKind::State, sys::IDB_ERR_STATE, "the handle is closed")
    }

    /// Builds the error for a failed status, with the calling thread's last error message.
    pub(crate) fn from_status(status: sys::idb_status) -> Error {
        let kind = match status {
            sys::IDB_END | sys::IDB_NOT_FOUND => return Error::new(ErrorKind::NotFound, status, "not found"),
            sys::IDB_ERR_ARGUMENT => ErrorKind::Argument,
            sys::IDB_ERR_HANDLE => ErrorKind::Handle,
            sys::IDB_ERR_IO => ErrorKind::Io,
            sys::IDB_ERR_FORMAT => ErrorKind::Format,
            sys::IDB_ERR_UNSUPPORTED => ErrorKind::Unsupported,
            sys::IDB_ERR_STATE => ErrorKind::State,
            sys::IDB_ERR_INTERNAL => ErrorKind::Internal,
            _ => ErrorKind::Other,
        };
        // SAFETY: idb_last_error returns NULL or a NUL terminated string owned by the library.
        let message = unsafe {
            let text = sys::idb_last_error();
            if text.is_null() {
                String::new()
            } else {
                CStr::from_ptr(text).to_string_lossy().into_owned()
            }
        };
        Error::new(kind, status, message)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The IDB_* status code of the call.
    pub fn status(&self) -> i32 {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} (status {}): {}", self.kind, self.status, self.message)
    }
}

impl std::error::Error for Error {}

pub(crate) fn check(status: sys::idb_status) -> Result<()> {
    if status == sys::IDB_OK {
        Ok(())
    } else {
        Err(Error::from_status(status))
    }
}

/// True for IDB_OK, false for IDB_NOT_FOUND, an error otherwise.
pub(crate) fn check_found(status: sys::idb_status) -> Result<bool> {
    match status {
        sys::IDB_OK => Ok(true),
        sys::IDB_NOT_FOUND => Ok(false),
        _ => Err(Error::from_status(status)),
    }
}
