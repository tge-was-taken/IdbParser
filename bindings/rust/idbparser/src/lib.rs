//! Read and edit IDA Pro databases (.idb, .i64) and .til files through libidbparser.
//!
//! ```no_run
//! let db = idbparser::Database::open("sample.i64")?;
//! for function in db.iter_functions()? {
//!     let function = function?;
//!     println!("{:X} {}", function.start, function.name.unwrap_or_default());
//! }
//! # Ok::<(), idbparser::Error>(())
//! ```
#![deny(unsafe_op_in_unsafe_fn)]

mod convert;
mod cursor;
mod database;
mod error;
mod records;
mod til;

pub use cursor::Cursor;
pub use database::{BTreeCursor, Compression, Database, OpenOptions, WriteOptions};
pub use error::{Error, ErrorKind, Result};
pub use records::*;
pub use til::Til;

/// Version of the native library.
pub fn get_version() -> String {
    // SAFETY: idb_version returns a static NUL terminated string.
    unsafe { convert::read_string(idbparser_sys::idb_version()) }.unwrap_or_default()
}

/// Default flags for [`Database::create_function`].
pub const DEFAULT_FUNCTION_FLAGS: u64 = idbparser_sys::IDB_FUNC_DEFAULT_FLAGS;
