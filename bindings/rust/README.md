# idbparser for Rust

Two crates over the C API in [include/idbparser.h](../../include/idbparser.h):

- `idbparser-sys`: the raw declarations. `tests/header.rs` parses the header and checks every
  constant, struct field and function signature against `src/lib.rs`.
- `idbparser`: the safe API. No `unsafe` in public signatures.

```rust
use idbparser::{Database, WriteOptions};

let mut db = Database::open("sample.i64")?;
println!("{}", db.get_info()?.processor);
for function in db.iter_functions()? {
    let function = function?;
    println!("{:X} {}", function.start, function.name.unwrap_or_default());
}
db.set_name(0x401000, "main")?;
db.save(&WriteOptions::default())?;
```

## API

- `Database::open`/`open_with(OpenOptions)` open a database; drop closes it, `close()` reports a
  close error. `Til::open` opens a standalone .til file.
- Reads take `&self`, edits take `&mut self`, so no cursor is alive during an edit.
- `iter_*` methods return a `Cursor`, an iterator of `Result<T>` that borrows the database and
  frees the C cursor when dropped. Records are copied out, so they outlive the cursor.
- `Database::add_decls(text)` adds the types C declarations declare and returns their ordinals;
  `parse_decl(text)` returns a `ParsedType` (name, type string, field names and comments).
  Syntax errors are `ErrorKind::Format`.
- Failed calls return `idbparser::Error` with an `ErrorKind`, the C status and the library message.
  Lookups of something that may be absent return `Result<Option<T>>`.
- Covered: info, segments, functions and tails, names, comments and extra lines, item flags and
  data, local types, entry points, imports, address types, switches, netnodes, the ID0 B-tree,
  `write` and `save` (write a temp file, close, replace, reopen).
- `Database` and `Til` are `Send` but not `Sync`: one thread at a time, as the C API requires.

## Build and test

The crates link `libidbparser` from `IDBPARSER_LIB_DIR`, else from
`artifacts/native/<rid>` in the repository. `build.rs` copies the library into the build output, so
`cargo test` and `cargo run` find it without `LD_LIBRARY_PATH`. A program you ship needs the
library next to it or on the loader path.

```sh
bindings/rust/build.sh    # publish libidbparser, cargo test --release
```

The sample tests compare with `idbdump` output, like the Python tests. They run when
`IDBPARSER_SAMPLES` is set (`build.sh` also reads it from `Directory.Build.props.user`) and find
`idbdump` through `IDBDUMP`, else `$IDBPARSER_WORK/idbdump/idbdump`. On Linux one test checks that
RSS stays flat over 1000 open and close cycles.

## Other platforms (untested)

- Windows (x64): publish with `dotnet publish src/IdbParser.Native -c Release -r win-x64 -o
  artifacts/native/win-x64`, then `cargo test` in `bindings/rust`. `build.rs` links the import
  library `idbparser.lib` and copies `idbparser.dll` next to it; copy the DLL next to your
  executable to run it.
- macOS: `build.sh` publishes `osx-arm64` or `osx-x64` by host. The library's install name is
  `@rpath/libidbparser.dylib`, so a shipped binary needs an rpath to its folder
  (`-C link-arg=-Wl,-rpath,@executable_path`).

Publishing to crates.io is not set up. The `-sys` crate would need to build or download the native
library, since crates.io packages cannot contain it.
