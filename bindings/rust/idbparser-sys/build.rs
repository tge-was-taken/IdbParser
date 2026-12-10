// Links libidbparser from IDBPARSER_LIB_DIR, else from artifacts/native/<rid> in the repository.
// The library is copied into OUT_DIR so cargo test and cargo run find it without LD_LIBRARY_PATH.
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=IDBPARSER_LIB_DIR");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let (os_rid, files): (&str, &[&str]) = match os.as_str() {
        "windows" => ("win", &["idbparser.dll", "idbparser.lib"]),
        "macos" => ("osx", &["libidbparser.dylib"]),
        _ => ("linux", &["libidbparser.so"]),
    };
    let arch_rid = if arch == "aarch64" { "arm64" } else { "x64" };
    let lib_dir = match env::var_os("IDBPARSER_LIB_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../../artifacts/native")
            .join(format!("{os_rid}-{arch_rid}")),
    };
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    for file in files {
        let source = lib_dir.join(file);
        println!("cargo:rerun-if-changed={}", source.display());
        if let Err(error) = fs::copy(&source, out_dir.join(file)) {
            panic!("cannot copy {}: {error}; publish src/IdbParser.Native or set IDBPARSER_LIB_DIR", source.display());
        }
    }
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=dylib=idbparser");
    println!("cargo:lib_dir={}", out_dir.display());
}
